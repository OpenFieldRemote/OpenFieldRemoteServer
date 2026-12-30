package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
)

const (
	RelayOperationsMaximumPending   = 1000
	RelayOperationsMaximumAttempts  = 8
	RelayOperationsMaximumBodyBytes = 64 << 10
	relayOperationsRetention        = 180 * 24 * time.Hour
)

var (
	ErrRelayOperationsEndpoint         = errors.New("Relay operations notification endpoint is invalid")
	ErrRelayOperationsCursorConflict   = errors.New("Relay operations notification cursor changed")
	ErrRelayOperationsOutboxFull       = errors.New("Relay operations notification outbox is full")
	ErrRelayOperationsDeliveryConflict = errors.New("Relay operations notification delivery changed")
)

type RelayOperationsEvent struct {
	Sequence                int64
	AlertID                 string
	SourceRevision          int64
	ScheduleIntervalSeconds int64
	ScheduleDailyBudget     int64
	EventKind               string
	AlertKind               string
	SLOState                string
	OccurredAt              time.Time
	Resolution              string
}

type RelayOperationsCursor struct {
	EndpointID    string
	PseudonymKey  []byte
	EventSequence int64
	InitializedAt time.Time
	UpdatedAt     time.Time
}

type RelayOperationsDelivery struct {
	EndpointID    string
	EventSequence int64
	DeliveryID    string
	Body          []byte
	Status        string
	Attempts      int
	CreatedAt     time.Time
	UpdatedAt     time.Time
	NextAttemptAt time.Time
	LastAttemptAt *time.Time
	DeliveredAt   *time.Time
	LastErrorCode string
}

type RelayOperationsDeliverySnapshot struct {
	Pending       int64      `json:"pending"`
	Delivered     int64      `json:"delivered"`
	Dead          int64      `json:"dead"`
	LastSuccessAt *time.Time `json:"lastSuccessAt"`
	NextAttemptAt *time.Time `json:"nextAttemptAt"`
	LastOutcome   string     `json:"lastOutcome"`
}

func (s *Store) EnsureRelayOperationsCursor(ctx context.Context, endpointID string) (RelayOperationsCursor, bool, error) {
	if s == nil || s.db == nil || !validSecurityNotificationEndpointID(endpointID) {
		return RelayOperationsCursor{}, false, ErrRelayOperationsEndpoint
	}
	now := s.now().UTC().Truncate(time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RelayOperationsCursor{}, false, fmt.Errorf("start Relay operations cursor: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE relay_operations_outbox SET status='dead', updated_at=?, next_attempt_at=?, last_error_code='endpoint_changed'
		WHERE endpoint_id!=? AND status='pending'`, now.Unix(), now.Unix(), endpointID); err != nil {
		return RelayOperationsCursor{}, false, fmt.Errorf("retire previous Relay operations endpoint: %w", err)
	}
	if err := pruneRelayOperations(ctx, tx, now, endpointID); err != nil {
		return RelayOperationsCursor{}, false, err
	}
	cursor, err := loadRelayOperationsCursor(ctx, tx, endpointID)
	if err == nil {
		if err := tx.Commit(); err != nil {
			return RelayOperationsCursor{}, false, fmt.Errorf("commit Relay operations cursor lookup: %w", err)
		}
		return cursor, false, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return RelayOperationsCursor{}, false, err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return RelayOperationsCursor{}, false, errors.New("generate Relay operations pseudonym key")
	}
	var head int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(sequence),0) FROM relay_monitor_alert_events`).Scan(&head); err != nil {
		return RelayOperationsCursor{}, false, fmt.Errorf("read Relay operations event head: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_operations_delivery_cursors(
		endpoint_id, pseudonym_key, event_sequence, initialized_at, updated_at) VALUES(?, ?, ?, ?, ?)`,
		endpointID, key, head, now.Unix(), now.Unix()); err != nil {
		return RelayOperationsCursor{}, false, fmt.Errorf("initialize Relay operations cursor: %w", err)
	}
	cursor = RelayOperationsCursor{EndpointID: endpointID, PseudonymKey: append([]byte(nil), key...), EventSequence: head, InitializedAt: now, UpdatedAt: now}
	if err := tx.Commit(); err != nil {
		return RelayOperationsCursor{}, false, fmt.Errorf("commit Relay operations cursor: %w", err)
	}
	return cursor, true, nil
}

func pruneRelayOperations(ctx context.Context, tx *sql.Tx, now time.Time, currentEndpoint string) error {
	cutoff := now.Add(-relayOperationsRetention).Unix()
	if _, err := tx.ExecContext(ctx, `DELETE FROM relay_operations_outbox WHERE rowid IN (
		SELECT rowid FROM relay_operations_outbox WHERE status IN ('delivered','dead') AND updated_at<? ORDER BY updated_at LIMIT 100
	)`, cutoff); err != nil {
		return fmt.Errorf("prune Relay operations outbox: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM relay_monitor_alert_events WHERE sequence IN (
		SELECT event.sequence FROM relay_monitor_alert_events event
		WHERE event.occurred_at<? AND NOT EXISTS(SELECT 1 FROM relay_operations_outbox outbox WHERE outbox.event_sequence=event.sequence)
		ORDER BY event.sequence LIMIT 100
	)`, cutoff); err != nil {
		return fmt.Errorf("prune Relay operations events: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM relay_operations_delivery_cursors WHERE endpoint_id IN (
		SELECT cursor.endpoint_id FROM relay_operations_delivery_cursors cursor WHERE cursor.endpoint_id!=?
		AND NOT EXISTS(SELECT 1 FROM relay_operations_outbox outbox WHERE outbox.endpoint_id=cursor.endpoint_id)
		LIMIT 16
	)`, currentEndpoint); err != nil {
		return fmt.Errorf("prune Relay operations cursors: %w", err)
	}
	return nil
}

func (s *Store) NextRelayOperationsEvent(ctx context.Context, after int64) (RelayOperationsEvent, error) {
	if s == nil || s.db == nil || after < 0 {
		return RelayOperationsEvent{}, errors.New("Relay operations event request is invalid")
	}
	return loadRelayOperationsEvent(ctx, s.db, after)
}

func (s *Store) StageRelayOperationsDelivery(ctx context.Context, endpointID string, expectedSequence int64,
	event RelayOperationsEvent, deliveryID string, body []byte,
) (RelayOperationsDelivery, error) {
	if s == nil || s.db == nil || !validSecurityNotificationEndpointID(endpointID) || expectedSequence < 0 ||
		event.Sequence <= expectedSequence || !validRelayOperationsEvent(event) || !validRelayOperationsDeliveryID(deliveryID) ||
		len(body) < 1 || len(body) > RelayOperationsMaximumBodyBytes {
		return RelayOperationsDelivery{}, errors.New("Relay operations delivery stage is invalid")
	}
	now := s.now().UTC().Truncate(time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RelayOperationsDelivery{}, fmt.Errorf("start Relay operations delivery stage: %w", err)
	}
	defer tx.Rollback()
	cursor, err := loadRelayOperationsCursor(ctx, tx, endpointID)
	if err != nil || cursor.EventSequence != expectedSequence {
		return RelayOperationsDelivery{}, ErrRelayOperationsCursorConflict
	}
	stored, err := loadRelayOperationsEvent(ctx, tx, expectedSequence)
	if err != nil || stored.Sequence != event.Sequence || stored != event {
		return RelayOperationsDelivery{}, errors.New("Relay operations event changed")
	}
	var pending int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_operations_outbox WHERE status='pending'`).Scan(&pending); err != nil {
		return RelayOperationsDelivery{}, fmt.Errorf("count Relay operations pending deliveries: %w", err)
	}
	if pending >= RelayOperationsMaximumPending {
		return RelayOperationsDelivery{}, ErrRelayOperationsOutboxFull
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_operations_outbox(
		endpoint_id, event_sequence, delivery_id, body, status, attempts, created_at, updated_at, next_attempt_at,
		last_attempt_at, delivered_at, last_error_code) VALUES(?, ?, ?, ?, 'pending', 0, ?, ?, ?, NULL, NULL, NULL)`,
		endpointID, event.Sequence, deliveryID, append([]byte(nil), body...), now.Unix(), now.Unix(), now.Unix()); err != nil {
		return RelayOperationsDelivery{}, fmt.Errorf("stage Relay operations outbox delivery: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE relay_operations_delivery_cursors SET event_sequence=?, updated_at=? WHERE endpoint_id=? AND event_sequence=?`,
		event.Sequence, now.Unix(), endpointID, expectedSequence)
	if err != nil {
		return RelayOperationsDelivery{}, fmt.Errorf("advance Relay operations cursor: %w", err)
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return RelayOperationsDelivery{}, ErrRelayOperationsCursorConflict
	}
	delivery, err := loadRelayOperationsDelivery(ctx, tx, endpointID, event.Sequence)
	if err != nil {
		return RelayOperationsDelivery{}, err
	}
	if err := tx.Commit(); err != nil {
		return RelayOperationsDelivery{}, fmt.Errorf("commit Relay operations delivery stage: %w", err)
	}
	return delivery, nil
}

func (s *Store) DueRelayOperationsDelivery(ctx context.Context, endpointID string) (RelayOperationsDelivery, error) {
	if s == nil || s.db == nil || !validSecurityNotificationEndpointID(endpointID) {
		return RelayOperationsDelivery{}, ErrRelayOperationsEndpoint
	}
	now := s.now().UTC().Truncate(time.Second).Unix()
	var sequence int64
	err := s.db.QueryRowContext(ctx, `SELECT event_sequence FROM relay_operations_outbox
		WHERE endpoint_id=? AND status='pending' AND next_attempt_at<=? ORDER BY event_sequence LIMIT 1`, endpointID, now).Scan(&sequence)
	if errors.Is(err, sql.ErrNoRows) {
		return RelayOperationsDelivery{}, ErrNotFound
	}
	if err != nil {
		return RelayOperationsDelivery{}, fmt.Errorf("find due Relay operations delivery: %w", err)
	}
	return loadRelayOperationsDelivery(ctx, s.db, endpointID, sequence)
}

func (s *Store) CompleteRelayOperationsDelivery(ctx context.Context, endpointID string, sequence int64, expectedAttempts int) (RelayOperationsDelivery, error) {
	if s == nil || s.db == nil || !validSecurityNotificationEndpointID(endpointID) || sequence < 1 || expectedAttempts < 0 || expectedAttempts >= RelayOperationsMaximumAttempts {
		return RelayOperationsDelivery{}, errors.New("Relay operations delivery completion is invalid")
	}
	now := s.now().UTC().Truncate(time.Second)
	result, err := s.db.ExecContext(ctx, `UPDATE relay_operations_outbox SET status='delivered', attempts=attempts+1,
		updated_at=?, last_attempt_at=?, delivered_at=?, last_error_code=NULL WHERE endpoint_id=? AND event_sequence=? AND status='pending' AND attempts=?`,
		now.Unix(), now.Unix(), now.Unix(), endpointID, sequence, expectedAttempts)
	if err != nil {
		return RelayOperationsDelivery{}, fmt.Errorf("complete Relay operations delivery: %w", err)
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return RelayOperationsDelivery{}, ErrRelayOperationsDeliveryConflict
	}
	return loadRelayOperationsDelivery(ctx, s.db, endpointID, sequence)
}

func (s *Store) FailRelayOperationsDelivery(ctx context.Context, endpointID string, sequence int64, expectedAttempts int,
	errorCode string, nextAttemptAt time.Time,
) (RelayOperationsDelivery, error) {
	if s == nil || s.db == nil || !validSecurityNotificationEndpointID(endpointID) || sequence < 1 || expectedAttempts < 0 ||
		expectedAttempts >= RelayOperationsMaximumAttempts || !validRelayOperationsErrorCode(errorCode) {
		return RelayOperationsDelivery{}, errors.New("Relay operations delivery failure is invalid")
	}
	now := s.now().UTC().Truncate(time.Second)
	nextAttemptAt = nextAttemptAt.UTC().Truncate(time.Second)
	if nextAttemptAt.Before(now) {
		return RelayOperationsDelivery{}, errors.New("Relay operations next attempt is invalid")
	}
	nextAttempts := expectedAttempts + 1
	status := "pending"
	if nextAttempts >= RelayOperationsMaximumAttempts {
		status = "dead"
	}
	result, err := s.db.ExecContext(ctx, `UPDATE relay_operations_outbox SET status=?, attempts=attempts+1,
		updated_at=?, next_attempt_at=?, last_attempt_at=?, last_error_code=?
		WHERE endpoint_id=? AND event_sequence=? AND status='pending' AND attempts=?`, status, now.Unix(), nextAttemptAt.Unix(), now.Unix(),
		errorCode, endpointID, sequence, expectedAttempts)
	if err != nil {
		return RelayOperationsDelivery{}, fmt.Errorf("fail Relay operations delivery: %w", err)
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return RelayOperationsDelivery{}, ErrRelayOperationsDeliveryConflict
	}
	return loadRelayOperationsDelivery(ctx, s.db, endpointID, sequence)
}

func (s *Store) RelayOperationsDeliverySnapshot(ctx context.Context, endpointID string) (RelayOperationsDeliverySnapshot, error) {
	if s == nil || s.db == nil || !validSecurityNotificationEndpointID(endpointID) {
		return RelayOperationsDeliverySnapshot{}, ErrRelayOperationsEndpoint
	}
	result := RelayOperationsDeliverySnapshot{LastOutcome: "idle"}
	if err := s.db.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN status='pending' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='delivered' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN status='dead' THEN 1 ELSE 0 END),0)
		FROM relay_operations_outbox WHERE endpoint_id=?`, endpointID).Scan(&result.Pending, &result.Delivered, &result.Dead); err != nil {
		return RelayOperationsDeliverySnapshot{}, fmt.Errorf("summarize Relay operations deliveries: %w", err)
	}
	var lastSuccess, nextAttempt sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT MAX(delivered_at), MIN(CASE WHEN status='pending' THEN next_attempt_at END)
		FROM relay_operations_outbox WHERE endpoint_id=?`, endpointID).Scan(&lastSuccess, &nextAttempt); err != nil {
		return RelayOperationsDeliverySnapshot{}, fmt.Errorf("read Relay operations delivery times: %w", err)
	}
	if lastSuccess.Valid {
		value := time.Unix(lastSuccess.Int64, 0).UTC().Truncate(time.Minute)
		result.LastSuccessAt = &value
	}
	if nextAttempt.Valid {
		value := time.Unix(nextAttempt.Int64, 0).UTC().Truncate(time.Minute)
		result.NextAttemptAt = &value
	}
	var status string
	var attempts int
	err := s.db.QueryRowContext(ctx, `SELECT status, attempts FROM relay_operations_outbox WHERE endpoint_id=? ORDER BY updated_at DESC, event_sequence DESC LIMIT 1`, endpointID).Scan(&status, &attempts)
	if err == nil {
		result.LastOutcome = status
		if status == "pending" && attempts > 0 {
			result.LastOutcome = "retrying"
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return RelayOperationsDeliverySnapshot{}, fmt.Errorf("read Relay operations last outcome: %w", err)
	}
	return result, nil
}

type relayOperationsQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func loadRelayOperationsCursor(ctx context.Context, query relayOperationsQuerier, endpointID string) (RelayOperationsCursor, error) {
	var result RelayOperationsCursor
	var initialized, updated int64
	err := query.QueryRowContext(ctx, `SELECT endpoint_id, pseudonym_key, event_sequence, initialized_at, updated_at
		FROM relay_operations_delivery_cursors WHERE endpoint_id=?`, endpointID).
		Scan(&result.EndpointID, &result.PseudonymKey, &result.EventSequence, &initialized, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return RelayOperationsCursor{}, ErrNotFound
	}
	if err != nil || len(result.PseudonymKey) != 32 || result.EventSequence < 0 {
		return RelayOperationsCursor{}, errors.New("Relay operations cursor is invalid")
	}
	result.PseudonymKey = append([]byte(nil), result.PseudonymKey...)
	result.InitializedAt = time.Unix(initialized, 0).UTC()
	result.UpdatedAt = time.Unix(updated, 0).UTC()
	return result, nil
}

func loadRelayOperationsEvent(ctx context.Context, query relayOperationsQuerier, after int64) (RelayOperationsEvent, error) {
	var result RelayOperationsEvent
	var occurred int64
	err := query.QueryRowContext(ctx, `SELECT sequence, alert_id, source_revision, schedule_interval_seconds, schedule_daily_budget,
		event_kind, alert_kind, slo_state, occurred_at, resolution FROM relay_monitor_alert_events
		WHERE sequence>? ORDER BY sequence LIMIT 1`, after).Scan(&result.Sequence, &result.AlertID, &result.SourceRevision,
		&result.ScheduleIntervalSeconds, &result.ScheduleDailyBudget, &result.EventKind, &result.AlertKind, &result.SLOState, &occurred, &result.Resolution)
	if errors.Is(err, sql.ErrNoRows) {
		return RelayOperationsEvent{}, ErrNotFound
	}
	if err != nil {
		return RelayOperationsEvent{}, fmt.Errorf("load Relay operations event: %w", err)
	}
	result.OccurredAt = time.Unix(occurred, 0).UTC().Truncate(time.Second)
	if !validRelayOperationsEvent(result) {
		return RelayOperationsEvent{}, errors.New("Relay operations event is invalid")
	}
	return result, nil
}

func loadRelayOperationsDelivery(ctx context.Context, query relayOperationsQuerier, endpointID string, sequence int64) (RelayOperationsDelivery, error) {
	var result RelayOperationsDelivery
	var created, updated, next int64
	var lastAttempt, delivered sql.NullInt64
	var errorCode sql.NullString
	err := query.QueryRowContext(ctx, `SELECT endpoint_id, event_sequence, delivery_id, body, status, attempts, created_at, updated_at,
		next_attempt_at, last_attempt_at, delivered_at, last_error_code FROM relay_operations_outbox WHERE endpoint_id=? AND event_sequence=?`,
		endpointID, sequence).Scan(&result.EndpointID, &result.EventSequence, &result.DeliveryID, &result.Body, &result.Status,
		&result.Attempts, &created, &updated, &next, &lastAttempt, &delivered, &errorCode)
	if errors.Is(err, sql.ErrNoRows) {
		return RelayOperationsDelivery{}, ErrNotFound
	}
	if err != nil {
		return RelayOperationsDelivery{}, fmt.Errorf("load Relay operations delivery: %w", err)
	}
	result.Body = append([]byte(nil), result.Body...)
	result.CreatedAt = time.Unix(created, 0).UTC()
	result.UpdatedAt = time.Unix(updated, 0).UTC()
	result.NextAttemptAt = time.Unix(next, 0).UTC()
	if lastAttempt.Valid {
		value := time.Unix(lastAttempt.Int64, 0).UTC()
		result.LastAttemptAt = &value
	}
	if delivered.Valid {
		value := time.Unix(delivered.Int64, 0).UTC()
		result.DeliveredAt = &value
	}
	if errorCode.Valid {
		result.LastErrorCode = errorCode.String
	}
	return result, nil
}

func validRelayOperationsEvent(event RelayOperationsEvent) bool {
	if event.Sequence < 1 || !validRelayMonitorAlertID(event.AlertID) || !validRelayMonitorSourceRevision(event.SourceRevision) ||
		event.ScheduleIntervalSeconds < int64(RelayMonitorMinimumInterval/time.Second) || event.ScheduleIntervalSeconds > int64(RelayMonitorMaximumInterval/time.Second) ||
		event.ScheduleDailyBudget < RelayMonitorMinimumDailyBudget || event.ScheduleDailyBudget > RelayMonitorMaximumDailyBudget || event.OccurredAt.IsZero() {
		return false
	}
	if event.EventKind == "open" {
		return event.Resolution == "" && (event.AlertKind == "slo_missing" && event.SLOState == "missing" ||
			event.AlertKind == "evidence_insufficient" && event.SLOState == "insufficient")
	}
	if event.EventKind != "resolved" {
		return false
	}
	return (event.AlertKind == "slo_missing" || event.AlertKind == "evidence_insufficient") &&
		(event.Resolution == "meeting" && event.SLOState == "meeting" ||
			event.Resolution == "superseded" && (event.SLOState == "missing" || event.SLOState == "insufficient") ||
			event.Resolution == "source_changed" && event.SLOState == "unknown")
}

func validRelayOperationsDeliveryID(value string) bool {
	const prefix = "hmac-sha256-"
	if len(value) != 55 || len(value) < len(prefix) || value[:len(prefix)] != prefix {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value[len(prefix):])
	return err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == value[len(prefix):]
}

func validRelayOperationsErrorCode(value string) bool {
	return value == "transport_error" || value == "receiver_rejected" || value == "provider_invalid"
}
