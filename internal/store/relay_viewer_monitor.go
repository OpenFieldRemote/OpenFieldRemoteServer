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

type RelayViewerMonitorWindow = RelayAgentMonitorWindow

type RelayViewerMonitorSnapshot struct {
	SourceRevision int64                      `json:"sourceRevision"`
	BudgetUsed24H  int64                      `json:"budgetUsed24h"`
	Windows        []RelayViewerMonitorWindow `json:"windows"`
	Events         []RelayMonitorEvent        `json:"events"`
}

func validRelayViewerMonitorTerminal(outcome, stage string) bool {
	switch outcome {
	case "passed":
		return stage == "complete"
	case "failed":
		return stage == "credentials" || stage == "allocation" || stage == "echo"
	case "suppressed":
		switch stage {
		case "credentials", "unsupported", "busy", "interrupted", "local_policy", "visibility", "delivery":
			return true
		}
	}
	return false
}

// ReserveRelayViewerMonitorSample consumes one independent rolling budget
// slot and enforces one global Viewer sample per configured interval. The row
// contains no account, session, browser, source address, credential, or error.
func (s *Store) ReserveRelayViewerMonitorSample(ctx context.Context, sourceRevision int64, config RelayMonitorConfig) (string, error) {
	if s == nil || s.db == nil || !validRelayMonitorSourceRevision(sourceRevision) || ValidateRelayMonitorConfig(config) != nil {
		return "", errors.New("Viewer Relay monitor reservation is invalid")
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("create Viewer Relay monitor sample ID: %w", err)
	}
	id := base64.RawURLEncoding.EncodeToString(random)
	now := s.now().UTC().Truncate(time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("start Viewer Relay monitor reservation: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM relay_viewer_monitor_samples WHERE reserved_at<?`, now.Add(-relayMonitorRetention).Unix()); err != nil {
		return "", fmt.Errorf("prune Viewer Relay monitor samples: %w", err)
	}
	if _, err := expireRelayViewerMonitorReservations(ctx, tx, now); err != nil {
		return "", err
	}
	var latest sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT MAX(reserved_at) FROM relay_viewer_monitor_samples`).Scan(&latest); err != nil {
		return "", fmt.Errorf("inspect Viewer Relay monitor interval: %w", err)
	}
	if latest.Valid && latest.Int64 > now.Add(-config.Interval).Unix() {
		if err := tx.Commit(); err != nil {
			return "", err
		}
		return "", ErrRelayMonitorInterval
	}
	var used int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_viewer_monitor_samples WHERE reserved_at>? AND reserved_at<=?`, now.Add(-24*time.Hour).Unix(), now.Unix()).Scan(&used); err != nil {
		return "", fmt.Errorf("count Viewer Relay monitor budget: %w", err)
	}
	if used >= config.DailyBudget {
		if err := tx.Commit(); err != nil {
			return "", err
		}
		return "", ErrRelayMonitorBudgetExhausted
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO relay_viewer_monitor_samples(
		id, source_revision, schedule_interval_seconds, schedule_daily_budget, reserved_at, completed_at, outcome, stage)
		VALUES(?, ?, ?, ?, ?, NULL, 'pending', '')`, id, sourceRevision, int64(config.Interval/time.Second), config.DailyBudget, now.Unix())
	if err != nil {
		return "", fmt.Errorf("reserve Viewer Relay monitor sample: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit Viewer Relay monitor reservation: %w", err)
	}
	return id, nil
}

func (s *Store) CompleteRelayViewerMonitorSample(ctx context.Context, id, outcome, stage string) error {
	if s == nil || s.db == nil || !validRelayViewerMonitorTerminal(outcome, stage) {
		return errors.New("Viewer Relay monitor result is invalid")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(decoded) != 16 || base64.RawURLEncoding.EncodeToString(decoded) != id {
		return errors.New("Viewer Relay monitor sample ID is invalid")
	}
	now := s.now().UTC().Truncate(time.Second).Unix()
	result, err := s.db.ExecContext(ctx, `UPDATE relay_viewer_monitor_samples SET completed_at=?, outcome=?, stage=?
		WHERE id=? AND outcome='pending' AND completed_at IS NULL AND reserved_at<=?`, now, outcome, stage, id, now)
	if err != nil {
		return err
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return ErrRelayMonitorSampleConflict
	}
	return nil
}

func expireRelayViewerMonitorReservations(ctx context.Context, tx *sql.Tx, now time.Time) (int64, error) {
	result, err := tx.ExecContext(ctx, `UPDATE relay_viewer_monitor_samples SET completed_at=?, outcome='suppressed', stage='interrupted'
		WHERE outcome='pending' AND completed_at IS NULL AND reserved_at<=?`, now.Unix(), now.Add(-relayMonitorReservationTimeout).Unix())
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (s *Store) RelayViewerMonitorSnapshot(ctx context.Context, sourceRevision int64, config RelayMonitorConfig, limit int) (RelayViewerMonitorSnapshot, error) {
	if s == nil || s.db == nil || !validRelayMonitorSourceRevision(sourceRevision) || ValidateRelayMonitorConfig(config) != nil {
		return RelayViewerMonitorSnapshot{}, errors.New("Viewer Relay monitor snapshot request is invalid")
	}
	if limit < 1 || limit > RelayMonitorMaximumEvents {
		limit = RelayMonitorMaximumEvents
	}
	now := s.now().UTC().Truncate(time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RelayViewerMonitorSnapshot{}, err
	}
	defer tx.Rollback()
	if _, err := expireRelayViewerMonitorReservations(ctx, tx, now); err != nil {
		return RelayViewerMonitorSnapshot{}, err
	}
	result := RelayViewerMonitorSnapshot{SourceRevision: sourceRevision, Windows: make([]RelayViewerMonitorWindow, 0, 3), Events: make([]RelayMonitorEvent, 0)}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_viewer_monitor_samples WHERE reserved_at>? AND reserved_at<=?`, now.Add(-24*time.Hour).Unix(), now.Unix()).Scan(&result.BudgetUsed24H); err != nil {
		return RelayViewerMonitorSnapshot{}, err
	}
	for _, hours := range []int64{24, 7 * 24, 30 * 24} {
		window := RelayViewerMonitorWindow{Hours: hours}
		err := tx.QueryRowContext(ctx, `SELECT COUNT(*),
			COALESCE(SUM(CASE WHEN outcome='pending' THEN 1 ELSE 0 END),0),
			COALESCE(SUM(CASE WHEN outcome='passed' THEN 1 ELSE 0 END),0),
			COALESCE(SUM(CASE WHEN outcome='failed' THEN 1 ELSE 0 END),0),
			COALESCE(SUM(CASE WHEN outcome='suppressed' THEN 1 ELSE 0 END),0)
			FROM relay_viewer_monitor_samples WHERE source_revision=? AND schedule_interval_seconds=? AND schedule_daily_budget=? AND reserved_at>? AND reserved_at<=?`,
			sourceRevision, int64(config.Interval/time.Second), config.DailyBudget, now.Add(-time.Duration(hours)*time.Hour).Unix(), now.Unix()).
			Scan(&window.Reservations, &window.Pending, &window.Passed, &window.Failed, &window.Suppressed)
		if err != nil {
			return RelayViewerMonitorSnapshot{}, err
		}
		window.Conclusive = window.Passed + window.Failed
		window.ExpectedSlots = hours * int64(time.Hour/time.Second) / int64(config.Interval/time.Second)
		if budget := config.DailyBudget * ((hours + 23) / 24); window.ExpectedSlots > budget {
			window.ExpectedSlots = budget
		}
		if window.Conclusive > 0 {
			window.AvailabilityBPS = window.Passed * 10000 / window.Conclusive
		}
		if window.ExpectedSlots > 0 {
			window.CoverageBPS = (window.Conclusive + window.Suppressed) * 10000 / window.ExpectedSlots
			if window.CoverageBPS > 10000 {
				window.CoverageBPS = 10000
			}
		}
		window.EvidenceState = "insufficient"
		if window.Conclusive >= RelayMonitorMinimumConclusive && window.CoverageBPS >= RelayMonitorMinimumCoverageBPS {
			window.EvidenceState = "available"
		}
		result.Windows = append(result.Windows, window)
	}
	rows, err := tx.QueryContext(ctx, `SELECT reserved_at, outcome, stage FROM relay_viewer_monitor_samples
		WHERE source_revision=? AND schedule_interval_seconds=? AND schedule_daily_budget=? AND outcome!='pending' AND reserved_at>? AND reserved_at<=?
		ORDER BY reserved_at DESC, id DESC LIMIT ?`, sourceRevision, int64(config.Interval/time.Second), config.DailyBudget, now.Add(-30*24*time.Hour).Unix(), now.Unix(), limit)
	if err != nil {
		return RelayViewerMonitorSnapshot{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var occurred int64
		var event RelayMonitorEvent
		if err := rows.Scan(&occurred, &event.Outcome, &event.Stage); err != nil || !validRelayViewerMonitorTerminal(event.Outcome, event.Stage) {
			return RelayViewerMonitorSnapshot{}, errors.New("Viewer Relay monitor event is invalid")
		}
		event.OccurredAt = time.Unix(occurred, 0).UTC().Truncate(time.Minute)
		result.Events = append(result.Events, event)
	}
	if err := rows.Err(); err != nil {
		return RelayViewerMonitorSnapshot{}, err
	}
	if err := tx.Commit(); err != nil {
		return RelayViewerMonitorSnapshot{}, err
	}
	return result, nil
}
