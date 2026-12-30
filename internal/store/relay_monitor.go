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
	RelayMonitorMaximumEvents       = 20
	RelayMonitorMaximumAlerts       = 20
	RelayMonitorMinimumInterval     = 5 * time.Minute
	RelayMonitorMaximumInterval     = 24 * time.Hour
	RelayMonitorMinimumDailyBudget  = 1
	RelayMonitorMaximumDailyBudget  = 288
	RelayMonitorMinimumSLOTargetBPS = 9000
	RelayMonitorMaximumSLOTargetBPS = 10000
	RelayMonitorMinimumConclusive   = 20
	RelayMonitorMinimumCoverageBPS  = 8000
	relayMonitorReservationTimeout  = 30 * time.Second
	relayMonitorRetention           = 35 * 24 * time.Hour
	relayMonitorAlertRetention      = 180 * 24 * time.Hour
	relayMonitorMaximumSafeInteger  = int64(1<<53 - 1)
)

var (
	ErrRelayMonitorBudgetExhausted = errors.New("Relay monitor daily budget is exhausted")
	ErrRelayMonitorInterval        = errors.New("Relay monitor interval has not elapsed")
	ErrRelayMonitorSampleConflict  = errors.New("Relay monitor sample is unavailable")
)

type RelayMonitorConfig struct {
	Interval     time.Duration
	DailyBudget  int64
	SLOTargetBPS int64
}

type RelayMonitorWindow struct {
	Hours           int64  `json:"hours"`
	ExpectedSlots   int64  `json:"expectedSlots"`
	Reservations    int64  `json:"reservations"`
	Pending         int64  `json:"pending"`
	Passed          int64  `json:"passed"`
	Failed          int64  `json:"failed"`
	Suppressed      int64  `json:"suppressed"`
	Conclusive      int64  `json:"conclusive"`
	AvailabilityBPS int64  `json:"availabilityBps"`
	CoverageBPS     int64  `json:"coverageBps"`
	SLOState        string `json:"sloState"`
}

type RelayMonitorEvent struct {
	Outcome    string    `json:"outcome"`
	Stage      string    `json:"stage"`
	OccurredAt time.Time `json:"occurredAt"`
}

type RelayMonitorSnapshot struct {
	SourceRevision int64                `json:"sourceRevision"`
	BudgetUsed24H  int64                `json:"budgetUsed24h"`
	Windows        []RelayMonitorWindow `json:"windows"`
	Events         []RelayMonitorEvent  `json:"events"`
}

type RelayMonitorAlert struct {
	ID         string     `json:"-"`
	Kind       string     `json:"kind"`
	Status     string     `json:"status"`
	OpenedAt   time.Time  `json:"openedAt"`
	ResolvedAt *time.Time `json:"resolvedAt"`
	Resolution string     `json:"resolution"`
}

type RelayMonitorAlertSnapshot struct {
	SourceRevision  int64               `json:"sourceRevision"`
	CurrentSLOState string              `json:"currentSloState"`
	Active          *RelayMonitorAlert  `json:"activeAlert"`
	Recent          []RelayMonitorAlert `json:"recent"`
}

func ValidateRelayMonitorConfig(config RelayMonitorConfig) error {
	if config.Interval < RelayMonitorMinimumInterval || config.Interval > RelayMonitorMaximumInterval ||
		config.Interval%time.Second != 0 || config.DailyBudget < RelayMonitorMinimumDailyBudget ||
		config.DailyBudget > RelayMonitorMaximumDailyBudget || config.SLOTargetBPS < RelayMonitorMinimumSLOTargetBPS ||
		config.SLOTargetBPS > RelayMonitorMaximumSLOTargetBPS {
		return errors.New("Relay monitor configuration is invalid")
	}
	return nil
}

func validRelayMonitorSourceRevision(revision int64) bool {
	return revision >= 1 && revision <= relayMonitorMaximumSafeInteger
}

func validRelayMonitorSLOState(state string) bool {
	return state == "insufficient" || state == "meeting" || state == "missing"
}

func relayMonitorAlertKind(state string) string {
	switch state {
	case "missing":
		return "slo_missing"
	case "insufficient":
		return "evidence_insufficient"
	default:
		return ""
	}
}

// ReserveRelayMonitorSample atomically consumes one rolling-24-hour budget
// slot. A restart cannot recover the slot: pending rows remain durable and are
// later normalized to suppressed/interrupted.

func (s *Store) ReserveRelayMonitorSample(ctx context.Context, sourceRevision int64, config RelayMonitorConfig) (string, error) {
	if s == nil || s.db == nil || !validRelayMonitorSourceRevision(sourceRevision) ||
		ValidateRelayMonitorConfig(config) != nil {
		return "", errors.New("Relay monitor reservation is invalid")
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("create Relay monitor sample ID: %w", err)
	}
	id := base64.RawURLEncoding.EncodeToString(random)
	now := s.now().UTC().Truncate(time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("start Relay monitor reservation: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM relay_monitor_samples WHERE reserved_at<?`, now.Add(-relayMonitorRetention).Unix()); err != nil {
		return "", fmt.Errorf("prune Relay monitor samples: %w", err)
	}
	if _, err := expireRelayMonitorReservations(ctx, tx, now); err != nil {
		return "", err
	}
	var used int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_monitor_samples WHERE reserved_at>? AND reserved_at<=?`,
		now.Add(-24*time.Hour).Unix(), now.Unix()).Scan(&used); err != nil {
		return "", fmt.Errorf("count Relay monitor budget: %w", err)
	}
	if used >= config.DailyBudget {
		if err := tx.Commit(); err != nil {
			return "", fmt.Errorf("commit Relay monitor maintenance: %w", err)
		}
		return "", ErrRelayMonitorBudgetExhausted
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_monitor_samples(
		id, source_revision, reserved_at, completed_at, outcome, stage, schedule_interval_seconds, schedule_daily_budget)
		VALUES(?, ?, ?, NULL, 'pending', '', ?, ?)`, id, sourceRevision, now.Unix(), int64(config.Interval/time.Second), config.DailyBudget); err != nil {
		return "", fmt.Errorf("reserve Relay monitor sample: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit Relay monitor reservation: %w", err)
	}
	return id, nil
}

func (s *Store) CompleteRelayMonitorSample(ctx context.Context, id, outcome, stage string) error {
	if s == nil || s.db == nil || !validRelayMonitorTerminal(outcome, stage) {
		return errors.New("Relay monitor result is invalid")
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(decoded) != 16 || base64.RawURLEncoding.EncodeToString(decoded) != id {
		return errors.New("Relay monitor sample ID is invalid")
	}
	now := s.now().UTC().Truncate(time.Second).Unix()
	result, err := s.db.ExecContext(ctx, `UPDATE relay_monitor_samples SET completed_at=?, outcome=?, stage=?
		WHERE id=? AND outcome='pending' AND completed_at IS NULL AND reserved_at<=?`, now, outcome, stage, id, now)
	if err != nil {
		return fmt.Errorf("complete Relay monitor sample: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read Relay monitor completion: %w", err)
	}
	if changed != 1 {
		return ErrRelayMonitorSampleConflict
	}
	return nil
}

func validRelayMonitorTerminal(outcome, stage string) bool {
	switch outcome {
	case "passed":
		return stage == "complete"
	case "failed":
		return stage == "credentials" || stage == "allocation" || stage == "echo"
	case "suppressed":
		return stage == "credentials" || stage == "busy" || stage == "interrupted"
	default:
		return false
	}
}

func expireRelayMonitorReservations(ctx context.Context, tx *sql.Tx, now time.Time) (int64, error) {
	result, err := tx.ExecContext(ctx, `UPDATE relay_monitor_samples
		SET completed_at=?, outcome='suppressed', stage='interrupted'
		WHERE outcome='pending' AND completed_at IS NULL AND reserved_at<=?`, now.Unix(), now.Add(-relayMonitorReservationTimeout).Unix())
	if err != nil {
		return 0, fmt.Errorf("expire Relay monitor reservations: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("read expired Relay monitor reservations: %w", err)
	}
	return changed, nil
}

// RelayMonitorSnapshot returns only the current source revision and exact
// interval/budget schedule. Older Provider selections or sampling schedules
// remain retained but can never inflate or depress the current SLI.
func (s *Store) RelayMonitorSnapshot(ctx context.Context, sourceRevision int64, config RelayMonitorConfig, limit int) (RelayMonitorSnapshot, error) {
	if s == nil || s.db == nil || !validRelayMonitorSourceRevision(sourceRevision) || ValidateRelayMonitorConfig(config) != nil {
		return RelayMonitorSnapshot{}, errors.New("Relay monitor snapshot request is invalid")
	}
	if limit < 1 || limit > RelayMonitorMaximumEvents {
		limit = RelayMonitorMaximumEvents
	}
	now := s.now().UTC().Truncate(time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RelayMonitorSnapshot{}, fmt.Errorf("start Relay monitor snapshot: %w", err)
	}
	defer tx.Rollback()
	if _, err := expireRelayMonitorReservations(ctx, tx, now); err != nil {
		return RelayMonitorSnapshot{}, err
	}
	result := RelayMonitorSnapshot{SourceRevision: sourceRevision, Windows: make([]RelayMonitorWindow, 0, 3), Events: make([]RelayMonitorEvent, 0)}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_monitor_samples WHERE reserved_at>? AND reserved_at<=?`,
		now.Add(-24*time.Hour).Unix(), now.Unix()).Scan(&result.BudgetUsed24H); err != nil {
		return RelayMonitorSnapshot{}, fmt.Errorf("read Relay monitor budget use: %w", err)
	}
	for _, hours := range []int64{24, 7 * 24, 30 * 24} {
		window, err := relayMonitorWindow(ctx, tx, sourceRevision, config, now, hours)
		if err != nil {
			return RelayMonitorSnapshot{}, err
		}
		result.Windows = append(result.Windows, window)
	}
	rows, err := tx.QueryContext(ctx, `SELECT reserved_at, outcome, stage FROM relay_monitor_samples
		WHERE source_revision=? AND schedule_interval_seconds=? AND schedule_daily_budget=? AND outcome!='pending' AND reserved_at>? AND reserved_at<=?
		ORDER BY reserved_at DESC, id DESC LIMIT ?`, sourceRevision, int64(config.Interval/time.Second), config.DailyBudget,
		now.Add(-30*24*time.Hour).Unix(), now.Unix(), limit)
	if err != nil {
		return RelayMonitorSnapshot{}, fmt.Errorf("list Relay monitor events: %w", err)
	}
	for rows.Next() {
		var occurred int64
		var event RelayMonitorEvent
		if err := rows.Scan(&occurred, &event.Outcome, &event.Stage); err != nil {
			_ = rows.Close()
			return RelayMonitorSnapshot{}, fmt.Errorf("read Relay monitor event: %w", err)
		}
		if !validRelayMonitorTerminal(event.Outcome, event.Stage) {
			_ = rows.Close()
			return RelayMonitorSnapshot{}, errors.New("Relay monitor event is invalid")
		}
		event.OccurredAt = time.Unix(occurred, 0).UTC().Truncate(time.Minute)
		result.Events = append(result.Events, event)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return RelayMonitorSnapshot{}, fmt.Errorf("iterate Relay monitor events: %w", err)
	}
	if err := rows.Close(); err != nil {
		return RelayMonitorSnapshot{}, fmt.Errorf("close Relay monitor events: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return RelayMonitorSnapshot{}, fmt.Errorf("commit Relay monitor snapshot maintenance: %w", err)
	}
	return result, nil
}

func relayMonitorWindow(ctx context.Context, tx *sql.Tx, sourceRevision int64, config RelayMonitorConfig, now time.Time, hours int64) (RelayMonitorWindow, error) {
	window := RelayMonitorWindow{Hours: hours}
	start := now.Add(-time.Duration(hours) * time.Hour).Unix()
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN outcome='pending' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN outcome='passed' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN outcome='failed' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN outcome='suppressed' THEN 1 ELSE 0 END), 0)
		FROM relay_monitor_samples WHERE source_revision=? AND schedule_interval_seconds=? AND schedule_daily_budget=? AND reserved_at>? AND reserved_at<=?`,
		sourceRevision, int64(config.Interval/time.Second), config.DailyBudget, start, now.Unix()).
		Scan(&window.Reservations, &window.Pending, &window.Passed, &window.Failed, &window.Suppressed); err != nil {
		return RelayMonitorWindow{}, fmt.Errorf("summarize Relay monitor window: %w", err)
	}
	window.Conclusive = window.Passed + window.Failed
	intervalSeconds := int64(config.Interval / time.Second)
	windowSeconds := hours * int64(time.Hour/time.Second)
	window.ExpectedSlots = windowSeconds / intervalSeconds
	budgetSlots := config.DailyBudget * ((hours + 23) / 24)
	if window.ExpectedSlots > budgetSlots {
		window.ExpectedSlots = budgetSlots
	}
	if window.Conclusive > 0 {
		window.AvailabilityBPS = window.Passed * 10000 / window.Conclusive
	}
	terminal := window.Conclusive + window.Suppressed
	if window.ExpectedSlots > 0 {
		window.CoverageBPS = terminal * 10000 / window.ExpectedSlots
		if window.CoverageBPS > 10000 {
			window.CoverageBPS = 10000
		}
	}
	window.SLOState = "insufficient"
	if window.Conclusive >= RelayMonitorMinimumConclusive && window.CoverageBPS >= RelayMonitorMinimumCoverageBPS {
		window.SLOState = "missing"
		if window.AvailabilityBPS >= config.SLOTargetBPS {
			window.SLOState = "meeting"
		}
	}
	return window, nil
}

// ReconcileRelayMonitorAlert is the sole authority for durable 24-hour SLO
// transitions. It never probes or selects a Provider; its only input is the
// already persisted sample set for the exact source and schedule.
func (s *Store) ReconcileRelayMonitorAlert(ctx context.Context, sourceRevision int64, config RelayMonitorConfig) (RelayMonitorAlertSnapshot, error) {
	if s == nil || s.db == nil || !validRelayMonitorSourceRevision(sourceRevision) || ValidateRelayMonitorConfig(config) != nil {
		return RelayMonitorAlertSnapshot{}, errors.New("Relay monitor alert reconcile request is invalid")
	}
	now := s.now().UTC().Truncate(time.Second)
	intervalSeconds := int64(config.Interval / time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RelayMonitorAlertSnapshot{}, fmt.Errorf("start Relay monitor alert reconcile: %w", err)
	}
	defer tx.Rollback()
	if _, err := expireRelayMonitorReservations(ctx, tx, now); err != nil {
		return RelayMonitorAlertSnapshot{}, err
	}
	window, err := relayMonitorWindow(ctx, tx, sourceRevision, config, now, 24)
	if err != nil {
		return RelayMonitorAlertSnapshot{}, err
	}

	var previousRevision, previousInterval, previousBudget int64
	var previousState string
	var activeID sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT source_revision, schedule_interval_seconds, schedule_daily_budget,
		last_slo_state, active_alert_id FROM relay_monitor_alert_state WHERE state_key='current'`).
		Scan(&previousRevision, &previousInterval, &previousBudget, &previousState, &activeID)
	hasState := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return RelayMonitorAlertSnapshot{}, fmt.Errorf("read Relay monitor alert state: %w", err)
	}
	sameScope := hasState && previousRevision == sourceRevision && previousInterval == intervalSeconds && previousBudget == config.DailyBudget
	if hasState && (!validRelayMonitorSLOState(previousState) || (activeID.Valid && !validRelayMonitorAlertID(activeID.String))) {
		return RelayMonitorAlertSnapshot{}, errors.New("Relay monitor alert state is invalid")
	}
	if hasState {
		if previousState == "missing" && !activeID.Valid || previousState == "meeting" && activeID.Valid {
			return RelayMonitorAlertSnapshot{}, errors.New("Relay monitor alert state has an unexpected active alert")
		}
		if activeID.Valid {
			var activeRevision, activeInterval, activeBudget int64
			var activeKind string
			if err := tx.QueryRowContext(ctx, `SELECT source_revision, schedule_interval_seconds, schedule_daily_budget, kind
				FROM relay_monitor_alerts WHERE id=? AND resolved_at IS NULL`, activeID.String).
				Scan(&activeRevision, &activeInterval, &activeBudget, &activeKind); err != nil ||
				activeRevision != previousRevision || activeInterval != previousInterval || activeBudget != previousBudget ||
				activeKind != relayMonitorAlertKind(previousState) {
				return RelayMonitorAlertSnapshot{}, errors.New("Relay monitor active alert is invalid")
			}
		}
	}
	if hasState && !sameScope && activeID.Valid {
		if err := resolveRelayMonitorAlert(ctx, tx, activeID.String, now, "source_changed", "unknown"); err != nil {
			return RelayMonitorAlertSnapshot{}, err
		}
		activeID = sql.NullString{}
	}
	if sameScope && previousState != window.SLOState {
		if activeID.Valid {
			resolution := "superseded"
			if window.SLOState == "meeting" {
				resolution = "meeting"
			}
			if err := resolveRelayMonitorAlert(ctx, tx, activeID.String, now, resolution, window.SLOState); err != nil {
				return RelayMonitorAlertSnapshot{}, err
			}
			activeID = sql.NullString{}
		}
	}
	needsAlert := window.SLOState == "missing" || (sameScope && previousState != window.SLOState && window.SLOState == "insufficient")
	if needsAlert && !activeID.Valid {
		id, err := openRelayMonitorAlert(ctx, tx, sourceRevision, intervalSeconds, config.DailyBudget, relayMonitorAlertKind(window.SLOState), now)
		if err != nil {
			return RelayMonitorAlertSnapshot{}, err
		}
		activeID = sql.NullString{String: id, Valid: true}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_monitor_alert_state(
		state_key, source_revision, schedule_interval_seconds, schedule_daily_budget, last_slo_state, active_alert_id, updated_at)
		VALUES('current', ?, ?, ?, ?, ?, ?)
		ON CONFLICT(state_key) DO UPDATE SET source_revision=excluded.source_revision,
		schedule_interval_seconds=excluded.schedule_interval_seconds, schedule_daily_budget=excluded.schedule_daily_budget,
		last_slo_state=excluded.last_slo_state, active_alert_id=excluded.active_alert_id, updated_at=excluded.updated_at`,
		sourceRevision, intervalSeconds, config.DailyBudget, window.SLOState, nullableRelayMonitorAlertID(activeID), now.Unix()); err != nil {
		return RelayMonitorAlertSnapshot{}, fmt.Errorf("write Relay monitor alert state: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM relay_monitor_alerts WHERE id IN (
		SELECT id FROM relay_monitor_alerts WHERE resolved_at IS NOT NULL AND resolved_at<? ORDER BY resolved_at LIMIT 100
	)`, now.Add(-relayMonitorAlertRetention).Unix()); err != nil {
		return RelayMonitorAlertSnapshot{}, fmt.Errorf("prune Relay monitor alerts: %w", err)
	}
	result, err := relayMonitorAlertsInTx(ctx, tx, sourceRevision, intervalSeconds, config.DailyBudget, RelayMonitorMaximumAlerts, window.SLOState, activeID)
	if err != nil {
		return RelayMonitorAlertSnapshot{}, err
	}
	if err := tx.Commit(); err != nil {
		return RelayMonitorAlertSnapshot{}, fmt.Errorf("commit Relay monitor alert reconcile: %w", err)
	}
	return result, nil
}

// RelayMonitorAlerts is intentionally read-only. A browser refresh cannot
// create, resolve, or prune an alert and cannot become the SLO clock.
func (s *Store) RelayMonitorAlerts(ctx context.Context, sourceRevision int64, config RelayMonitorConfig, limit int) (RelayMonitorAlertSnapshot, error) {
	if s == nil || s.db == nil || !validRelayMonitorSourceRevision(sourceRevision) || ValidateRelayMonitorConfig(config) != nil {
		return RelayMonitorAlertSnapshot{}, errors.New("Relay monitor alert request is invalid")
	}
	if limit < 1 || limit > RelayMonitorMaximumAlerts {
		limit = RelayMonitorMaximumAlerts
	}
	intervalSeconds := int64(config.Interval / time.Second)
	result := RelayMonitorAlertSnapshot{SourceRevision: sourceRevision, CurrentSLOState: "pending", Recent: make([]RelayMonitorAlert, 0)}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return RelayMonitorAlertSnapshot{}, fmt.Errorf("start Relay monitor alert read: %w", err)
	}
	defer tx.Rollback()
	var storedRevision, storedInterval, storedBudget int64
	var state string
	var activeID sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT source_revision, schedule_interval_seconds, schedule_daily_budget,
		last_slo_state, active_alert_id FROM relay_monitor_alert_state WHERE state_key='current'`).
		Scan(&storedRevision, &storedInterval, &storedBudget, &state, &activeID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (storedRevision != sourceRevision || storedInterval != intervalSeconds || storedBudget != config.DailyBudget)) {
		if err := tx.Commit(); err != nil {
			return RelayMonitorAlertSnapshot{}, fmt.Errorf("commit Relay monitor alert read: %w", err)
		}
		return result, nil
	}
	if err != nil {
		return RelayMonitorAlertSnapshot{}, fmt.Errorf("read Relay monitor alerts state: %w", err)
	}
	if !validRelayMonitorSLOState(state) || (activeID.Valid && !validRelayMonitorAlertID(activeID.String)) {
		return RelayMonitorAlertSnapshot{}, errors.New("Relay monitor alert state is invalid")
	}
	result, err = relayMonitorAlertsWithQuery(ctx, tx, sourceRevision, intervalSeconds, config.DailyBudget, limit, state, activeID)
	if err != nil {
		return RelayMonitorAlertSnapshot{}, err
	}
	if state == "missing" && (result.Active == nil || result.Active.Kind != "slo_missing") ||
		state == "meeting" && result.Active != nil ||
		state == "insufficient" && result.Active != nil && result.Active.Kind != "evidence_insufficient" {
		return RelayMonitorAlertSnapshot{}, errors.New("Relay monitor alert snapshot is inconsistent")
	}
	if err := tx.Commit(); err != nil {
		return RelayMonitorAlertSnapshot{}, fmt.Errorf("commit Relay monitor alert read: %w", err)
	}
	return result, nil
}

type relayMonitorAlertQuery interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func relayMonitorAlertsInTx(ctx context.Context, tx *sql.Tx, revision, interval, budget int64, limit int, state string, activeID sql.NullString) (RelayMonitorAlertSnapshot, error) {
	return relayMonitorAlertsWithQuery(ctx, tx, revision, interval, budget, limit, state, activeID)
}

func relayMonitorAlertsWithQuery(ctx context.Context, query relayMonitorAlertQuery, revision, interval, budget int64, limit int, state string, activeID sql.NullString) (RelayMonitorAlertSnapshot, error) {
	result := RelayMonitorAlertSnapshot{SourceRevision: revision, CurrentSLOState: state, Recent: make([]RelayMonitorAlert, 0)}
	rows, err := query.QueryContext(ctx, `SELECT id, kind, opened_at, resolved_at, resolution FROM relay_monitor_alerts
		WHERE source_revision=? AND schedule_interval_seconds=? AND schedule_daily_budget=?
		ORDER BY opened_at DESC, (resolved_at IS NULL) DESC, id DESC LIMIT ?`, revision, interval, budget, limit)
	if err != nil {
		return RelayMonitorAlertSnapshot{}, fmt.Errorf("list Relay monitor alerts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var alert RelayMonitorAlert
		var opened int64
		var resolved sql.NullInt64
		if err := rows.Scan(&alert.ID, &alert.Kind, &opened, &resolved, &alert.Resolution); err != nil {
			return RelayMonitorAlertSnapshot{}, fmt.Errorf("read Relay monitor alert: %w", err)
		}
		if !validRelayMonitorAlertID(alert.ID) || (alert.Kind != "slo_missing" && alert.Kind != "evidence_insufficient") || opened < 1 {
			return RelayMonitorAlertSnapshot{}, errors.New("Relay monitor alert is invalid")
		}
		alert.OpenedAt = time.Unix(opened, 0).UTC().Truncate(time.Minute)
		alert.Status = "open"
		if resolved.Valid {
			if resolved.Int64 < opened || (alert.Resolution != "meeting" && alert.Resolution != "superseded" && alert.Resolution != "source_changed") {
				return RelayMonitorAlertSnapshot{}, errors.New("Relay monitor alert resolution is invalid")
			}
			resolvedAt := time.Unix(resolved.Int64, 0).UTC().Truncate(time.Minute)
			alert.ResolvedAt = &resolvedAt
			alert.Status = "resolved"
		} else if alert.Resolution != "" {
			return RelayMonitorAlertSnapshot{}, errors.New("Relay monitor open alert is invalid")
		}
		result.Recent = append(result.Recent, alert)
		if activeID.Valid && alert.ID == activeID.String {
			if alert.Status != "open" {
				return RelayMonitorAlertSnapshot{}, errors.New("Relay monitor active alert is resolved")
			}
			copy := alert
			result.Active = &copy
		}
	}
	if err := rows.Err(); err != nil {
		return RelayMonitorAlertSnapshot{}, fmt.Errorf("iterate Relay monitor alerts: %w", err)
	}
	if activeID.Valid && result.Active == nil {
		return RelayMonitorAlertSnapshot{}, errors.New("Relay monitor active alert is unavailable")
	}
	return result, nil
}

func openRelayMonitorAlert(ctx context.Context, tx *sql.Tx, revision, interval, budget int64, kind string, now time.Time) (string, error) {
	if kind != "slo_missing" && kind != "evidence_insufficient" {
		return "", errors.New("Relay monitor alert kind is invalid")
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("create Relay monitor alert ID: %w", err)
	}
	id := base64.RawURLEncoding.EncodeToString(random)
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_monitor_alerts(
		id, source_revision, schedule_interval_seconds, schedule_daily_budget, kind, opened_at, resolved_at, resolution)
		VALUES(?, ?, ?, ?, ?, ?, NULL, '')`, id, revision, interval, budget, kind, now.Unix()); err != nil {
		return "", fmt.Errorf("open Relay monitor alert: %w", err)
	}
	sloState := "insufficient"
	if kind == "slo_missing" {
		sloState = "missing"
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_monitor_alert_events(
		alert_id, source_revision, schedule_interval_seconds, schedule_daily_budget, event_kind, alert_kind, slo_state, occurred_at, resolution)
		VALUES(?, ?, ?, ?, 'open', ?, ?, ?, '')`, id, revision, interval, budget, kind, sloState, now.Unix()); err != nil {
		return "", fmt.Errorf("append Relay monitor alert open event: %w", err)
	}
	return id, nil
}

func resolveRelayMonitorAlert(ctx context.Context, tx *sql.Tx, id string, now time.Time, resolution, sloState string) error {
	if !validRelayMonitorAlertID(id) || (resolution != "meeting" && resolution != "superseded" && resolution != "source_changed") {
		return errors.New("Relay monitor alert resolution is invalid")
	}
	if resolution == "meeting" && sloState != "meeting" || resolution == "superseded" && sloState != "missing" && sloState != "insufficient" ||
		resolution == "source_changed" && sloState != "unknown" {
		return errors.New("Relay monitor alert resolution state is invalid")
	}
	var revision, interval, budget int64
	var kind string
	if err := tx.QueryRowContext(ctx, `SELECT source_revision, schedule_interval_seconds, schedule_daily_budget, kind
		FROM relay_monitor_alerts WHERE id=? AND resolved_at IS NULL`, id).Scan(&revision, &interval, &budget, &kind); err != nil {
		return errors.New("Relay monitor active alert is unavailable")
	}
	result, err := tx.ExecContext(ctx, `UPDATE relay_monitor_alerts SET resolved_at=?, resolution=? WHERE id=? AND resolved_at IS NULL`, now.Unix(), resolution, id)
	if err != nil {
		return fmt.Errorf("resolve Relay monitor alert: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil || changed != 1 {
		return errors.New("Relay monitor active alert is unavailable")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO relay_monitor_alert_events(
		alert_id, source_revision, schedule_interval_seconds, schedule_daily_budget, event_kind, alert_kind, slo_state, occurred_at, resolution)
		VALUES(?, ?, ?, ?, 'resolved', ?, ?, ?, ?)`, id, revision, interval, budget, kind, sloState, now.Unix(), resolution); err != nil {
		return fmt.Errorf("append Relay monitor alert resolution event: %w", err)
	}
	return nil
}

func validRelayMonitorAlertID(id string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(id)
	return err == nil && len(decoded) == 16 && base64.RawURLEncoding.EncodeToString(decoded) == id
}

func nullableRelayMonitorAlertID(id sql.NullString) any {
	if !id.Valid {
		return nil
	}
	return id.String
}
