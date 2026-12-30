package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

const MaxSecurityNotificationEndpoints = 16

var (
	ErrSecurityNotificationEndpoint       = errors.New("security notification endpoint identifier is invalid")
	ErrSecurityNotificationEndpointLimit  = errors.New("security notification endpoint state limit reached")
	ErrSecurityNotificationCursorConflict = errors.New("security notification cursor changed")
	ErrSecurityNotificationErrorCode      = errors.New("security notification error code is invalid")
)

type SecurityNotificationCursor struct {
	EndpointID          string
	PseudonymKey        []byte
	AuditSequence       int64
	InitializedAt       time.Time
	UpdatedAt           time.Time
	LastSuccessAt       *time.Time
	ConsecutiveFailures int
	NextAttemptAt       time.Time
	LastErrorCode       string
}

// EnsureSecurityNotificationCursor creates a new endpoint at the current
// append-only audit head. This deliberately avoids replaying historical events
// when an operator first configures a receiver. The exact endpoint URL is not
// persisted; callers supply only its SHA-256 hex digest.
func (s *Store) EnsureSecurityNotificationCursor(ctx context.Context, endpointID string) (SecurityNotificationCursor, bool, error) {
	if !validSecurityNotificationEndpointID(endpointID) {
		return SecurityNotificationCursor{}, false, ErrSecurityNotificationEndpoint
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return SecurityNotificationCursor{}, false, fmt.Errorf("start security notification cursor transaction: %w", err)
	}
	defer tx.Rollback()

	cursor, err := loadSecurityNotificationCursor(ctx, tx, endpointID)
	if err == nil {
		if err := tx.Commit(); err != nil {
			return SecurityNotificationCursor{}, false, fmt.Errorf("commit security notification cursor lookup: %w", err)
		}
		return cursor, false, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return SecurityNotificationCursor{}, false, err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_notification_webhook_cursors`).Scan(&count); err != nil {
		return SecurityNotificationCursor{}, false, fmt.Errorf("count security notification endpoint states: %w", err)
	}
	if count >= MaxSecurityNotificationEndpoints {
		return SecurityNotificationCursor{}, false, ErrSecurityNotificationEndpointLimit
	}
	var head int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(sequence), 0) FROM audit_event_archive_sequences`).Scan(&head); err != nil {
		return SecurityNotificationCursor{}, false, fmt.Errorf("read security notification initial audit head: %w", err)
	}
	now := s.now().UTC().Truncate(time.Second)
	pseudonymKey := make([]byte, 32)
	if _, err := rand.Read(pseudonymKey); err != nil {
		return SecurityNotificationCursor{}, false, errors.New("generate security notification pseudonym key")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO security_notification_webhook_cursors(
		endpoint_id, pseudonym_key, audit_sequence, initialized_at, updated_at, last_success_at,
		consecutive_failures, next_attempt_at, last_error_code
	) VALUES(?, ?, ?, ?, ?, NULL, 0, ?, NULL)`, endpointID, pseudonymKey, head, now.Unix(), now.Unix(), now.Unix()); err != nil {
		return SecurityNotificationCursor{}, false, fmt.Errorf("initialize security notification cursor: %w", err)
	}
	cursor = SecurityNotificationCursor{
		EndpointID: endpointID, PseudonymKey: append([]byte(nil), pseudonymKey...), AuditSequence: head, InitializedAt: now, UpdatedAt: now, NextAttemptAt: now,
	}
	if err := tx.Commit(); err != nil {
		return SecurityNotificationCursor{}, false, fmt.Errorf("commit security notification cursor: %w", err)
	}
	return cursor, true, nil
}

func (s *Store) SecurityNotificationCursor(ctx context.Context, endpointID string) (SecurityNotificationCursor, error) {
	if !validSecurityNotificationEndpointID(endpointID) {
		return SecurityNotificationCursor{}, ErrSecurityNotificationEndpoint
	}
	return loadSecurityNotificationCursor(ctx, s.db, endpointID)
}

// AdvanceSecurityNotificationCursor atomically advances the exact state the
// worker read. deliveredAt is nil when a page contained no externally
// notifiable events; in that case last_success_at remains unchanged.
func (s *Store) AdvanceSecurityNotificationCursor(ctx context.Context, endpointID string, expected, next int64, deliveredAt *time.Time) (SecurityNotificationCursor, error) {
	if !validSecurityNotificationEndpointID(endpointID) {
		return SecurityNotificationCursor{}, ErrSecurityNotificationEndpoint
	}
	if expected < 0 || next <= expected {
		return SecurityNotificationCursor{}, ErrAuditArchiveSequence
	}
	var head int64
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(sequence), 0) FROM audit_event_archive_sequences`).Scan(&head); err != nil {
		return SecurityNotificationCursor{}, fmt.Errorf("read security notification audit head: %w", err)
	}
	if next > head {
		return SecurityNotificationCursor{}, ErrAuditArchiveSequence
	}
	now := s.now().UTC().Truncate(time.Second)
	var delivered any
	if deliveredAt != nil {
		value := deliveredAt.UTC().Truncate(time.Second)
		delivered = value.Unix()
	}
	result, err := s.db.ExecContext(ctx, `UPDATE security_notification_webhook_cursors SET
		audit_sequence=?, updated_at=?, last_success_at=COALESCE(?, last_success_at),
		consecutive_failures=0, next_attempt_at=?, last_error_code=NULL
		WHERE endpoint_id=? AND audit_sequence=?`, next, now.Unix(), delivered, now.Unix(), endpointID, expected)
	if err != nil {
		return SecurityNotificationCursor{}, fmt.Errorf("advance security notification cursor: %w", err)
	}
	if rows, _ := result.RowsAffected(); rows != 1 {
		return SecurityNotificationCursor{}, ErrSecurityNotificationCursorConflict
	}
	return s.SecurityNotificationCursor(ctx, endpointID)
}

// RecordSecurityNotificationFailure persists bounded retry state without
// advancing or copying any audit event. errorCode is a fixed low-cardinality
// code and must never contain receiver-controlled text.
func (s *Store) RecordSecurityNotificationFailure(ctx context.Context, endpointID string, expected int64, errorCode string, nextAttemptAt time.Time) (SecurityNotificationCursor, error) {
	if !validSecurityNotificationEndpointID(endpointID) {
		return SecurityNotificationCursor{}, ErrSecurityNotificationEndpoint
	}
	if expected < 0 || !validSecurityNotificationErrorCode(errorCode) {
		return SecurityNotificationCursor{}, ErrSecurityNotificationErrorCode
	}
	now := s.now().UTC().Truncate(time.Second)
	nextAttemptAt = nextAttemptAt.UTC().Truncate(time.Second)
	if nextAttemptAt.Before(now) {
		return SecurityNotificationCursor{}, ErrSecurityNotificationErrorCode
	}
	result, err := s.db.ExecContext(ctx, `UPDATE security_notification_webhook_cursors SET
		updated_at=?, consecutive_failures=MIN(consecutive_failures+1, 1000000),
		next_attempt_at=?, last_error_code=?
		WHERE endpoint_id=? AND audit_sequence=?`, now.Unix(), nextAttemptAt.Unix(), errorCode, endpointID, expected)
	if err != nil {
		return SecurityNotificationCursor{}, fmt.Errorf("record security notification failure: %w", err)
	}
	if rows, _ := result.RowsAffected(); rows != 1 {
		return SecurityNotificationCursor{}, ErrSecurityNotificationCursorConflict
	}
	return s.SecurityNotificationCursor(ctx, endpointID)
}

type securityNotificationQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func loadSecurityNotificationCursor(ctx context.Context, query securityNotificationQuerier, endpointID string) (SecurityNotificationCursor, error) {
	var cursor SecurityNotificationCursor
	var initialized, updated, next int64
	var lastSuccess sql.NullInt64
	var errorCode sql.NullString
	err := query.QueryRowContext(ctx, `SELECT endpoint_id, pseudonym_key, audit_sequence, initialized_at, updated_at,
		last_success_at, consecutive_failures, next_attempt_at, last_error_code
		FROM security_notification_webhook_cursors WHERE endpoint_id=?`, endpointID).Scan(
		&cursor.EndpointID, &cursor.PseudonymKey, &cursor.AuditSequence, &initialized, &updated, &lastSuccess,
		&cursor.ConsecutiveFailures, &next, &errorCode,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return SecurityNotificationCursor{}, ErrNotFound
	}
	if err != nil {
		return SecurityNotificationCursor{}, fmt.Errorf("load security notification cursor: %w", err)
	}
	if len(cursor.PseudonymKey) != 32 {
		return SecurityNotificationCursor{}, errors.New("security notification pseudonym key is invalid")
	}
	cursor.PseudonymKey = append([]byte(nil), cursor.PseudonymKey...)
	cursor.InitializedAt = timeFromUnix(initialized)
	cursor.UpdatedAt = timeFromUnix(updated)
	cursor.NextAttemptAt = timeFromUnix(next)
	if lastSuccess.Valid {
		value := timeFromUnix(lastSuccess.Int64)
		cursor.LastSuccessAt = &value
	}
	if errorCode.Valid {
		cursor.LastErrorCode = errorCode.String
	}
	return cursor, nil
}

func validSecurityNotificationEndpointID(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32 && value == fmt.Sprintf("%x", decoded)
}

func validSecurityNotificationErrorCode(value string) bool {
	switch value {
	case "transport-error", "receiver-rejected", "cursor-conflict":
		return true
	default:
		return false
	}
}
