package store

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var ErrSecurityReviewCheckpoint = errors.New("account security review checkpoint is invalid")

func (s *Store) LatestAuditSequence(ctx context.Context) (int64, error) {
	var sequence int64
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(sequence), 0) FROM audit_event_archive_sequences`).Scan(&sequence); err != nil {
		return 0, fmt.Errorf("read latest audit sequence: %w", err)
	}
	if sequence < 0 {
		return 0, ErrSecurityReviewCheckpoint
	}
	return sequence, nil
}

// MarkAccountSecurityReviewed advances one active account's review cursor to
// the latest audit archive sequence visible to this SQLite statement. The
// caller supplies no timestamp, audit ID or sequence, so a browser cannot skip
// a server event that commits after this checkpoint. Audit rows remain
// append-only and untouched.
func (s *Store) MarkAccountSecurityReviewed(ctx context.Context, userID string, auditSequence int64) (time.Time, error) {
	if auditSequence < 0 {
		return time.Time{}, ErrSecurityReviewCheckpoint
	}
	reviewedAt := s.now().UTC().Truncate(time.Second)
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO account_security_review_cursors(user_id, audit_sequence, reviewed_at)
		SELECT users.id, ?, ?
		FROM users
		WHERE users.id=? AND users.disabled=0 AND users.security_reset_required=0
		AND users.role IN ('owner', 'admin', 'member', 'auditor')
		AND ? <= COALESCE((SELECT MAX(sequence) FROM audit_event_archive_sequences), 0)
		ON CONFLICT(user_id) DO UPDATE SET
			audit_sequence=MAX(account_security_review_cursors.audit_sequence, excluded.audit_sequence),
			reviewed_at=excluded.reviewed_at`, auditSequence, reviewedAt.Unix(), userID, auditSequence)
	if err != nil {
		return time.Time{}, fmt.Errorf("mark account security reviewed: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return time.Time{}, fmt.Errorf("read account security review result: %w", err)
	}
	if rows != 1 {
		var active int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE id=? AND disabled=0 AND security_reset_required=0
			AND role IN ('owner', 'admin', 'member', 'auditor')`, userID).Scan(&active); err != nil {
			return time.Time{}, fmt.Errorf("authorize account security review: %w", err)
		}
		if active != 1 {
			return time.Time{}, ErrAccessDenied
		}
		return time.Time{}, ErrSecurityReviewCheckpoint
	}
	return reviewedAt, nil
}
