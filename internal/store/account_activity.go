package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

var ErrAccountActivityQuery = errors.New("account activity query is invalid")

// AccountAuditAction is the only account activity shape allowed to leave the
// Store. The archive sequence remains private; NewSinceReview is the sole
// projection of the per-account monotonic review cursor.
type AccountAuditAction struct {
	OccurredAt     time.Time
	Action         string
	Outcome        string
	NewSinceReview bool
}

// ListAccountAuditActions selects a closed action set for exactly one active
// user. It returns only timestamp, action and outcome; audit IDs, actors,
// targets, addresses and metadata never cross this storage boundary.
func (s *Store) ListAccountAuditActions(ctx context.Context, userID string, actorActions, targetActions []string, limit int) ([]AccountAuditAction, error) {
	user, err := s.User(ctx, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrAccessDenied
		}
		return nil, fmt.Errorf("authorize account activity query: %w", err)
	}
	if user.Disabled || user.SecurityResetRequired ||
		(user.Role != "owner" && user.Role != "admin" && user.Role != "member" && user.Role != "auditor") {
		return nil, ErrAccessDenied
	}
	if len(actorActions) < 1 || len(targetActions) < 1 || len(actorActions)+len(targetActions) > 32 || limit < 1 || limit > 51 {
		return nil, ErrAccountActivityQuery
	}
	seen := make(map[string]bool, len(actorActions)+len(targetActions))
	validateActions := func(actions []string) ([]string, bool) {
		placeholders := make([]string, 0, len(actions))
		for _, action := range actions {
			if action == "" || len(action) > 80 || seen[action] {
				return nil, false
			}
			seen[action] = true
			placeholders = append(placeholders, "?")
		}
		return placeholders, true
	}
	actorPlaceholders, actorOK := validateActions(actorActions)
	targetPlaceholders, targetOK := validateActions(targetActions)
	if !actorOK || !targetOK {
		return nil, ErrAccountActivityQuery
	}
	args := make([]any, 0, len(actorActions)+len(targetActions)+4)
	args = append(args, userID)
	for _, action := range actorActions {
		args = append(args, action)
	}
	args = append(args, userID)
	for _, action := range targetActions {
		args = append(args, action)
	}
	args = append(args, userID, limit)
	query := `SELECT a.occurred_at, a.action, a.outcome,
		seq.sequence > COALESCE(cursor.audit_sequence, 0)
		FROM audit_events a
		JOIN audit_event_archive_sequences seq ON seq.audit_id=a.id
		LEFT JOIN account_security_review_cursors cursor ON cursor.user_id=?
		WHERE (a.action IN (` + strings.Join(actorPlaceholders, ",") + `) AND a.actor_type='user' AND a.actor_id=?)
		OR (a.action IN (` + strings.Join(targetPlaceholders, ",") + `) AND a.target_type='user' AND a.target_id=?)
		ORDER BY a.occurred_at DESC, a.id DESC LIMIT ?`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list account audit actions: %w", err)
	}
	defer rows.Close()
	items := make([]AccountAuditAction, 0, limit)
	for rows.Next() {
		var item AccountAuditAction
		var occurred int64
		if err := rows.Scan(&occurred, &item.Action, &item.Outcome, &item.NewSinceReview); err != nil {
			return nil, fmt.Errorf("scan account audit action: %w", err)
		}
		item.OccurredAt = time.Unix(occurred, 0).UTC()
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate account audit actions: %w", err)
	}
	return items, nil
}
