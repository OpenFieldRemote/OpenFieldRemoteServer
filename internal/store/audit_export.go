package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const MaxAuditExportEvents = 5000

var ErrAuditExportQueryInvalid = errors.New("audit export query is invalid")

// AuditExportQuery describes one bounded, immutable audit snapshot. From is
// inclusive and Until is exclusive. The HTTP layer always supplies Until so a
// generated file has a stable upper boundary even while new events arrive.
type AuditExportQuery struct {
	From  *time.Time
	Until *time.Time
	Limit int
}

type AuditExportResult struct {
	Events    []AuditEvent
	Truncated bool
}

// ExportAudit returns the newest matching global events, ordered oldest first
// inside the exported snapshot. One extra row is read only to disclose whether
// the caller must narrow the time range; it is never returned as event data.
func (s *Store) ExportAudit(ctx context.Context, query AuditExportQuery) (AuditExportResult, error) {
	from, until, limit, err := normalizeAuditExportQuery(query)
	if err != nil {
		return AuditExportResult{}, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, occurred_at, actor_type, actor_id, action, target_type, target_id, outcome, remote_ip, metadata_json
		FROM audit_events WHERE occurred_at>=? AND occurred_at<?
		ORDER BY occurred_at DESC, id DESC LIMIT ?`, from, until, limit+1)
	if err != nil {
		return AuditExportResult{}, fmt.Errorf("export audit events: %w", err)
	}
	defer rows.Close()
	items, err := scanGlobalAuditExportRows(rows)
	if err != nil {
		return AuditExportResult{}, err
	}
	return finalizeAuditExport(items, limit), nil
}

// ExportAuditForUser applies exactly the same current-scope and field
// redaction boundary as ListAuditForUser, then returns the bounded snapshot in
// chronological order. Export is not a path around scoped audit visibility.
func (s *Store) ExportAuditForUser(ctx context.Context, userID string, query AuditExportQuery) (AuditExportResult, error) {
	user, err := s.User(ctx, userID)
	if err != nil || user.Disabled || user.SecurityResetRequired || (user.Role != "member" && user.Role != "auditor") {
		return AuditExportResult{}, ErrAccessDenied
	}
	from, until, limit, err := normalizeAuditExportQuery(query)
	if err != nil {
		return AuditExportResult{}, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT a.id, a.occurred_at, a.actor_type, a.actor_id, a.action,
		a.target_type, a.target_id, a.outcome,
		CASE
			WHEN a.actor_type='user' AND a.actor_id=? THEN 1
			WHEN a.actor_type='viewer' AND EXISTS (
				SELECT 1 FROM viewer_identity_owners vo WHERE vo.viewer_id=a.actor_id AND vo.user_id=?
			) THEN 1
			WHEN a.actor_type='device' AND a.target_type='device' AND a.actor_id=a.target_id THEN 1
			ELSE 0
		END AS reveal_actor
	FROM audit_events a
	WHERE a.occurred_at>=? AND a.occurred_at<? AND (
		(a.actor_type='user' AND a.actor_id=? AND (
			a.target_type IN ('instance', 'account', 'login_session', 'passkey') OR
			(a.target_type='team_invitation' AND a.action='team.invitation.accept')
		)) OR
		(a.target_type='user' AND a.target_id=?) OR
		(a.target_type='viewer_identity' AND EXISTS (
			SELECT 1 FROM viewer_identity_owners vo WHERE vo.viewer_id=a.target_id AND vo.user_id=?
		)) OR
		(a.target_type='device' AND EXISTS (
			SELECT 1 FROM devices d
			WHERE d.id=a.target_id AND d.status='active' AND (
				EXISTS (SELECT 1 FROM user_device_access da WHERE da.user_id=? AND da.device_id=d.id) OR
				EXISTS (
					SELECT 1 FROM user_group_access ga
					JOIN device_group_memberships gm ON gm.group_id=ga.group_id
					WHERE ga.user_id=? AND gm.device_id=d.id
				)
			)
		)) OR
		(a.target_type='device_group' AND EXISTS (
			SELECT 1 FROM user_group_access ga WHERE ga.user_id=? AND ga.group_id=a.target_id
		))
	)
	ORDER BY a.occurred_at DESC, a.id DESC LIMIT ?`,
		userID, userID, from, until, userID, userID, userID, userID, userID, userID, limit+1)
	if err != nil {
		return AuditExportResult{}, fmt.Errorf("export scoped audit events: %w", err)
	}
	defer rows.Close()
	items := make([]AuditEvent, 0, limit+1)
	for rows.Next() {
		var item AuditEvent
		var occurred int64
		var revealActor int
		if err := rows.Scan(&item.ID, &occurred, &item.ActorType, &item.ActorID, &item.Action,
			&item.TargetType, &item.TargetID, &item.Outcome, &revealActor); err != nil {
			return AuditExportResult{}, err
		}
		item.OccurredAt = time.Unix(occurred, 0).UTC()
		if revealActor == 0 {
			item.ActorID = ""
		}
		// RemoteIP and Metadata deliberately remain their zero values.
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return AuditExportResult{}, err
	}
	return finalizeAuditExport(items, limit), nil
}

func normalizeAuditExportQuery(query AuditExportQuery) (int64, int64, int, error) {
	if query.Limit < 1 || query.Limit > MaxAuditExportEvents {
		return 0, 0, 0, ErrAuditExportQueryInvalid
	}
	from, until := int64(-1<<63), int64(^uint64(0)>>1)
	if query.From != nil {
		from = auditBoundaryUnix(*query.From)
	}
	if query.Until != nil {
		until = auditBoundaryUnix(*query.Until)
	}
	if from >= until {
		return 0, 0, 0, ErrAuditExportQueryInvalid
	}
	return from, until, query.Limit, nil
}

// Audit timestamps are stored at whole-second precision. Rounding both
// boundaries upward preserves inclusive From / exclusive Until semantics for
// RFC3339 values that contain fractional seconds.
func auditBoundaryUnix(value time.Time) int64 {
	seconds := value.UTC().Unix()
	if value.Nanosecond() != 0 {
		seconds++
	}
	return seconds
}

func scanGlobalAuditExportRows(rows *sql.Rows) ([]AuditEvent, error) {
	items := make([]AuditEvent, 0)
	for rows.Next() {
		var item AuditEvent
		var occurred int64
		var metadata string
		if err := rows.Scan(&item.ID, &occurred, &item.ActorType, &item.ActorID, &item.Action,
			&item.TargetType, &item.TargetID, &item.Outcome, &item.RemoteIP, &metadata); err != nil {
			return nil, err
		}
		item.OccurredAt = time.Unix(occurred, 0).UTC()
		if metadata != "" && metadata != "null" {
			if err := json.Unmarshal([]byte(metadata), &item.Metadata); err != nil {
				return nil, fmt.Errorf("decode audit metadata for %s: %w", item.ID, err)
			}
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func finalizeAuditExport(items []AuditEvent, limit int) AuditExportResult {
	truncated := len(items) > limit
	if truncated {
		items = items[:limit]
	}
	for left, right := 0, len(items)-1; left < right; left, right = left+1, right-1 {
		items[left], items[right] = items[right], items[left]
	}
	return AuditExportResult{Events: items, Truncated: truncated}
}
