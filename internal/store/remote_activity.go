package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/remoteactivity"
)

var ErrRemoteActivityQuery = errors.New("remote activity query is invalid")

type remoteActivityMetadata struct {
	SessionID     string   `json:"sessionId"`
	Authorization string   `json:"authorization"`
	Guest         bool     `json:"guest"`
	Mode          string   `json:"mode"`
	Capabilities  []string `json:"capabilities"`
}

// ListRemoteActivity selects successful session starts and denied authorization
// attempts for resources the current subject may see. It consumes private audit
// correlation fields inside the Store and returns no audit, session, Viewer,
// user, address or metadata identifiers.
func (s *Store) ListRemoteActivity(ctx context.Context, userID string, limit int) ([]remoteactivity.RawEvent, error) {
	user, err := s.User(ctx, userID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrAccessDenied
		}
		return nil, fmt.Errorf("authorize remote activity query: %w", err)
	}
	if user.Disabled || user.SecurityResetRequired ||
		(user.Role != "owner" && user.Role != "admin" && user.Role != "member" && user.Role != "auditor") {
		return nil, ErrAccessDenied
	}
	if limit < 1 || limit > remoteactivity.MaxEvents+1 {
		return nil, ErrRemoteActivityQuery
	}

	query := `SELECT a.occurred_at, a.action,
		CASE WHEN EXISTS (
			SELECT 1 FROM viewer_identity_owners own WHERE own.viewer_id=a.actor_id AND own.user_id=?
		) THEN 1 ELSE 0 END AS owned_by_current,
		CASE WHEN EXISTS (
			SELECT 1 FROM viewer_identity_owners any_owner WHERE any_owner.viewer_id=a.actor_id
		) THEN 1 ELSE 0 END AS has_owner,
		CASE WHEN trim(COALESCE(ds.alias, '')) != '' THEN trim(ds.alias) ELSE trim(d.name) END AS device_name,
		d.status, a.metadata_json,
		seq.sequence > COALESCE(cursor.audit_sequence, 0) AS new_since_review,
		CASE WHEN a.action='session.start' THEN (
			SELECT ended.occurred_at FROM audit_events ended
			WHERE ended.action='session.end' AND ended.outcome='success'
			AND ended.target_type='device' AND ended.target_id=a.target_id
			AND ended.occurred_at>=a.occurred_at
			AND json_type(a.metadata_json, '$.sessionId')='text'
			AND json_type(ended.metadata_json, '$.sessionId')='text'
			AND json_extract(ended.metadata_json, '$.sessionId')=json_extract(a.metadata_json, '$.sessionId')
			ORDER BY ended.occurred_at, ended.id LIMIT 1
		) END AS ended_at
	FROM audit_events a
	JOIN audit_event_archive_sequences seq ON seq.audit_id=a.id
	LEFT JOIN account_security_review_cursors cursor ON cursor.user_id=?
	JOIN devices d ON d.id=a.target_id
	LEFT JOIN device_settings ds ON ds.device_id=d.id
	WHERE a.target_type='device' AND (
		(a.action='session.start' AND a.outcome='success') OR
		(a.action='session.authorize' AND a.outcome='denied')
	)`
	args := []any{userID, userID}
	if user.Role == "member" || user.Role == "auditor" {
		// A current resource grant cannot reveal sessions from before that grant
		// became effective. Removing the grant removes the history immediately.
		query += ` AND d.status='active' AND (
			EXISTS (
				SELECT 1 FROM user_device_access direct
				WHERE direct.user_id=? AND direct.device_id=d.id AND a.occurred_at>=direct.created_at
			) OR EXISTS (
				SELECT 1 FROM user_group_access group_access
				JOIN device_group_memberships membership ON membership.group_id=group_access.group_id
				WHERE group_access.user_id=? AND membership.device_id=d.id
				AND a.occurred_at>=CASE WHEN group_access.created_at>membership.created_at THEN group_access.created_at ELSE membership.created_at END
			)
		)`
		args = append(args, userID, userID)
	}
	query += ` ORDER BY a.occurred_at DESC, a.id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list remote activity: %w", err)
	}
	defer rows.Close()
	items := make([]remoteactivity.RawEvent, 0, limit)
	for rows.Next() {
		var occurred int64
		var action, deviceName, deviceState, metadataJSON string
		var ownedByCurrent, hasOwner, newSinceReview int
		var ended sql.NullInt64
		if err := rows.Scan(&occurred, &action, &ownedByCurrent, &hasOwner, &deviceName, &deviceState, &metadataJSON, &newSinceReview, &ended); err != nil {
			return nil, fmt.Errorf("scan remote activity: %w", err)
		}
		var metadata remoteActivityMetadata
		if err := json.Unmarshal([]byte(metadataJSON), &metadata); err != nil {
			return nil, fmt.Errorf("decode remote activity metadata: %w", err)
		}
		item := remoteactivity.RawEvent{
			OccurredAt: time.Unix(occurred, 0).UTC(), DeviceName: deviceName, DeviceState: deviceState,
			Authorization: metadata.Authorization, Mode: metadata.Mode, NewSinceReview: newSinceReview == 1,
		}
		switch {
		case metadata.Guest:
			item.ControllerRelation = "guest"
		case ownedByCurrent == 1:
			item.ControllerRelation = "self"
		case hasOwner == 1:
			item.ControllerRelation = "other_account"
		default:
			item.ControllerRelation = "unassigned_controller"
		}
		switch action {
		case "session.start":
			if strings.TrimSpace(metadata.SessionID) == "" || len(metadata.SessionID) > 128 {
				return nil, errors.New("remote activity start has invalid session correlation")
			}
			item.Kind = remoteactivity.KindSession
			item.Capabilities = append([]string(nil), metadata.Capabilities...)
			if ended.Valid {
				value := time.Unix(ended.Int64, 0).UTC()
				item.EndedAt = &value
			}
		case "session.authorize":
			item.Kind = remoteactivity.KindAttempt
		default:
			return nil, errors.New("remote activity query returned an unknown action")
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate remote activity: %w", err)
	}
	return items, nil
}
