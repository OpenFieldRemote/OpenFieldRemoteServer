package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
)

const (
	maxAccountDataAuthenticationHistory   = 100000
	maxAccountDataLifecycleRecords        = 100000
	maxAccountDataAuditActivities         = 100000
	maxAccountDataGovernanceRelationships = 100000
)

// AccountDataSnapshot is one SQLite-consistent, secret-free projection of
// the personal data held for an active account. Security contains the same
// durable state used by the personal security inventory; the other sections
// add history and relationship records without exposing password verifiers,
// credential material, OIDC subject digests, audit metadata, or another
// account's identifiers.
type AccountDataSnapshot struct {
	GeneratedAt             time.Time
	SchemaVersion           int
	AuditHighWaterSequence  int64
	Security                AccountInventorySnapshot
	AuthenticationHistory   []AccountDataAuthenticationRecord
	Lifecycle               []AccountDataLifecycleRecord
	AuditActivities         []AccountDataAuditActivity
	GovernanceRelationships []AccountDataGovernanceRelationship
}

type AccountDataAuthenticationRecord struct {
	Kind         string
	RecordDigest string
	GroupDigest  string
	CreatedAt    time.Time
	UsedAt       *time.Time
}

type AccountDataLifecycleRecord struct {
	Kind               string
	RecordDigest       string
	State              string
	CreatedAt          time.Time
	ExpiresAt          time.Time
	CompletedAt        *time.Time
	ActorRelationships []string
}

type AccountDataAuditActivity struct {
	Sequence       int64
	RecordDigest   string
	OccurredAt     time.Time
	Action         string
	Outcome        string
	ActorRelation  string
	TargetType     string
	TargetRelation string
	TargetDigest   string
	RemoteIP       string
}

type AccountDataGovernanceRelationship struct {
	Source       string
	RecordDigest string
	Relation     string
	OccurredAt   time.Time
	State        string
}

// AccountDataSnapshot returns the durable portion of a data-subject export in
// one read transaction. It does not claim access to browser/Viewer/Agent
// files, receiver copies, backups, reverse-proxy logs, or an external IdP.
func (s *Store) AccountDataSnapshot(ctx context.Context, userID string) (AccountDataSnapshot, error) {
	if userID == "" {
		return AccountDataSnapshot{}, ErrAccessDenied
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return AccountDataSnapshot{}, fmt.Errorf("start account data snapshot: %w", err)
	}
	defer tx.Rollback()

	security, err := accountInventorySnapshotTx(ctx, tx, userID)
	if err != nil {
		return AccountDataSnapshot{}, err
	}
	snapshot := AccountDataSnapshot{GeneratedAt: s.now().UTC(), Security: security}
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&snapshot.SchemaVersion); err != nil {
		return AccountDataSnapshot{}, fmt.Errorf("load account data schema version: %w", err)
	}
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(sequence), 0) FROM audit_event_archive_sequences`).Scan(&snapshot.AuditHighWaterSequence); err != nil {
		return AccountDataSnapshot{}, fmt.Errorf("load account data audit high-water mark: %w", err)
	}
	if snapshot.AuthenticationHistory, err = readAccountDataAuthenticationHistory(ctx, tx, userID); err != nil {
		return AccountDataSnapshot{}, err
	}
	if snapshot.Lifecycle, err = readAccountDataLifecycle(ctx, tx, userID, snapshot.GeneratedAt); err != nil {
		return AccountDataSnapshot{}, err
	}
	if snapshot.AuditActivities, err = readAccountDataAuditActivities(ctx, tx, userID); err != nil {
		return AccountDataSnapshot{}, err
	}
	if snapshot.GovernanceRelationships, err = readAccountDataGovernanceRelationships(ctx, tx, userID, snapshot.GeneratedAt); err != nil {
		return AccountDataSnapshot{}, err
	}
	if err := tx.Commit(); err != nil {
		return AccountDataSnapshot{}, fmt.Errorf("finish account data snapshot: %w", err)
	}
	return snapshot, nil
}

func readAccountDataAuthenticationHistory(ctx context.Context, tx *sql.Tx, userID string) ([]AccountDataAuthenticationRecord, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, batch_id, created_at, used_at FROM user_recovery_codes WHERE user_id=? ORDER BY id LIMIT ?`, userID, maxAccountDataAuthenticationHistory+1)
	if err != nil {
		return nil, fmt.Errorf("load account data recovery history: %w", err)
	}
	items := make([]AccountDataAuthenticationRecord, 0)
	for rows.Next() {
		var id, batchID string
		var created int64
		var used sql.NullInt64
		if err := rows.Scan(&id, &batchID, &created, &used); err != nil {
			rows.Close()
			return nil, err
		}
		item := AccountDataAuthenticationRecord{
			Kind: "recovery-code", RecordDigest: accountDataReferenceDigest("user_recovery_codes", id),
			GroupDigest: accountDataReferenceDigest("user_recovery_code_batches", batchID), CreatedAt: time.Unix(created, 0).UTC(),
		}
		if used.Valid {
			value := time.Unix(used.Int64, 0).UTC()
			item.UsedAt = &value
		}
		items = append(items, item)
		if len(items) > maxAccountDataAuthenticationHistory {
			rows.Close()
			return nil, fmt.Errorf("account data authentication history exceeds %d records", maxAccountDataAuthenticationHistory)
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var created int64
	err = tx.QueryRowContext(ctx, `SELECT created_at FROM webauthn_users WHERE user_id=?`, userID).Scan(&created)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("load account data WebAuthn history: %w", err)
	}
	if err == nil {
		items = append(items, AccountDataAuthenticationRecord{
			Kind: "webauthn-user", RecordDigest: accountDataReferenceDigest("webauthn_users", userID), CreatedAt: time.Unix(created, 0).UTC(),
		})
		if len(items) > maxAccountDataAuthenticationHistory {
			return nil, fmt.Errorf("account data authentication history exceeds %d records", maxAccountDataAuthenticationHistory)
		}
	}
	return items, nil
}

func readAccountDataLifecycle(ctx context.Context, tx *sql.Tx, userID string, generatedAt time.Time) ([]AccountDataLifecycleRecord, error) {
	items := make([]AccountDataLifecycleRecord, 0)
	rows, err := tx.QueryContext(ctx, `SELECT id, created_at, expires_at, created_by, consumed_at, revoked_at
		FROM account_security_resets WHERE user_id=? ORDER BY id LIMIT ?`, userID, maxAccountDataLifecycleRecords+1)
	if err != nil {
		return nil, fmt.Errorf("load account data reset history: %w", err)
	}
	for rows.Next() {
		var id, createdBy string
		var created, expires int64
		var consumed, revoked sql.NullInt64
		if err := rows.Scan(&id, &created, &expires, &createdBy, &consumed, &revoked); err != nil {
			rows.Close()
			return nil, err
		}
		item := AccountDataLifecycleRecord{
			Kind: "security-reset", RecordDigest: accountDataReferenceDigest("account_security_resets", id),
			State: "active", CreatedAt: time.Unix(created, 0).UTC(), ExpiresAt: time.Unix(expires, 0).UTC(),
			ActorRelationships: []string{accountDataActorRelation(createdBy, userID) + ":creator"},
		}
		if consumed.Valid {
			value := time.Unix(consumed.Int64, 0).UTC()
			item.State, item.CompletedAt = "consumed", &value
		} else if revoked.Valid {
			value := time.Unix(revoked.Int64, 0).UTC()
			item.State, item.CompletedAt = "revoked", &value
		} else if !item.ExpiresAt.After(generatedAt) {
			item.State = "expired"
		}
		items = append(items, item)
		if len(items) > maxAccountDataLifecycleRecords {
			rows.Close()
			return nil, fmt.Errorf("account data lifecycle exceeds %d records", maxAccountDataLifecycleRecords)
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	rows, err = tx.QueryContext(ctx, `SELECT id, status, prepared_by, prepared_at, expires_at,
		approved_by, approved_at, cancelled_by, cancelled_at FROM account_security_reset_approvals WHERE user_id=? ORDER BY id LIMIT ?`, userID, maxAccountDataLifecycleRecords+1)
	if err != nil {
		return nil, fmt.Errorf("load account data reset approvals: %w", err)
	}
	for rows.Next() {
		var id, status, preparedBy string
		var prepared, expires int64
		var approvedBy, cancelledBy sql.NullString
		var approvedAt, cancelledAt sql.NullInt64
		if err := rows.Scan(&id, &status, &preparedBy, &prepared, &expires, &approvedBy, &approvedAt, &cancelledBy, &cancelledAt); err != nil {
			rows.Close()
			return nil, err
		}
		item := AccountDataLifecycleRecord{
			Kind: "security-reset-approval", RecordDigest: accountDataReferenceDigest("account_security_reset_approvals", id),
			State: status, CreatedAt: time.Unix(prepared, 0).UTC(), ExpiresAt: time.Unix(expires, 0).UTC(),
			ActorRelationships: []string{accountDataActorRelation(preparedBy, userID) + ":preparer"},
		}
		if approvedBy.Valid {
			item.ActorRelationships = append(item.ActorRelationships, accountDataActorRelation(approvedBy.String, userID)+":approver")
		}
		if cancelledBy.Valid {
			item.ActorRelationships = append(item.ActorRelationships, accountDataActorRelation(cancelledBy.String, userID)+":canceller")
		}
		if approvedAt.Valid {
			value := time.Unix(approvedAt.Int64, 0).UTC()
			item.CompletedAt = &value
		} else if cancelledAt.Valid {
			value := time.Unix(cancelledAt.Int64, 0).UTC()
			item.CompletedAt = &value
		}
		items = append(items, item)
		if len(items) > maxAccountDataLifecycleRecords {
			rows.Close()
			return nil, fmt.Errorf("account data lifecycle exceeds %d records", maxAccountDataLifecycleRecords)
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

func readAccountDataAuditActivities(ctx context.Context, tx *sql.Tx, userID string) ([]AccountDataAuditActivity, error) {
	rows, err := tx.QueryContext(ctx, `SELECT sequence, ae.id, occurred_at, actor_type, actor_id, action,
		target_type, target_id, outcome, remote_ip FROM audit_events ae
		JOIN audit_event_archive_sequences seq ON seq.audit_id=ae.id
		WHERE (actor_type='user' AND actor_id=?) OR (target_type IN ('user', 'account') AND target_id=?)
		ORDER BY sequence LIMIT ?`, userID, userID, maxAccountDataAuditActivities+1)
	if err != nil {
		return nil, fmt.Errorf("load account data audit activity: %w", err)
	}
	items := make([]AccountDataAuditActivity, 0)
	for rows.Next() {
		var item AccountDataAuditActivity
		var id, actorType, actorID, targetID, remoteIP string
		var occurred int64
		if err := rows.Scan(&item.Sequence, &id, &occurred, &actorType, &actorID, &item.Action,
			&item.TargetType, &targetID, &item.Outcome, &remoteIP); err != nil {
			rows.Close()
			return nil, err
		}
		item.RecordDigest = accountDataReferenceDigest("audit_events", id)
		item.OccurredAt = time.Unix(occurred, 0).UTC()
		if actorType == "user" && actorID == userID {
			item.ActorRelation, item.RemoteIP = "self", remoteIP
		} else if actorType == "user" {
			item.ActorRelation = "other-account"
		} else {
			item.ActorRelation = "service"
		}
		if (item.TargetType == "user" || item.TargetType == "account") && targetID == userID {
			item.TargetRelation = "self"
		} else {
			item.TargetRelation = "other-resource"
			item.TargetDigest = accountDataReferenceDigest("audit_target:"+item.TargetType, targetID)
		}
		items = append(items, item)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(items) > maxAccountDataAuditActivities {
		return nil, fmt.Errorf("account data audit activity exceeds %d records", maxAccountDataAuditActivities)
	}
	return items, nil
}

type accountDataGovernanceQuery struct {
	source    string
	relation  string
	statement string
	arguments []any
}

func readAccountDataGovernanceRelationships(ctx context.Context, tx *sql.Tx, userID string, generatedAt time.Time) ([]AccountDataGovernanceRelationship, error) {
	now := generatedAt.Unix()
	queries := []accountDataGovernanceQuery{
		{"relay-provider-selection", "updater", `SELECT selection_key, updated_at, '' FROM relay_provider_selections WHERE updated_by=?`, []any{userID}},
		{"enrollment-token", "creator", `SELECT id, created_at, CASE WHEN uses>=max_uses THEN 'consumed' WHEN expires_at<=? THEN 'expired' ELSE 'active' END FROM enrollment_tokens WHERE created_by=?`, []any{now, userID}},
		{"device-trust-policy", "updater", `SELECT device_id, updated_at, CASE WHEN enforced=1 THEN 'enforced' ELSE 'removed' END FROM device_trust_policies WHERE updated_by=?`, []any{userID}},
		{"team-invitation", "creator", `SELECT id, created_at, CASE WHEN consumed_at IS NOT NULL THEN 'consumed' WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN expires_at<=? THEN 'expired' ELSE 'active' END FROM team_invitations WHERE created_by=?`, []any{now, userID}},
		{"team-invitation", "accepted-account", `SELECT id, consumed_at, 'consumed' FROM team_invitations WHERE accepted_user_id=?`, []any{userID}},
		{"device-group", "creator", `SELECT id, created_at, '' FROM device_groups WHERE created_by=?`, []any{userID}},
		{"device-group-membership", "creator", `SELECT group_id||'/'||device_id, created_at, '' FROM device_group_memberships WHERE created_by=?`, []any{userID}},
		{"direct-access-grant", "creator", `SELECT user_id||'/'||device_id, created_at, access FROM user_device_access WHERE created_by=?`, []any{userID}},
		{"group-access-grant", "creator", `SELECT user_id||'/'||group_id, created_at, access FROM user_group_access WHERE created_by=?`, []any{userID}},
		{"security-reset", "creator", `SELECT id, created_at, '' FROM account_security_resets WHERE created_by=?`, []any{userID}},
		{"security-reset-approval", "preparer", `SELECT id, prepared_at, status FROM account_security_reset_approvals WHERE prepared_by=?`, []any{userID}},
		{"security-reset-approval", "approver", `SELECT id, approved_at, status FROM account_security_reset_approvals WHERE approved_by=?`, []any{userID}},
		{"security-reset-approval", "canceller", `SELECT id, cancelled_at, status FROM account_security_reset_approvals WHERE cancelled_by=?`, []any{userID}},
		{"oidc-subject-mapping", "creator", `SELECT id, created_at, '' FROM oidc_subject_mappings WHERE created_by=?`, []any{userID}},
		{"team-policy-approval", "preparer", `SELECT id, prepared_at, status FROM team_host_policy_plan_approvals WHERE prepared_by=?`, []any{userID}},
		{"team-policy-approval", "approver", `SELECT id, approved_at, status FROM team_host_policy_plan_approvals WHERE approved_by=?`, []any{userID}},
		{"team-policy-approval", "applier", `SELECT id, applied_at, status FROM team_host_policy_plan_approvals WHERE applied_by=?`, []any{userID}},
		{"team-policy-approval", "canceller", `SELECT id, cancelled_at, status FROM team_host_policy_plan_approvals WHERE cancelled_by=?`, []any{userID}},
		{"team-policy-template", "updater", `SELECT id, updated_at, '' FROM team_policy_templates WHERE updated_by=?`, []any{userID}},
		{"team-policy-rollout", "scheduler", `SELECT id, created_at, status FROM team_host_policy_rollouts WHERE scheduled_by=?`, []any{userID}},
	}
	items := make([]AccountDataGovernanceRelationship, 0)
	for _, query := range queries {
		rows, err := tx.QueryContext(ctx, query.statement, query.arguments...)
		if err != nil {
			return nil, fmt.Errorf("load account data governance %s/%s: %w", query.source, query.relation, err)
		}
		for rows.Next() {
			var id, state string
			var occurred int64
			if err := rows.Scan(&id, &occurred, &state); err != nil {
				rows.Close()
				return nil, err
			}
			items = append(items, AccountDataGovernanceRelationship{
				Source: query.source, RecordDigest: accountDataReferenceDigest(query.source, id), Relation: query.relation,
				OccurredAt: time.Unix(occurred, 0).UTC(), State: state,
			})
			if len(items) > maxAccountDataGovernanceRelationships {
				rows.Close()
				return nil, fmt.Errorf("account data governance relationships exceed %d records", maxAccountDataGovernanceRelationships)
			}
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func accountDataActorRelation(actorID, userID string) string {
	if actorID == userID {
		return "self"
	}
	return "other-account"
}

func accountDataReferenceDigest(source, id string) string {
	digest := sha256.Sum256([]byte("openfield-account-data-reference-v1\x00" + source + "\x00" + id))
	return "sha256-" + base64.RawURLEncoding.EncodeToString(digest[:])
}
