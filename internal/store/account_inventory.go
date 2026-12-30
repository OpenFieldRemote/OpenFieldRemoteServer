package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	maxAccountInventoryViewers = 4096
	maxAccountInventoryGrants  = 4096
)

// AccountInventorySnapshot is a transactionally consistent, non-secret view
// of one active account's durable security configuration. HTTP/session state
// is intentionally outside SQLite and is added by the authenticated server
// handler before it rechecks the current Principal.
type AccountInventorySnapshot struct {
	Instance         Instance
	User             User
	RecoveryCodes    RecoveryCodeStatus
	TOTP             OwnerTOTP
	Passkeys         []AccountInventoryPasskey
	OIDCSubjects     []OIDCSubjectMapping
	ViewerIdentities []AccountInventoryViewerIdentity
	DirectAccess     []DeviceAccess
	GroupAccess      []DeviceAccess
}

// AccountInventoryPasskey cannot hold credential IDs or public keys. Keeping
// the export read model structurally secret-free prevents a future caller from
// accidentally forwarding authentication material.
type AccountInventoryPasskey struct {
	ID             string
	Name           string
	RPID           string
	Algorithm      int
	SignCount      uint32
	Transports     []string
	BackupEligible bool
	BackupState    bool
	CreatedAt      time.Time
	LastUsedAt     *time.Time
}

// AccountInventoryViewerIdentity cannot hold the Viewer public key. The
// fingerprint is sufficient for a person to recognize and audit the identity.
type AccountInventoryViewerIdentity struct {
	ID             string
	Name           string
	KeyFingerprint string
	Status         string
	CreatedAt      time.Time
	LastSeenAt     time.Time
	RevokedAt      *time.Time
}

func (s *Store) AccountInventorySnapshot(ctx context.Context, userID string) (AccountInventorySnapshot, error) {
	if userID == "" {
		return AccountInventorySnapshot{}, ErrAccessDenied
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return AccountInventorySnapshot{}, fmt.Errorf("start account inventory snapshot: %w", err)
	}
	defer tx.Rollback()
	snapshot, err := accountInventorySnapshotTx(ctx, tx, userID)
	if err != nil {
		return AccountInventorySnapshot{}, err
	}
	if err := tx.Commit(); err != nil {
		return AccountInventorySnapshot{}, fmt.Errorf("finish account inventory snapshot: %w", err)
	}
	return snapshot, nil
}

func accountInventorySnapshotTx(ctx context.Context, tx *sql.Tx, userID string) (AccountInventorySnapshot, error) {
	var snapshot AccountInventorySnapshot
	var err error
	var instanceCreated, instanceUpdated int64
	if err := tx.QueryRowContext(ctx, `SELECT id, name, created_at, updated_at FROM instances WHERE id='default'`).
		Scan(&snapshot.Instance.ID, &snapshot.Instance.Name, &instanceCreated, &instanceUpdated); err != nil {
		return AccountInventorySnapshot{}, fmt.Errorf("load account inventory instance: %w", err)
	}
	snapshot.Instance.CreatedAt = time.Unix(instanceCreated, 0).UTC()
	snapshot.Instance.UpdatedAt = time.Unix(instanceUpdated, 0).UTC()

	var disabled, resetRequired int
	var userCreated, userUpdated int64
	if err := tx.QueryRowContext(ctx, `SELECT id, username, display_name, role, disabled, security_reset_required, created_at, updated_at FROM users WHERE id=?`, userID).
		Scan(&snapshot.User.ID, &snapshot.User.Username, &snapshot.User.DisplayName, &snapshot.User.Role, &disabled, &resetRequired, &userCreated, &userUpdated); errors.Is(err, sql.ErrNoRows) {
		return AccountInventorySnapshot{}, ErrAccessDenied
	} else if err != nil {
		return AccountInventorySnapshot{}, fmt.Errorf("load account inventory user: %w", err)
	}
	if disabled != 0 || resetRequired != 0 || !validRole(snapshot.User.Role) {
		return AccountInventorySnapshot{}, ErrAccessDenied
	}
	snapshot.User.CreatedAt, snapshot.User.UpdatedAt = time.Unix(userCreated, 0).UTC(), time.Unix(userUpdated, 0).UTC()

	var recoveryGenerated sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), MAX(created_at) FROM user_recovery_codes WHERE user_id=? AND used_at IS NULL`, userID).
		Scan(&snapshot.RecoveryCodes.Remaining, &recoveryGenerated); err != nil {
		return AccountInventorySnapshot{}, fmt.Errorf("load account inventory recovery status: %w", err)
	}
	snapshot.RecoveryCodes.Configured = snapshot.RecoveryCodes.Remaining > 0
	if recoveryGenerated.Valid {
		value := time.Unix(recoveryGenerated.Int64, 0).UTC()
		snapshot.RecoveryCodes.GeneratedAt = &value
	}

	var totpEnabled, totpLastUsed sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT algorithm, digits, period_seconds, enabled_at, last_used_at FROM user_totp WHERE user_id=?`, userID).
		Scan(&snapshot.TOTP.Algorithm, &snapshot.TOTP.Digits, &snapshot.TOTP.PeriodSeconds, &totpEnabled, &totpLastUsed)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return AccountInventorySnapshot{}, fmt.Errorf("load account inventory TOTP status: %w", err)
	}
	if err == nil {
		snapshot.TOTP.Configured = true
		if totpEnabled.Valid {
			value := time.Unix(totpEnabled.Int64, 0).UTC()
			snapshot.TOTP.EnabledAt = &value
		}
		if totpLastUsed.Valid {
			value := time.Unix(totpLastUsed.Int64, 0).UTC()
			snapshot.TOTP.LastUsedAt = &value
		}
	}

	passkeyRows, err := tx.QueryContext(ctx, `SELECT id, name, rp_id, algorithm, sign_count, transports_json,
		backup_eligible, backup_state, created_at, last_used_at FROM passkey_credentials WHERE user_id=? ORDER BY id LIMIT ?`, userID, passkeyLimitPerUser+1)
	if err != nil {
		return AccountInventorySnapshot{}, fmt.Errorf("load account inventory passkeys: %w", err)
	}
	for passkeyRows.Next() {
		var item AccountInventoryPasskey
		var signCount, created int64
		var transportsJSON string
		var backupEligible, backupState int
		var lastUsed sql.NullInt64
		if err := passkeyRows.Scan(&item.ID, &item.Name, &item.RPID, &item.Algorithm, &signCount, &transportsJSON,
			&backupEligible, &backupState, &created, &lastUsed); err != nil {
			passkeyRows.Close()
			return AccountInventorySnapshot{}, fmt.Errorf("scan account inventory passkey: %w", err)
		}
		if signCount < 0 || signCount > int64(^uint32(0)) || json.Unmarshal([]byte(transportsJSON), &item.Transports) != nil {
			passkeyRows.Close()
			return AccountInventorySnapshot{}, errors.New("stored passkey credential metadata is invalid")
		}
		item.SignCount = uint32(signCount)
		item.BackupEligible, item.BackupState = backupEligible == 1, backupState == 1
		item.CreatedAt = time.Unix(created, 0).UTC()
		if lastUsed.Valid {
			value := time.Unix(lastUsed.Int64, 0).UTC()
			item.LastUsedAt = &value
		}
		snapshot.Passkeys = append(snapshot.Passkeys, item)
	}
	if err := passkeyRows.Close(); err != nil {
		return AccountInventorySnapshot{}, err
	}
	if err := passkeyRows.Err(); err != nil {
		return AccountInventorySnapshot{}, err
	}
	if len(snapshot.Passkeys) > passkeyLimitPerUser {
		return AccountInventorySnapshot{}, errors.New("stored passkey credential count exceeds the account inventory limit")
	}

	oidcRows, err := tx.QueryContext(ctx, `SELECT id, subject_hash, created_at FROM oidc_subject_mappings WHERE user_id=? ORDER BY id LIMIT ?`, userID, maxOIDCSubjectMappingsPerUser+1)
	if err != nil {
		return AccountInventorySnapshot{}, fmt.Errorf("load account inventory OIDC mappings: %w", err)
	}
	for oidcRows.Next() {
		var item OIDCSubjectMapping
		var digest []byte
		var created int64
		if err := oidcRows.Scan(&item.ID, &digest, &created); err != nil {
			oidcRows.Close()
			return AccountInventorySnapshot{}, err
		}
		if len(digest) != 32 {
			oidcRows.Close()
			return AccountInventorySnapshot{}, errors.New("stored OIDC subject digest is malformed")
		}
		item.UserID, item.SubjectFingerprint = userID, oidcSubjectFingerprint(digest)
		item.CreatedAt = time.Unix(created, 0).UTC()
		snapshot.OIDCSubjects = append(snapshot.OIDCSubjects, item)
	}
	if err := oidcRows.Close(); err != nil {
		return AccountInventorySnapshot{}, err
	}
	if err := oidcRows.Err(); err != nil {
		return AccountInventorySnapshot{}, err
	}
	if len(snapshot.OIDCSubjects) > maxOIDCSubjectMappingsPerUser {
		return AccountInventorySnapshot{}, errors.New("stored OIDC mapping count exceeds the account inventory limit")
	}

	viewerRows, err := tx.QueryContext(ctx, `SELECT vi.id, vi.name, vi.key_fingerprint, vi.status, vi.created_at, vi.last_seen_at, vi.revoked_at
		FROM viewer_identities vi JOIN viewer_identity_owners vo ON vo.viewer_id=vi.id WHERE vo.user_id=? ORDER BY vi.id LIMIT ?`, userID, maxAccountInventoryViewers+1)
	if err != nil {
		return AccountInventorySnapshot{}, fmt.Errorf("load account inventory Viewer identities: %w", err)
	}
	for viewerRows.Next() {
		var item AccountInventoryViewerIdentity
		var created, seen int64
		var revoked sql.NullInt64
		if err := viewerRows.Scan(&item.ID, &item.Name, &item.KeyFingerprint, &item.Status, &created, &seen, &revoked); err != nil {
			viewerRows.Close()
			return AccountInventorySnapshot{}, err
		}
		item.CreatedAt, item.LastSeenAt = time.Unix(created, 0).UTC(), time.Unix(seen, 0).UTC()
		if revoked.Valid {
			value := time.Unix(revoked.Int64, 0).UTC()
			item.RevokedAt = &value
		}
		snapshot.ViewerIdentities = append(snapshot.ViewerIdentities, item)
	}
	if err := viewerRows.Close(); err != nil {
		return AccountInventorySnapshot{}, err
	}
	if err := viewerRows.Err(); err != nil {
		return AccountInventorySnapshot{}, err
	}
	if len(snapshot.ViewerIdentities) > maxAccountInventoryViewers {
		return AccountInventorySnapshot{}, errors.New("stored Viewer identity count exceeds the account inventory limit")
	}

	if snapshot.User.Role == "member" || snapshot.User.Role == "auditor" {
		if snapshot.DirectAccess, err = readAccountInventoryAccess(ctx, tx, userID, "device"); err != nil {
			return AccountInventorySnapshot{}, err
		}
		if snapshot.GroupAccess, err = readAccountInventoryAccess(ctx, tx, userID, "group"); err != nil {
			return AccountInventorySnapshot{}, err
		}
	}
	return snapshot, nil
}

func readAccountInventoryAccess(ctx context.Context, tx *sql.Tx, userID, kind string) ([]DeviceAccess, error) {
	table, column := "user_device_access", "device_id"
	if kind == "group" {
		table, column = "user_group_access", "group_id"
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+column+`, access FROM `+table+` WHERE user_id=? ORDER BY `+column+` LIMIT ?`, userID, maxAccountInventoryGrants+1)
	if err != nil {
		return nil, fmt.Errorf("load account inventory %s access: %w", kind, err)
	}
	defer rows.Close()
	items := make([]DeviceAccess, 0)
	for rows.Next() {
		var item DeviceAccess
		if err := rows.Scan(&item.SourceID, &item.Access); err != nil {
			return nil, err
		}
		item.UserID, item.Source = userID, kind
		if kind == "device" {
			item.DeviceID = item.SourceID
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(items) > maxAccountInventoryGrants {
		return nil, fmt.Errorf("stored account inventory %s access count exceeds the limit", kind)
	}
	return items, nil
}
