package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

var (
	ErrTeamValidation    = errors.New("team authorization input is invalid")
	ErrTeamConflict      = errors.New("team authorization record conflicts with existing state")
	ErrAccessDenied      = errors.New("device access is denied")
	ErrInvitationInvalid = errors.New("team invitation is invalid")
)

const (
	AccessView    = "view"
	AccessControl = "control"
)

type User struct {
	ID                    string    `json:"id"`
	Username              string    `json:"username"`
	DisplayName           string    `json:"displayName"`
	Role                  string    `json:"role"`
	Disabled              bool      `json:"disabled"`
	SecurityResetRequired bool      `json:"securityResetRequired"`
	CreatedAt             time.Time `json:"createdAt"`
	UpdatedAt             time.Time `json:"updatedAt"`
}

type DeviceGroup struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	DeviceCount int       `json:"deviceCount"`
	StateToken  string    `json:"stateToken"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
	CreatedBy   string    `json:"createdBy"`
}

type TeamInvitation struct {
	ID             string             `json:"id"`
	Username       string             `json:"username"`
	DisplayName    string             `json:"displayName"`
	Role           string             `json:"role"`
	ExpiresAt      time.Time          `json:"expiresAt"`
	CreatedAt      time.Time          `json:"createdAt"`
	CreatedBy      string             `json:"createdBy"`
	ConsumedAt     *time.Time         `json:"consumedAt,omitempty"`
	RevokedAt      *time.Time         `json:"revokedAt,omitempty"`
	AcceptedUserID string             `json:"acceptedUserId,omitempty"`
	DeviceAccess   []InvitationAccess `json:"deviceAccess"`
	GroupAccess    []InvitationAccess `json:"groupAccess"`
}

type InvitationAccess struct {
	ResourceID string `json:"resourceId"`
	Access     string `json:"access"`
}

type DeviceAccess struct {
	UserID   string `json:"userId"`
	DeviceID string `json:"deviceId"`
	Access   string `json:"access"`
	Source   string `json:"source"`
	SourceID string `json:"sourceId,omitempty"`
}

type DeviceGroupMembership struct {
	GroupID  string `json:"groupId"`
	DeviceID string `json:"deviceId"`
}

// ScopeMutationResult distinguishes a durable grant-row mutation from a
// change to the user's effective per-device authorization. Overlapping direct
// and group grants can make the former true while the latter remains false.
type ScopeMutationResult struct {
	Changed                 bool
	EffectiveChanged        bool
	EffectiveDevicesChanged int
	GroupStateToken         string
}

// GroupTopologyMutationResult reports both durable topology changes and the
// users whose effective per-device authorization changed. AffectedUserIDs is
// an internal revocation target list and is never serialized by Store.
type GroupTopologyMutationResult struct {
	Changed                 bool
	EffectiveChanged        bool
	EffectiveUsersChanged   int
	EffectiveDevicesChanged int
	AffectedUserIDs         []string
	StateToken              string
}

// TeamAuthorizationSnapshot is one transactionally consistent authorization
// graph. Group state tokens are derived from this same snapshot.
type TeamAuthorizationSnapshot struct {
	Groups       []DeviceGroup           `json:"groups"`
	Memberships  []DeviceGroupMembership `json:"memberships"`
	DeviceAccess []DeviceAccess          `json:"deviceAccess"`
	GroupAccess  []DeviceAccess          `json:"groupAccess"`
}

func (s *Store) CreateUser(ctx context.Context, credential identity.Credential, disabled bool) (User, error) {
	credential.Username = normalizeUsername(credential.Username)
	credential.DisplayName = strings.TrimSpace(credential.DisplayName)
	if !validUserID(credential.UserID) || !validUsername(credential.Username) ||
		credential.DisplayName == "" || utf8.RuneCountInString(credential.DisplayName) > 80 ||
		!validRole(credential.Role) || credential.Role == "owner" || credential.UserID == ownerID ||
		credential.Iterations < 1 || len(credential.Salt) < 16 || len(credential.Digest) != sha256.Size {
		return User{}, ErrTeamValidation
	}
	now := s.now().UTC()
	disabledValue := 0
	if disabled {
		disabledValue = 1
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO users(id, username, display_name, role, password_salt, password_digest, password_iterations, disabled, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, credential.UserID, credential.Username, credential.DisplayName, credential.Role,
		credential.Salt, credential.Digest, credential.Iterations, disabledValue, now.Unix(), now.Unix())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return User{}, ErrTeamConflict
		}
		return User{}, fmt.Errorf("create user: %w", err)
	}
	return User{ID: credential.UserID, Username: credential.Username, DisplayName: credential.DisplayName, Role: credential.Role,
		Disabled: disabled, CreatedAt: now, UpdatedAt: now}, nil
}

func (s *Store) User(ctx context.Context, id string) (User, error) {
	return userWithQuerier(ctx, s.db, id)
}

func userWithQuerier(ctx context.Context, db teamAccessQuerier, id string) (User, error) {
	var item User
	var disabled, securityResetRequired int
	var created, updated int64
	err := db.QueryRowContext(ctx, `SELECT id, username, display_name, role, disabled, security_reset_required, created_at, updated_at FROM users WHERE id=? AND erased_at IS NULL`, id).
		Scan(&item.ID, &item.Username, &item.DisplayName, &item.Role, &disabled, &securityResetRequired, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("load user: %w", err)
	}
	item.Disabled = disabled == 1
	item.SecurityResetRequired = securityResetRequired == 1
	item.CreatedAt, item.UpdatedAt = time.Unix(created, 0).UTC(), time.Unix(updated, 0).UTC()
	return item, nil
}

func (s *Store) UserCredentialByUsername(ctx context.Context, username string) (identity.Credential, error) {
	username = normalizeUsername(username)
	if !validUsername(username) {
		return identity.Credential{}, ErrNotFound
	}
	var item identity.Credential
	err := s.db.QueryRowContext(ctx, `SELECT id, username, display_name, role, password_salt, password_digest, password_iterations
		FROM users WHERE lower(username)=? AND disabled=0 AND security_reset_required=0 AND erased_at IS NULL`, username).Scan(&item.UserID, &item.Username, &item.DisplayName,
		&item.Role, &item.Salt, &item.Digest, &item.Iterations)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Credential{}, ErrNotFound
	}
	if err != nil {
		return identity.Credential{}, fmt.Errorf("load user credential: %w", err)
	}
	return item, nil
}

func (s *Store) ActiveUserCredentials(ctx context.Context) ([]identity.Credential, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, username, display_name, role, password_salt, password_digest, password_iterations
		FROM users WHERE disabled=0 AND security_reset_required=0 ORDER BY CASE role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'member' THEN 2 ELSE 3 END, id`)
	if err != nil {
		return nil, fmt.Errorf("list active user credentials: %w", err)
	}
	defer rows.Close()
	items := make([]identity.Credential, 0)
	for rows.Next() {
		var item identity.Credential
		if err := rows.Scan(&item.UserID, &item.Username, &item.DisplayName, &item.Role, &item.Salt, &item.Digest, &item.Iterations); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, username, display_name, role, disabled, security_reset_required, created_at, updated_at
		FROM users WHERE erased_at IS NULL ORDER BY CASE role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'member' THEN 2 ELSE 3 END, lower(display_name), id`)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()
	items := make([]User, 0)
	for rows.Next() {
		var item User
		var disabled, securityResetRequired int
		var created, updated int64
		if err := rows.Scan(&item.ID, &item.Username, &item.DisplayName, &item.Role, &disabled, &securityResetRequired, &created, &updated); err != nil {
			return nil, err
		}
		item.Disabled = disabled == 1
		item.SecurityResetRequired = securityResetRequired == 1
		item.CreatedAt, item.UpdatedAt = time.Unix(created, 0).UTC(), time.Unix(updated, 0).UTC()
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) UpdateUser(ctx context.Context, id, displayName, role string, disabled bool) (User, error) {
	displayName = strings.TrimSpace(displayName)
	if id == "" || id == ownerID || displayName == "" || utf8.RuneCountInString(displayName) > 80 ||
		(role != "admin" && role != "member" && role != "auditor") {
		return User{}, ErrTeamValidation
	}
	disabledValue := 0
	if disabled {
		disabledValue = 1
	}
	result, err := s.db.ExecContext(ctx, `UPDATE users SET display_name=?, role=?, disabled=?, updated_at=? WHERE id=? AND role<>'owner' AND erased_at IS NULL`,
		displayName, role, disabledValue, s.now().UTC().Unix(), id)
	if err != nil {
		return User{}, fmt.Errorf("update user: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return User{}, err
	}
	if rows != 1 {
		return User{}, ErrNotFound
	}
	if disabled {
		if _, err := s.DeleteResumeTokensForUser(ctx, id); err != nil {
			return User{}, err
		}
	}
	return s.User(ctx, id)
}

// UpdateUserCAS changes a non-owner account only when every mutable field still
// matches the state reviewed by the caller. This prevents concurrent account
// lifecycle operations from silently overwriting one another.
func (s *Store) UpdateUserCAS(ctx context.Context, id, displayName, role string, disabled bool,
	expectedDisplayName, expectedRole string, expectedDisabled, expectedSecurityResetRequired bool) (User, error) {
	displayName = strings.TrimSpace(displayName)
	expectedDisplayName = strings.TrimSpace(expectedDisplayName)
	if id == "" || id == ownerID || displayName == "" || expectedDisplayName == "" ||
		utf8.RuneCountInString(displayName) > 80 || utf8.RuneCountInString(expectedDisplayName) > 80 ||
		(role != "admin" && role != "member" && role != "auditor") ||
		(expectedRole != "admin" && expectedRole != "member" && expectedRole != "auditor") {
		return User{}, ErrTeamValidation
	}
	disabledValue, expectedDisabledValue, expectedSecurityResetValue := 0, 0, 0
	if disabled {
		disabledValue = 1
	}
	if expectedDisabled {
		expectedDisabledValue = 1
	}
	if expectedSecurityResetRequired {
		expectedSecurityResetValue = 1
	}
	// Commit account state and durable sign-out together. A cancelled
	// request must not leave a disabled user with valid runtime sessions.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE users SET display_name=?, role=?, disabled=?, updated_at=?
		WHERE id=? AND role<>'owner' AND erased_at IS NULL AND display_name=? AND role=? AND disabled=? AND security_reset_required=?`, displayName, role, disabledValue,
		s.now().UTC().Unix(), id, expectedDisplayName, expectedRole, expectedDisabledValue, expectedSecurityResetValue)
	if err != nil {
		return User{}, fmt.Errorf("compare and update user: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return User{}, err
	}
	updated, err := userWithQuerier(ctx, tx, id)
	if err != nil {
		return User{}, err
	}
	if rows != 1 {
		return User{}, ErrTeamConflict
	}
	if disabled {
		if _, err := tx.ExecContext(ctx, "DELETE FROM auth_resume_tokens WHERE user_id=?", id); err != nil {
			return User{}, err
		}
	}
	return updated, tx.Commit()
}

func (s *Store) CreateTeamInvitation(ctx context.Context, createdBy, username, displayName, role string, lifetime time.Duration) (string, TeamInvitation, error) {
	return s.CreateTeamInvitationWithAccess(ctx, createdBy, username, displayName, role, lifetime, nil, nil)
}

func (s *Store) CreateTeamInvitationWithAccess(ctx context.Context, createdBy, username, displayName, role string, lifetime time.Duration, deviceAccess, groupAccess []InvitationAccess) (string, TeamInvitation, error) {
	username = normalizeUsername(username)
	displayName = strings.TrimSpace(displayName)
	if !validUsername(username) || displayName == "" || utf8.RuneCountInString(displayName) > 80 ||
		(role != "admin" && role != "member" && role != "auditor") || lifetime <= 0 || lifetime > 7*24*time.Hour {
		return "", TeamInvitation{}, ErrTeamValidation
	}
	deviceAccess, groupAccess, err := normalizeInvitationAccess(role, deviceAccess, groupAccess)
	if err != nil {
		return "", TeamInvitation{}, err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", TeamInvitation{}, err
	}
	secret := base64.RawURLEncoding.EncodeToString(raw[:])
	digest := sha256.Sum256([]byte(secret))
	id, err := randomID("invite")
	if err != nil {
		return "", TeamInvitation{}, err
	}
	now := s.now().UTC()
	item := TeamInvitation{ID: id, Username: username, DisplayName: displayName, Role: role, ExpiresAt: now.Add(lifetime), CreatedAt: now, CreatedBy: createdBy,
		DeviceAccess: deviceAccess, GroupAccess: groupAccess}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", TeamInvitation{}, err
	}
	defer tx.Rollback()
	var existingUser string
	err = tx.QueryRowContext(ctx, `SELECT id FROM users WHERE lower(username)=?`, username).Scan(&existingUser)
	if err == nil {
		return "", TeamInvitation{}, ErrTeamConflict
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", TeamInvitation{}, fmt.Errorf("check invited username: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE team_invitations SET revoked_at=? WHERE lower(username)=? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at<=?`,
		now.Unix(), username, now.Unix()); err != nil {
		return "", TeamInvitation{}, fmt.Errorf("expire prior invitation: %w", err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO team_invitations(id, secret_hash, username, display_name, role, expires_at, created_at, created_by)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)`, item.ID, digest[:], item.Username, item.DisplayName, item.Role, item.ExpiresAt.Unix(), item.CreatedAt.Unix(), createdBy)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return "", TeamInvitation{}, ErrTeamConflict
		}
		return "", TeamInvitation{}, fmt.Errorf("create team invitation: %w", err)
	}
	for _, grant := range deviceAccess {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM devices WHERE id=? AND status='active'`, grant.ResourceID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
			return "", TeamInvitation{}, ErrTeamValidation
		} else if err != nil {
			return "", TeamInvitation{}, fmt.Errorf("validate invited device access: %w", err)
		}
		if err := requireOwnDevicesWithTx(ctx, tx, createdBy, "device", grant.ResourceID); err != nil {
			return "", TeamInvitation{}, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO team_invitation_device_access(invitation_id, device_id, access) VALUES(?, ?, ?)`, item.ID, grant.ResourceID, grant.Access); err != nil {
			return "", TeamInvitation{}, fmt.Errorf("create invited device access: %w", err)
		}
	}
	for _, grant := range groupAccess {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM device_groups WHERE id=?`, grant.ResourceID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
			return "", TeamInvitation{}, ErrTeamValidation
		} else if err != nil {
			return "", TeamInvitation{}, fmt.Errorf("validate invited group access: %w", err)
		}
		if err := requireOwnDevicesWithTx(ctx, tx, createdBy, "group", grant.ResourceID); err != nil {
			return "", TeamInvitation{}, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO team_invitation_group_access(invitation_id, group_id, access) VALUES(?, ?, ?)`, item.ID, grant.ResourceID, grant.Access); err != nil {
			return "", TeamInvitation{}, fmt.Errorf("create invited group access: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return "", TeamInvitation{}, err
	}
	return secret, item, nil
}

func (s *Store) ListTeamInvitations(ctx context.Context) ([]TeamInvitation, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, username, display_name, role, expires_at, created_at, created_by, consumed_at, revoked_at, COALESCE(accepted_user_id, '')
		FROM team_invitations ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, fmt.Errorf("list team invitations: %w", err)
	}
	defer rows.Close()
	items := make([]TeamInvitation, 0)
	for rows.Next() {
		var item TeamInvitation
		var expires, created int64
		var consumed, revoked sql.NullInt64
		if err := rows.Scan(&item.ID, &item.Username, &item.DisplayName, &item.Role, &expires, &created, &item.CreatedBy, &consumed, &revoked, &item.AcceptedUserID); err != nil {
			return nil, err
		}
		item.ExpiresAt, item.CreatedAt = time.Unix(expires, 0).UTC(), time.Unix(created, 0).UTC()
		if consumed.Valid {
			value := time.Unix(consumed.Int64, 0).UTC()
			item.ConsumedAt = &value
		}
		if revoked.Valid {
			value := time.Unix(revoked.Int64, 0).UTC()
			item.RevokedAt = &value
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for index := range items {
		items[index].DeviceAccess, items[index].GroupAccess, err = loadInvitationAccess(ctx, s.db, items[index].ID)
		if err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (s *Store) RevokeTeamInvitation(ctx context.Context, id string) (bool, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE team_invitations SET revoked_at=? WHERE id=? AND consumed_at IS NULL AND revoked_at IS NULL`, s.now().UTC().Unix(), id)
	if err != nil {
		return false, fmt.Errorf("revoke team invitation: %w", err)
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

func (s *Store) TeamInvitationBySecret(ctx context.Context, secret string) (TeamInvitation, error) {
	digest, ok := invitationSecretDigest(secret)
	if !ok {
		return TeamInvitation{}, ErrInvitationInvalid
	}
	var item TeamInvitation
	var expires, created int64
	err := s.db.QueryRowContext(ctx, `SELECT id, username, display_name, role, expires_at, created_at, created_by
		FROM team_invitations WHERE secret_hash=? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>?`, digest[:], s.now().UTC().Unix()).
		Scan(&item.ID, &item.Username, &item.DisplayName, &item.Role, &expires, &created, &item.CreatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return TeamInvitation{}, ErrInvitationInvalid
	}
	if err != nil {
		return TeamInvitation{}, fmt.Errorf("load team invitation: %w", err)
	}
	item.ExpiresAt, item.CreatedAt = time.Unix(expires, 0).UTC(), time.Unix(created, 0).UTC()
	item.DeviceAccess, item.GroupAccess, err = loadInvitationAccess(ctx, s.db, item.ID)
	if err != nil {
		return TeamInvitation{}, err
	}
	return item, nil
}

func (s *Store) AcceptTeamInvitation(ctx context.Context, secret string, credential identity.Credential, secretCiphertext []byte, verifiedStep int64) (User, []string, error) {
	digest, ok := invitationSecretDigest(secret)
	if !ok || !validUserID(credential.UserID) || credential.UserID == ownerID || !validUsername(normalizeUsername(credential.Username)) ||
		credential.DisplayName == "" || (credential.Role != "admin" && credential.Role != "member" && credential.Role != "auditor") ||
		credential.Iterations < 1 || len(credential.Salt) < 16 || len(credential.Digest) != sha256.Size ||
		len(secretCiphertext) < 49 || len(secretCiphertext) > 128 || verifiedStep < 0 {
		return User{}, nil, ErrInvitationInvalid
	}
	credential.Username = normalizeUsername(credential.Username)
	credential.DisplayName = strings.TrimSpace(credential.DisplayName)
	batchID, codes, hashes, err := generateRecoveryCodeBatch()
	if err != nil {
		return User{}, nil, err
	}
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, nil, err
	}
	defer tx.Rollback()
	var invitation TeamInvitation
	var expires, created int64
	err = tx.QueryRowContext(ctx, `SELECT id, username, display_name, role, expires_at, created_at, created_by
		FROM team_invitations WHERE secret_hash=? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>?`, digest[:], now.Unix()).
		Scan(&invitation.ID, &invitation.Username, &invitation.DisplayName, &invitation.Role, &expires, &created, &invitation.CreatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, nil, ErrInvitationInvalid
	}
	if err != nil {
		return User{}, nil, err
	}
	if normalizeUsername(invitation.Username) != credential.Username || strings.TrimSpace(invitation.DisplayName) != credential.DisplayName || invitation.Role != credential.Role {
		return User{}, nil, ErrInvitationInvalid
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO users(id, username, display_name, role, password_salt, password_digest, password_iterations, disabled, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`, credential.UserID, credential.Username, credential.DisplayName, credential.Role,
		credential.Salt, credential.Digest, credential.Iterations, now.Unix(), now.Unix())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return User{}, nil, ErrInvitationInvalid
		}
		return User{}, nil, err
	}
	if err := insertRecoveryCodeBatch(ctx, tx, credential.UserID, batchID, hashes, now); err != nil {
		return User{}, nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO user_totp
		(user_id, secret_ciphertext, algorithm, digits, period_seconds, last_used_step, enabled_at, last_used_at, updated_at)
		VALUES(?, ?, 'SHA1', 6, 30, ?, ?, ?, ?)`, credential.UserID, append([]byte(nil), secretCiphertext...), verifiedStep, now.Unix(), now.Unix(), now.Unix()); err != nil {
		return User{}, nil, err
	}
	if invitation.Role != "admin" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_device_access(user_id, device_id, access, created_at, created_by)
			SELECT ?, invitation_access.device_id, CASE WHEN ?='auditor' THEN 'view' ELSE invitation_access.access END, ?, ?
			FROM team_invitation_device_access invitation_access JOIN devices ON devices.id=invitation_access.device_id AND devices.status='active'
			WHERE invitation_access.invitation_id=?`, credential.UserID, invitation.Role, now.Unix(), invitation.CreatedBy, invitation.ID); err != nil {
			return User{}, nil, fmt.Errorf("materialize invited device access: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_group_access(user_id, group_id, access, created_at, created_by)
			SELECT ?, group_id, CASE WHEN ?='auditor' THEN 'view' ELSE access END, ?, ?
			FROM team_invitation_group_access WHERE invitation_id=?`, credential.UserID, invitation.Role, now.Unix(), invitation.CreatedBy, invitation.ID); err != nil {
			return User{}, nil, fmt.Errorf("materialize invited group access: %w", err)
		}
	}
	result, err := tx.ExecContext(ctx, `UPDATE team_invitations SET consumed_at=?, accepted_user_id=?
		WHERE id=? AND secret_hash=? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>?`, now.Unix(), credential.UserID, invitation.ID, digest[:], now.Unix())
	if err != nil {
		return User{}, nil, err
	}
	rows, err := result.RowsAffected()
	if err != nil || rows != 1 {
		return User{}, nil, ErrInvitationInvalid
	}
	if err := tx.Commit(); err != nil {
		return User{}, nil, err
	}
	user := User{ID: credential.UserID, Username: credential.Username, DisplayName: credential.DisplayName, Role: credential.Role, CreatedAt: now, UpdatedAt: now}
	return user, codes, nil
}

type invitationAccessQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func loadInvitationAccess(ctx context.Context, queryer invitationAccessQueryer, invitationID string) ([]InvitationAccess, []InvitationAccess, error) {
	deviceAccess := make([]InvitationAccess, 0)
	rows, err := queryer.QueryContext(ctx, `SELECT invitation_access.device_id, invitation_access.access
		FROM team_invitation_device_access invitation_access JOIN devices ON devices.id=invitation_access.device_id AND devices.status='active'
		WHERE invitation_access.invitation_id=? ORDER BY invitation_access.device_id`, invitationID)
	if err != nil {
		return nil, nil, fmt.Errorf("load invited device access: %w", err)
	}
	for rows.Next() {
		var grant InvitationAccess
		if err := rows.Scan(&grant.ResourceID, &grant.Access); err != nil {
			_ = rows.Close()
			return nil, nil, err
		}
		deviceAccess = append(deviceAccess, grant)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}
	groupAccess := make([]InvitationAccess, 0)
	rows, err = queryer.QueryContext(ctx, `SELECT group_id, access FROM team_invitation_group_access WHERE invitation_id=? ORDER BY group_id`, invitationID)
	if err != nil {
		return nil, nil, fmt.Errorf("load invited group access: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var grant InvitationAccess
		if err := rows.Scan(&grant.ResourceID, &grant.Access); err != nil {
			return nil, nil, err
		}
		groupAccess = append(groupAccess, grant)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return deviceAccess, groupAccess, nil
}

func normalizeInvitationAccess(role string, deviceAccess, groupAccess []InvitationAccess) ([]InvitationAccess, []InvitationAccess, error) {
	if len(deviceAccess)+len(groupAccess) > 200 || (role == "admin" && (len(deviceAccess) != 0 || len(groupAccess) != 0)) {
		return nil, nil, ErrTeamValidation
	}
	normalize := func(values []InvitationAccess) ([]InvitationAccess, error) {
		result := make([]InvitationAccess, 0, len(values))
		seen := make(map[string]bool, len(values))
		for _, value := range values {
			value.ResourceID = strings.TrimSpace(value.ResourceID)
			if value.ResourceID == "" || len(value.ResourceID) > 128 || seen[value.ResourceID] ||
				(value.Access != AccessView && value.Access != AccessControl) || (role == "auditor" && value.Access != AccessView) {
				return nil, ErrTeamValidation
			}
			seen[value.ResourceID] = true
			result = append(result, value)
		}
		return result, nil
	}
	devices, err := normalize(deviceAccess)
	if err != nil {
		return nil, nil, err
	}
	groups, err := normalize(groupAccess)
	if err != nil {
		return nil, nil, err
	}
	return devices, groups, nil
}

func invitationSecretDigest(secret string) ([sha256.Size]byte, bool) {
	decoded, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != secret {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256([]byte(secret)), true
}

func (s *Store) CreateDeviceGroup(ctx context.Context, name, description, createdBy string) (DeviceGroup, error) {
	name = strings.TrimSpace(name)
	description = strings.TrimSpace(description)
	if name == "" || utf8.RuneCountInString(name) > 80 || utf8.RuneCountInString(description) > 500 {
		return DeviceGroup{}, ErrTeamValidation
	}
	id, err := randomID("group")
	if err != nil {
		return DeviceGroup{}, err
	}
	now := s.now().UTC()
	item := DeviceGroup{ID: id, Name: name, Description: description, CreatedAt: now, UpdatedAt: now, CreatedBy: createdBy}
	_, err = s.db.ExecContext(ctx, `INSERT INTO device_groups(id, name, name_key, description, created_at, updated_at, created_by) VALUES(?, ?, ?, ?, ?, ?, ?)`,
		item.ID, item.Name, strings.ToLower(item.Name), item.Description, now.Unix(), now.Unix(), createdBy)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return DeviceGroup{}, ErrTeamConflict
		}
		return DeviceGroup{}, fmt.Errorf("create device group: %w", err)
	}
	item.StateToken = deviceGroupStateToken(item, nil, nil, nil)
	return item, nil
}

func (s *Store) ListDeviceGroups(ctx context.Context) ([]DeviceGroup, error) {
	snapshot, err := s.TeamAuthorization(ctx)
	if err != nil {
		return nil, err
	}
	return snapshot.Groups, nil
}

type invitationGroupAccessRef struct {
	InvitationID string
	GroupID      string
	Access       string
}

// TeamAuthorization returns the complete management read model from one
// SQLite transaction. This prevents a group state token from being paired
// with memberships or grants from a different instant.
func (s *Store) TeamAuthorization(ctx context.Context) (TeamAuthorizationSnapshot, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TeamAuthorizationSnapshot{}, err
	}
	defer tx.Rollback()
	snapshot := TeamAuthorizationSnapshot{
		Groups: make([]DeviceGroup, 0), Memberships: make([]DeviceGroupMembership, 0),
		DeviceAccess: make([]DeviceAccess, 0), GroupAccess: make([]DeviceAccess, 0),
	}
	rows, err := tx.QueryContext(ctx, `SELECT g.id, g.name, g.description, g.created_at, g.updated_at, g.created_by, COUNT(m.device_id)
		FROM device_groups g LEFT JOIN device_group_memberships m ON m.group_id=g.id
		GROUP BY g.id ORDER BY lower(g.name), g.id`)
	if err != nil {
		return TeamAuthorizationSnapshot{}, fmt.Errorf("list device groups: %w", err)
	}
	for rows.Next() {
		var item DeviceGroup
		var created, updated int64
		if err := rows.Scan(&item.ID, &item.Name, &item.Description, &created, &updated, &item.CreatedBy, &item.DeviceCount); err != nil {
			rows.Close()
			return TeamAuthorizationSnapshot{}, err
		}
		item.CreatedAt, item.UpdatedAt = time.Unix(created, 0).UTC(), time.Unix(updated, 0).UTC()
		snapshot.Groups = append(snapshot.Groups, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return TeamAuthorizationSnapshot{}, err
	}
	rows.Close()

	rows, err = tx.QueryContext(ctx, `SELECT group_id, device_id FROM device_group_memberships ORDER BY group_id, device_id`)
	if err != nil {
		return TeamAuthorizationSnapshot{}, fmt.Errorf("list device group memberships: %w", err)
	}
	for rows.Next() {
		var item DeviceGroupMembership
		if err := rows.Scan(&item.GroupID, &item.DeviceID); err != nil {
			rows.Close()
			return TeamAuthorizationSnapshot{}, err
		}
		snapshot.Memberships = append(snapshot.Memberships, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return TeamAuthorizationSnapshot{}, err
	}
	rows.Close()

	rows, err = tx.QueryContext(ctx, `SELECT user_id, device_id, access FROM user_device_access ORDER BY user_id, device_id`)
	if err != nil {
		return TeamAuthorizationSnapshot{}, fmt.Errorf("list direct device access: %w", err)
	}
	for rows.Next() {
		var item DeviceAccess
		if err := rows.Scan(&item.UserID, &item.DeviceID, &item.Access); err != nil {
			rows.Close()
			return TeamAuthorizationSnapshot{}, err
		}
		item.Source, item.SourceID = "device", item.DeviceID
		snapshot.DeviceAccess = append(snapshot.DeviceAccess, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return TeamAuthorizationSnapshot{}, err
	}
	rows.Close()

	rows, err = tx.QueryContext(ctx, `SELECT user_id, group_id, access FROM user_group_access ORDER BY user_id, group_id`)
	if err != nil {
		return TeamAuthorizationSnapshot{}, fmt.Errorf("list group access: %w", err)
	}
	for rows.Next() {
		var item DeviceAccess
		if err := rows.Scan(&item.UserID, &item.SourceID, &item.Access); err != nil {
			rows.Close()
			return TeamAuthorizationSnapshot{}, err
		}
		item.Source = "group"
		snapshot.GroupAccess = append(snapshot.GroupAccess, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return TeamAuthorizationSnapshot{}, err
	}
	rows.Close()

	invitationRefs := make([]invitationGroupAccessRef, 0)
	rows, err = tx.QueryContext(ctx, `SELECT invitation_id, group_id, access FROM team_invitation_group_access ORDER BY invitation_id, group_id`)
	if err != nil {
		return TeamAuthorizationSnapshot{}, fmt.Errorf("list invitation group access: %w", err)
	}
	for rows.Next() {
		var item invitationGroupAccessRef
		if err := rows.Scan(&item.InvitationID, &item.GroupID, &item.Access); err != nil {
			rows.Close()
			return TeamAuthorizationSnapshot{}, err
		}
		invitationRefs = append(invitationRefs, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return TeamAuthorizationSnapshot{}, err
	}
	rows.Close()

	for index := range snapshot.Groups {
		snapshot.Groups[index].StateToken = deviceGroupStateToken(snapshot.Groups[index], snapshot.Memberships, snapshot.GroupAccess, invitationRefs)
	}
	if err := tx.Commit(); err != nil {
		return TeamAuthorizationSnapshot{}, err
	}
	return snapshot, nil
}

func deviceGroupStateToken(group DeviceGroup, memberships []DeviceGroupMembership, groupAccess []DeviceAccess, invitationRefs []invitationGroupAccessRef) string {
	hash := sha256.New()
	writeGroupStateTokenPart(hash, "version", "openfield-device-group-state-v1")
	writeGroupStateTokenPart(hash, "id", group.ID)
	writeGroupStateTokenPart(hash, "name", group.Name)
	writeGroupStateTokenPart(hash, "description", group.Description)
	writeGroupStateTokenPart(hash, "createdAt", fmt.Sprintf("%d", group.CreatedAt.UTC().Unix()))
	writeGroupStateTokenPart(hash, "updatedAt", fmt.Sprintf("%d", group.UpdatedAt.UTC().Unix()))
	writeGroupStateTokenPart(hash, "createdBy", group.CreatedBy)
	for _, item := range memberships {
		if item.GroupID == group.ID {
			writeGroupStateTokenPart(hash, "member", item.DeviceID)
		}
	}
	for _, item := range groupAccess {
		if item.SourceID == group.ID {
			writeGroupStateTokenPart(hash, "grant", item.UserID+"\x00"+item.Access)
		}
	}
	for _, item := range invitationRefs {
		if item.GroupID == group.ID {
			writeGroupStateTokenPart(hash, "invitation", item.InvitationID+"\x00"+item.Access)
		}
	}
	return "v1." + base64.RawURLEncoding.EncodeToString(hash.Sum(nil))
}

func writeGroupStateTokenPart(writer interface{ Write([]byte) (int, error) }, label, value string) {
	_, _ = fmt.Fprintf(writer, "%s:%d:", label, len(value))
	_, _ = writer.Write([]byte(value))
	_, _ = writer.Write([]byte{'\n'})
}

func validGroupStateToken(token string) bool {
	if !strings.HasPrefix(token, "v1.") || len(token) != 46 {
		return false
	}
	digest, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, "v1."))
	return err == nil && len(digest) == sha256.Size && "v1."+base64.RawURLEncoding.EncodeToString(digest) == token
}

func (s *Store) DeviceGroupStateToken(ctx context.Context, groupID string) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	token, err := deviceGroupStateTokenWithTx(ctx, tx, groupID)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return token, nil
}

func deviceGroupStateTokenWithTx(ctx context.Context, tx *sql.Tx, groupID string) (string, error) {
	var group DeviceGroup
	var created, updated int64
	if err := tx.QueryRowContext(ctx, `SELECT id, name, description, created_at, updated_at, created_by FROM device_groups WHERE id=?`, groupID).
		Scan(&group.ID, &group.Name, &group.Description, &created, &updated, &group.CreatedBy); errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	} else if err != nil {
		return "", err
	}
	group.CreatedAt, group.UpdatedAt = time.Unix(created, 0).UTC(), time.Unix(updated, 0).UTC()
	memberships := make([]DeviceGroupMembership, 0)
	rows, err := tx.QueryContext(ctx, `SELECT group_id, device_id FROM device_group_memberships WHERE group_id=? ORDER BY device_id`, groupID)
	if err != nil {
		return "", err
	}
	for rows.Next() {
		var item DeviceGroupMembership
		if err := rows.Scan(&item.GroupID, &item.DeviceID); err != nil {
			rows.Close()
			return "", err
		}
		memberships = append(memberships, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return "", err
	}
	rows.Close()

	groupAccess := make([]DeviceAccess, 0)
	rows, err = tx.QueryContext(ctx, `SELECT user_id, group_id, access FROM user_group_access WHERE group_id=? ORDER BY user_id`, groupID)
	if err != nil {
		return "", err
	}
	for rows.Next() {
		var item DeviceAccess
		if err := rows.Scan(&item.UserID, &item.SourceID, &item.Access); err != nil {
			rows.Close()
			return "", err
		}
		item.Source = "group"
		groupAccess = append(groupAccess, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return "", err
	}
	rows.Close()

	invitationRefs := make([]invitationGroupAccessRef, 0)
	rows, err = tx.QueryContext(ctx, `SELECT invitation_id, group_id, access FROM team_invitation_group_access WHERE group_id=? ORDER BY invitation_id`, groupID)
	if err != nil {
		return "", err
	}
	for rows.Next() {
		var item invitationGroupAccessRef
		if err := rows.Scan(&item.InvitationID, &item.GroupID, &item.Access); err != nil {
			rows.Close()
			return "", err
		}
		invitationRefs = append(invitationRefs, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return "", err
	}
	rows.Close()
	return deviceGroupStateToken(group, memberships, groupAccess, invitationRefs), nil
}

func (s *Store) DeleteDeviceGroup(ctx context.Context, id string) (bool, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM device_groups WHERE id=?`, id)
	if err != nil {
		return false, fmt.Errorf("delete device group: %w", err)
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

func (s *Store) SetDeviceGroupMembership(ctx context.Context, groupID, deviceID, createdBy string, member bool) (bool, error) {
	if !member {
		result, err := s.db.ExecContext(ctx, `DELETE FROM device_group_memberships WHERE group_id=? AND device_id=?`, groupID, deviceID)
		if err != nil {
			return false, fmt.Errorf("remove device group membership: %w", err)
		}
		rows, err := result.RowsAffected()
		return rows == 1, err
	}
	result, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO device_group_memberships(group_id, device_id, created_at, created_by) VALUES(?, ?, ?, ?)`,
		groupID, deviceID, s.now().UTC().Unix(), createdBy)
	if err != nil {
		return false, fmt.Errorf("add device group membership: %w", err)
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

// MutateDeviceGroupMembershipCAS changes one group edge only when both the
// exact edge value and the complete group authorization graph token still
// match the caller's read model.
func (s *Store) MutateDeviceGroupMembershipCAS(ctx context.Context, groupID, deviceID, createdBy, expectedStateToken string, expectedMember, desiredMember bool) (GroupTopologyMutationResult, error) {
	if groupID == "" || deviceID == "" || createdBy == "" || !validGroupStateToken(expectedStateToken) {
		return GroupTopologyMutationResult{}, ErrTeamValidation
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return GroupTopologyMutationResult{}, err
	}
	defer tx.Rollback()
	currentToken, err := deviceGroupStateTokenWithTx(ctx, tx, groupID)
	if err != nil {
		return GroupTopologyMutationResult{}, err
	}
	if currentToken != expectedStateToken {
		return GroupTopologyMutationResult{}, ErrTeamConflict
	}
	var exists int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM device_group_memberships WHERE group_id=? AND device_id=?`, groupID, deviceID).Scan(&exists)
	currentMember := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return GroupTopologyMutationResult{}, err
	}
	if currentMember != expectedMember {
		return GroupTopologyMutationResult{}, ErrTeamConflict
	}
	if currentMember == desiredMember {
		if err := tx.Commit(); err != nil {
			return GroupTopologyMutationResult{}, err
		}
		return GroupTopologyMutationResult{StateToken: currentToken}, nil
	}
	if desiredMember {
		if err := validateScopeResourceWithTx(ctx, tx, "device", deviceID); err != nil {
			return GroupTopologyMutationResult{}, err
		}
		if err := requireOwnDevicesWithTx(ctx, tx, createdBy, "device", deviceID); err != nil {
			return GroupTopologyMutationResult{}, err
		}
	}
	userIDs, err := groupAccessUserIDsWithTx(ctx, tx, groupID)
	if err != nil {
		return GroupTopologyMutationResult{}, err
	}
	before := make(map[string]string, len(userIDs))
	for _, userID := range userIDs {
		before[userID], err = effectiveAccessValueWithQuerier(ctx, tx, userID, deviceID)
		if err != nil {
			return GroupTopologyMutationResult{}, err
		}
	}
	var mutation sql.Result
	if desiredMember {
		mutation, err = tx.ExecContext(ctx, `INSERT INTO device_group_memberships(group_id, device_id, created_at, created_by) VALUES(?, ?, ?, ?)`,
			groupID, deviceID, s.now().UTC().Unix(), createdBy)
	} else {
		mutation, err = tx.ExecContext(ctx, `DELETE FROM device_group_memberships WHERE group_id=? AND device_id=?`, groupID, deviceID)
	}
	if err != nil {
		return GroupTopologyMutationResult{}, fmt.Errorf("mutate device group membership: %w", err)
	}
	rows, err := mutation.RowsAffected()
	if err != nil {
		return GroupTopologyMutationResult{}, err
	}
	if rows != 1 {
		return GroupTopologyMutationResult{}, ErrTeamConflict
	}
	result := GroupTopologyMutationResult{Changed: true, AffectedUserIDs: make([]string, 0)}
	for _, userID := range userIDs {
		after, err := effectiveAccessValueWithQuerier(ctx, tx, userID, deviceID)
		if err != nil {
			return GroupTopologyMutationResult{}, err
		}
		if before[userID] != after {
			result.AffectedUserIDs = append(result.AffectedUserIDs, userID)
			result.EffectiveDevicesChanged++
		}
	}
	result.EffectiveUsersChanged = len(result.AffectedUserIDs)
	result.EffectiveChanged = result.EffectiveUsersChanged > 0
	result.StateToken, err = deviceGroupStateTokenWithTx(ctx, tx, groupID)
	if err != nil {
		return GroupTopologyMutationResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return GroupTopologyMutationResult{}, err
	}
	return result, nil
}

// DeleteDeviceGroupCAS deletes a group only if no membership, direct group
// grant, or stored invitation reference changed since the management read.
// Effective authorization is compared for every affected user/device pair.
func (s *Store) DeleteDeviceGroupCAS(ctx context.Context, groupID, expectedStateToken string) (GroupTopologyMutationResult, error) {
	if groupID == "" || !validGroupStateToken(expectedStateToken) {
		return GroupTopologyMutationResult{}, ErrTeamValidation
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return GroupTopologyMutationResult{}, err
	}
	defer tx.Rollback()
	currentToken, err := deviceGroupStateTokenWithTx(ctx, tx, groupID)
	if err != nil {
		return GroupTopologyMutationResult{}, err
	}
	if currentToken != expectedStateToken {
		return GroupTopologyMutationResult{}, ErrTeamConflict
	}
	userIDs, err := groupAccessUserIDsWithTx(ctx, tx, groupID)
	if err != nil {
		return GroupTopologyMutationResult{}, err
	}
	deviceIDs, err := affectedScopeDeviceIDsWithTx(ctx, tx, "group", groupID)
	if err != nil {
		return GroupTopologyMutationResult{}, err
	}
	before := make(map[string]string, len(userIDs)*len(deviceIDs))
	for _, userID := range userIDs {
		for _, deviceID := range deviceIDs {
			before[userID+"\x00"+deviceID], err = effectiveAccessValueWithQuerier(ctx, tx, userID, deviceID)
			if err != nil {
				return GroupTopologyMutationResult{}, err
			}
		}
	}
	mutation, err := tx.ExecContext(ctx, `DELETE FROM device_groups WHERE id=?`, groupID)
	if err != nil {
		return GroupTopologyMutationResult{}, fmt.Errorf("delete device group: %w", err)
	}
	rows, err := mutation.RowsAffected()
	if err != nil {
		return GroupTopologyMutationResult{}, err
	}
	if rows != 1 {
		return GroupTopologyMutationResult{}, ErrTeamConflict
	}
	result := GroupTopologyMutationResult{Changed: true, AffectedUserIDs: make([]string, 0)}
	for _, userID := range userIDs {
		userChanged := false
		for _, deviceID := range deviceIDs {
			after, err := effectiveAccessValueWithQuerier(ctx, tx, userID, deviceID)
			if err != nil {
				return GroupTopologyMutationResult{}, err
			}
			if before[userID+"\x00"+deviceID] != after {
				result.EffectiveDevicesChanged++
				userChanged = true
			}
		}
		if userChanged {
			result.AffectedUserIDs = append(result.AffectedUserIDs, userID)
		}
	}
	result.EffectiveUsersChanged = len(result.AffectedUserIDs)
	result.EffectiveChanged = result.EffectiveUsersChanged > 0
	if err := tx.Commit(); err != nil {
		return GroupTopologyMutationResult{}, err
	}
	return result, nil
}

func groupAccessUserIDsWithTx(ctx context.Context, tx *sql.Tx, groupID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT user_id FROM user_group_access WHERE group_id=? ORDER BY user_id`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	userIDs := make([]string, 0)
	for rows.Next() {
		var userID string
		if err := rows.Scan(&userID); err != nil {
			return nil, err
		}
		userIDs = append(userIDs, userID)
	}
	return userIDs, rows.Err()
}

func (s *Store) SetUserDeviceAccess(ctx context.Context, userID, deviceID, access, createdBy string) error {
	_, err := s.SetUserDeviceAccessIfChanged(ctx, userID, deviceID, access, createdBy)
	return err
}

// SetUserDeviceAccessIfChanged returns false when the exact grant already
// exists. Callers that revoke live authorization after a mutation can use the
// result to avoid terminating sessions for a semantic no-op.
func (s *Store) SetUserDeviceAccessIfChanged(ctx context.Context, userID, deviceID, access, createdBy string) (bool, error) {
	if err := s.validateGrantTarget(ctx, userID, access); err != nil {
		return false, err
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO user_device_access(user_id, device_id, access, created_at, created_by) VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(user_id, device_id) DO UPDATE SET access=excluded.access, created_at=excluded.created_at, created_by=excluded.created_by
		WHERE user_device_access.access<>excluded.access`,
		userID, deviceID, access, s.now().UTC().Unix(), createdBy)
	if err != nil {
		return false, fmt.Errorf("set user device access: %w", err)
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

func (s *Store) SetUserGroupAccess(ctx context.Context, userID, groupID, access, createdBy string) error {
	_, err := s.SetUserGroupAccessIfChanged(ctx, userID, groupID, access, createdBy)
	return err
}

// SetUserGroupAccessIfChanged is the group equivalent of
// SetUserDeviceAccessIfChanged.
func (s *Store) SetUserGroupAccessIfChanged(ctx context.Context, userID, groupID, access, createdBy string) (bool, error) {
	if err := s.validateGrantTarget(ctx, userID, access); err != nil {
		return false, err
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO user_group_access(user_id, group_id, access, created_at, created_by) VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(user_id, group_id) DO UPDATE SET access=excluded.access, created_at=excluded.created_at, created_by=excluded.created_by
		WHERE user_group_access.access<>excluded.access`,
		userID, groupID, access, s.now().UTC().Unix(), createdBy)
	if err != nil {
		return false, fmt.Errorf("set user group access: %w", err)
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

func (s *Store) RemoveUserDeviceAccess(ctx context.Context, userID, deviceID string) (bool, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM user_device_access WHERE user_id=? AND device_id=?`, userID, deviceID)
	if err != nil {
		return false, fmt.Errorf("remove user device access: %w", err)
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

func (s *Store) RemoveUserGroupAccess(ctx context.Context, userID, groupID string) (bool, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM user_group_access WHERE user_id=? AND group_id=?`, userID, groupID)
	if err != nil {
		return false, fmt.Errorf("remove user group access: %w", err)
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

// MutateUserDeviceAccessCAS applies one direct-device grant only when the
// caller's exact previously observed access still matches durable state.
// desiredAccess="" removes the grant. The effective authorization comparison
// and row mutation share one transaction.
func (s *Store) MutateUserDeviceAccessCAS(ctx context.Context, userID, deviceID, expectedAccess, desiredAccess, createdBy string) (ScopeMutationResult, error) {
	return s.mutateUserAccessCAS(ctx, userID, "device", deviceID, expectedAccess, desiredAccess, "", createdBy)
}

// MutateUserGroupAccessCAS is the device-group equivalent of
// MutateUserDeviceAccessCAS.
func (s *Store) MutateUserGroupAccessCAS(ctx context.Context, userID, groupID, expectedAccess, desiredAccess, expectedGroupStateToken, createdBy string) (ScopeMutationResult, error) {
	return s.mutateUserAccessCAS(ctx, userID, "group", groupID, expectedAccess, desiredAccess, expectedGroupStateToken, createdBy)
}

func (s *Store) mutateUserAccessCAS(ctx context.Context, userID, resourceType, resourceID, expectedAccess, desiredAccess, expectedGroupStateToken, createdBy string) (ScopeMutationResult, error) {
	if userID == "" || resourceID == "" || createdBy == "" ||
		!validOptionalAccess(expectedAccess) || !validOptionalAccess(desiredAccess) ||
		(resourceType != "device" && resourceType != "group") ||
		(resourceType == "group" && !validGroupStateToken(expectedGroupStateToken)) ||
		(resourceType == "device" && expectedGroupStateToken != "") {
		return ScopeMutationResult{}, ErrTeamValidation
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ScopeMutationResult{}, err
	}
	defer tx.Rollback()
	currentGroupStateToken := ""
	if resourceType == "group" {
		currentGroupStateToken, err = deviceGroupStateTokenWithTx(ctx, tx, resourceID)
		if err != nil {
			return ScopeMutationResult{}, err
		}
		if currentGroupStateToken != expectedGroupStateToken {
			return ScopeMutationResult{}, ErrTeamConflict
		}
	}

	if desiredAccess != "" {
		if err := validateGrantTargetWithQuerier(ctx, tx, userID, desiredAccess); err != nil {
			return ScopeMutationResult{}, err
		}
		if err := validateScopeResourceWithTx(ctx, tx, resourceType, resourceID); err != nil {
			return ScopeMutationResult{}, err
		}
		if err := requireOwnDevicesWithTx(ctx, tx, createdBy, resourceType, resourceID); err != nil {
			return ScopeMutationResult{}, err
		}
	}
	currentAccess, err := exactUserAccessWithTx(ctx, tx, userID, resourceType, resourceID)
	if err != nil {
		return ScopeMutationResult{}, err
	}
	if currentAccess != expectedAccess {
		return ScopeMutationResult{}, ErrTeamConflict
	}
	if currentAccess == desiredAccess {
		if err := tx.Commit(); err != nil {
			return ScopeMutationResult{}, err
		}
		return ScopeMutationResult{GroupStateToken: currentGroupStateToken}, nil
	}

	deviceIDs, err := affectedScopeDeviceIDsWithTx(ctx, tx, resourceType, resourceID)
	if err != nil {
		return ScopeMutationResult{}, err
	}
	before := make(map[string]string, len(deviceIDs))
	for _, deviceID := range deviceIDs {
		before[deviceID], err = effectiveAccessValueWithQuerier(ctx, tx, userID, deviceID)
		if err != nil {
			return ScopeMutationResult{}, err
		}
	}

	if err := mutateExactUserAccessWithTx(ctx, tx, userID, resourceType, resourceID, currentAccess, desiredAccess, createdBy, s.now().UTC().Unix()); err != nil {
		return ScopeMutationResult{}, err
	}
	result := ScopeMutationResult{Changed: true}
	for _, deviceID := range deviceIDs {
		after, err := effectiveAccessValueWithQuerier(ctx, tx, userID, deviceID)
		if err != nil {
			return ScopeMutationResult{}, err
		}
		if before[deviceID] != after {
			result.EffectiveDevicesChanged++
		}
	}
	result.EffectiveChanged = result.EffectiveDevicesChanged > 0
	if resourceType == "group" {
		result.GroupStateToken, err = deviceGroupStateTokenWithTx(ctx, tx, resourceID)
		if err != nil {
			return ScopeMutationResult{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return ScopeMutationResult{}, err
	}
	return result, nil
}

func validOptionalAccess(access string) bool {
	return access == "" || access == AccessView || access == AccessControl
}

func validateScopeResourceWithTx(ctx context.Context, tx *sql.Tx, resourceType, resourceID string) error {
	query := `SELECT 1 FROM device_groups WHERE id=?`
	if resourceType == "device" {
		query = `SELECT 1 FROM devices WHERE id=? AND status='active'`
	}
	var exists int
	if err := tx.QueryRowContext(ctx, query, resourceID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	return nil
}

// requireOwnDevicesWithTx refuses to share a device that the actor did not
// add. Being the server's owner or an administrator is not enough: otherwise
// they could give a second account of theirs access to anyone's screen.
// Revoked devices in a group count too, because they are still members.
func requireOwnDevicesWithTx(ctx context.Context, tx *sql.Tx, actorID, resourceType, resourceID string) error {
	devices := `SELECT ? AS device_id`
	if resourceType == "group" {
		devices = `SELECT device_id FROM device_group_memberships WHERE group_id=?`
	}
	var foreign int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM (`+devices+`) wanted WHERE NOT EXISTS (
		SELECT 1 FROM user_device_access own WHERE own.device_id=wanted.device_id
		AND own.user_id=? AND own.created_by=own.user_id AND own.access='control')`, resourceID, actorID).Scan(&foreign)
	if err != nil {
		return fmt.Errorf("check device owner: %w", err)
	}
	if foreign != 0 {
		return ErrAccessDenied
	}
	return nil
}

// accountHasDevicesWithTx reports whether signing in as this account opens
// any device. An administrator must not replace such an account's sign-in.
func accountHasDevicesWithTx(ctx context.Context, tx *sql.Tx, userID string) (bool, error) {
	var has bool
	err := tx.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM user_device_access a JOIN devices d ON d.id=a.device_id WHERE a.user_id=? AND d.status='active') OR
		EXISTS(SELECT 1 FROM user_group_access WHERE user_id=?)`, userID, userID).Scan(&has)
	return has, err
}

func exactUserAccessWithTx(ctx context.Context, tx *sql.Tx, userID, resourceType, resourceID string) (string, error) {
	query := `SELECT access FROM user_group_access WHERE user_id=? AND group_id=?`
	if resourceType == "device" {
		query = `SELECT access FROM user_device_access WHERE user_id=? AND device_id=?`
	}
	var access string
	if err := tx.QueryRowContext(ctx, query, userID, resourceID).Scan(&access); errors.Is(err, sql.ErrNoRows) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	return access, nil
}

func affectedScopeDeviceIDsWithTx(ctx context.Context, tx *sql.Tx, resourceType, resourceID string) ([]string, error) {
	query := `SELECT id FROM devices WHERE id=? AND status='active' ORDER BY id`
	if resourceType == "group" {
		query = `SELECT d.id FROM device_group_memberships gm JOIN devices d ON d.id=gm.device_id
			WHERE gm.group_id=? AND d.status='active' ORDER BY d.id`
	}
	rows, err := tx.QueryContext(ctx, query, resourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	deviceIDs := make([]string, 0)
	for rows.Next() {
		var deviceID string
		if err := rows.Scan(&deviceID); err != nil {
			return nil, err
		}
		deviceIDs = append(deviceIDs, deviceID)
	}
	return deviceIDs, rows.Err()
}

func mutateExactUserAccessWithTx(ctx context.Context, tx *sql.Tx, userID, resourceType, resourceID, currentAccess, desiredAccess, createdBy string, now int64) error {
	table, resourceColumn := "user_group_access", "group_id"
	if resourceType == "device" {
		table, resourceColumn = "user_device_access", "device_id"
	}
	var result sql.Result
	var err error
	switch {
	case desiredAccess == "":
		result, err = tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE user_id=? AND `+resourceColumn+`=? AND access=?`, userID, resourceID, currentAccess)
	case currentAccess == "":
		result, err = tx.ExecContext(ctx, `INSERT INTO `+table+`(user_id, `+resourceColumn+`, access, created_at, created_by) VALUES(?, ?, ?, ?, ?)`,
			userID, resourceID, desiredAccess, now, createdBy)
	default:
		result, err = tx.ExecContext(ctx, `UPDATE `+table+` SET access=?, created_at=?, created_by=? WHERE user_id=? AND `+resourceColumn+`=? AND access=?`,
			desiredAccess, now, createdBy, userID, resourceID, currentAccess)
	}
	if err != nil {
		return fmt.Errorf("mutate user %s access: %w", resourceType, err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows != 1 {
		return ErrTeamConflict
	}
	return nil
}

func (s *Store) ListDeviceGroupMemberships(ctx context.Context) ([]DeviceGroupMembership, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT group_id, device_id FROM device_group_memberships ORDER BY group_id, device_id`)
	if err != nil {
		return nil, fmt.Errorf("list device group memberships: %w", err)
	}
	defer rows.Close()
	items := make([]DeviceGroupMembership, 0)
	for rows.Next() {
		var item DeviceGroupMembership
		if err := rows.Scan(&item.GroupID, &item.DeviceID); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) ListUserDeviceAccess(ctx context.Context) ([]DeviceAccess, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_id, device_id, access FROM user_device_access ORDER BY user_id, device_id`)
	if err != nil {
		return nil, fmt.Errorf("list direct device access: %w", err)
	}
	defer rows.Close()
	items := make([]DeviceAccess, 0)
	for rows.Next() {
		var item DeviceAccess
		if err := rows.Scan(&item.UserID, &item.DeviceID, &item.Access); err != nil {
			return nil, err
		}
		item.Source, item.SourceID = "device", item.DeviceID
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) ListUserGroupAccess(ctx context.Context) ([]DeviceAccess, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_id, group_id, access FROM user_group_access ORDER BY user_id, group_id`)
	if err != nil {
		return nil, fmt.Errorf("list group access: %w", err)
	}
	defer rows.Close()
	items := make([]DeviceAccess, 0)
	for rows.Next() {
		var item DeviceAccess
		if err := rows.Scan(&item.UserID, &item.SourceID, &item.Access); err != nil {
			return nil, err
		}
		item.Source = "group"
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) UserIDsWithGroupAccess(ctx context.Context, groupID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_id FROM user_group_access WHERE group_id=? ORDER BY user_id`, groupID)
	if err != nil {
		return nil, fmt.Errorf("list group access users: %w", err)
	}
	defer rows.Close()
	items := make([]string, 0)
	for rows.Next() {
		var userID string
		if err := rows.Scan(&userID); err != nil {
			return nil, err
		}
		items = append(items, userID)
	}
	return items, rows.Err()
}

type teamAccessQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *Store) EffectiveDeviceAccess(ctx context.Context, userID, deviceID string) (DeviceAccess, error) {
	return effectiveDeviceAccessWithQuerier(ctx, s.db, userID, deviceID)
}

func effectiveDeviceAccessWithQuerier(ctx context.Context, queryer teamAccessQuerier, userID, deviceID string) (DeviceAccess, error) {
	var user User
	var disabled, securityResetRequired int
	if err := queryer.QueryRowContext(ctx, `SELECT id, role, disabled, security_reset_required FROM users WHERE id=?`, userID).
		Scan(&user.ID, &user.Role, &disabled, &securityResetRequired); err != nil || disabled != 0 || securityResetRequired != 0 {
		return DeviceAccess{}, ErrAccessDenied
	}
	var status string
	if err := queryer.QueryRowContext(ctx, `SELECT status FROM devices WHERE id=?`, deviceID).Scan(&status); err != nil || status != "active" {
		return DeviceAccess{}, ErrAccessDenied
	}
	// No role grants access to other accounts' devices: the server owner or
	// an admin connects only to devices they added or were granted.
	var direct sql.NullString
	if err := queryer.QueryRowContext(ctx, `SELECT access FROM user_device_access WHERE user_id=? AND device_id=?`, userID, deviceID).Scan(&direct); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return DeviceAccess{}, err
	}
	directAccess := ""
	if direct.Valid {
		directAccess = capAccessForRole(user.Role, direct.String)
		if directAccess == AccessControl {
			return DeviceAccess{UserID: userID, DeviceID: deviceID, Access: directAccess, Source: "device", SourceID: deviceID}, nil
		}
	}
	var groupID, groupAccess string
	err := queryer.QueryRowContext(ctx, `SELECT ga.group_id, ga.access FROM user_group_access ga
		JOIN device_group_memberships gm ON gm.group_id=ga.group_id
		WHERE ga.user_id=? AND gm.device_id=?
		ORDER BY CASE ga.access WHEN 'control' THEN 0 ELSE 1 END, ga.group_id LIMIT 1`, userID, deviceID).Scan(&groupID, &groupAccess)
	if errors.Is(err, sql.ErrNoRows) {
		if directAccess != "" {
			return DeviceAccess{UserID: userID, DeviceID: deviceID, Access: directAccess, Source: "device", SourceID: deviceID}, nil
		}
		return DeviceAccess{}, ErrAccessDenied
	}
	if err != nil {
		return DeviceAccess{}, err
	}
	access := capAccessForRole(user.Role, groupAccess)
	if access == "" {
		if directAccess != "" {
			return DeviceAccess{UserID: userID, DeviceID: deviceID, Access: directAccess, Source: "device", SourceID: deviceID}, nil
		}
		return DeviceAccess{}, ErrAccessDenied
	}
	if access == AccessView && directAccess == AccessView {
		return DeviceAccess{UserID: userID, DeviceID: deviceID, Access: directAccess, Source: "device", SourceID: deviceID}, nil
	}
	return DeviceAccess{UserID: userID, DeviceID: deviceID, Access: access, Source: "group", SourceID: groupID}, nil
}

func effectiveAccessValueWithQuerier(ctx context.Context, queryer teamAccessQuerier, userID, deviceID string) (string, error) {
	access, err := effectiveDeviceAccessWithQuerier(ctx, queryer, userID, deviceID)
	if errors.Is(err, ErrAccessDenied) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return access.Access, nil
}

func (s *Store) validateGrantTarget(ctx context.Context, userID, access string) error {
	return validateGrantTargetWithQuerier(ctx, s.db, userID, access)
}

func validateGrantTargetWithQuerier(ctx context.Context, queryer teamAccessQuerier, userID, access string) error {
	if access != AccessView && access != AccessControl {
		return ErrTeamValidation
	}
	var role string
	if err := queryer.QueryRowContext(ctx, `SELECT role FROM users WHERE id=?`, userID).Scan(&role); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if role != "member" && role != "auditor" {
		return ErrTeamValidation
	}
	if role == "auditor" && access == AccessControl {
		return ErrTeamValidation
	}
	return nil
}

func capAccessForRole(role, access string) string {
	if role == "auditor" {
		if access == AccessView || access == AccessControl {
			return AccessView
		}
		return ""
	}
	if (role == "member" || role == "owner" || role == "admin") && (access == AccessView || access == AccessControl) {
		return access
	}
	return ""
}

func normalizeUsername(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func validUsername(value string) bool {
	if strings.Contains(value, "@") {
		canonical, ok := identity.LoginEmail(value)
		return ok && canonical == value
	}
	if len(value) < 3 || len(value) > 64 {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '.' || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}

func validUserID(value string) bool {
	if !strings.HasPrefix(value, "user-") || len(value) < 10 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '.' || character == '_' || character == '-' {
			continue
		}
		return false
	}
	return true
}

func validRole(value string) bool {
	return value == "owner" || value == "admin" || value == "member" || value == "auditor"
}
