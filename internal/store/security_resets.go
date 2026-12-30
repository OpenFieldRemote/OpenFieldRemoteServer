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

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

var ErrSecurityResetInvalid = errors.New("account security reset is invalid")

const maxSecurityResetLifetime = 24 * time.Hour

// AccountSecurityReset is the non-secret management view of a one-time
// account recovery event. The plaintext bearer secret is returned separately
// at creation and is never persisted or exposed by list/status APIs.
type AccountSecurityReset struct {
	ID          string     `json:"id"`
	UserID      string     `json:"userId"`
	Username    string     `json:"username"`
	DisplayName string     `json:"displayName"`
	Role        string     `json:"role"`
	CreatedAt   time.Time  `json:"createdAt"`
	ExpiresAt   time.Time  `json:"expiresAt"`
	CreatedBy   string     `json:"createdBy"`
	ConsumedAt  *time.Time `json:"consumedAt,omitempty"`
	RevokedAt   *time.Time `json:"revokedAt,omitempty"`
}

// createAccountSecurityReset is an internal fixture primitive for reset
// completion tests. Runtime callers must use the
// two-account Prepare/Approve methods, so no exported Store API can issue a
// bearer link without a distinct durable approval.
func (s *Store) createAccountSecurityReset(ctx context.Context, createdBy, userID string, lifetime time.Duration) (string, AccountSecurityReset, error) {
	createdBy, userID = strings.TrimSpace(createdBy), strings.TrimSpace(userID)
	if (createdBy != ownerID && !validUserID(createdBy)) || (userID != ownerID && !validUserID(userID)) || lifetime <= 0 || lifetime > maxSecurityResetLifetime {
		return "", AccountSecurityReset{}, ErrTeamValidation
	}
	if createdBy == userID || userID == ownerID {
		return "", AccountSecurityReset{}, ErrAccessDenied
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", AccountSecurityReset{}, err
	}
	secret := base64.RawURLEncoding.EncodeToString(raw[:])
	digest := sha256.Sum256([]byte(secret))
	id, err := randomID("reset")
	if err != nil {
		return "", AccountSecurityReset{}, err
	}
	now := s.now().UTC()
	item := AccountSecurityReset{ID: id, UserID: userID, CreatedAt: now, ExpiresAt: now.Add(lifetime), CreatedBy: createdBy}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", AccountSecurityReset{}, err
	}
	defer tx.Rollback()
	var actorRole string
	var actorDisabled, actorResetRequired int
	err = tx.QueryRowContext(ctx, `SELECT role, disabled, security_reset_required FROM users WHERE id=?`, createdBy).
		Scan(&actorRole, &actorDisabled, &actorResetRequired)
	if errors.Is(err, sql.ErrNoRows) || actorDisabled != 0 || actorResetRequired != 0 || (actorRole != "owner" && actorRole != "admin") {
		return "", AccountSecurityReset{}, ErrAccessDenied
	}
	if err != nil {
		return "", AccountSecurityReset{}, fmt.Errorf("load security reset actor: %w", err)
	}
	var targetDisabled int
	err = tx.QueryRowContext(ctx, `SELECT username, display_name, role, disabled FROM users WHERE id=?`, userID).
		Scan(&item.Username, &item.DisplayName, &item.Role, &targetDisabled)
	if errors.Is(err, sql.ErrNoRows) || targetDisabled != 0 || item.Role == "owner" {
		return "", AccountSecurityReset{}, ErrAccessDenied
	}
	if err != nil {
		return "", AccountSecurityReset{}, fmt.Errorf("load security reset target: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE account_security_resets SET revoked_at=?
		WHERE user_id=? AND consumed_at IS NULL AND revoked_at IS NULL`, now.Unix(), userID); err != nil {
		return "", AccountSecurityReset{}, fmt.Errorf("revoke previous account security reset: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO account_security_resets(id, user_id, secret_hash, created_at, expires_at, created_by)
		VALUES(?, ?, ?, ?, ?, ?)`, item.ID, item.UserID, digest[:], item.CreatedAt.Unix(), item.ExpiresAt.Unix(), item.CreatedBy); err != nil {
		return "", AccountSecurityReset{}, fmt.Errorf("create account security reset: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM oidc_subject_mappings WHERE user_id=?`, userID); err != nil {
		return "", AccountSecurityReset{}, fmt.Errorf("revoke account OIDC subject mappings: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE users SET security_reset_required=1, updated_at=?
		WHERE id=? AND disabled=0 AND role<>'owner'`, now.Unix(), userID)
	if err != nil {
		return "", AccountSecurityReset{}, fmt.Errorf("lock account for security reset: %w", err)
	}
	rows, _ := result.RowsAffected()
	if rows != 1 {
		return "", AccountSecurityReset{}, ErrAccessDenied
	}
	if err := tx.Commit(); err != nil {
		return "", AccountSecurityReset{}, err
	}
	return secret, item, nil
}

func (s *Store) AccountSecurityResetBySecret(ctx context.Context, secret string) (AccountSecurityReset, error) {
	digest, ok := invitationSecretDigest(secret)
	if !ok {
		return AccountSecurityReset{}, ErrSecurityResetInvalid
	}
	var item AccountSecurityReset
	var created, expires int64
	err := s.db.QueryRowContext(ctx, `SELECT r.id, r.user_id, u.username, u.display_name, u.role, r.created_at, r.expires_at, r.created_by
		FROM account_security_resets r JOIN users u ON u.id=r.user_id
		WHERE r.secret_hash=? AND r.consumed_at IS NULL AND r.revoked_at IS NULL AND r.expires_at>?
			AND u.disabled=0 AND u.security_reset_required=1`, digest[:], s.now().UTC().Unix()).
		Scan(&item.ID, &item.UserID, &item.Username, &item.DisplayName, &item.Role, &created, &expires, &item.CreatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return AccountSecurityReset{}, ErrSecurityResetInvalid
	}
	if err != nil {
		return AccountSecurityReset{}, fmt.Errorf("load account security reset: %w", err)
	}
	item.CreatedAt, item.ExpiresAt = time.Unix(created, 0).UTC(), time.Unix(expires, 0).UTC()
	return item, nil
}

// CompleteAccountSecurityReset atomically installs every new authentication
// factor and consumes the bearer link. Viewer identities and authorization
// grants deliberately survive because they are separate device identities and
// access policy, while every WebAuthn credential is revoked as compromised.
func (s *Store) CompleteAccountSecurityReset(ctx context.Context, secret string, credential identity.Credential, secretCiphertext []byte, verifiedStep int64) (User, []string, int, error) {
	digest, ok := invitationSecretDigest(secret)
	credential.Username = normalizeUsername(credential.Username)
	credential.DisplayName = strings.TrimSpace(credential.DisplayName)
	if !ok || !validSecurityResetApprovalUserID(credential.UserID) || !validUsername(credential.Username) ||
		credential.DisplayName == "" || !validRole(credential.Role) ||
		credential.Iterations < 1 || len(credential.Salt) < 16 || len(credential.Digest) != sha256.Size ||
		len(secretCiphertext) < 49 || len(secretCiphertext) > 128 || verifiedStep < 0 {
		return User{}, nil, 0, ErrSecurityResetInvalid
	}
	batchID, codes, hashes, err := generateRecoveryCodeBatch()
	if err != nil {
		return User{}, nil, 0, err
	}
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return User{}, nil, 0, err
	}
	defer tx.Rollback()
	var item AccountSecurityReset
	var disabled, resetRequired int
	var created, expires, userCreated int64
	err = tx.QueryRowContext(ctx, `SELECT r.id, r.user_id, u.username, u.display_name, u.role, u.disabled, u.security_reset_required,
		r.created_at, r.expires_at, r.created_by, u.created_at
		FROM account_security_resets r JOIN users u ON u.id=r.user_id
		WHERE r.secret_hash=? AND r.consumed_at IS NULL AND r.revoked_at IS NULL AND r.expires_at>?`, digest[:], now.Unix()).
		Scan(&item.ID, &item.UserID, &item.Username, &item.DisplayName, &item.Role, &disabled, &resetRequired,
			&created, &expires, &item.CreatedBy, &userCreated)
	if errors.Is(err, sql.ErrNoRows) || disabled != 0 || resetRequired != 1 {
		return User{}, nil, 0, ErrSecurityResetInvalid
	}
	if err != nil {
		return User{}, nil, 0, err
	}
	if item.UserID != credential.UserID || normalizeUsername(item.Username) != credential.Username ||
		strings.TrimSpace(item.DisplayName) != credential.DisplayName || item.Role != credential.Role {
		return User{}, nil, 0, ErrSecurityResetInvalid
	}
	var passkeysRevoked int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkey_credentials WHERE user_id=?`, item.UserID).Scan(&passkeysRevoked); err != nil {
		return User{}, nil, 0, fmt.Errorf("count reset passkeys: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM webauthn_users WHERE user_id=?`, item.UserID); err != nil {
		return User{}, nil, 0, fmt.Errorf("revoke reset passkeys: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id=?`, item.UserID); err != nil {
		return User{}, nil, 0, fmt.Errorf("revoke reset recovery codes: %w", err)
	}
	if err := insertRecoveryCodeBatch(ctx, tx, item.UserID, batchID, hashes, now); err != nil {
		return User{}, nil, 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO user_totp
		(user_id, secret_ciphertext, algorithm, digits, period_seconds, last_used_step, enabled_at, last_used_at, updated_at)
		VALUES(?, ?, 'SHA1', 6, 30, ?, ?, ?, ?)
		ON CONFLICT(user_id) DO UPDATE SET secret_ciphertext=excluded.secret_ciphertext, algorithm=excluded.algorithm,
		digits=excluded.digits, period_seconds=excluded.period_seconds, last_used_step=excluded.last_used_step,
		enabled_at=excluded.enabled_at, last_used_at=excluded.last_used_at, updated_at=excluded.updated_at`,
		item.UserID, append([]byte(nil), secretCiphertext...), verifiedStep, now.Unix(), now.Unix(), now.Unix()); err != nil {
		return User{}, nil, 0, fmt.Errorf("replace reset TOTP: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE users SET password_salt=?, password_digest=?, password_iterations=?,
		security_reset_required=0, updated_at=? WHERE id=? AND disabled=0 AND security_reset_required=1`,
		credential.Salt, credential.Digest, credential.Iterations, now.Unix(), item.UserID)
	if err != nil {
		return User{}, nil, 0, fmt.Errorf("replace reset password: %w", err)
	}
	if rows, _ := result.RowsAffected(); rows != 1 {
		return User{}, nil, 0, ErrSecurityResetInvalid
	}
	result, err = tx.ExecContext(ctx, `UPDATE account_security_resets SET consumed_at=?
		WHERE id=? AND secret_hash=? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>?`, now.Unix(), item.ID, digest[:], now.Unix())
	if err != nil {
		return User{}, nil, 0, err
	}
	if rows, _ := result.RowsAffected(); rows != 1 {
		return User{}, nil, 0, ErrSecurityResetInvalid
	}
	if _, err := tx.ExecContext(ctx, `UPDATE account_security_resets SET revoked_at=?
		WHERE user_id=? AND id<>? AND consumed_at IS NULL AND revoked_at IS NULL`, now.Unix(), item.UserID, item.ID); err != nil {
		return User{}, nil, 0, err
	}
	if err := tx.Commit(); err != nil {
		return User{}, nil, 0, err
	}
	user := User{ID: item.UserID, Username: item.Username, DisplayName: item.DisplayName, Role: item.Role,
		CreatedAt: time.Unix(userCreated, 0).UTC(), UpdatedAt: now}
	return user, codes, passkeysRevoked, nil
}
