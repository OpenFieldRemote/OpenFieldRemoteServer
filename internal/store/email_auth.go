package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

const (
	emailAccountIndex  = `CREATE INDEX IF NOT EXISTS users_login_idx ON users(lower(username)) WHERE erased_at IS NULL`
	emailSendTimeIndex = `CREATE INDEX IF NOT EXISTS email_code_sends_time_idx ON email_code_sends(sent_at)`
)

// Email login codes are stored only as keyed digests. All limit decisions are
// taken inside one transaction so that concurrent requests cannot exceed the
// resend, hourly or failed-attempt limits.

var (
	ErrEmailCodeRateLimited = errors.New("email code rate limited")
	ErrEmailCodeLocked      = errors.New("email code verification locked")
	ErrEmailCodeInvalid     = errors.New("email code invalid")
	ErrEmailCodeExpired     = errors.New("email code expired")
	ErrEmailAccountDisabled = errors.New("email account disabled")
)

// EmailCodeError carries the retry delay or remaining attempts for a refused
// email code operation.
type EmailCodeError struct {
	Err          error
	RetryAfter   time.Duration
	AttemptsLeft int
}

func (e *EmailCodeError) Error() string { return e.Err.Error() }
func (e *EmailCodeError) Unwrap() error { return e.Err }

// EmailCodeLimits configures issuance and verification limits.
type EmailCodeLimits struct {
	TTL            time.Duration
	ResendInterval time.Duration
	PerEmailHour   int
	PerIPHour      int
	MaxFailures    int
	LockDuration   time.Duration
}

// EmailCodeIssue is one request to store a freshly generated code.
type EmailCodeIssue struct {
	Email    string
	RemoteIP string
	CodeHash []byte
	Locale   string
	Limits   EmailCodeLimits
}

// IssueEmailCode applies resend/hourly/lock limits, then replaces any pending
// code for the email. The previous code becomes unusable immediately.
func (s *Store) IssueEmailCode(ctx context.Context, issue EmailCodeIssue) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.issueEmailCode(ctx, tx, issue); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) issueEmailCode(ctx context.Context, tx *sql.Tx, issue EmailCodeIssue) error {
	if len(issue.CodeHash) != sha256.Size || issue.Email == "" || issue.Limits.TTL <= 0 {
		return errors.New("invalid email code issue")
	}
	now := s.now().UTC()
	nowUnix := now.Unix()
	hourAgo := now.Add(-time.Hour).Unix()
	if _, err := tx.ExecContext(ctx, `DELETE FROM email_code_sends WHERE sent_at<=?`, hourAgo); err != nil {
		return fmt.Errorf("prune email code sends: %w", err)
	}
	var lockedUntil int64
	var issuedAt sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT locked_until, issued_at FROM email_login_codes WHERE email=?`, issue.Email).Scan(&lockedUntil, &issuedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("load email code state: %w", err)
	}
	if lockedUntil > nowUnix {
		return &EmailCodeError{Err: ErrEmailCodeLocked, RetryAfter: time.Duration(lockedUntil-nowUnix) * time.Second}
	}
	if issuedAt.Valid && issue.Limits.ResendInterval > 0 {
		next := issuedAt.Int64 + int64(issue.Limits.ResendInterval/time.Second)
		if next > nowUnix {
			return &EmailCodeError{Err: ErrEmailCodeRateLimited, RetryAfter: time.Duration(next-nowUnix) * time.Second}
		}
	}
	for _, check := range []struct {
		column, value string
		limit         int
	}{{"email", issue.Email, issue.Limits.PerEmailHour}, {"remote_ip", issue.RemoteIP, issue.Limits.PerIPHour}} {
		if check.limit <= 0 || check.value == "" {
			continue
		}
		var count int
		var oldest sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), MIN(sent_at) FROM email_code_sends WHERE `+check.column+`=? AND sent_at>?`,
			check.value, hourAgo).Scan(&count, &oldest); err != nil {
			return fmt.Errorf("count email code sends: %w", err)
		}
		if count >= check.limit {
			retry := int64(60)
			if oldest.Valid {
				retry = oldest.Int64 + 3600 - nowUnix
			}
			if retry < 1 {
				retry = 1
			}
			return &EmailCodeError{Err: ErrEmailCodeRateLimited, RetryAfter: time.Duration(retry) * time.Second}
		}
	}
	expiresAt := now.Add(issue.Limits.TTL).Unix()
	if _, err := tx.ExecContext(ctx, `INSERT INTO email_login_codes(email, code_hash, locale, issued_at, expires_at, failed_attempts, locked_until, updated_at)
		VALUES(?, ?, ?, ?, ?, 0, 0, ?)
		ON CONFLICT(email) DO UPDATE SET code_hash=excluded.code_hash, locale=excluded.locale, issued_at=excluded.issued_at,
			expires_at=excluded.expires_at, locked_until=0, updated_at=excluded.updated_at`,
		issue.Email, issue.CodeHash, issue.Locale, nowUnix, expiresAt, nowUnix); err != nil {
		return fmt.Errorf("store email code: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO email_code_sends(email, remote_ip, sent_at) VALUES(?, ?, ?)`, issue.Email, issue.RemoteIP, nowUnix); err != nil {
		return fmt.Errorf("record email code send: %w", err)
	}
	return nil
}

// WithdrawEmailCode removes a just-issued code that could not be delivered.
// The send record stays so a broken mail setup cannot be used to bypass the
// hourly limits, but the resend interval is released.
func (s *Store) WithdrawEmailCode(ctx context.Context, email string, codeHash []byte) error {
	_, err := s.db.ExecContext(ctx, `UPDATE email_login_codes SET code_hash=NULL, issued_at=NULL, expires_at=NULL, updated_at=?
		WHERE email=? AND code_hash=?`, s.now().UTC().Unix(), email, codeHash)
	return err
}

// VerifyEmailCode consumes a matching code exactly once (which also releases
// the resend interval; hourly limits still apply). Wrong codes count
// toward a per-email lock that survives code reissue; the lock also discards
// the pending code.
func (s *Store) VerifyEmailCode(ctx context.Context, email string, codeHash []byte, limits EmailCodeLimits) error {
	if limits.MaxFailures < 1 {
		limits.MaxFailures = 5
	}
	now := s.now().UTC().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var stored []byte
	var expiresAt sql.NullInt64
	var failed int
	var lockedUntil int64
	err = tx.QueryRowContext(ctx, `SELECT code_hash, expires_at, failed_attempts, locked_until FROM email_login_codes WHERE email=?`, email).
		Scan(&stored, &expiresAt, &failed, &lockedUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return &EmailCodeError{Err: ErrEmailCodeInvalid, AttemptsLeft: limits.MaxFailures}
	}
	if err != nil {
		return fmt.Errorf("load email code: %w", err)
	}
	if lockedUntil > now {
		return &EmailCodeError{Err: ErrEmailCodeLocked, RetryAfter: time.Duration(lockedUntil-now) * time.Second}
	}
	if len(stored) == 0 || !expiresAt.Valid {
		return &EmailCodeError{Err: ErrEmailCodeInvalid, AttemptsLeft: limits.MaxFailures - failed}
	}
	if expiresAt.Int64 <= now {
		if _, err := tx.ExecContext(ctx, `UPDATE email_login_codes SET code_hash=NULL, expires_at=NULL, updated_at=? WHERE email=?`, now, email); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		return &EmailCodeError{Err: ErrEmailCodeExpired}
	}
	if len(codeHash) == len(stored) && subtle.ConstantTimeCompare(codeHash, stored) == 1 {
		if _, err := tx.ExecContext(ctx, `UPDATE email_login_codes SET code_hash=NULL, issued_at=NULL, expires_at=NULL, failed_attempts=0, locked_until=0, updated_at=? WHERE email=?`, now, email); err != nil {
			return err
		}
		return tx.Commit()
	}
	failed++
	if failed >= limits.MaxFailures {
		lockUntil := now + int64(limits.LockDuration/time.Second)
		if _, err := tx.ExecContext(ctx, `UPDATE email_login_codes SET code_hash=NULL, expires_at=NULL, failed_attempts=0, locked_until=?, updated_at=? WHERE email=?`,
			lockUntil, now, email); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		return &EmailCodeError{Err: ErrEmailCodeLocked, RetryAfter: limits.LockDuration}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE email_login_codes SET failed_attempts=?, updated_at=? WHERE email=?`, failed, now, email); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return &EmailCodeError{Err: ErrEmailCodeInvalid, AttemptsLeft: limits.MaxFailures - failed}
}

// Settings reads a related set of keys as one snapshot, so a concurrent
// SMTP edit cannot mix a new host with credentials from the previous host.
func (s *Store) Settings(ctx context.Context, keys ...string) (map[string]string, error) {
	values := make(map[string]string, len(keys))
	if len(keys) == 0 {
		return values, nil
	}
	args := make([]any, len(keys))
	for i, key := range keys {
		args[i] = key
	}
	rows, err := s.db.QueryContext(ctx, "SELECT key,value FROM server_settings WHERE key IN ("+strings.Repeat("?,", len(keys)-1)+"?)", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, value string
		if err := rows.Scan(&key, &value); err != nil {
			return nil, err
		}
		values[key] = value
	}
	return values, rows.Err()
}

// Setting returns one persisted server setting.
func (s *Store) Setting(ctx context.Context, key string) (string, bool, error) {
	var value string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM server_settings WHERE key=?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("load setting: %w", err)
	}
	return value, true, nil
}

// SetSettings atomically writes several settings. An empty value deletes the
// key.
func (s *Store) SetSettings(ctx context.Context, values map[string]string) error {
	now := s.now().UTC().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for key, value := range values {
		if key == "" || len(key) > 64 {
			return errors.New("invalid setting key")
		}
		if value == "" {
			if _, err := tx.ExecContext(ctx, `DELETE FROM server_settings WHERE key=?`, key); err != nil {
				return err
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO server_settings(key, value, updated_at) VALUES(?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`, key, value, now); err != nil {
			return fmt.Errorf("store setting: %w", err)
		}
	}
	return tx.Commit()
}

// EnsureSecretSetting returns a random 32-byte secret stored under key,
// creating it on first use.
func (s *Store) EnsureSecretSetting(ctx context.Context, key string) ([]byte, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO server_settings(key, value, updated_at) VALUES(?, ?, ?)`,
		key, base64.RawStdEncoding.EncodeToString(raw[:]), s.now().UTC().Unix()); err != nil {
		return nil, fmt.Errorf("create secret setting: %w", err)
	}
	value, ok, err := s.Setting(ctx, key)
	if err != nil {
		return nil, err
	}
	decoded, decodeErr := base64.RawStdEncoding.DecodeString(value)
	if !ok || decodeErr != nil || len(decoded) != 32 {
		return nil, errors.New("stored secret setting is malformed")
	}
	return decoded, nil
}

// EmailAccountStatus describes whether an email may sign in or register.
type EmailAccountStatus struct {
	Exists            bool
	Disabled          bool
	PendingInvitation bool
	OwnerExists       bool
	UserCount         int
}

func (s *Store) EmailAccountStatus(ctx context.Context, email string) (EmailAccountStatus, error) {
	var status EmailAccountStatus
	var disabled, resetRequired int
	err := s.db.QueryRowContext(ctx, `SELECT disabled, security_reset_required FROM users WHERE lower(username)=? AND erased_at IS NULL`, email).
		Scan(&disabled, &resetRequired)
	switch {
	case err == nil:
		status.Exists = true
		status.Disabled = disabled == 1 || resetRequired == 1
	case !errors.Is(err, sql.ErrNoRows):
		return status, fmt.Errorf("load email account: %w", err)
	}
	var invitations int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM team_invitations WHERE lower(username)=? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>?`,
		email, s.now().UTC().Unix()).Scan(&invitations); err != nil {
		return status, fmt.Errorf("load email invitation: %w", err)
	}
	status.PendingInvitation = invitations > 0
	var owners int
	if err := s.db.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM users), EXISTS(SELECT 1 FROM users WHERE id=?)`, ownerID).
		Scan(&status.UserCount, &owners); err != nil {
		return status, fmt.Errorf("count users: %w", err)
	}
	status.OwnerExists = owners > 0
	return status, nil
}

// CreateEmailAccount creates the account for a verified email. The first
// account on an empty server (or the configured owner email while no owner
// exists) becomes the owner; an open team invitation for the email supplies
// role, display name and access grants and is consumed; anyone else becomes a
// member. The credential only carries an unusable random password verifier.
// It returns the persisted credential and whether a new account was created.
func (s *Store) CreateEmailAccount(ctx context.Context, email, ownerEmail string, credential identity.Credential) (identity.Credential, bool, error) {
	email = normalizeUsername(email)
	if !validUsername(email) || !strings.Contains(email, "@") || credential.Iterations < 1 || len(credential.Salt) < 16 || len(credential.Digest) != sha256.Size {
		return identity.Credential{}, false, ErrTeamValidation
	}
	now := s.now().UTC().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return identity.Credential{}, false, err
	}
	defer tx.Rollback()
	var existing identity.Credential
	var disabled, resetRequired int
	err = tx.QueryRowContext(ctx, `SELECT id, username, display_name, role, password_salt, password_digest, password_iterations, disabled, security_reset_required
		FROM users WHERE lower(username)=? AND erased_at IS NULL`, email).Scan(&existing.UserID, &existing.Username, &existing.DisplayName, &existing.Role,
		&existing.Salt, &existing.Digest, &existing.Iterations, &disabled, &resetRequired)
	if err == nil {
		if disabled == 1 || resetRequired == 1 {
			return identity.Credential{}, false, ErrEmailAccountDisabled
		}
		return existing, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return identity.Credential{}, false, fmt.Errorf("load email account: %w", err)
	}
	var userCount, owners int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM users), EXISTS(SELECT 1 FROM users WHERE id=?)`, ownerID).Scan(&userCount, &owners); err != nil {
		return identity.Credential{}, false, err
	}
	local, _, _ := strings.Cut(email, "@")
	credential.Username = email
	credential.DisplayName = local
	if owners == 0 && ((ownerEmail != "" && normalizeUsername(ownerEmail) == email) || (ownerEmail == "" && userCount == 0)) {
		credential.UserID, credential.Role = ownerID, "owner"
		if _, err := tx.ExecContext(ctx, `INSERT INTO users(id, username, display_name, role, password_salt, password_digest, password_iterations, created_at, updated_at)
			VALUES(?, ?, ?, 'owner', ?, ?, ?, ?, ?)`, ownerID, email, credential.DisplayName, credential.Salt, credential.Digest, credential.Iterations, now, now); err != nil {
			return identity.Credential{}, false, fmt.Errorf("create owner: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return identity.Credential{}, false, err
		}
		return credential, true, nil
	}
	userID, err := randomID("user")
	if err != nil {
		return identity.Credential{}, false, err
	}
	credential.UserID, credential.Role = userID, "member"
	var invitationID, invitationDisplay, invitationRole, invitationCreator string
	err = tx.QueryRowContext(ctx, `SELECT id, display_name, role, created_by FROM team_invitations
		WHERE lower(username)=? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>?`, email, now).
		Scan(&invitationID, &invitationDisplay, &invitationRole, &invitationCreator)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return identity.Credential{}, false, fmt.Errorf("load email invitation: %w", err)
	}
	if invitationID != "" {
		credential.Role = invitationRole
		if display := strings.TrimSpace(invitationDisplay); display != "" {
			credential.DisplayName = display
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO users(id, username, display_name, role, password_salt, password_digest, password_iterations, disabled, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`, credential.UserID, email, credential.DisplayName, credential.Role,
		credential.Salt, credential.Digest, credential.Iterations, now, now); err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return identity.Credential{}, false, ErrTeamConflict
		}
		return identity.Credential{}, false, fmt.Errorf("create email account: %w", err)
	}
	if invitationID != "" {
		if invitationRole != "admin" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_device_access(user_id, device_id, access, created_at, created_by)
				SELECT ?, invitation_access.device_id, CASE WHEN ?='auditor' THEN 'view' ELSE invitation_access.access END, ?, ?
				FROM team_invitation_device_access invitation_access JOIN devices ON devices.id=invitation_access.device_id AND devices.status='active'
				WHERE invitation_access.invitation_id=?`, credential.UserID, invitationRole, now, invitationCreator, invitationID); err != nil {
				return identity.Credential{}, false, fmt.Errorf("materialize invited device access: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO user_group_access(user_id, group_id, access, created_at, created_by)
				SELECT ?, group_id, CASE WHEN ?='auditor' THEN 'view' ELSE access END, ?, ?
				FROM team_invitation_group_access WHERE invitation_id=?`, credential.UserID, invitationRole, now, invitationCreator, invitationID); err != nil {
				return identity.Credential{}, false, fmt.Errorf("materialize invited group access: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE team_invitations SET consumed_at=?, accepted_user_id=? WHERE id=? AND consumed_at IS NULL`,
			now, credential.UserID, invitationID); err != nil {
			return identity.Credential{}, false, fmt.Errorf("consume invitation: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return identity.Credential{}, false, err
	}
	return credential, true, nil
}
