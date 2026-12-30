package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const passkeyLimitPerUser = 16

// PasskeyCredential deliberately omits the WebAuthn credential ID and public
// key from JSON. ID is a separate random management identifier that can be
// shown in URLs and audit events without disclosing authentication material.
type PasskeyCredential struct {
	UserID         string     `json:"-"`
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	RPID           string     `json:"rpId"`
	CredentialID   []byte     `json:"-"`
	PublicKeyDER   []byte     `json:"-"`
	Algorithm      int        `json:"algorithm"`
	SignCount      uint32     `json:"signCount"`
	Transports     []string   `json:"transports"`
	BackupEligible bool       `json:"backupEligible"`
	BackupState    bool       `json:"backupState"`
	CreatedAt      time.Time  `json:"createdAt"`
	LastUsedAt     *time.Time `json:"lastUsedAt,omitempty"`
}

// PasskeyUserHandle returns one stable, opaque 32-byte WebAuthn user handle
// for an active local user, creating it on first use. The handle is not a
// secret, but it must never be accepted as an account selector by itself.
func (s *Store) PasskeyUserHandle(ctx context.Context, userID string) ([]byte, error) {
	userID = strings.TrimSpace(userID)
	if userID != ownerID && !validUserID(userID) {
		return nil, ErrNotFound
	}
	var handle []byte
	err := s.db.QueryRowContext(ctx, `SELECT wu.user_handle FROM webauthn_users wu JOIN users u ON u.id=wu.user_id
		WHERE wu.user_id=? AND u.disabled=0 AND u.security_reset_required=0`, userID).Scan(&handle)
	if err == nil {
		return append([]byte(nil), handle...), nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("load passkey user handle: %w", err)
	}
	var active int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM users WHERE id=? AND disabled=0 AND security_reset_required=0`, userID).Scan(&active); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("inspect passkey user: %w", err)
	}
	for attempt := 0; attempt < 3; attempt++ {
		handle = make([]byte, 32)
		if _, err := rand.Read(handle); err != nil {
			return nil, err
		}
		result, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO webauthn_users(user_id, user_handle, created_at) VALUES(?, ?, ?)`, userID, handle, s.now().UTC().Unix())
		if err != nil {
			return nil, fmt.Errorf("create passkey user handle: %w", err)
		}
		rows, _ := result.RowsAffected()
		if rows == 1 {
			return append([]byte(nil), handle...), nil
		}
		if err := s.db.QueryRowContext(ctx, `SELECT user_handle FROM webauthn_users WHERE user_id=?`, userID).Scan(&handle); err == nil {
			return append([]byte(nil), handle...), nil
		}
	}
	return nil, errors.New("could not allocate passkey user handle")
}

func (s *Store) CreateOwnerPasskey(ctx context.Context, item PasskeyCredential) (PasskeyCredential, error) {
	return s.CreateUserPasskey(ctx, ownerID, item)
}

func (s *Store) CreateUserPasskey(ctx context.Context, userID string, item PasskeyCredential) (PasskeyCredential, error) {
	userID = strings.TrimSpace(userID)
	item.Name = strings.TrimSpace(item.Name)
	item.RPID = strings.ToLower(strings.TrimSpace(item.RPID))
	transports, err := normalizePasskeyTransports(item.Transports)
	if err != nil {
		return PasskeyCredential{}, err
	}
	item.Transports = transports
	if (userID != ownerID && !validUserID(userID)) || item.Name == "" || utf8.RuneCountInString(item.Name) > 80 || item.RPID == "" || len(item.RPID) > 253 ||
		len(item.CredentialID) < 1 || len(item.CredentialID) > 1023 || len(item.PublicKeyDER) < 1 || len(item.PublicKeyDER) > 4096 ||
		(item.Algorithm != -7 && item.Algorithm != -8 && item.Algorithm != -257) || (item.BackupState && !item.BackupEligible) {
		return PasskeyCredential{}, errors.New("passkey credential is invalid")
	}
	encodedTransports, err := json.Marshal(item.Transports)
	if err != nil {
		return PasskeyCredential{}, err
	}
	item.ID, err = randomPasskeyID()
	if err != nil {
		return PasskeyCredential{}, err
	}
	item.CreatedAt = s.now().UTC()
	item.UserID = userID
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return PasskeyCredential{}, err
	}
	defer tx.Rollback()
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM passkey_credentials pc JOIN users u ON u.id=pc.user_id
		WHERE pc.user_id=? AND u.disabled=0 AND u.security_reset_required=0`, userID).Scan(&count); err != nil {
		return PasskeyCredential{}, fmt.Errorf("count user passkeys: %w", err)
	}
	if count >= passkeyLimitPerUser {
		return PasskeyCredential{}, ErrPasskeyLimit
	}
	var active int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM webauthn_users wu JOIN users u ON u.id=wu.user_id
		WHERE wu.user_id=? AND u.disabled=0 AND u.security_reset_required=0`, userID).Scan(&active); errors.Is(err, sql.ErrNoRows) {
		return PasskeyCredential{}, ErrNotFound
	} else if err != nil {
		return PasskeyCredential{}, fmt.Errorf("inspect passkey user handle: %w", err)
	}
	var existing int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM passkey_credentials WHERE credential_id=?`, item.CredentialID).Scan(&existing)
	if err == nil {
		return PasskeyCredential{}, ErrPasskeyExists
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return PasskeyCredential{}, fmt.Errorf("inspect passkey credential: %w", err)
	}
	backupEligible, backupState := 0, 0
	if item.BackupEligible {
		backupEligible = 1
	}
	if item.BackupState {
		backupState = 1
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO passkey_credentials(id, user_id, rp_id, credential_id, name, public_key, algorithm, sign_count, transports_json, backup_eligible, backup_state, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, item.ID, userID, item.RPID, item.CredentialID, item.Name,
		item.PublicKeyDER, item.Algorithm, int64(item.SignCount), string(encodedTransports), backupEligible, backupState, item.CreatedAt.Unix())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed: passkey_credentials.credential_id") {
			return PasskeyCredential{}, ErrPasskeyExists
		}
		return PasskeyCredential{}, fmt.Errorf("store user passkey: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return PasskeyCredential{}, err
	}
	return item, nil
}

func (s *Store) ListOwnerPasskeys(ctx context.Context) ([]PasskeyCredential, error) {
	return s.ListUserPasskeys(ctx, ownerID)
}

func (s *Store) ListUserPasskeys(ctx context.Context, userID string) ([]PasskeyCredential, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_id, id, name, rp_id, credential_id, public_key, algorithm, sign_count, transports_json,
		backup_eligible, backup_state, created_at, last_used_at FROM passkey_credentials WHERE user_id=? ORDER BY created_at DESC, id`, strings.TrimSpace(userID))
	if err != nil {
		return nil, fmt.Errorf("list user passkeys: %w", err)
	}
	defer rows.Close()
	items := make([]PasskeyCredential, 0)
	for rows.Next() {
		item, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) OwnerPasskeyByCredentialID(ctx context.Context, credentialID []byte) (PasskeyCredential, error) {
	return s.UserPasskeyByCredentialID(ctx, ownerID, credentialID)
}

func (s *Store) UserPasskeyByCredentialID(ctx context.Context, userID string, credentialID []byte) (PasskeyCredential, error) {
	row := s.db.QueryRowContext(ctx, `SELECT pc.user_id, pc.id, pc.name, pc.rp_id, pc.credential_id, pc.public_key, pc.algorithm, pc.sign_count, pc.transports_json,
		pc.backup_eligible, pc.backup_state, pc.created_at, pc.last_used_at FROM passkey_credentials pc JOIN users u ON u.id=pc.user_id
		WHERE pc.user_id=? AND pc.credential_id=? AND u.disabled=0 AND u.security_reset_required=0`, strings.TrimSpace(userID), credentialID)
	item, err := scanPasskey(row)
	if errors.Is(err, sql.ErrNoRows) {
		return PasskeyCredential{}, ErrNotFound
	}
	if err != nil {
		return PasskeyCredential{}, fmt.Errorf("load user passkey: %w", err)
	}
	return item, nil
}

// PasskeyByCredentialID resolves a globally unique discoverable credential to
// its active local user. The credential ID is authenticator-generated, high
// entropy material; the returned user ID is never accepted from the browser.
func (s *Store) PasskeyByCredentialID(ctx context.Context, credentialID []byte) (PasskeyCredential, error) {
	row := s.db.QueryRowContext(ctx, `SELECT pc.user_id, pc.id, pc.name, pc.rp_id, pc.credential_id, pc.public_key, pc.algorithm, pc.sign_count, pc.transports_json,
		pc.backup_eligible, pc.backup_state, pc.created_at, pc.last_used_at FROM passkey_credentials pc JOIN users u ON u.id=pc.user_id
		WHERE pc.credential_id=? AND u.disabled=0 AND u.security_reset_required=0`, credentialID)
	item, err := scanPasskey(row)
	if errors.Is(err, sql.ErrNoRows) {
		return PasskeyCredential{}, ErrNotFound
	}
	if err != nil {
		return PasskeyCredential{}, fmt.Errorf("load passkey: %w", err)
	}
	return item, nil
}

func (s *Store) OwnerPasskeyCredentialIDs(ctx context.Context, rpID string) ([][]byte, error) {
	return s.UserPasskeyCredentialIDs(ctx, ownerID, rpID)
}

func (s *Store) UserPasskeyCredentialIDs(ctx context.Context, userID, rpID string) ([][]byte, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT pc.credential_id FROM passkey_credentials pc JOIN users u ON u.id=pc.user_id
		WHERE pc.user_id=? AND pc.rp_id=? AND u.disabled=0 AND u.security_reset_required=0 ORDER BY pc.created_at`, strings.TrimSpace(userID), strings.ToLower(strings.TrimSpace(rpID)))
	if err != nil {
		return nil, fmt.Errorf("list user passkey credential IDs: %w", err)
	}
	defer rows.Close()
	result := make([][]byte, 0)
	for rows.Next() {
		var credentialID []byte
		if err := rows.Scan(&credentialID); err != nil {
			return nil, err
		}
		result = append(result, append([]byte(nil), credentialID...))
	}
	return result, rows.Err()
}

func (s *Store) HasPasskeyForRP(ctx context.Context, rpID string) (bool, error) {
	var present int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM passkey_credentials pc JOIN users u ON u.id=pc.user_id
		WHERE pc.rp_id=? AND u.disabled=0 AND u.security_reset_required=0 LIMIT 1`, strings.ToLower(strings.TrimSpace(rpID))).Scan(&present)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("inspect passkeys for relying party: %w", err)
	}
	return true, nil
}

// CompleteOwnerPasskeyAssertion advances the authenticator counter and use
// timestamp atomically. Authenticators that always report zero are supported;
// any non-zero counter must strictly increase to detect rollback or cloning.
func (s *Store) CompleteOwnerPasskeyAssertion(ctx context.Context, credentialID []byte, newSignCount uint32, backupEligible, backupState bool) error {
	return s.CompleteUserPasskeyAssertion(ctx, ownerID, credentialID, newSignCount, backupEligible, backupState)
}

func (s *Store) CompleteUserPasskeyAssertion(ctx context.Context, userID string, credentialID []byte, newSignCount uint32, backupEligible, backupState bool) error {
	if backupState && !backupEligible {
		return ErrPasskeyCounter
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var storedCount int64
	var storedEligible int
	err = tx.QueryRowContext(ctx, `SELECT sign_count, backup_eligible FROM passkey_credentials WHERE user_id=? AND credential_id=?`, strings.TrimSpace(userID), credentialID).Scan(&storedCount, &storedEligible)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("load passkey counter: %w", err)
	}
	if (storedEligible == 1) != backupEligible || !validPasskeyCounter(uint32(storedCount), newSignCount) {
		return ErrPasskeyCounter
	}
	state := 0
	if backupState {
		state = 1
	}
	result, err := tx.ExecContext(ctx, `UPDATE passkey_credentials SET sign_count=?, backup_state=?, last_used_at=? WHERE user_id=? AND credential_id=? AND sign_count=?`,
		int64(newSignCount), state, s.now().UTC().Unix(), strings.TrimSpace(userID), credentialID, storedCount)
	if err != nil {
		return fmt.Errorf("complete passkey assertion: %w", err)
	}
	rows, _ := result.RowsAffected()
	if rows != 1 {
		return ErrPasskeyCounter
	}
	return tx.Commit()
}

func (s *Store) DeleteOwnerPasskey(ctx context.Context, id string) (bool, error) {
	return s.DeleteUserPasskey(ctx, ownerID, id)
}

func (s *Store) DeleteUserPasskey(ctx context.Context, userID, id string) (bool, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM passkey_credentials WHERE user_id=? AND id=?`, strings.TrimSpace(userID), strings.TrimSpace(id))
	if err != nil {
		return false, fmt.Errorf("delete user passkey: %w", err)
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

type passkeyScanner interface {
	Scan(dest ...any) error
}

func scanPasskey(scanner passkeyScanner) (PasskeyCredential, error) {
	var item PasskeyCredential
	var signCount, created int64
	var lastUsed sql.NullInt64
	var transportsJSON string
	var backupEligible, backupState int
	if err := scanner.Scan(&item.UserID, &item.ID, &item.Name, &item.RPID, &item.CredentialID, &item.PublicKeyDER, &item.Algorithm, &signCount,
		&transportsJSON, &backupEligible, &backupState, &created, &lastUsed); err != nil {
		return PasskeyCredential{}, err
	}
	if signCount < 0 || signCount > int64(^uint32(0)) || json.Unmarshal([]byte(transportsJSON), &item.Transports) != nil {
		return PasskeyCredential{}, errors.New("stored passkey credential is invalid")
	}
	item.SignCount = uint32(signCount)
	item.BackupEligible, item.BackupState = backupEligible == 1, backupState == 1
	item.CreatedAt = time.Unix(created, 0).UTC()
	if lastUsed.Valid {
		value := time.Unix(lastUsed.Int64, 0).UTC()
		item.LastUsedAt = &value
	}
	return item, nil
}

func normalizePasskeyTransports(values []string) ([]string, error) {
	allowed := map[string]bool{"ble": true, "hybrid": true, "internal": true, "nfc": true, "smart-card": true, "usb": true}
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if !allowed[value] {
			return nil, errors.New("passkey transport is invalid")
		}
		if !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result, nil
}

func validPasskeyCounter(stored, received uint32) bool {
	return (stored == 0 && received == 0) || received > stored
}

func randomPasskeyID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "passkey-" + hex.EncodeToString(raw[:]), nil
}
