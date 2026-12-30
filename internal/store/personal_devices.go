package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

const personalDeviceSchema = `CREATE TABLE IF NOT EXISTS account_device_settings (
 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 alias TEXT NOT NULL,group_name TEXT NOT NULL,notes TEXT NOT NULL,favorite INTEGER NOT NULL,
 sort_order INTEGER NOT NULL,revision INTEGER NOT NULL,updated_at INTEGER NOT NULL,
 PRIMARY KEY(user_id,device_id)
)`

// A login ID is a public row identifier, never a cookie or resume token.
// Bind it at token creation, then to the device at successful enrollment.
const enrollmentLoginSchema = `CREATE TABLE IF NOT EXISTS enrollment_logins (
 token_id TEXT PRIMARY KEY REFERENCES enrollment_tokens(id) ON DELETE CASCADE,
 login_id TEXT NOT NULL,device_id TEXT REFERENCES devices(id) ON DELETE CASCADE
)`
const removedDeviceSchema = `CREATE TABLE IF NOT EXISTS removed_devices (
 device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE
)`

type DevicePreferences struct {
	DeviceSettings
	SortOrder int32 `json:"sortOrder"`
}

// Replace the complete personal record. SQLite serializes writes and assigns
// the revision, so two edits in the same second or with skewed clocks converge.
func (s *Store) SaveDevicePreferences(ctx context.Context, user, id string, p DevicePreferences) (int64, error) {
	p.Alias = strings.TrimSpace(p.Alias)
	p.Group = strings.TrimSpace(p.Group)
	p.Notes = strings.TrimSpace(p.Notes)
	if utf8.RuneCountInString(p.Alias) > 80 || utf8.RuneCountInString(p.Group) > 40 || utf8.RuneCountInString(p.Notes) > 500 ||
		strings.ContainsAny(p.Alias+p.Group, "\x00\r\n") || strings.ContainsRune(p.Notes, 0) {
		return 0, ErrDeviceSettings
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err = effectiveDeviceAccessWithQuerier(ctx, tx, user, id); err != nil {
		return 0, err
	}
	var rev int64
	err = tx.QueryRowContext(ctx, `INSERT INTO account_device_settings(user_id,device_id,alias,group_name,notes,favorite,sort_order,updated_at,revision)
 VALUES(?,?,?,?,?,?,?,?,1) ON CONFLICT(user_id,device_id) DO UPDATE SET
 alias=excluded.alias,group_name=excluded.group_name,notes=excluded.notes,favorite=excluded.favorite,
 sort_order=excluded.sort_order,updated_at=excluded.updated_at,revision=revision+1 RETURNING revision`,
		user, id, p.Alias, p.Group, p.Notes, p.Favorite, p.SortOrder, s.now().Unix()).Scan(&rev)
	if err != nil {
		return 0, err
	}
	return rev, tx.Commit()
}

type DeviceLogin struct{ UserID, LoginID string }

// Only a self-enrolled device may be removed from a personal directory.
// Keep the old device ID as a tombstone so open enrollment, key rotation
// and replayed join tokens can never resurrect the revoked identity.
func (s *Store) RemoveAccountDevice(ctx context.Context, user, id string) ([]DeviceLogin, error) {
	return s.revokeHost(ctx, user, id, true)
}
func (s *Store) RevokeHost(ctx context.Context, id string) ([]DeviceLogin, error) {
	return s.revokeHost(ctx, "", id, false)
}

func (s *Store) revokeHost(ctx context.Context, user, id string, personal bool) ([]DeviceLogin, error) {
	var logins []DeviceLogin
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if personal {
		var owner int
		err = tx.QueryRowContext(ctx, `SELECT 1 FROM user_device_access WHERE user_id=? AND created_by=user_id AND device_id=? AND access='control'`, user, id).Scan(&owner)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrAccessDenied
		}
		if err != nil {
			return nil, err
		}
	}
	res, err := tx.ExecContext(ctx, `UPDATE devices SET status='revoked',revoked_at=? WHERE id=? AND status='active'`, s.now().UTC().Unix(), id)
	if err != nil {
		return nil, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, ErrNotFound
	}
	if personal {
		if _, err = tx.ExecContext(ctx, "INSERT INTO removed_devices(device_id) VALUES(?)", id); err != nil {
			return nil, err
		}
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM account_device_settings WHERE device_id=?", id); err != nil {
		return nil, err
	}
	// A host may have more than one valid remembered login. Retain each
	// association across re-enrollment and revoke all of them atomically.
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT t.created_by,b.login_id FROM enrollment_logins b
 JOIN enrollment_tokens t ON t.id=b.token_id WHERE b.device_id=?`, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var login DeviceLogin
		if err = rows.Scan(&login.UserID, &login.LoginID); err != nil {
			rows.Close()
			return nil, err
		}
		logins = append(logins, login)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	for _, login := range logins {
		if _, err = tx.ExecContext(ctx, "DELETE FROM auth_resume_tokens WHERE user_id=? AND id=?", login.UserID, login.LoginID); err != nil {
			return nil, err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE enrollment_tokens SET uses=max_uses WHERE created_by=? AND id IN
   (SELECT token_id FROM enrollment_logins WHERE login_id=?)`, login.UserID, login.LoginID); err != nil {
			return nil, err
		}
	}
	return logins, tx.Commit()
}

func (s *Store) CreateLoginEnrollmentToken(ctx context.Context, createdBy, login string, lifetime time.Duration) (string, EnrollmentToken, error) {
	return s.createEnrollmentToken(ctx, createdBy, login, lifetime)
}

// On an already enrolled Mac a fresh self-enrollment ticket links this
// sign-in to its proven host key. Never consume another account's token.
// Older hosts resend spent tickets on reconnect, which remain harmless.
func bindKnownHost(ctx context.Context, tx *sql.Tx, id, token string, now int64) error {
	digest := sha256.Sum256([]byte(token))
	var ticket string
	err := tx.QueryRowContext(ctx, `SELECT t.id FROM enrollment_tokens t
 JOIN enrollment_logins b ON b.token_id=t.id
 JOIN user_device_access g ON g.user_id=t.created_by AND g.device_id=?
 WHERE t.secret_hash=? AND t.expires_at>? AND t.uses<t.max_uses
 AND b.device_id IS NULL AND g.user_id=g.created_by AND g.access='control'`, id, digest[:], now).Scan(&ticket)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE enrollment_tokens SET uses=uses+1 WHERE id=?`, ticket); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE enrollment_logins SET device_id=? WHERE token_id=?`, id, ticket)
	return err
}

// A10 orders three safe shortcuts across the account. Power actions never
// enter the quick-action row, even if a caller fabricates the list.
const toolOrderSchema = `CREATE TABLE IF NOT EXISTS account_tool_order(
 user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, tools TEXT NOT NULL
)`

func (s *Store) ToolOrder(ctx context.Context, user string) ([]string, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT tools FROM account_tool_order WHERE user_id=?`, user).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return []string{"files", "watch", "terminal"}, nil
	}
	if err != nil {
		return nil, err
	}
	return strings.Split(raw, ","), nil
}

func (s *Store) SetToolOrder(ctx context.Context, user string, order []string) error {
	remaining := map[string]bool{"files": true, "watch": true, "terminal": true}
	if len(order) != len(remaining) {
		return ErrDeviceSettings
	}
	for _, tool := range order {
		if !remaining[tool] {
			return ErrDeviceSettings
		}
		delete(remaining, tool)
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO account_tool_order(user_id,tools)
 SELECT id,? FROM users WHERE id=? AND disabled=0 AND security_reset_required=0 AND erased_at IS NULL
 ON CONFLICT(user_id) DO UPDATE SET tools=excluded.tools`, strings.Join(order, ","), user)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrAccessDenied
	}
	return nil
}
