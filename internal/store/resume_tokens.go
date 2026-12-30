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
)

// Resume tokens keep a native app signed in across app restarts and server
// restarts. Only SHA-256 digests are stored. Each successful resume rotates
// the token; the previous digest stays valid once for a short grace window so
// a client that lost the response can still recover.

const (
	ResumeTokenLifetime    = 90 * 24 * time.Hour
	ResumeTokenGrace       = 60 * time.Second
	MaxResumeTokensPerUser = 20
	maxResumeTokenLength   = 128
	maxResumeClientName    = 80
)

var ErrResumeTokenInvalid = errors.New("resume token invalid")

func resumeTokenSchemaStatements() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS auth_resume_tokens (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
			prev_hash BLOB CHECK (prev_hash IS NULL OR length(prev_hash) = 32),
			prev_valid_until INTEGER,
			client_name TEXT NOT NULL DEFAULT '' CHECK (length(client_name) <= 80),
			created_at INTEGER NOT NULL CHECK (created_at > 0),
			last_used_at INTEGER NOT NULL CHECK (last_used_at > 0),
			expires_at INTEGER NOT NULL CHECK (expires_at > 0),
			CHECK ((prev_hash IS NULL) = (prev_valid_until IS NULL))
		)`,
		`CREATE INDEX IF NOT EXISTS auth_resume_tokens_user_idx ON auth_resume_tokens(user_id, last_used_at DESC)`,
		`CREATE INDEX IF NOT EXISTS auth_resume_tokens_prev_idx ON auth_resume_tokens(prev_hash) WHERE prev_hash IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS auth_resume_tokens_expiry_idx ON auth_resume_tokens(expires_at)`,
	}
}

func newResumeToken() (string, []byte, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", nil, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	digest := sha256.Sum256([]byte(token))
	return token, digest[:], nil
}

func resumeTokenDigest(token string) ([]byte, bool) {
	token = strings.TrimSpace(token)
	if token == "" || len(token) > maxResumeTokenLength {
		return nil, false
	}
	digest := sha256.Sum256([]byte(token))
	return digest[:], true
}

func normalizeResumeClientName(name string) string {
	name = strings.TrimSpace(name)
	for utf8.RuneCountInString(name) > maxResumeClientName {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	return name
}

// IssueResumeToken creates a new resume token for an active user and evicts
// that user's least recently used tokens beyond MaxResumeTokensPerUser.
func (s *Store) IssueResumeToken(ctx context.Context, userID, clientName string) (string, error) {
	if userID == "" {
		return "", ErrResumeTokenInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("start resume token issue: %w", err)
	}
	defer tx.Rollback()
	now := s.now().UTC().Unix()
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_resume_tokens WHERE expires_at<=?`, now); err != nil {
		return "", fmt.Errorf("prune resume tokens: %w", err)
	}
	if err := resumeUserActive(ctx, tx, userID); err != nil {
		return "", err
	}
	id, err := randomID("rst")
	if err != nil {
		return "", err
	}
	token, digest, err := newResumeToken()
	if err != nil {
		return "", err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO auth_resume_tokens(id, user_id, token_hash, client_name, created_at, last_used_at, expires_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)`, id, userID, digest, normalizeResumeClientName(clientName), now, now,
		now+int64(ResumeTokenLifetime/time.Second)); err != nil {
		return "", fmt.Errorf("create resume token: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_resume_tokens WHERE user_id=? AND id NOT IN (
		SELECT id FROM auth_resume_tokens WHERE user_id=?
		ORDER BY (id=?) DESC, last_used_at DESC, created_at DESC, id DESC LIMIT ?)`,
		userID, userID, id, MaxResumeTokensPerUser); err != nil {
		return "", fmt.Errorf("evict resume tokens: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("commit resume token: %w", err)
	}
	return token, nil
}

func resumeUserActive(ctx context.Context, tx *sql.Tx, userID string) error {
	var active int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users
		WHERE id=? AND disabled=0 AND security_reset_required=0 AND erased_at IS NULL`, userID).Scan(&active)
	if err != nil {
		return fmt.Errorf("inspect resume token user: %w", err)
	}
	if active != 1 {
		return ErrResumeTokenInvalid
	}
	return nil
}

// ResumeWithToken validates a resume token, rotates it and returns the new
// token with the owning user. The previous token is accepted once more within
// ResumeTokenGrace. Unknown, expired and revoked tokens, and tokens of users
// who can no longer sign in, return ErrResumeTokenInvalid.
func (s *Store) ResumeWithToken(ctx context.Context, token, clientName string) (string, User, error) {
	digest, ok := resumeTokenDigest(token)
	if !ok {
		return "", User{}, ErrResumeTokenInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", User{}, fmt.Errorf("start resume: %w", err)
	}
	defer tx.Rollback()
	now := s.now().UTC().Unix()
	if _, err := tx.ExecContext(ctx, `DELETE FROM auth_resume_tokens WHERE expires_at<=?`, now); err != nil {
		return "", User{}, fmt.Errorf("prune resume tokens: %w", err)
	}
	var id, userID string
	var currentHash []byte
	usedGrace := false
	err = tx.QueryRowContext(ctx, `SELECT id, user_id, token_hash FROM auth_resume_tokens WHERE token_hash=?`, digest).Scan(&id, &userID, &currentHash)
	if errors.Is(err, sql.ErrNoRows) {
		usedGrace = true
		err = tx.QueryRowContext(ctx, `SELECT id, user_id, token_hash FROM auth_resume_tokens
			WHERE prev_hash=? AND prev_valid_until>?`, digest, now).Scan(&id, &userID, &currentHash)
	}
	if errors.Is(err, sql.ErrNoRows) {
		// Keep the pruning of expired rows.
		if err := tx.Commit(); err != nil {
			return "", User{}, fmt.Errorf("commit resume token pruning: %w", err)
		}
		return "", User{}, ErrResumeTokenInvalid
	}
	if err != nil {
		return "", User{}, fmt.Errorf("find resume token: %w", err)
	}
	if err := resumeUserActive(ctx, tx, userID); err != nil {
		if errors.Is(err, ErrResumeTokenInvalid) {
			if _, deleteErr := tx.ExecContext(ctx, `DELETE FROM auth_resume_tokens WHERE user_id=?`, userID); deleteErr != nil {
				return "", User{}, fmt.Errorf("revoke resume tokens: %w", deleteErr)
			}
			if commitErr := tx.Commit(); commitErr != nil {
				return "", User{}, fmt.Errorf("commit resume token revocation: %w", commitErr)
			}
		}
		return "", User{}, err
	}
	newToken, newDigest, err := newResumeToken()
	if err != nil {
		return "", User{}, err
	}
	// A normal resume keeps the presented token as the one-shot fallback. A
	// grace resume consumes the fallback, so the old token cannot be replayed.
	var prevHash any
	var prevValidUntil any
	if !usedGrace {
		prevHash = currentHash
		prevValidUntil = now + int64(ResumeTokenGrace/time.Second)
	}
	update := `UPDATE auth_resume_tokens SET token_hash=?, prev_hash=?, prev_valid_until=?, last_used_at=?, expires_at=?`
	args := []any{newDigest, prevHash, prevValidUntil, now, now + int64(ResumeTokenLifetime/time.Second)}
	if name := normalizeResumeClientName(clientName); name != "" {
		update += `, client_name=?`
		args = append(args, name)
	}
	args = append(args, id)
	if _, err := tx.ExecContext(ctx, update+` WHERE id=?`, args...); err != nil {
		return "", User{}, fmt.Errorf("rotate resume token: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", User{}, fmt.Errorf("commit resume: %w", err)
	}
	user, err := s.User(ctx, userID)
	if err != nil {
		return "", User{}, err
	}
	return newToken, user, nil
}

// ForgetResumeToken deletes the token if it exists. A token that is only the
// grace fallback of a rotated row loses its fallback; the row stays.
func (s *Store) ForgetResumeToken(ctx context.Context, token string) error {
	digest, ok := resumeTokenDigest(token)
	if !ok {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM auth_resume_tokens WHERE token_hash=?`, digest); err != nil {
		return fmt.Errorf("forget resume token: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE auth_resume_tokens SET prev_hash=NULL, prev_valid_until=NULL WHERE prev_hash=?`, digest); err != nil {
		return fmt.Errorf("forget resume token: %w", err)
	}
	return nil
}

// DeleteResumeTokensForUser revokes every resume token of a user.
func (s *Store) DeleteResumeTokensForUser(ctx context.Context, userID string) (int64, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM auth_resume_tokens WHERE user_id=?`, userID)
	if err != nil {
		return 0, fmt.Errorf("delete resume tokens: %w", err)
	}
	return result.RowsAffected()
}

// ResumeTokenCount reports how many resume tokens a user holds.
func (s *Store) ResumeTokenCount(ctx context.Context, userID string) (int, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM auth_resume_tokens WHERE user_id=?`, userID).Scan(&count); err != nil {
		return 0, fmt.Errorf("count resume tokens: %w", err)
	}
	return count, nil
}
