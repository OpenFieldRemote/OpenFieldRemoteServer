package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	ownerRecoveryCodeCount = 10
	recoveryCodeBytes      = 16
)

var recoveryCodeEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// RecoveryCodeStatus is intentionally aggregate-only. Recovery code plaintext
// is returned exactly once by ReplaceOwnerRecoveryCodes and never read back
// from SQLite, logs, audit metadata, or this status object.
type RecoveryCodeStatus struct {
	Configured  bool       `json:"configured"`
	Remaining   int        `json:"remaining"`
	GeneratedAt *time.Time `json:"generatedAt,omitempty"`
}

// ReplaceOwnerRecoveryCodes atomically invalidates the old set and creates ten
// independent 128-bit single-use codes. Only SHA-256 digests of normalized,
// high-entropy codes are persisted; a database copy cannot reveal plaintext.
func (s *Store) ReplaceOwnerRecoveryCodes(ctx context.Context) ([]string, RecoveryCodeStatus, error) {
	return s.ReplaceUserRecoveryCodes(ctx, ownerID)
}

func (s *Store) ReplaceUserRecoveryCodes(ctx context.Context, userID string) ([]string, RecoveryCodeStatus, error) {
	if userID == "" {
		return nil, RecoveryCodeStatus{}, ErrTeamValidation
	}
	batchID, codes, hashes, err := generateRecoveryCodeBatch()
	if err != nil {
		return nil, RecoveryCodeStatus{}, err
	}
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, RecoveryCodeStatus{}, fmt.Errorf("start recovery code rotation: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id=?`, userID); err != nil {
		return nil, RecoveryCodeStatus{}, fmt.Errorf("remove previous recovery codes: %w", err)
	}
	if err := insertRecoveryCodeBatch(ctx, tx, userID, batchID, hashes, now); err != nil {
		return nil, RecoveryCodeStatus{}, err
	}
	if err := tx.Commit(); err != nil {
		return nil, RecoveryCodeStatus{}, fmt.Errorf("commit recovery code rotation: %w", err)
	}
	return codes, RecoveryCodeStatus{Configured: true, Remaining: len(codes), GeneratedAt: &now}, nil
}

func generateRecoveryCodeBatch() (string, []string, [][sha256.Size]byte, error) {
	batchRaw := make([]byte, 16)
	if _, err := rand.Read(batchRaw); err != nil {
		return "", nil, nil, err
	}
	batchID := "recovery-" + hex.EncodeToString(batchRaw[:8])
	codes := make([]string, 0, ownerRecoveryCodeCount)
	hashes := make([][sha256.Size]byte, 0, ownerRecoveryCodeCount)
	seen := make(map[[sha256.Size]byte]struct{}, ownerRecoveryCodeCount)
	for len(codes) < ownerRecoveryCodeCount {
		raw := make([]byte, recoveryCodeBytes)
		if _, err := rand.Read(raw); err != nil {
			return "", nil, nil, err
		}
		compact := "OFR" + recoveryCodeEncoding.EncodeToString(raw)
		digest := sha256.Sum256([]byte(compact))
		if _, exists := seen[digest]; exists {
			continue
		}
		seen[digest] = struct{}{}
		codes = append(codes, formatRecoveryCode(compact))
		hashes = append(hashes, digest)
	}
	return batchID, codes, hashes, nil
}

func insertRecoveryCodeBatch(ctx context.Context, tx *sql.Tx, userID, batchID string, hashes [][sha256.Size]byte, now time.Time) error {
	for index, digest := range hashes {
		id := fmt.Sprintf("%s-%02d", batchID, index+1)
		if _, err := tx.ExecContext(ctx, `INSERT INTO user_recovery_codes(id, user_id, batch_id, secret_hash, created_at) VALUES(?, ?, ?, ?, ?)`,
			id, userID, batchID, digest[:], now.Unix()); err != nil {
			return fmt.Errorf("store recovery code: %w", err)
		}
	}
	return nil
}

func (s *Store) OwnerRecoveryCodeStatus(ctx context.Context) (RecoveryCodeStatus, error) {
	return s.UserRecoveryCodeStatus(ctx, ownerID)
}

func (s *Store) UserRecoveryCodeStatus(ctx context.Context, userID string) (RecoveryCodeStatus, error) {
	if userID == "" {
		return RecoveryCodeStatus{}, ErrTeamValidation
	}
	var remaining int
	var generated sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), MAX(created_at) FROM user_recovery_codes WHERE user_id=? AND used_at IS NULL`, userID).Scan(&remaining, &generated)
	if err != nil {
		return RecoveryCodeStatus{}, fmt.Errorf("read recovery code status: %w", err)
	}
	status := RecoveryCodeStatus{Configured: remaining > 0, Remaining: remaining}
	if generated.Valid {
		value := time.Unix(generated.Int64, 0).UTC()
		status.GeneratedAt = &value
	}
	return status, nil
}

// ConsumeOwnerRecoveryCode validates and marks a code used in one UPDATE. A
// concurrent replay can affect zero rows and is rejected. Callers must never
// include the supplied code or its digest in logs or audit metadata.
func (s *Store) ConsumeOwnerRecoveryCode(ctx context.Context, code string) (bool, error) {
	return s.ConsumeUserRecoveryCode(ctx, ownerID, code)
}

func (s *Store) ConsumeUserRecoveryCode(ctx context.Context, userID, code string) (bool, error) {
	if userID == "" {
		return false, ErrTeamValidation
	}
	compact, ok := normalizeRecoveryCode(code)
	if !ok {
		return false, nil
	}
	digest := sha256.Sum256([]byte(compact))
	result, err := s.db.ExecContext(ctx, `UPDATE user_recovery_codes SET used_at=? WHERE user_id=? AND secret_hash=? AND used_at IS NULL`,
		s.now().UTC().Unix(), userID, digest[:])
	if err != nil {
		return false, fmt.Errorf("consume recovery code: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("count consumed recovery code: %w", err)
	}
	return rows == 1, nil
}

func (s *Store) RevokeOwnerRecoveryCodes(ctx context.Context) (int, error) {
	return s.RevokeUserRecoveryCodes(ctx, ownerID)
}

func (s *Store) RevokeUserRecoveryCodes(ctx context.Context, userID string) (int, error) {
	if userID == "" {
		return 0, ErrTeamValidation
	}
	result, err := s.db.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id=?`, userID)
	if err != nil {
		return 0, fmt.Errorf("revoke recovery codes: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	return int(rows), nil
}

func normalizeRecoveryCode(value string) (string, bool) {
	value = strings.ToUpper(strings.TrimSpace(value))
	var compact strings.Builder
	compact.Grow(3 + recoveryCodeBytes*8/5 + 1)
	for _, character := range value {
		switch {
		case character == '-' || character == ' ' || character == '\t' || character == '\n' || character == '\r':
			continue
		case character >= 'A' && character <= 'Z':
			compact.WriteRune(character)
		case character >= '2' && character <= '7':
			compact.WriteRune(character)
		default:
			return "", false
		}
	}
	result := compact.String()
	if len(result) != 3+26 || !strings.HasPrefix(result, "OFR") {
		return "", false
	}
	if _, err := recoveryCodeEncoding.DecodeString(result[3:]); err != nil {
		return "", false
	}
	return result, true
}

func formatRecoveryCode(compact string) string {
	if len(compact) != 29 || !strings.HasPrefix(compact, "OFR") {
		panic(errors.New("invalid generated recovery code"))
	}
	encoded := compact[3:]
	groups := []string{"OFR"}
	for len(encoded) > 4 {
		groups = append(groups, encoded[:4])
		encoded = encoded[4:]
	}
	groups = append(groups, encoded)
	return strings.Join(groups, "-")
}
