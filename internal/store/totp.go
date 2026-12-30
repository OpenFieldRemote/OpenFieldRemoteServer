package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type OwnerTOTP struct {
	Configured       bool       `json:"configured"`
	SecretCiphertext []byte     `json:"-"`
	Algorithm        string     `json:"algorithm,omitempty"`
	Digits           int        `json:"digits,omitempty"`
	PeriodSeconds    int        `json:"periodSeconds,omitempty"`
	LastUsedStep     int64      `json:"-"`
	EnabledAt        *time.Time `json:"enabledAt,omitempty"`
	LastUsedAt       *time.Time `json:"lastUsedAt,omitempty"`
}

func (s *Store) OwnerTOTP(ctx context.Context) (OwnerTOTP, error) {
	return s.UserTOTP(ctx, ownerID)
}

func (s *Store) UserTOTP(ctx context.Context, userID string) (OwnerTOTP, error) {
	if userID == "" {
		return OwnerTOTP{}, ErrTeamValidation
	}
	var item OwnerTOTP
	var enabled int64
	var lastUsed sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT secret_ciphertext, algorithm, digits, period_seconds, last_used_step, enabled_at, last_used_at
		FROM user_totp WHERE user_id=?`, userID).Scan(&item.SecretCiphertext, &item.Algorithm, &item.Digits,
		&item.PeriodSeconds, &item.LastUsedStep, &enabled, &lastUsed)
	if errors.Is(err, sql.ErrNoRows) {
		return OwnerTOTP{}, ErrNotFound
	}
	if err != nil {
		return OwnerTOTP{}, fmt.Errorf("load owner TOTP: %w", err)
	}
	item.Configured = true
	enabledAt := time.Unix(enabled, 0).UTC()
	item.EnabledAt = &enabledAt
	if lastUsed.Valid {
		usedAt := time.Unix(lastUsed.Int64, 0).UTC()
		item.LastUsedAt = &usedAt
	}
	return item, nil
}

func (s *Store) OwnerTOTPStatus(ctx context.Context) (OwnerTOTP, error) {
	return s.UserTOTPStatus(ctx, ownerID)
}

func (s *Store) UserTOTPStatus(ctx context.Context, userID string) (OwnerTOTP, error) {
	item, err := s.UserTOTP(ctx, userID)
	if errors.Is(err, ErrNotFound) {
		return OwnerTOTP{}, nil
	}
	if err != nil {
		return OwnerTOTP{}, err
	}
	item.SecretCiphertext = nil
	item.LastUsedStep = 0
	return item, nil
}

// ConfigureOwnerTOTP replaces the active seed only if the owner has at least
// one unused recovery code. The first verified time step is persisted with the
// seed so the enrollment OTP cannot immediately be replayed for login.
func (s *Store) ConfigureOwnerTOTP(ctx context.Context, secretCiphertext []byte, verifiedStep int64) (OwnerTOTP, error) {
	return s.ConfigureUserTOTP(ctx, ownerID, secretCiphertext, verifiedStep)
}

func (s *Store) ConfigureUserTOTP(ctx context.Context, userID string, secretCiphertext []byte, verifiedStep int64) (OwnerTOTP, error) {
	if userID == "" || len(secretCiphertext) < 49 || len(secretCiphertext) > 128 || verifiedStep < 0 {
		return OwnerTOTP{}, errors.New("invalid user TOTP configuration")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OwnerTOTP{}, fmt.Errorf("start owner TOTP configuration: %w", err)
	}
	defer tx.Rollback()
	var recoveryCodes int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_recovery_codes WHERE user_id=? AND used_at IS NULL`, userID).Scan(&recoveryCodes); err != nil {
		return OwnerTOTP{}, fmt.Errorf("count owner recovery codes: %w", err)
	}
	if recoveryCodes < 1 {
		return OwnerTOTP{}, ErrRecoveryCodesRequired
	}
	now := s.now().UTC().Unix()
	if _, err := tx.ExecContext(ctx, `INSERT INTO user_totp
		(user_id, secret_ciphertext, algorithm, digits, period_seconds, last_used_step, enabled_at, last_used_at, updated_at)
		VALUES(?, ?, 'SHA1', 6, 30, ?, ?, ?, ?)
		ON CONFLICT(user_id) DO UPDATE SET secret_ciphertext=excluded.secret_ciphertext, algorithm=excluded.algorithm,
		digits=excluded.digits, period_seconds=excluded.period_seconds, last_used_step=excluded.last_used_step,
		enabled_at=excluded.enabled_at, last_used_at=excluded.last_used_at, updated_at=excluded.updated_at`,
		userID, append([]byte(nil), secretCiphertext...), verifiedStep, now, now, now); err != nil {
		return OwnerTOTP{}, fmt.Errorf("configure owner TOTP: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return OwnerTOTP{}, fmt.Errorf("commit owner TOTP configuration: %w", err)
	}
	return s.UserTOTPStatus(ctx, userID)
}

// AdvanceOwnerTOTPStep atomically consumes a newer verified step. Concurrent
// requests for the same OTP can therefore produce at most one success.
func (s *Store) AdvanceOwnerTOTPStep(ctx context.Context, step int64) error {
	return s.AdvanceUserTOTPStep(ctx, ownerID, step)
}

func (s *Store) AdvanceUserTOTPStep(ctx context.Context, userID string, step int64) error {
	if userID == "" || step < 0 {
		return ErrTOTPStepReplay
	}
	now := s.now().UTC().Unix()
	result, err := s.db.ExecContext(ctx, `UPDATE user_totp SET last_used_step=?, last_used_at=?, updated_at=?
		WHERE user_id=? AND last_used_step < ?`, step, now, now, userID, step)
	if err != nil {
		return fmt.Errorf("consume owner TOTP step: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count owner TOTP step update: %w", err)
	}
	if rows != 1 {
		return ErrTOTPStepReplay
	}
	return nil
}

func (s *Store) DeleteOwnerTOTP(ctx context.Context) (bool, error) {
	return s.DeleteUserTOTP(ctx, ownerID)
}

func (s *Store) DeleteUserTOTP(ctx context.Context, userID string) (bool, error) {
	if userID == "" {
		return false, ErrTeamValidation
	}
	result, err := s.db.ExecContext(ctx, `DELETE FROM user_totp WHERE user_id=?`, userID)
	if err != nil {
		return false, fmt.Errorf("delete owner TOTP: %w", err)
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

func (s *Store) UserIDsWithTOTP(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_id FROM user_totp ORDER BY user_id`)
	if err != nil {
		return nil, fmt.Errorf("list configured TOTP users: %w", err)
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
