package store

import (
	"context"
	"time"
)

// LoginDevice contains no cookie or token material.
type LoginDevice struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	LastSeenAt time.Time `json:"lastSeenAt"`
	Current    bool      `json:"current"`
}

func (s *Store) LoginDeviceID(ctx context.Context, userID, token string) (string, error) {
	hash, ok := resumeTokenDigest(token)
	if !ok {
		return "", ErrResumeTokenInvalid
	}
	var id string
	err := s.db.QueryRowContext(ctx, "SELECT id FROM auth_resume_tokens WHERE user_id=? AND token_hash=? AND expires_at>?", userID, hash, s.now().Unix()).Scan(&id)
	return id, err
}

func (s *Store) LoginDevices(ctx context.Context, userID string) ([]LoginDevice, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,client_name,last_used_at FROM auth_resume_tokens WHERE user_id=? AND expires_at>? ORDER BY last_used_at DESC", userID, s.now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []LoginDevice
	for rows.Next() {
		var item LoginDevice
		var ts int64
		if err := rows.Scan(&item.ID, &item.Name, &ts); err != nil {
			return nil, err
		}
		item.LastSeenAt = time.Unix(ts, 0).UTC()
		result = append(result, item)
	}
	return result, rows.Err()
}

func (s *Store) RemoveLoginDevice(ctx context.Context, userID, current, id string, others bool) (int64, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM auth_resume_tokens WHERE user_id=? AND id<>? AND (id=? OR ?)", userID, current, id, others)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
