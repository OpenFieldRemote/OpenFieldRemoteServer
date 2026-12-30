package store

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
)

const mailOutboxSchema = `CREATE TABLE IF NOT EXISTS mail_outbox (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 payload BLOB NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0
)`

// Keep the outbox encryption key outside SQLite, including WAL and backups.
func (s *Store) MailOutboxKey() ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if s.path == ":memory:" {
		return key, nil
	}
	path := s.path + ".mail-key"
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() != 32 || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("invalid mail queue key file or permissions")
		}
		return os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	_, err = f.Write(key)
	if err == nil {
		err = f.Sync()
	}
	return key, errors.Join(err, f.Close())
}

type OutboxEntry struct {
	ID       int64
	Payload  []byte
	Attempts int
}

// Persist the verifier and sealed message in one transaction. A crash must
// not leave an undeliverable code blocking a replacement.
func (s *Store) QueueMail(ctx context.Context, payload []byte, issue *EmailCodeIssue) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if issue != nil {
		if err := s.issueEmailCode(ctx, tx, *issue); err != nil {
			return 0, err
		}
	}
	res, err := tx.ExecContext(ctx, "INSERT INTO mail_outbox(payload) VALUES(?)", payload)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

func (s *Store) PendingMail(ctx context.Context) ([]OutboxEntry, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,payload,attempts FROM mail_outbox ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []OutboxEntry
	for rows.Next() {
		var row OutboxEntry
		if err := rows.Scan(&row.ID, &row.Payload, &row.Attempts); err != nil {
			return nil, err
		}
		entries = append(entries, row)
	}
	return entries, rows.Err()
}

func (s *Store) StartMailAttempt(ctx context.Context, id int64, email string, digest []byte) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE mail_outbox SET attempts=attempts+1 WHERE id=? AND attempts<3
 AND (? OR EXISTS(SELECT 1 FROM email_login_codes WHERE email=? AND code_hash=? AND expires_at>?))`, id, len(digest) == 0, email, digest, s.now().Unix())
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) FinishMail(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM mail_outbox WHERE id=?", id)
	return err
}
