package securitynotify

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
)

const (
	ErasureFollowUpFormat           = "openfield-account-erasure-follow-up-list"
	ErasureFollowUpVersion          = 1
	DefaultErasureFollowUpLimit     = 100
	MaxErasureFollowUpLimit         = 1000
	maxErasureFollowUpEvidenceBytes = 16 << 20
)

const (
	ErasureFollowUpOpen     = "open"
	ErasureFollowUpRecorded = "recorded"

	ErasureDispositionDeletedOrAnonymized = "deleted-or-anonymized"
	ErasureDispositionRetainedUnderPolicy = "retained-under-policy"
	ErasureDispositionNotFound            = "not-found"
)

var (
	ErrErasureFollowUpInvalid  = errors.New("account erasure follow-up input is invalid")
	ErrErasureFollowUpNotFound = errors.New("account erasure follow-up was not found")
	ErrErasureFollowUpConflict = errors.New("account erasure follow-up conflicts with retained state")
)

type ErasureFollowUp struct {
	Sequence       int64      `json:"sequence"`
	FollowUpID     string     `json:"followUpId"`
	OccurredAt     time.Time  `json:"occurredAt"`
	ReceivedAt     time.Time  `json:"receivedAt"`
	State          string     `json:"state"`
	Disposition    string     `json:"disposition,omitempty"`
	EvidenceSHA256 string     `json:"evidenceSha256,omitempty"`
	RecordedAt     *time.Time `json:"recordedAt,omitempty"`
}

type ErasureFollowUpList struct {
	Format          string            `json:"format"`
	Version         int               `json:"version"`
	AfterSequence   int64             `json:"afterSequence"`
	ThroughSequence int64             `json:"throughSequence"`
	HasMore         bool              `json:"hasMore"`
	OpenCount       int64             `json:"openCount"`
	RecordedCount   int64             `json:"recordedCount"`
	Items           []ErasureFollowUp `json:"items"`
}

type erasureFollowUpExpected struct {
	sequence     int64
	id           string
	batchID      string
	eventIndex   int
	occurredAtNS int64
	receivedAt   int64
}

type erasureFollowUpQuery interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *ReceiverStore) ensureErasureFollowUps(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS account_erasure_follow_ups (
		follow_up_id TEXT PRIMARY KEY,
		follow_up_sequence INTEGER NOT NULL UNIQUE CHECK(follow_up_sequence >= 1),
		batch_id TEXT NOT NULL REFERENCES received_batches(batch_id) ON DELETE RESTRICT,
		event_index INTEGER NOT NULL CHECK(event_index BETWEEN 0 AND 99),
		occurred_at_ns INTEGER NOT NULL,
		received_at INTEGER NOT NULL,
		state TEXT NOT NULL CHECK(state IN ('open', 'recorded')),
		disposition TEXT,
		evidence_sha256 TEXT,
		recorded_at INTEGER,
		UNIQUE(batch_id, event_index),
		CHECK((state='open' AND disposition IS NULL AND evidence_sha256 IS NULL AND recorded_at IS NULL) OR
			(state='recorded' AND disposition IS NOT NULL AND evidence_sha256 IS NOT NULL AND recorded_at IS NOT NULL))
	)`); err != nil {
		return errors.New("create account erasure follow-up ledger")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("start account erasure follow-up validation")
	}
	defer tx.Rollback()
	expected, err := expectedErasureFollowUps(ctx, tx)
	if err != nil {
		return err
	}
	if err := validateErasureFollowUps(ctx, tx, expected); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return errors.New("commit account erasure follow-up validation")
	}
	s.hasErasureFollowUps = true
	return nil
}

func receiverErasureFollowUpsAvailable(ctx context.Context, query interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (bool, error) {
	var count int
	if err := query.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='account_erasure_follow_ups'`).Scan(&count); err != nil {
		return false, errors.New("inspect account erasure follow-up schema")
	}
	return count == 1, nil
}

func expectedErasureFollowUps(ctx context.Context, query erasureFollowUpQuery) ([]erasureFollowUpExpected, error) {
	rows, err := query.QueryContext(ctx, `SELECT batch_id, content_digest, body, received_at FROM received_batches ORDER BY receiver_sequence`)
	if err != nil {
		return nil, errors.New("read retained batches for account erasure follow-up ledger")
	}
	defer rows.Close()
	result := make([]erasureFollowUpExpected, 0)
	for rows.Next() {
		var batchID, contentDigest string
		var body []byte
		var receivedAt int64
		if err := rows.Scan(&batchID, &contentDigest, &body, &receivedAt); err != nil {
			return nil, errors.New("read retained batch for account erasure follow-up ledger")
		}
		batch, _, err := validateReceivedBatch(body, contentDigest, batchID)
		if err != nil {
			return nil, errors.New("retained batch is invalid for account erasure follow-up ledger")
		}
		for eventIndex, event := range batch.Events {
			if event.Scope != "account" || event.Category != "lifecycle" || event.Code != "account_erasure_applied" || event.Outcome != "success" {
				continue
			}
			result = append(result, erasureFollowUpExpected{
				sequence: int64(len(result) + 1), id: erasureFollowUpID(batchID, eventIndex), batchID: batchID,
				eventIndex: eventIndex, occurredAtNS: event.OccurredAt.UnixNano(), receivedAt: receivedAt,
			})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, errors.New("read retained batches for account erasure follow-up ledger")
	}
	return result, nil
}

func validateErasureFollowUps(ctx context.Context, query erasureFollowUpQuery, expected []erasureFollowUpExpected) error {
	rows, err := query.QueryContext(ctx, `SELECT follow_up_id, follow_up_sequence, batch_id, event_index, occurred_at_ns,
		received_at, state, disposition, evidence_sha256, recorded_at
		FROM account_erasure_follow_ups ORDER BY follow_up_sequence`)
	if err != nil {
		return errors.New("read account erasure follow-up ledger")
	}
	defer rows.Close()
	index := 0
	for rows.Next() {
		var id, batchID, state string
		var sequence, occurredAtNS, receivedAt int64
		var eventIndex int
		var disposition, evidence sql.NullString
		var recordedAt sql.NullInt64
		if err := rows.Scan(&id, &sequence, &batchID, &eventIndex, &occurredAtNS, &receivedAt, &state, &disposition, &evidence, &recordedAt); err != nil {
			return errors.New("read account erasure follow-up ledger")
		}
		if index >= len(expected) {
			return errors.New("account erasure follow-up ledger has unexpected entries")
		}
		want := expected[index]
		if id != want.id || sequence != want.sequence || batchID != want.batchID || eventIndex != want.eventIndex ||
			occurredAtNS != want.occurredAtNS || receivedAt != want.receivedAt {
			return errors.New("account erasure follow-up ledger does not match retained batches")
		}
		if state == ErasureFollowUpOpen {
			if disposition.Valid || evidence.Valid || recordedAt.Valid {
				return errors.New("open account erasure follow-up has terminal fields")
			}
		} else if state == ErasureFollowUpRecorded {
			if !disposition.Valid || !validErasureDisposition(disposition.String) || !evidence.Valid || !validEvidenceSHA256(evidence.String) || !recordedAt.Valid || recordedAt.Int64 < receivedAt {
				return errors.New("recorded account erasure follow-up is invalid")
			}
		} else {
			return errors.New("account erasure follow-up state is invalid")
		}
		index++
	}
	if err := rows.Err(); err != nil {
		return errors.New("read account erasure follow-up ledger")
	}
	if index != len(expected) {
		return errors.New("account erasure follow-up ledger is incomplete")
	}
	return nil
}

func insertErasureFollowUps(ctx context.Context, tx *sql.Tx, batch Batch, receivedAt time.Time) error {
	var currentCount int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_erasure_follow_ups`).Scan(&currentCount); err != nil {
		return fmt.Errorf("%w: count account erasure follow-ups", ErrReceiverStorage)
	}
	for eventIndex, event := range batch.Events {
		if event.Scope != "account" || event.Category != "lifecycle" || event.Code != "account_erasure_applied" || event.Outcome != "success" {
			continue
		}
		currentCount++
		if _, err := tx.ExecContext(ctx, `INSERT INTO account_erasure_follow_ups(
			follow_up_id, follow_up_sequence, batch_id, event_index, occurred_at_ns, received_at, state
		) VALUES(?, ?, ?, ?, ?, ?, 'open')`, erasureFollowUpID(batch.BatchID, eventIndex), currentCount, batch.BatchID,
			eventIndex, event.OccurredAt.UnixNano(), receivedAt.Unix()); err != nil {
			return fmt.Errorf("%w: retain account erasure follow-up", ErrReceiverStorage)
		}
	}
	return nil
}

func (s *ReceiverStore) ListErasureFollowUps(ctx context.Context, afterSequence int64, limit int) (ErasureFollowUpList, error) {
	if s == nil || s.db == nil || !s.hasErasureFollowUps || afterSequence < 0 || limit < 1 || limit > MaxErasureFollowUpLimit {
		return ErasureFollowUpList{}, ErrErasureFollowUpInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ErasureFollowUpList{}, fmt.Errorf("%w: start account erasure follow-up snapshot", ErrReceiverStorage)
	}
	defer tx.Rollback()
	expected, err := expectedErasureFollowUps(ctx, tx)
	if err != nil {
		return ErasureFollowUpList{}, fmt.Errorf("%w: validate account erasure follow-up source", ErrReceiverStorage)
	}
	if err := validateErasureFollowUps(ctx, tx, expected); err != nil {
		return ErasureFollowUpList{}, fmt.Errorf("%w: validate account erasure follow-up ledger", ErrReceiverStorage)
	}
	result := ErasureFollowUpList{
		Format: ErasureFollowUpFormat, Version: ErasureFollowUpVersion, AfterSequence: afterSequence,
		ThroughSequence: afterSequence, Items: make([]ErasureFollowUp, 0, limit),
	}
	if err := tx.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN state='open' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN state='recorded' THEN 1 ELSE 0 END), 0)
		FROM account_erasure_follow_ups`).Scan(&result.OpenCount, &result.RecordedCount); err != nil {
		return ErasureFollowUpList{}, fmt.Errorf("%w: count account erasure follow-ups", ErrReceiverStorage)
	}
	rows, err := tx.QueryContext(ctx, `SELECT follow_up_sequence, follow_up_id, occurred_at_ns, received_at, state,
		disposition, evidence_sha256, recorded_at FROM account_erasure_follow_ups
		WHERE follow_up_sequence>? ORDER BY follow_up_sequence LIMIT ?`, afterSequence, limit+1)
	if err != nil {
		return ErasureFollowUpList{}, fmt.Errorf("%w: list account erasure follow-ups", ErrReceiverStorage)
	}
	defer rows.Close()
	for rows.Next() {
		var item ErasureFollowUp
		var occurredAtNS, receivedAt int64
		var disposition, evidence sql.NullString
		var recordedAt sql.NullInt64
		if err := rows.Scan(&item.Sequence, &item.FollowUpID, &occurredAtNS, &receivedAt, &item.State, &disposition, &evidence, &recordedAt); err != nil {
			return ErasureFollowUpList{}, fmt.Errorf("%w: read account erasure follow-up", ErrReceiverStorage)
		}
		if len(result.Items) == limit {
			result.HasMore = true
			break
		}
		item.OccurredAt = time.Unix(0, occurredAtNS).UTC()
		item.ReceivedAt = time.Unix(receivedAt, 0).UTC()
		if disposition.Valid {
			item.Disposition = disposition.String
		}
		if evidence.Valid {
			item.EvidenceSHA256 = evidence.String
		}
		if recordedAt.Valid {
			value := time.Unix(recordedAt.Int64, 0).UTC()
			item.RecordedAt = &value
		}
		result.Items = append(result.Items, item)
		result.ThroughSequence = item.Sequence
	}
	if err := rows.Err(); err != nil {
		return ErasureFollowUpList{}, fmt.Errorf("%w: list account erasure follow-ups", ErrReceiverStorage)
	}
	if err := rows.Close(); err != nil {
		return ErasureFollowUpList{}, fmt.Errorf("%w: close account erasure follow-up snapshot", ErrReceiverStorage)
	}
	if err := tx.Commit(); err != nil {
		return ErasureFollowUpList{}, fmt.Errorf("%w: commit account erasure follow-up snapshot", ErrReceiverStorage)
	}
	return result, nil
}

func (s *ReceiverStore) RecordErasureFollowUp(ctx context.Context, followUpID, disposition, evidenceSHA256 string) (ErasureFollowUp, bool, error) {
	if s == nil || s.db == nil || s.readOnly || !s.hasErasureFollowUps || !validErasureFollowUpID(followUpID) ||
		!validErasureDisposition(disposition) || !validEvidenceSHA256(evidenceSHA256) {
		return ErasureFollowUp{}, false, ErrErasureFollowUpInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ErasureFollowUp{}, false, fmt.Errorf("%w: start follow-up transaction", ErrReceiverStorage)
	}
	defer tx.Rollback()
	item, err := readErasureFollowUp(ctx, tx, followUpID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErasureFollowUp{}, false, ErrErasureFollowUpNotFound
	}
	if err != nil {
		return ErasureFollowUp{}, false, fmt.Errorf("%w: read account erasure follow-up", ErrReceiverStorage)
	}
	if item.State == ErasureFollowUpRecorded {
		if item.Disposition != disposition || item.EvidenceSHA256 != evidenceSHA256 {
			return ErasureFollowUp{}, false, ErrErasureFollowUpConflict
		}
		if err := tx.Commit(); err != nil {
			return ErasureFollowUp{}, false, fmt.Errorf("%w: commit duplicate follow-up", ErrReceiverStorage)
		}
		return item, true, nil
	}
	recordedAt := s.now().UTC().Truncate(time.Second)
	if recordedAt.Before(item.ReceivedAt) {
		return ErasureFollowUp{}, false, ErrErasureFollowUpInvalid
	}
	result, err := tx.ExecContext(ctx, `UPDATE account_erasure_follow_ups SET
		state='recorded', disposition=?, evidence_sha256=?, recorded_at=?
		WHERE follow_up_id=? AND state='open'`, disposition, evidenceSHA256, recordedAt.Unix(), followUpID)
	if err != nil {
		return ErasureFollowUp{}, false, fmt.Errorf("%w: record account erasure follow-up", ErrReceiverStorage)
	}
	if changed, err := result.RowsAffected(); err != nil || changed != 1 {
		return ErasureFollowUp{}, false, ErrErasureFollowUpConflict
	}
	item.State, item.Disposition, item.EvidenceSHA256, item.RecordedAt = ErasureFollowUpRecorded, disposition, evidenceSHA256, &recordedAt
	if err := tx.Commit(); err != nil {
		return ErasureFollowUp{}, false, fmt.Errorf("%w: commit account erasure follow-up", ErrReceiverStorage)
	}
	return item, false, nil
}

// DigestErasureFollowUpEvidenceFile reads one bounded owner-private regular
// file and returns only its digest. The contents and path are never retained.
func DigestErasureFollowUpEvidenceFile(path string) (string, error) {
	data, err := readRegularFile(path, maxErasureFollowUpEvidenceBytes, true)
	if err != nil {
		return "", ErrErasureFollowUpInvalid
	}
	digest := sha256.Sum256(data)
	return "sha256-" + base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

func readErasureFollowUp(ctx context.Context, query interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, followUpID string) (ErasureFollowUp, error) {
	var item ErasureFollowUp
	var occurredAtNS, receivedAt int64
	var disposition, evidence sql.NullString
	var recordedAt sql.NullInt64
	err := query.QueryRowContext(ctx, `SELECT follow_up_sequence, follow_up_id, occurred_at_ns, received_at, state,
		disposition, evidence_sha256, recorded_at FROM account_erasure_follow_ups WHERE follow_up_id=?`, followUpID).
		Scan(&item.Sequence, &item.FollowUpID, &occurredAtNS, &receivedAt, &item.State, &disposition, &evidence, &recordedAt)
	if err != nil {
		return ErasureFollowUp{}, err
	}
	item.OccurredAt, item.ReceivedAt = time.Unix(0, occurredAtNS).UTC(), time.Unix(receivedAt, 0).UTC()
	if disposition.Valid {
		item.Disposition = disposition.String
	}
	if evidence.Valid {
		item.EvidenceSHA256 = evidence.String
	}
	if recordedAt.Valid {
		value := time.Unix(recordedAt.Int64, 0).UTC()
		item.RecordedAt = &value
	}
	return item, nil
}

func erasureFollowUpID(batchID string, eventIndex int) string {
	hash := sha256.New()
	writeLengthValue(hash, []byte("openfield-account-erasure-follow-up-v1"))
	writeLengthValue(hash, []byte(batchID))
	writeLengthValue(hash, int64Bytes(int64(eventIndex)))
	return "followup-sha256-" + base64.RawURLEncoding.EncodeToString(hash.Sum(nil))
}

// DeriveErasureFollowUpID lets a receiver-side integration correlate a batch
// event with the opaque ledger item without exposing the event subject.
func DeriveErasureFollowUpID(batchID string, eventIndex int) (string, error) {
	if !validBatchID(batchID) || eventIndex < 0 || eventIndex >= maxDeliveryBatchSize {
		return "", ErrErasureFollowUpInvalid
	}
	return erasureFollowUpID(batchID, eventIndex), nil
}

func validErasureFollowUpID(value string) bool {
	const prefix = "followup-sha256-"
	if len(value) <= len(prefix) || value[:len(prefix)] != prefix {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value[len(prefix):])
	return err == nil && len(decoded) == sha256.Size
}

func validErasureDisposition(value string) bool {
	return value == ErasureDispositionDeletedOrAnonymized || value == ErasureDispositionRetainedUnderPolicy || value == ErasureDispositionNotFound
}

func validEvidenceSHA256(value string) bool {
	const prefix = "sha256-"
	if len(value) <= len(prefix) || value[:len(prefix)] != prefix {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value[len(prefix):])
	return err == nil && len(decoded) == sha256.Size
}
