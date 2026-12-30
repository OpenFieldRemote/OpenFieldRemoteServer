package securitynotify

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	ErasureFollowUpCorrectionListFormat  = "openfield-account-erasure-follow-up-correction-list"
	ErasureFollowUpCorrectionListVersion = 1
	MaxErasureFollowUpCorrections        = 262144

	ErasureCorrectionOperatorError          = "operator-error"
	ErasureCorrectionSupersededEvidence     = "superseded-evidence"
	ErasureCorrectionPolicyReclassification = "policy-reclassification"
)

// ErasureFollowUpCorrection is one immutable correction to a recorded
// follow-up. Revision is continuous per follow-up; Sequence is continuous
// across the correction ledger.
type ErasureFollowUpCorrection struct {
	Sequence             int64     `json:"sequence"`
	CorrectionID         string    `json:"correctionId"`
	FollowUpID           string    `json:"followUpId"`
	Revision             int64     `json:"revision"`
	PreviousCorrectionID string    `json:"previousCorrectionId,omitempty"`
	Reason               string    `json:"reason"`
	Disposition          string    `json:"disposition"`
	EvidenceSHA256       string    `json:"evidenceSha256"`
	RecordedAt           time.Time `json:"recordedAt"`
}

type ErasureFollowUpEffectiveState struct {
	Revision       int64     `json:"revision"`
	CorrectionID   string    `json:"correctionId,omitempty"`
	Disposition    string    `json:"disposition"`
	EvidenceSHA256 string    `json:"evidenceSha256"`
	RecordedAt     time.Time `json:"recordedAt"`
}

// ErasureFollowUpCorrectionList deliberately presents both the immutable base
// declaration and the effective declaration. Consumers must not mistake the
// latest correction for an overwrite of the original record.
type ErasureFollowUpCorrectionList struct {
	Format          string                        `json:"format"`
	Version         int                           `json:"version"`
	FollowUpID      string                        `json:"followUpId"`
	Base            ErasureFollowUpEffectiveState `json:"base"`
	Effective       ErasureFollowUpEffectiveState `json:"effective"`
	AfterRevision   int64                         `json:"afterRevision"`
	ThroughRevision int64                         `json:"throughRevision"`
	HasMore         bool                          `json:"hasMore"`
	Corrections     []ErasureFollowUpCorrection   `json:"corrections"`
}

type erasureCorrectionHead struct {
	revision    int64
	id          string
	disposition string
	evidence    string
	recordedAt  int64
}

func (s *ReceiverStore) ensureErasureFollowUpCorrections(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS account_erasure_follow_up_corrections (
		correction_id TEXT PRIMARY KEY,
		correction_sequence INTEGER NOT NULL UNIQUE CHECK(correction_sequence >= 1),
		follow_up_id TEXT NOT NULL REFERENCES account_erasure_follow_ups(follow_up_id) ON DELETE RESTRICT,
		revision INTEGER NOT NULL CHECK(revision >= 1),
		previous_correction_id TEXT UNIQUE,
		reason TEXT NOT NULL CHECK(reason IN ('operator-error', 'superseded-evidence', 'policy-reclassification')),
		disposition TEXT NOT NULL CHECK(disposition IN ('deleted-or-anonymized', 'retained-under-policy', 'not-found')),
		evidence_sha256 TEXT NOT NULL,
		recorded_at INTEGER NOT NULL,
		UNIQUE(follow_up_id, revision),
		CHECK((revision=1 AND previous_correction_id IS NULL) OR (revision>1 AND previous_correction_id IS NOT NULL))
	)`); err != nil {
		return errors.New("create account erasure follow-up correction ledger")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("start account erasure follow-up correction validation")
	}
	defer tx.Rollback()
	expected, err := expectedErasureFollowUps(ctx, tx)
	if err != nil {
		return err
	}
	if err := validateErasureFollowUps(ctx, tx, expected); err != nil {
		return err
	}
	if err := validateErasureFollowUpCorrections(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return errors.New("commit account erasure follow-up correction validation")
	}
	s.hasErasureFollowUpCorrections = true
	return nil
}

func receiverErasureFollowUpCorrectionsAvailable(ctx context.Context, query interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (bool, error) {
	var count int
	if err := query.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='account_erasure_follow_up_corrections'`).Scan(&count); err != nil {
		return false, errors.New("inspect account erasure follow-up correction schema")
	}
	return count == 1, nil
}

func validateErasureFollowUpCorrections(ctx context.Context, query erasureFollowUpQuery) error {
	rows, err := query.QueryContext(ctx, `SELECT c.correction_sequence, c.correction_id, c.follow_up_id, c.revision,
		c.previous_correction_id, c.reason, c.disposition, c.evidence_sha256, c.recorded_at,
		f.state, f.recorded_at
		FROM account_erasure_follow_up_corrections c
		JOIN account_erasure_follow_ups f ON f.follow_up_id=c.follow_up_id
		ORDER BY c.correction_sequence`)
	if err != nil {
		return errors.New("read account erasure follow-up correction ledger")
	}
	defer rows.Close()
	heads := make(map[string]erasureCorrectionHead)
	var sequence int64
	for rows.Next() {
		var correction ErasureFollowUpCorrection
		var previous sql.NullString
		var recordedAt, baseRecordedAt int64
		var baseState string
		if err := rows.Scan(&correction.Sequence, &correction.CorrectionID, &correction.FollowUpID, &correction.Revision,
			&previous, &correction.Reason, &correction.Disposition, &correction.EvidenceSHA256, &recordedAt,
			&baseState, &baseRecordedAt); err != nil {
			return errors.New("read account erasure follow-up correction ledger")
		}
		sequence++
		if sequence > MaxErasureFollowUpCorrections || correction.Sequence != sequence ||
			!validErasureFollowUpID(correction.FollowUpID) || !validErasureCorrectionID(correction.CorrectionID) ||
			!validErasureCorrectionReason(correction.Reason) || !validErasureDisposition(correction.Disposition) ||
			!validEvidenceSHA256(correction.EvidenceSHA256) || baseState != ErasureFollowUpRecorded ||
			recordedAt < baseRecordedAt {
			return errors.New("account erasure follow-up correction is invalid")
		}
		head := heads[correction.FollowUpID]
		if correction.Revision != head.revision+1 || (correction.Revision == 1 && previous.Valid) ||
			(correction.Revision > 1 && (!previous.Valid || previous.String != head.id || recordedAt < head.recordedAt)) {
			return errors.New("account erasure follow-up correction chain is invalid")
		}
		previousID := ""
		if previous.Valid {
			previousID = previous.String
		}
		if correction.CorrectionID != erasureFollowUpCorrectionID(correction.FollowUpID, correction.Revision, previousID,
			correction.Reason, correction.Disposition, correction.EvidenceSHA256) {
			return errors.New("account erasure follow-up correction identity is invalid")
		}
		heads[correction.FollowUpID] = erasureCorrectionHead{
			revision: correction.Revision, id: correction.CorrectionID, disposition: correction.Disposition,
			evidence: correction.EvidenceSHA256, recordedAt: recordedAt,
		}
	}
	if err := rows.Err(); err != nil {
		return errors.New("read account erasure follow-up correction ledger")
	}
	return nil
}

func (s *ReceiverStore) CorrectErasureFollowUp(ctx context.Context, followUpID string, expectedRevision int64,
	reason, disposition, evidenceSHA256 string) (ErasureFollowUpCorrection, bool, error) {
	if s == nil || s.db == nil || s.readOnly || !s.hasErasureFollowUps || !s.hasErasureFollowUpCorrections ||
		!validErasureFollowUpID(followUpID) || expectedRevision < 0 || !validErasureCorrectionReason(reason) ||
		!validErasureDisposition(disposition) || !validEvidenceSHA256(evidenceSHA256) {
		return ErasureFollowUpCorrection{}, false, ErrErasureFollowUpInvalid
	}
	connection, err := s.db.Conn(ctx)
	if err != nil {
		return ErasureFollowUpCorrection{}, false, fmt.Errorf("%w: reserve follow-up correction connection", ErrReceiverStorage)
	}
	defer connection.Close()
	if _, err := connection.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return ErasureFollowUpCorrection{}, false, fmt.Errorf("%w: start follow-up correction transaction", ErrReceiverStorage)
	}
	defer connection.ExecContext(context.Background(), "ROLLBACK")
	expected, err := expectedErasureFollowUps(ctx, connection)
	if err != nil || validateErasureFollowUps(ctx, connection, expected) != nil || validateErasureFollowUpCorrections(ctx, connection) != nil {
		return ErasureFollowUpCorrection{}, false, fmt.Errorf("%w: validate account erasure follow-up correction source", ErrReceiverStorage)
	}
	base, err := readErasureFollowUp(ctx, connection, followUpID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErasureFollowUpCorrection{}, false, ErrErasureFollowUpNotFound
	}
	if err != nil {
		return ErasureFollowUpCorrection{}, false, fmt.Errorf("%w: read account erasure follow-up", ErrReceiverStorage)
	}
	if base.State != ErasureFollowUpRecorded || base.RecordedAt == nil {
		return ErasureFollowUpCorrection{}, false, ErrErasureFollowUpConflict
	}
	head, err := readErasureCorrectionHead(ctx, connection, followUpID)
	if err != nil {
		return ErasureFollowUpCorrection{}, false, fmt.Errorf("%w: read account erasure follow-up correction head", ErrReceiverStorage)
	}
	previousID := ""
	if expectedRevision > 0 {
		var previousRevision int64
		if err := connection.QueryRowContext(ctx, `SELECT revision, correction_id FROM account_erasure_follow_up_corrections
			WHERE follow_up_id=? AND revision=?`, followUpID, expectedRevision).Scan(&previousRevision, &previousID); err != nil || previousRevision != expectedRevision {
			return ErasureFollowUpCorrection{}, false, ErrErasureFollowUpConflict
		}
	}
	revision := expectedRevision + 1
	id := erasureFollowUpCorrectionID(followUpID, revision, previousID, reason, disposition, evidenceSHA256)
	if head.revision != expectedRevision {
		if head.revision == revision && head.id == id && head.disposition == disposition && head.evidence == evidenceSHA256 {
			item, err := readErasureFollowUpCorrection(ctx, connection, id)
			if err != nil {
				return ErasureFollowUpCorrection{}, false, fmt.Errorf("%w: read duplicate follow-up correction", ErrReceiverStorage)
			}
			if _, err := connection.ExecContext(ctx, "COMMIT"); err != nil {
				return ErasureFollowUpCorrection{}, false, fmt.Errorf("%w: commit duplicate follow-up correction", ErrReceiverStorage)
			}
			return item, true, nil
		}
		return ErasureFollowUpCorrection{}, false, ErrErasureFollowUpConflict
	}
	var count int64
	if err := connection.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_erasure_follow_up_corrections`).Scan(&count); err != nil {
		return ErasureFollowUpCorrection{}, false, fmt.Errorf("%w: count account erasure follow-up corrections", ErrReceiverStorage)
	}
	if count >= MaxErasureFollowUpCorrections {
		return ErasureFollowUpCorrection{}, false, fmt.Errorf("%w: correction ledger capacity reached", ErrReceiverStorage)
	}
	recordedAt := s.now().UTC().Truncate(time.Second)
	minimum := base.RecordedAt.Unix()
	if head.revision > 0 {
		minimum = head.recordedAt
	}
	if recordedAt.Unix() < minimum {
		return ErasureFollowUpCorrection{}, false, ErrErasureFollowUpInvalid
	}
	var previous any
	if previousID != "" {
		previous = previousID
	}
	_, err = connection.ExecContext(ctx, `INSERT INTO account_erasure_follow_up_corrections(
		correction_id, correction_sequence, follow_up_id, revision, previous_correction_id, reason, disposition, evidence_sha256, recorded_at
	) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`, id, count+1, followUpID, revision, previous, reason, disposition, evidenceSHA256, recordedAt.Unix())
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "constraint") {
			return ErasureFollowUpCorrection{}, false, ErrErasureFollowUpConflict
		}
		return ErasureFollowUpCorrection{}, false, fmt.Errorf("%w: append account erasure follow-up correction", ErrReceiverStorage)
	}
	item := ErasureFollowUpCorrection{
		Sequence: count + 1, CorrectionID: id, FollowUpID: followUpID, Revision: revision,
		PreviousCorrectionID: previousID, Reason: reason, Disposition: disposition,
		EvidenceSHA256: evidenceSHA256, RecordedAt: recordedAt,
	}
	if _, err := connection.ExecContext(ctx, "COMMIT"); err != nil {
		return ErasureFollowUpCorrection{}, false, fmt.Errorf("%w: commit account erasure follow-up correction", ErrReceiverStorage)
	}
	return item, false, nil
}

func (s *ReceiverStore) ListErasureFollowUpCorrections(ctx context.Context, followUpID string, afterRevision int64,
	limit int) (ErasureFollowUpCorrectionList, error) {
	if s == nil || s.db == nil || !s.hasErasureFollowUps || !s.hasErasureFollowUpCorrections ||
		!validErasureFollowUpID(followUpID) || afterRevision < 0 || limit < 1 || limit > MaxErasureFollowUpLimit {
		return ErasureFollowUpCorrectionList{}, ErrErasureFollowUpInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ErasureFollowUpCorrectionList{}, fmt.Errorf("%w: start follow-up correction snapshot", ErrReceiverStorage)
	}
	defer tx.Rollback()
	expected, err := expectedErasureFollowUps(ctx, tx)
	if err != nil || validateErasureFollowUps(ctx, tx, expected) != nil || validateErasureFollowUpCorrections(ctx, tx) != nil {
		return ErasureFollowUpCorrectionList{}, fmt.Errorf("%w: validate account erasure follow-up correction ledger", ErrReceiverStorage)
	}
	base, err := readErasureFollowUp(ctx, tx, followUpID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErasureFollowUpCorrectionList{}, ErrErasureFollowUpNotFound
	}
	if err != nil {
		return ErasureFollowUpCorrectionList{}, fmt.Errorf("%w: read account erasure follow-up", ErrReceiverStorage)
	}
	if base.State != ErasureFollowUpRecorded || base.RecordedAt == nil {
		return ErasureFollowUpCorrectionList{}, ErrErasureFollowUpConflict
	}
	head, err := readErasureCorrectionHead(ctx, tx, followUpID)
	if err != nil {
		return ErasureFollowUpCorrectionList{}, fmt.Errorf("%w: read correction head", ErrReceiverStorage)
	}
	if afterRevision > head.revision {
		return ErasureFollowUpCorrectionList{}, ErrErasureFollowUpInvalid
	}
	baseState := ErasureFollowUpEffectiveState{
		Revision: 0, Disposition: base.Disposition, EvidenceSHA256: base.EvidenceSHA256, RecordedAt: *base.RecordedAt,
	}
	result := ErasureFollowUpCorrectionList{
		Format: ErasureFollowUpCorrectionListFormat, Version: ErasureFollowUpCorrectionListVersion,
		FollowUpID: followUpID, Base: baseState, Effective: baseState, AfterRevision: afterRevision,
		ThroughRevision: afterRevision, Corrections: make([]ErasureFollowUpCorrection, 0, limit),
	}
	if head.revision > 0 {
		result.Effective = ErasureFollowUpEffectiveState{
			Revision: head.revision, CorrectionID: head.id, Disposition: head.disposition,
			EvidenceSHA256: head.evidence, RecordedAt: time.Unix(head.recordedAt, 0).UTC(),
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT correction_sequence, correction_id, follow_up_id, revision,
		previous_correction_id, reason, disposition, evidence_sha256, recorded_at
		FROM account_erasure_follow_up_corrections WHERE follow_up_id=? AND revision>?
		ORDER BY revision LIMIT ?`, followUpID, afterRevision, limit+1)
	if err != nil {
		return ErasureFollowUpCorrectionList{}, fmt.Errorf("%w: list account erasure follow-up corrections", ErrReceiverStorage)
	}
	defer rows.Close()
	for rows.Next() {
		item, err := scanErasureFollowUpCorrection(rows)
		if err != nil {
			return ErasureFollowUpCorrectionList{}, fmt.Errorf("%w: read account erasure follow-up correction", ErrReceiverStorage)
		}
		if len(result.Corrections) == limit {
			result.HasMore = true
			break
		}
		result.Corrections = append(result.Corrections, item)
		result.ThroughRevision = item.Revision
	}
	if err := rows.Err(); err != nil {
		return ErasureFollowUpCorrectionList{}, fmt.Errorf("%w: list account erasure follow-up corrections", ErrReceiverStorage)
	}
	if err := rows.Close(); err != nil {
		return ErasureFollowUpCorrectionList{}, fmt.Errorf("%w: close account erasure follow-up correction snapshot", ErrReceiverStorage)
	}
	if err := tx.Commit(); err != nil {
		return ErasureFollowUpCorrectionList{}, fmt.Errorf("%w: commit account erasure follow-up correction snapshot", ErrReceiverStorage)
	}
	return result, nil
}

func readErasureCorrectionHead(ctx context.Context, query erasureFollowUpQuery, followUpID string) (erasureCorrectionHead, error) {
	var head erasureCorrectionHead
	err := query.QueryRowContext(ctx, `SELECT revision, correction_id, disposition, evidence_sha256, recorded_at
		FROM account_erasure_follow_up_corrections WHERE follow_up_id=? ORDER BY revision DESC LIMIT 1`, followUpID).
		Scan(&head.revision, &head.id, &head.disposition, &head.evidence, &head.recordedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return erasureCorrectionHead{}, nil
	}
	return head, err
}

func readErasureFollowUpCorrection(ctx context.Context, query erasureFollowUpQuery, correctionID string) (ErasureFollowUpCorrection, error) {
	row := query.QueryRowContext(ctx, `SELECT correction_sequence, correction_id, follow_up_id, revision,
		previous_correction_id, reason, disposition, evidence_sha256, recorded_at
		FROM account_erasure_follow_up_corrections WHERE correction_id=?`, correctionID)
	return scanErasureFollowUpCorrection(row)
}

type erasureCorrectionScanner interface {
	Scan(...any) error
}

func scanErasureFollowUpCorrection(scanner erasureCorrectionScanner) (ErasureFollowUpCorrection, error) {
	var item ErasureFollowUpCorrection
	var previous sql.NullString
	var recordedAt int64
	if err := scanner.Scan(&item.Sequence, &item.CorrectionID, &item.FollowUpID, &item.Revision, &previous,
		&item.Reason, &item.Disposition, &item.EvidenceSHA256, &recordedAt); err != nil {
		return ErasureFollowUpCorrection{}, err
	}
	if previous.Valid {
		item.PreviousCorrectionID = previous.String
	}
	item.RecordedAt = time.Unix(recordedAt, 0).UTC()
	return item, nil
}

func erasureFollowUpCorrectionID(followUpID string, revision int64, previousID, reason, disposition, evidenceSHA256 string) string {
	hash := sha256.New()
	writeLengthValue(hash, []byte("openfield-account-erasure-follow-up-correction-v1"))
	writeLengthValue(hash, []byte(followUpID))
	writeLengthValue(hash, int64Bytes(revision))
	writeLengthValue(hash, []byte(previousID))
	writeLengthValue(hash, []byte(reason))
	writeLengthValue(hash, []byte(disposition))
	writeLengthValue(hash, []byte(evidenceSHA256))
	return "correction-sha256-" + base64.RawURLEncoding.EncodeToString(hash.Sum(nil))
}

func validErasureCorrectionID(value string) bool {
	const prefix = "correction-sha256-"
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value[len(prefix):])
	return err == nil && len(decoded) == sha256.Size
}

func validErasureCorrectionReason(value string) bool {
	return value == ErasureCorrectionOperatorError || value == ErasureCorrectionSupersededEvidence ||
		value == ErasureCorrectionPolicyReclassification
}
