package securitynotify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

const (
	ErasureFollowUpSnapshotFormat   = "openfield-account-erasure-follow-up-snapshot"
	ErasureFollowUpSnapshotVersion  = 1
	MaxErasureFollowUpSnapshotItems = 32768
)

type erasureFollowUpSnapshotPayload struct {
	Format           string            `json:"format"`
	Version          int               `json:"version"`
	SnapshotSequence int64             `json:"snapshotSequence"`
	OpenCount        int64             `json:"openCount"`
	RecordedCount    int64             `json:"recordedCount"`
	ItemCount        int               `json:"itemCount"`
	ItemsSHA256      string            `json:"itemsSha256"`
	Items            []ErasureFollowUp `json:"items"`
}

// ErasureFollowUpSnapshotSummary is safe for routine CLI output. It omits
// follow-up IDs, timestamps, dispositions, evidence digests, and file paths.
type ErasureFollowUpSnapshotSummary struct {
	Format             string `json:"format"`
	Version            int    `json:"version"`
	SnapshotSequence   int64  `json:"snapshotSequence"`
	OpenCount          int64  `json:"openCount"`
	RecordedCount      int64  `json:"recordedCount"`
	ItemCount          int    `json:"itemCount"`
	ItemsSHA256        string `json:"itemsSha256"`
	FileSHA256         string `json:"fileSha256"`
	PayloadSHA256      string `json:"payloadSha256"`
	SignatureAlgorithm string `json:"signatureAlgorithm"`
	SigningKeyID       string `json:"signingKeyId"`
	SignatureVerified  bool   `json:"signatureVerified"`
	SignatureTrusted   bool   `json:"signatureTrusted"`
}

// CreateErasureFollowUpSnapshot validates the retained source and complete
// ledger in one read transaction, then signs one bounded canonical snapshot.
func (s *ReceiverStore) CreateErasureFollowUpSnapshot(ctx context.Context, signer *auditexport.Signer) ([]byte, ErasureFollowUpSnapshotSummary, error) {
	if s == nil || s.db == nil || !s.readOnly || !s.hasErasureFollowUps || signer == nil || signer.KeyID() == "" {
		return nil, ErasureFollowUpSnapshotSummary{}, ErrErasureFollowUpInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, ErasureFollowUpSnapshotSummary{}, fmt.Errorf("%w: start account erasure follow-up signed snapshot", ErrReceiverStorage)
	}
	defer tx.Rollback()
	expected, err := expectedErasureFollowUps(ctx, tx)
	if err != nil {
		return nil, ErasureFollowUpSnapshotSummary{}, fmt.Errorf("%w: validate account erasure follow-up snapshot source", ErrReceiverStorage)
	}
	if len(expected) > MaxErasureFollowUpSnapshotItems {
		return nil, ErasureFollowUpSnapshotSummary{}, ErrErasureFollowUpInvalid
	}
	if err := validateErasureFollowUps(ctx, tx, expected); err != nil {
		return nil, ErasureFollowUpSnapshotSummary{}, fmt.Errorf("%w: validate account erasure follow-up snapshot ledger", ErrReceiverStorage)
	}
	if s.hasErasureFollowUpCorrections {
		if err := validateErasureFollowUpCorrections(ctx, tx); err != nil {
			return nil, ErasureFollowUpSnapshotSummary{}, fmt.Errorf("%w: validate account erasure follow-up correction ledger", ErrReceiverStorage)
		}
	}
	items, openCount, recordedCount, err := readErasureFollowUpSnapshotItems(ctx, tx)
	if err != nil {
		return nil, ErasureFollowUpSnapshotSummary{}, err
	}
	itemsJSON, itemsSHA256 := erasureFollowUpSnapshotItemsDigest(items)
	if itemsJSON == nil {
		return nil, ErasureFollowUpSnapshotSummary{}, fmt.Errorf("%w: encode account erasure follow-up snapshot items", ErrReceiverStorage)
	}
	payload := erasureFollowUpSnapshotPayload{
		Format: ErasureFollowUpSnapshotFormat, Version: ErasureFollowUpSnapshotVersion,
		SnapshotSequence: int64(len(items)), OpenCount: openCount, RecordedCount: recordedCount,
		ItemCount: len(items), ItemsSHA256: itemsSHA256, Items: items,
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, ErasureFollowUpSnapshotSummary{}, fmt.Errorf("%w: encode account erasure follow-up snapshot", ErrReceiverStorage)
	}
	envelope, err := signer.Wrap(payloadJSON)
	if err != nil {
		return nil, ErasureFollowUpSnapshotSummary{}, errors.New("sign account erasure follow-up snapshot")
	}
	summary, err := VerifyErasureFollowUpSnapshot(envelope, []auditexport.TrustKey{signer.TrustKey()})
	if err != nil {
		return nil, ErasureFollowUpSnapshotSummary{}, errors.New("self-verify account erasure follow-up snapshot")
	}
	if err := tx.Commit(); err != nil {
		return nil, ErasureFollowUpSnapshotSummary{}, fmt.Errorf("%w: finish account erasure follow-up signed snapshot", ErrReceiverStorage)
	}
	summary.SignatureTrusted = false
	return envelope, summary, nil
}

func readErasureFollowUpSnapshotItems(ctx context.Context, query erasureFollowUpQuery) ([]ErasureFollowUp, int64, int64, error) {
	rows, err := query.QueryContext(ctx, `SELECT follow_up_sequence, follow_up_id, occurred_at_ns, received_at, state,
		disposition, evidence_sha256, recorded_at FROM account_erasure_follow_ups
		ORDER BY follow_up_sequence LIMIT ?`, MaxErasureFollowUpSnapshotItems+1)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("%w: read account erasure follow-up snapshot", ErrReceiverStorage)
	}
	defer rows.Close()
	items := make([]ErasureFollowUp, 0)
	var openCount, recordedCount int64
	for rows.Next() {
		if len(items) == MaxErasureFollowUpSnapshotItems {
			return nil, 0, 0, ErrErasureFollowUpInvalid
		}
		var item ErasureFollowUp
		var occurredAtNS, receivedAt int64
		var disposition, evidence sql.NullString
		var recordedAt sql.NullInt64
		if err := rows.Scan(&item.Sequence, &item.FollowUpID, &occurredAtNS, &receivedAt, &item.State, &disposition, &evidence, &recordedAt); err != nil {
			return nil, 0, 0, fmt.Errorf("%w: decode account erasure follow-up snapshot", ErrReceiverStorage)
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
		if item.State == ErasureFollowUpOpen {
			openCount++
		} else {
			recordedCount++
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, 0, fmt.Errorf("%w: read account erasure follow-up snapshot", ErrReceiverStorage)
	}
	if err := rows.Close(); err != nil {
		return nil, 0, 0, fmt.Errorf("%w: close account erasure follow-up snapshot", ErrReceiverStorage)
	}
	return items, openCount, recordedCount, nil
}

func VerifyErasureFollowUpSnapshot(data []byte, trusted []auditexport.TrustKey) (ErasureFollowUpSnapshotSummary, error) {
	signed, err := auditexport.VerifySignedPayload(data, trusted)
	if err != nil {
		return ErasureFollowUpSnapshotSummary{}, errors.New("verify account erasure follow-up snapshot signature")
	}
	var payload erasureFollowUpSnapshotPayload
	decoder := json.NewDecoder(bytes.NewReader(signed.Payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return ErasureFollowUpSnapshotSummary{}, ErrErasureFollowUpInvalid
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ErasureFollowUpSnapshotSummary{}, ErrErasureFollowUpInvalid
	}
	canonical, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(canonical, signed.Payload) || payload.Format != ErasureFollowUpSnapshotFormat ||
		payload.Version != ErasureFollowUpSnapshotVersion || payload.Items == nil || payload.ItemCount != len(payload.Items) ||
		payload.ItemCount < 0 || payload.ItemCount > MaxErasureFollowUpSnapshotItems || payload.SnapshotSequence != int64(payload.ItemCount) ||
		payload.OpenCount < 0 || payload.RecordedCount < 0 || payload.OpenCount+payload.RecordedCount != int64(payload.ItemCount) {
		return ErasureFollowUpSnapshotSummary{}, ErrErasureFollowUpInvalid
	}
	itemsJSON, itemsSHA256 := erasureFollowUpSnapshotItemsDigest(payload.Items)
	if itemsJSON == nil || payload.ItemsSHA256 != itemsSHA256 || !validErasureFollowUpSnapshotSHA256(payload.ItemsSHA256) {
		return ErasureFollowUpSnapshotSummary{}, ErrErasureFollowUpInvalid
	}
	openCount, recordedCount := int64(0), int64(0)
	seen := make(map[string]struct{}, len(payload.Items))
	for index, item := range payload.Items {
		if !validErasureFollowUpSnapshotItem(item, int64(index+1)) {
			return ErasureFollowUpSnapshotSummary{}, ErrErasureFollowUpInvalid
		}
		if _, exists := seen[item.FollowUpID]; exists {
			return ErasureFollowUpSnapshotSummary{}, ErrErasureFollowUpInvalid
		}
		seen[item.FollowUpID] = struct{}{}
		if item.State == ErasureFollowUpOpen {
			openCount++
		} else {
			recordedCount++
		}
	}
	if payload.OpenCount != openCount || payload.RecordedCount != recordedCount {
		return ErasureFollowUpSnapshotSummary{}, ErrErasureFollowUpInvalid
	}
	return ErasureFollowUpSnapshotSummary{
		Format: payload.Format, Version: payload.Version, SnapshotSequence: payload.SnapshotSequence,
		OpenCount: payload.OpenCount, RecordedCount: payload.RecordedCount, ItemCount: payload.ItemCount, ItemsSHA256: payload.ItemsSHA256,
		FileSHA256: "sha256-" + signed.FileSHA256, PayloadSHA256: "sha256-" + signed.PayloadSHA256,
		SignatureAlgorithm: signed.SignatureAlgorithm, SigningKeyID: signed.SignatureKeyID,
		SignatureVerified: true, SignatureTrusted: true,
	}, nil
}

func validErasureFollowUpSnapshotItem(item ErasureFollowUp, sequence int64) bool {
	if item.Sequence != sequence || !validErasureFollowUpID(item.FollowUpID) || item.OccurredAt.IsZero() ||
		item.OccurredAt.Location() != time.UTC || item.ReceivedAt.IsZero() || item.ReceivedAt.Location() != time.UTC || item.ReceivedAt.Nanosecond() != 0 {
		return false
	}
	switch item.State {
	case ErasureFollowUpOpen:
		return item.Disposition == "" && item.EvidenceSHA256 == "" && item.RecordedAt == nil
	case ErasureFollowUpRecorded:
		return validErasureDisposition(item.Disposition) && validEvidenceSHA256(item.EvidenceSHA256) && item.RecordedAt != nil &&
			!item.RecordedAt.IsZero() && item.RecordedAt.Location() == time.UTC && item.RecordedAt.Nanosecond() == 0 && !item.RecordedAt.Before(item.ReceivedAt)
	default:
		return false
	}
}

func erasureFollowUpSnapshotItemsDigest(items []ErasureFollowUp) ([]byte, string) {
	data, err := json.Marshal(items)
	if err != nil {
		return nil, ""
	}
	digest := sha256.Sum256(data)
	return data, "sha256-" + hex.EncodeToString(digest[:])
}

func validErasureFollowUpSnapshotSHA256(value string) bool {
	const prefix = "sha256-"
	if len(value) != len(prefix)+sha256.Size*2 || value[:len(prefix)] != prefix {
		return false
	}
	decoded, err := hex.DecodeString(value[len(prefix):])
	return err == nil && hex.EncodeToString(decoded) == value[len(prefix):]
}
