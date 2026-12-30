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
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	ReceiverExportFormat       = "openfield-security-event-export"
	ReceiverExportVersion      = 1
	DefaultReceiverExportLimit = 100
	MaxReceiverExportLimit     = 1000
	maxReceiverExportBytes     = 72 << 20
)

type ReceiverExportRecord struct {
	ReceiverSequence int64           `json:"receiverSequence"`
	ReceivedAt       time.Time       `json:"receivedAt"`
	ContentDigest    string          `json:"contentDigest"`
	Batch            json.RawMessage `json:"batch"`
}

type ReceiverExport struct {
	Format            string                 `json:"format"`
	Version           int                    `json:"version"`
	AfterSequence     int64                  `json:"afterSequence"`
	SnapshotHighWater int64                  `json:"snapshotHighWater"`
	ThroughSequence   int64                  `json:"throughSequence"`
	Truncated         bool                   `json:"truncated"`
	BatchCount        int                    `json:"batchCount"`
	EventCount        int                    `json:"eventCount"`
	BatchesSHA256     string                 `json:"batchesSha256"`
	Batches           []ReceiverExportRecord `json:"batches"`
}

// ReceiverExportSummary is safe for routine CLI output. It deliberately does
// not contain batch IDs, instance or subject pseudonyms, event bodies, or paths.
type ReceiverExportSummary struct {
	Format            string `json:"format"`
	Version           int    `json:"version"`
	AfterSequence     int64  `json:"afterSequence"`
	SnapshotHighWater int64  `json:"snapshotHighWater"`
	ThroughSequence   int64  `json:"throughSequence"`
	Truncated         bool   `json:"truncated"`
	BatchCount        int    `json:"batchCount"`
	EventCount        int    `json:"eventCount"`
	BatchesSHA256     string `json:"batchesSha256"`
}

func (s *ReceiverStore) ExportPage(ctx context.Context, afterSequence, snapshotHighWater int64, limit int) ([]byte, ReceiverExportSummary, error) {
	if s == nil || s.db == nil || !s.readOnly || !s.hasExportSequence || afterSequence < 0 || snapshotHighWater < -1 || limit < 1 || limit > MaxReceiverExportLimit {
		return nil, ReceiverExportSummary{}, ErrReceiverInvalid
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, ReceiverExportSummary{}, fmt.Errorf("%w: start export snapshot", ErrReceiverStorage)
	}
	defer tx.Rollback()
	var currentHighWater int64
	if err := tx.QueryRowContext(ctx, `SELECT accepted_batches FROM receiver_state WHERE singleton=1`).Scan(&currentHighWater); err != nil {
		return nil, ReceiverExportSummary{}, fmt.Errorf("%w: read export high water", ErrReceiverStorage)
	}
	highWater := snapshotHighWater
	if highWater == -1 {
		highWater = currentHighWater
	}
	if afterSequence > highWater || highWater > currentHighWater {
		return nil, ReceiverExportSummary{}, ErrReceiverInvalid
	}
	rows, err := tx.QueryContext(ctx, `SELECT receiver_sequence, received_at, content_digest, body_sha256, body, event_count, batch_id
		FROM received_batches WHERE receiver_sequence>? AND receiver_sequence<=?
		ORDER BY receiver_sequence LIMIT ?`, afterSequence, highWater, limit)
	if err != nil {
		return nil, ReceiverExportSummary{}, fmt.Errorf("%w: read export batches", ErrReceiverStorage)
	}
	defer rows.Close()
	records := make([]ReceiverExportRecord, 0, limit)
	eventCount := 0
	expectedSequence := afterSequence + 1
	for rows.Next() {
		var sequence, receivedAtUnix int64
		var contentDigest, retainedBodySHA256, batchID string
		var body []byte
		var retainedEventCount int
		if err := rows.Scan(&sequence, &receivedAtUnix, &contentDigest, &retainedBodySHA256, &body, &retainedEventCount, &batchID); err != nil {
			return nil, ReceiverExportSummary{}, fmt.Errorf("%w: decode export batch", ErrReceiverStorage)
		}
		batch, bodySHA256, err := validateReceivedBatch(body, contentDigest, batchID)
		if err != nil || sequence != expectedSequence || receivedAtUnix < 1 || retainedBodySHA256 != bodySHA256 || retainedEventCount != len(batch.Events) {
			return nil, ReceiverExportSummary{}, fmt.Errorf("%w: retained export batch is invalid", ErrReceiverStorage)
		}
		records = append(records, ReceiverExportRecord{
			ReceiverSequence: sequence,
			ReceivedAt:       time.Unix(receivedAtUnix, 0).UTC(),
			ContentDigest:    contentDigest,
			Batch:            append(json.RawMessage(nil), body...),
		})
		eventCount += len(batch.Events)
		expectedSequence++
	}
	if err := rows.Err(); err != nil {
		return nil, ReceiverExportSummary{}, fmt.Errorf("%w: read export batches", ErrReceiverStorage)
	}
	if err := rows.Close(); err != nil {
		return nil, ReceiverExportSummary{}, fmt.Errorf("%w: close export batches", ErrReceiverStorage)
	}
	throughSequence := afterSequence
	if len(records) > 0 {
		throughSequence = records[len(records)-1].ReceiverSequence
	}
	recordsBytes, digest := receiverExportRecordsDigest(records)
	if recordsBytes == nil {
		return nil, ReceiverExportSummary{}, fmt.Errorf("%w: encode export records", ErrReceiverStorage)
	}
	export := ReceiverExport{
		Format: ReceiverExportFormat, Version: ReceiverExportVersion,
		AfterSequence: afterSequence, SnapshotHighWater: highWater, ThroughSequence: throughSequence, Truncated: throughSequence < highWater,
		BatchCount: len(records), EventCount: eventCount, BatchesSHA256: digest, Batches: records,
	}
	data, err := json.Marshal(export)
	if err != nil || len(data) > maxReceiverExportBytes {
		return nil, ReceiverExportSummary{}, fmt.Errorf("%w: encode export", ErrReceiverStorage)
	}
	if err := tx.Commit(); err != nil {
		return nil, ReceiverExportSummary{}, fmt.Errorf("%w: finish export snapshot", ErrReceiverStorage)
	}
	return data, receiverExportSummary(export), nil
}

func VerifyReceiverExport(data []byte) (ReceiverExportSummary, error) {
	if len(data) == 0 || len(data) > maxReceiverExportBytes {
		return ReceiverExportSummary{}, ErrReceiverInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var export ReceiverExport
	if err := decoder.Decode(&export); err != nil {
		return ReceiverExportSummary{}, ErrReceiverInvalid
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ReceiverExportSummary{}, ErrReceiverInvalid
	}
	canonical, err := json.Marshal(export)
	if err != nil || !bytes.Equal(canonical, data) || export.Format != ReceiverExportFormat || export.Version != ReceiverExportVersion ||
		export.AfterSequence < 0 || export.SnapshotHighWater < export.AfterSequence || export.ThroughSequence < export.AfterSequence ||
		export.ThroughSequence > export.SnapshotHighWater || export.BatchCount != len(export.Batches) ||
		export.BatchCount < 0 || export.BatchCount > MaxReceiverExportLimit || export.EventCount < 0 || export.Batches == nil {
		return ReceiverExportSummary{}, ErrReceiverInvalid
	}
	expectedSequence := export.AfterSequence + 1
	eventCount := 0
	for _, record := range export.Batches {
		if record.ReceiverSequence != expectedSequence || record.ReceivedAt.IsZero() || record.ReceivedAt.Location() != time.UTC {
			return ReceiverExportSummary{}, ErrReceiverInvalid
		}
		var batch Batch
		if err := json.Unmarshal(record.Batch, &batch); err != nil {
			return ReceiverExportSummary{}, ErrReceiverInvalid
		}
		validated, _, err := validateReceivedBatch(record.Batch, record.ContentDigest, batch.BatchID)
		if err != nil {
			return ReceiverExportSummary{}, ErrReceiverInvalid
		}
		eventCount += len(validated.Events)
		expectedSequence++
	}
	expectedThrough := export.AfterSequence
	if len(export.Batches) > 0 {
		expectedThrough = export.Batches[len(export.Batches)-1].ReceiverSequence
	}
	_, digest := receiverExportRecordsDigest(export.Batches)
	if export.ThroughSequence != expectedThrough || export.EventCount != eventCount || export.BatchesSHA256 != digest ||
		export.Truncated != (export.ThroughSequence < export.SnapshotHighWater) ||
		(export.BatchCount == 0 && export.AfterSequence != export.SnapshotHighWater) {
		return ReceiverExportSummary{}, ErrReceiverInvalid
	}
	return receiverExportSummary(export), nil
}

func receiverExportRecordsDigest(records []ReceiverExportRecord) ([]byte, string) {
	data, err := json.Marshal(records)
	if err != nil {
		return nil, ""
	}
	digest := sha256.Sum256(data)
	return data, "sha256-" + hex.EncodeToString(digest[:])
}

func receiverExportSummary(export ReceiverExport) ReceiverExportSummary {
	return ReceiverExportSummary{
		Format: export.Format, Version: export.Version,
		AfterSequence: export.AfterSequence, SnapshotHighWater: export.SnapshotHighWater,
		ThroughSequence: export.ThroughSequence, Truncated: export.Truncated,
		BatchCount: export.BatchCount, EventCount: export.EventCount, BatchesSHA256: export.BatchesSHA256,
	}
}

func WriteReceiverExportExclusive(path string, data []byte) error {
	if len(data) == 0 || len(data) > maxReceiverExportBytes {
		return ErrReceiverInvalid
	}
	if err := validateReceiverExportPath(path); err != nil {
		return err
	}
	directory, err := os.Lstat(filepath.Dir(path))
	if err != nil || !privateDirectoryInfo(directory) {
		return errors.New("security event export directory must be owner-private")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("create security event export")
	}
	keep := false
	defer func() {
		_ = file.Close()
		if !keep {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return errors.New("write security event export")
	}
	if err := file.Sync(); err != nil {
		return errors.New("sync security event export")
	}
	if err := file.Close(); err != nil {
		return errors.New("close security event export")
	}
	keep = true
	return nil
}

func ReadReceiverExportFile(path string) ([]byte, error) {
	if err := validateReceiverExportPath(path); err != nil {
		return nil, err
	}
	directory, err := os.Lstat(filepath.Dir(path))
	if err != nil || !privateDirectoryInfo(directory) {
		return nil, errors.New("security event export directory must be owner-private")
	}
	info, err := os.Lstat(path)
	if err != nil || !privateFileInfo(info) || info.Size() < 1 || info.Size() > maxReceiverExportBytes {
		return nil, errors.New("security event export must be a bounded private regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil || int64(len(data)) != info.Size() {
		return nil, errors.New("read security event export")
	}
	return data, nil
}

func validateReceiverExportPath(path string) error {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "?#") {
		return errors.New("security event export path must be a clean absolute path")
	}
	return nil
}
