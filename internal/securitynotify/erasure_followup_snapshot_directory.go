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
	"sort"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

const (
	ErasureFollowUpSnapshotPageFormat   = "openfield-account-erasure-follow-up-snapshot-page"
	ErasureFollowUpSnapshotPageVersion  = 1
	ErasureFollowUpSnapshotChainFormat  = "openfield-account-erasure-follow-up-snapshot-chain"
	ErasureFollowUpSnapshotChainVersion = 1

	MaxErasureFollowUpSnapshotChainItems = 262144
	MaxErasureFollowUpSnapshotChainPages = 4096
)

type erasureFollowUpSnapshotPagePayload struct {
	Format                 string            `json:"format"`
	Version                int               `json:"version"`
	PageIndex              int               `json:"pageIndex"`
	SnapshotHighWater      int64             `json:"snapshotHighWater"`
	OpenCount              int64             `json:"openCount"`
	RecordedCount          int64             `json:"recordedCount"`
	AfterSequence          int64             `json:"afterSequence"`
	ThroughSequence        int64             `json:"throughSequence"`
	HasMore                bool              `json:"hasMore"`
	PreviousPageFileSHA256 string            `json:"previousPageFileSha256,omitempty"`
	PageOpenCount          int               `json:"pageOpenCount"`
	PageRecordedCount      int               `json:"pageRecordedCount"`
	ItemCount              int               `json:"itemCount"`
	ItemsSHA256            string            `json:"itemsSha256"`
	Items                  []ErasureFollowUp `json:"items"`
}

// ErasureFollowUpSnapshotPageSummary omits follow-up IDs, timestamps,
// dispositions, evidence digests, and paths.
type ErasureFollowUpSnapshotPageSummary struct {
	Format                 string `json:"format"`
	Version                int    `json:"version"`
	PageIndex              int    `json:"pageIndex"`
	SnapshotHighWater      int64  `json:"snapshotHighWater"`
	OpenCount              int64  `json:"openCount"`
	RecordedCount          int64  `json:"recordedCount"`
	AfterSequence          int64  `json:"afterSequence"`
	ThroughSequence        int64  `json:"throughSequence"`
	HasMore                bool   `json:"hasMore"`
	PreviousPageFileSHA256 string `json:"previousPageFileSha256,omitempty"`
	PageOpenCount          int    `json:"pageOpenCount"`
	PageRecordedCount      int    `json:"pageRecordedCount"`
	ItemCount              int    `json:"itemCount"`
	ItemsSHA256            string `json:"itemsSha256"`
	FileSHA256             string `json:"fileSha256"`
	PayloadSHA256          string `json:"payloadSha256"`
	SignatureAlgorithm     string `json:"signatureAlgorithm"`
	SigningKeyID           string `json:"signingKeyId"`
	SignatureVerified      bool   `json:"signatureVerified"`
	SignatureTrusted       bool   `json:"signatureTrusted"`
}

// ErasureFollowUpSnapshotChainSummary is safe for routine CLI output.
type ErasureFollowUpSnapshotChainSummary struct {
	Format             string `json:"format"`
	Version            int    `json:"version"`
	SnapshotHighWater  int64  `json:"snapshotHighWater"`
	OpenCount          int64  `json:"openCount"`
	RecordedCount      int64  `json:"recordedCount"`
	PageCount          int    `json:"pageCount"`
	ItemCount          int64  `json:"itemCount"`
	ItemsSHA256        string `json:"itemsSha256"`
	PagesSHA256        string `json:"pagesSha256"`
	SignatureAlgorithm string `json:"signatureAlgorithm"`
	SigningKeyID       string `json:"signingKeyId"`
	SignatureVerified  bool   `json:"signatureVerified"`
	SignatureTrusted   bool   `json:"signatureTrusted"`
}

type erasureFollowUpSnapshotPageDescriptor struct {
	PageIndex              int    `json:"pageIndex"`
	SnapshotHighWater      int64  `json:"snapshotHighWater"`
	OpenCount              int64  `json:"openCount"`
	RecordedCount          int64  `json:"recordedCount"`
	AfterSequence          int64  `json:"afterSequence"`
	ThroughSequence        int64  `json:"throughSequence"`
	HasMore                bool   `json:"hasMore"`
	PreviousPageFileSHA256 string `json:"previousPageFileSha256,omitempty"`
	PageOpenCount          int    `json:"pageOpenCount"`
	PageRecordedCount      int    `json:"pageRecordedCount"`
	ItemCount              int    `json:"itemCount"`
	ItemsSHA256            string `json:"itemsSha256"`
	FileSHA256             string `json:"fileSha256"`
	PayloadSHA256          string `json:"payloadSha256"`
	SigningKeyID           string `json:"signingKeyId"`
}

type verifiedErasureFollowUpSnapshotPage struct {
	summary ErasureFollowUpSnapshotPageSummary
	payload erasureFollowUpSnapshotPagePayload
}

// CreateErasureFollowUpSnapshotDirectory writes every page from one SQLite
// read transaction, verifies the staged signed chain, and installs it without
// replacing an existing target directory.
func (s *ReceiverStore) CreateErasureFollowUpSnapshotDirectory(ctx context.Context, target string, limit int, signer *auditexport.Signer) (ErasureFollowUpSnapshotChainSummary, error) {
	if s == nil || s.db == nil || !s.readOnly || !s.hasErasureFollowUps || signer == nil || signer.KeyID() == "" ||
		limit < 1 || limit > MaxErasureFollowUpLimit {
		return ErasureFollowUpSnapshotChainSummary{}, ErrErasureFollowUpInvalid
	}
	if err := validateReceiverExportPath(target); err != nil {
		return ErasureFollowUpSnapshotChainSummary{}, err
	}
	parent := filepath.Dir(target)
	parentInfo, err := os.Lstat(parent)
	if err != nil || !privateDirectoryInfo(parentInfo) {
		return ErasureFollowUpSnapshotChainSummary{}, errors.New("account erasure follow-up snapshot target parent must be owner-private")
	}
	if _, err := os.Lstat(target); err == nil {
		return ErasureFollowUpSnapshotChainSummary{}, ErrReceiverConflict
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErasureFollowUpSnapshotChainSummary{}, errors.New("inspect account erasure follow-up snapshot target")
	}
	staging, err := os.MkdirTemp(parent, ".openfield-erasure-follow-up-snapshot-")
	if err != nil {
		return ErasureFollowUpSnapshotChainSummary{}, fmt.Errorf("%w: create account erasure follow-up snapshot staging directory", ErrReceiverStorage)
	}
	installed := false
	defer func() {
		if !installed {
			_ = os.RemoveAll(staging)
		}
	}()
	if err := os.Chmod(staging, 0o700); err != nil {
		return ErasureFollowUpSnapshotChainSummary{}, fmt.Errorf("%w: protect account erasure follow-up snapshot staging directory", ErrReceiverStorage)
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ErasureFollowUpSnapshotChainSummary{}, fmt.Errorf("%w: start account erasure follow-up snapshot chain", ErrReceiverStorage)
	}
	defer tx.Rollback()
	expected, err := expectedErasureFollowUps(ctx, tx)
	if err != nil {
		return ErasureFollowUpSnapshotChainSummary{}, fmt.Errorf("%w: validate account erasure follow-up snapshot chain source", ErrReceiverStorage)
	}
	if len(expected) > MaxErasureFollowUpSnapshotChainItems {
		return ErasureFollowUpSnapshotChainSummary{}, ErrErasureFollowUpInvalid
	}
	if err := validateErasureFollowUps(ctx, tx, expected); err != nil {
		return ErasureFollowUpSnapshotChainSummary{}, fmt.Errorf("%w: validate account erasure follow-up snapshot chain ledger", ErrReceiverStorage)
	}
	if s.hasErasureFollowUpCorrections {
		if err := validateErasureFollowUpCorrections(ctx, tx); err != nil {
			return ErasureFollowUpSnapshotChainSummary{}, fmt.Errorf("%w: validate account erasure follow-up correction ledger", ErrReceiverStorage)
		}
	}
	snapshotHighWater := int64(len(expected))
	pageCount := 1
	if snapshotHighWater > 0 {
		pageCount = int((snapshotHighWater + int64(limit) - 1) / int64(limit))
	}
	if pageCount > MaxErasureFollowUpSnapshotChainPages {
		return ErasureFollowUpSnapshotChainSummary{}, ErrErasureFollowUpInvalid
	}
	var openCount, recordedCount int64
	if err := tx.QueryRowContext(ctx, `SELECT
		COALESCE(SUM(CASE WHEN state='open' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN state='recorded' THEN 1 ELSE 0 END), 0)
		FROM account_erasure_follow_ups`).Scan(&openCount, &recordedCount); err != nil || openCount+recordedCount != snapshotHighWater {
		return ErasureFollowUpSnapshotChainSummary{}, fmt.Errorf("%w: count account erasure follow-up snapshot chain", ErrReceiverStorage)
	}
	afterSequence := int64(0)
	previousPageSHA256 := ""
	for pageIndex := 1; pageIndex <= pageCount; pageIndex++ {
		if err := ctx.Err(); err != nil {
			return ErasureFollowUpSnapshotChainSummary{}, fmt.Errorf("%w: account erasure follow-up snapshot cancelled", ErrReceiverStorage)
		}
		items, pageOpenCount, pageRecordedCount, err := readErasureFollowUpSnapshotPageItems(ctx, tx, afterSequence, limit)
		if err != nil {
			return ErasureFollowUpSnapshotChainSummary{}, err
		}
		throughSequence := afterSequence
		if len(items) > 0 {
			throughSequence = items[len(items)-1].Sequence
		}
		_, itemsSHA256 := erasureFollowUpSnapshotItemsDigest(items)
		payload := erasureFollowUpSnapshotPagePayload{
			Format: ErasureFollowUpSnapshotPageFormat, Version: ErasureFollowUpSnapshotPageVersion,
			PageIndex: pageIndex, SnapshotHighWater: snapshotHighWater, OpenCount: openCount, RecordedCount: recordedCount,
			AfterSequence: afterSequence, ThroughSequence: throughSequence, HasMore: throughSequence < snapshotHighWater,
			PreviousPageFileSHA256: previousPageSHA256, PageOpenCount: pageOpenCount, PageRecordedCount: pageRecordedCount,
			ItemCount: len(items), ItemsSHA256: itemsSHA256, Items: items,
		}
		payloadJSON, err := json.Marshal(payload)
		if err != nil {
			return ErasureFollowUpSnapshotChainSummary{}, fmt.Errorf("%w: encode account erasure follow-up snapshot page", ErrReceiverStorage)
		}
		envelope, err := signer.Wrap(payloadJSON)
		if err != nil {
			return ErasureFollowUpSnapshotChainSummary{}, errors.New("sign account erasure follow-up snapshot page")
		}
		page, err := verifyErasureFollowUpSnapshotPage(envelope, []auditexport.TrustKey{signer.TrustKey()})
		if err != nil {
			return ErasureFollowUpSnapshotChainSummary{}, errors.New("self-verify account erasure follow-up snapshot page")
		}
		pagePath := filepath.Join(staging, fmt.Sprintf("page-%06d.signed.json", pageIndex))
		if err := WriteReceiverExportExclusive(pagePath, envelope); err != nil {
			return ErasureFollowUpSnapshotChainSummary{}, fmt.Errorf("%w: write account erasure follow-up snapshot page", ErrReceiverStorage)
		}
		previousPageSHA256 = page.summary.FileSHA256
		afterSequence = throughSequence
	}
	if afterSequence != snapshotHighWater {
		return ErasureFollowUpSnapshotChainSummary{}, fmt.Errorf("%w: account erasure follow-up snapshot chain did not converge", ErrReceiverStorage)
	}
	if err := tx.Commit(); err != nil {
		return ErasureFollowUpSnapshotChainSummary{}, fmt.Errorf("%w: finish account erasure follow-up snapshot chain", ErrReceiverStorage)
	}
	chain, err := VerifyErasureFollowUpSnapshotDirectory(staging, []auditexport.TrustKey{signer.TrustKey()})
	if err != nil || chain.SnapshotHighWater != snapshotHighWater || chain.ItemCount != snapshotHighWater ||
		chain.OpenCount != openCount || chain.RecordedCount != recordedCount || chain.PageCount != pageCount {
		return ErasureFollowUpSnapshotChainSummary{}, fmt.Errorf("%w: verify staged account erasure follow-up snapshot chain", ErrReceiverStorage)
	}
	if err := syncReceiverExportDirectory(staging); err != nil {
		return ErasureFollowUpSnapshotChainSummary{}, fmt.Errorf("%w: sync account erasure follow-up snapshot staging directory", ErrReceiverStorage)
	}
	if err := renameReceiverExportDirectoryNoReplace(staging, target); err != nil {
		return ErasureFollowUpSnapshotChainSummary{}, fmt.Errorf("%w: install account erasure follow-up snapshot directory", ErrReceiverStorage)
	}
	installed = true
	if err := syncReceiverExportDirectory(parent); err != nil {
		return ErasureFollowUpSnapshotChainSummary{}, fmt.Errorf("%w: sync account erasure follow-up snapshot target parent", ErrReceiverStorage)
	}
	chain.SignatureTrusted = false
	return chain, nil
}

func readErasureFollowUpSnapshotPageItems(ctx context.Context, query erasureFollowUpQuery, afterSequence int64, limit int) ([]ErasureFollowUp, int, int, error) {
	rows, err := query.QueryContext(ctx, `SELECT follow_up_sequence, follow_up_id, occurred_at_ns, received_at, state,
		disposition, evidence_sha256, recorded_at FROM account_erasure_follow_ups
		WHERE follow_up_sequence > ? ORDER BY follow_up_sequence LIMIT ?`, afterSequence, limit)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("%w: read account erasure follow-up snapshot page", ErrReceiverStorage)
	}
	defer rows.Close()
	items := make([]ErasureFollowUp, 0, limit)
	pageOpenCount, pageRecordedCount := 0, 0
	for rows.Next() {
		var item ErasureFollowUp
		var occurredAtNS, receivedAt int64
		var disposition, evidence sql.NullString
		var recordedAt sql.NullInt64
		if err := rows.Scan(&item.Sequence, &item.FollowUpID, &occurredAtNS, &receivedAt, &item.State, &disposition, &evidence, &recordedAt); err != nil {
			return nil, 0, 0, fmt.Errorf("%w: decode account erasure follow-up snapshot page", ErrReceiverStorage)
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
			pageOpenCount++
		} else {
			pageRecordedCount++
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, 0, fmt.Errorf("%w: read account erasure follow-up snapshot page", ErrReceiverStorage)
	}
	if err := rows.Close(); err != nil {
		return nil, 0, 0, fmt.Errorf("%w: close account erasure follow-up snapshot page", ErrReceiverStorage)
	}
	return items, pageOpenCount, pageRecordedCount, nil
}

func VerifyErasureFollowUpSnapshotPage(data []byte, trusted []auditexport.TrustKey) (ErasureFollowUpSnapshotPageSummary, error) {
	verified, err := verifyErasureFollowUpSnapshotPage(data, trusted)
	return verified.summary, err
}

func verifyErasureFollowUpSnapshotPage(data []byte, trusted []auditexport.TrustKey) (verifiedErasureFollowUpSnapshotPage, error) {
	signed, err := auditexport.VerifySignedPayload(data, trusted)
	if err != nil {
		return verifiedErasureFollowUpSnapshotPage{}, errors.New("verify account erasure follow-up snapshot page signature")
	}
	var payload erasureFollowUpSnapshotPagePayload
	decoder := json.NewDecoder(bytes.NewReader(signed.Payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return verifiedErasureFollowUpSnapshotPage{}, ErrErasureFollowUpInvalid
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return verifiedErasureFollowUpSnapshotPage{}, ErrErasureFollowUpInvalid
	}
	canonical, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(canonical, signed.Payload) || payload.Format != ErasureFollowUpSnapshotPageFormat ||
		payload.Version != ErasureFollowUpSnapshotPageVersion || payload.PageIndex < 1 || payload.PageIndex > MaxErasureFollowUpSnapshotChainPages ||
		payload.SnapshotHighWater < 0 || payload.SnapshotHighWater > MaxErasureFollowUpSnapshotChainItems ||
		payload.OpenCount < 0 || payload.RecordedCount < 0 || payload.OpenCount+payload.RecordedCount != payload.SnapshotHighWater ||
		payload.AfterSequence < 0 || payload.ThroughSequence < payload.AfterSequence || payload.ThroughSequence > payload.SnapshotHighWater ||
		payload.Items == nil || payload.ItemCount != len(payload.Items) || payload.ItemCount < 0 || payload.ItemCount > MaxErasureFollowUpLimit ||
		payload.PageOpenCount < 0 || payload.PageRecordedCount < 0 || payload.PageOpenCount+payload.PageRecordedCount != payload.ItemCount ||
		int64(payload.ItemCount) != payload.ThroughSequence-payload.AfterSequence || payload.HasMore != (payload.ThroughSequence < payload.SnapshotHighWater) {
		return verifiedErasureFollowUpSnapshotPage{}, ErrErasureFollowUpInvalid
	}
	if payload.PageIndex == 1 {
		if payload.AfterSequence != 0 || payload.PreviousPageFileSHA256 != "" {
			return verifiedErasureFollowUpSnapshotPage{}, ErrErasureFollowUpInvalid
		}
	} else if payload.AfterSequence == 0 || !validErasureFollowUpSnapshotSHA256(payload.PreviousPageFileSHA256) {
		return verifiedErasureFollowUpSnapshotPage{}, ErrErasureFollowUpInvalid
	}
	if payload.SnapshotHighWater == 0 {
		if payload.PageIndex != 1 || payload.ItemCount != 0 || payload.ThroughSequence != 0 || payload.HasMore {
			return verifiedErasureFollowUpSnapshotPage{}, ErrErasureFollowUpInvalid
		}
	} else if payload.ItemCount == 0 {
		return verifiedErasureFollowUpSnapshotPage{}, ErrErasureFollowUpInvalid
	}
	_, itemsSHA256 := erasureFollowUpSnapshotItemsDigest(payload.Items)
	if payload.ItemsSHA256 != itemsSHA256 || !validErasureFollowUpSnapshotSHA256(payload.ItemsSHA256) {
		return verifiedErasureFollowUpSnapshotPage{}, ErrErasureFollowUpInvalid
	}
	seen := make(map[string]struct{}, len(payload.Items))
	pageOpenCount, pageRecordedCount := 0, 0
	for index, item := range payload.Items {
		if !validErasureFollowUpSnapshotItem(item, payload.AfterSequence+int64(index)+1) {
			return verifiedErasureFollowUpSnapshotPage{}, ErrErasureFollowUpInvalid
		}
		if _, exists := seen[item.FollowUpID]; exists {
			return verifiedErasureFollowUpSnapshotPage{}, ErrErasureFollowUpInvalid
		}
		seen[item.FollowUpID] = struct{}{}
		if item.State == ErasureFollowUpOpen {
			pageOpenCount++
		} else {
			pageRecordedCount++
		}
	}
	if pageOpenCount != payload.PageOpenCount || pageRecordedCount != payload.PageRecordedCount {
		return verifiedErasureFollowUpSnapshotPage{}, ErrErasureFollowUpInvalid
	}
	summary := ErasureFollowUpSnapshotPageSummary{
		Format: payload.Format, Version: payload.Version, PageIndex: payload.PageIndex,
		SnapshotHighWater: payload.SnapshotHighWater, OpenCount: payload.OpenCount, RecordedCount: payload.RecordedCount,
		AfterSequence: payload.AfterSequence, ThroughSequence: payload.ThroughSequence, HasMore: payload.HasMore,
		PreviousPageFileSHA256: payload.PreviousPageFileSHA256, PageOpenCount: payload.PageOpenCount,
		PageRecordedCount: payload.PageRecordedCount, ItemCount: payload.ItemCount, ItemsSHA256: payload.ItemsSHA256,
		FileSHA256: "sha256-" + signed.FileSHA256, PayloadSHA256: "sha256-" + signed.PayloadSHA256,
		SignatureAlgorithm: signed.SignatureAlgorithm, SigningKeyID: signed.SignatureKeyID,
		SignatureVerified: true, SignatureTrusted: true,
	}
	return verifiedErasureFollowUpSnapshotPage{summary: summary, payload: payload}, nil
}

func VerifyErasureFollowUpSnapshotDirectory(path string, trusted []auditexport.TrustKey) (ErasureFollowUpSnapshotChainSummary, error) {
	pages, err := readErasureFollowUpSnapshotDirectoryPages(path, trusted)
	if err != nil {
		return ErasureFollowUpSnapshotChainSummary{}, err
	}
	return summarizeErasureFollowUpSnapshotDirectory(pages)
}

func readErasureFollowUpSnapshotDirectoryPages(path string,
	trusted []auditexport.TrustKey) ([]verifiedErasureFollowUpSnapshotPage, error) {
	if err := validateReceiverExportPath(path); err != nil {
		return nil, err
	}
	directory, err := os.Lstat(path)
	if err != nil || !privateDirectoryInfo(directory) {
		return nil, errors.New("account erasure follow-up snapshot chain must be an owner-private directory")
	}
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) < 1 || len(entries) > MaxErasureFollowUpSnapshotChainPages {
		return nil, errors.New("account erasure follow-up snapshot chain directory is invalid")
	}
	pages := make([]verifiedErasureFollowUpSnapshotPage, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil, errors.New("account erasure follow-up snapshot chain contains a non-file entry")
		}
		data, err := ReadReceiverExportFile(filepath.Join(path, entry.Name()))
		if err != nil {
			return nil, errors.New("read account erasure follow-up snapshot chain page")
		}
		page, err := verifyErasureFollowUpSnapshotPage(data, trusted)
		if err != nil {
			return nil, errors.New("verify account erasure follow-up snapshot chain page")
		}
		pages = append(pages, page)
	}
	sort.Slice(pages, func(i, j int) bool { return pages[i].summary.PageIndex < pages[j].summary.PageIndex })
	return pages, nil
}

func summarizeErasureFollowUpSnapshotDirectory(
	pages []verifiedErasureFollowUpSnapshotPage) (ErasureFollowUpSnapshotChainSummary, error) {
	first := pages[0].summary
	expectedAfter := int64(0)
	previousPageSHA256 := ""
	pageOpenCount, pageRecordedCount := int64(0), int64(0)
	seen := make(map[string]struct{}, first.SnapshotHighWater)
	descriptors := make([]erasureFollowUpSnapshotPageDescriptor, 0, len(pages))
	itemsHash := sha256.New()
	_, _ = itemsHash.Write([]byte{'['})
	firstItem := true
	for index, page := range pages {
		summary := page.summary
		last := index == len(pages)-1
		if summary.PageIndex != index+1 || summary.SnapshotHighWater != first.SnapshotHighWater ||
			summary.OpenCount != first.OpenCount || summary.RecordedCount != first.RecordedCount ||
			summary.SignatureAlgorithm != first.SignatureAlgorithm || summary.SigningKeyID != first.SigningKeyID ||
			summary.AfterSequence != expectedAfter || summary.PreviousPageFileSHA256 != previousPageSHA256 ||
			(!last && (!summary.HasMore || summary.ThroughSequence <= summary.AfterSequence)) ||
			(last && (summary.HasMore || summary.ThroughSequence != first.SnapshotHighWater)) {
			return ErasureFollowUpSnapshotChainSummary{}, errors.New("account erasure follow-up snapshot chain is not complete and continuous")
		}
		for _, item := range page.payload.Items {
			if _, exists := seen[item.FollowUpID]; exists {
				return ErasureFollowUpSnapshotChainSummary{}, errors.New("account erasure follow-up snapshot chain repeats an item")
			}
			seen[item.FollowUpID] = struct{}{}
			encoded, err := json.Marshal(item)
			if err != nil {
				return ErasureFollowUpSnapshotChainSummary{}, errors.New("encode account erasure follow-up snapshot chain item")
			}
			if !firstItem {
				_, _ = itemsHash.Write([]byte{','})
			}
			_, _ = itemsHash.Write(encoded)
			firstItem = false
		}
		expectedAfter = summary.ThroughSequence
		previousPageSHA256 = summary.FileSHA256
		pageOpenCount += int64(summary.PageOpenCount)
		pageRecordedCount += int64(summary.PageRecordedCount)
		descriptors = append(descriptors, erasureFollowUpSnapshotPageDescriptor{
			PageIndex: summary.PageIndex, SnapshotHighWater: summary.SnapshotHighWater,
			OpenCount: summary.OpenCount, RecordedCount: summary.RecordedCount,
			AfterSequence: summary.AfterSequence, ThroughSequence: summary.ThroughSequence, HasMore: summary.HasMore,
			PreviousPageFileSHA256: summary.PreviousPageFileSHA256, PageOpenCount: summary.PageOpenCount,
			PageRecordedCount: summary.PageRecordedCount, ItemCount: summary.ItemCount, ItemsSHA256: summary.ItemsSHA256,
			FileSHA256: summary.FileSHA256, PayloadSHA256: summary.PayloadSHA256, SigningKeyID: summary.SigningKeyID,
		})
	}
	if expectedAfter != first.SnapshotHighWater || int64(len(seen)) != first.SnapshotHighWater ||
		pageOpenCount != first.OpenCount || pageRecordedCount != first.RecordedCount {
		return ErasureFollowUpSnapshotChainSummary{}, errors.New("account erasure follow-up snapshot chain aggregate is inconsistent")
	}
	_, _ = itemsHash.Write([]byte{']'})
	canonicalDescriptors, err := json.Marshal(descriptors)
	if err != nil {
		return ErasureFollowUpSnapshotChainSummary{}, errors.New("encode account erasure follow-up snapshot chain summary")
	}
	digest := sha256.Sum256(canonicalDescriptors)
	return ErasureFollowUpSnapshotChainSummary{
		Format: ErasureFollowUpSnapshotChainFormat, Version: ErasureFollowUpSnapshotChainVersion,
		SnapshotHighWater: first.SnapshotHighWater, OpenCount: first.OpenCount, RecordedCount: first.RecordedCount,
		PageCount: len(pages), ItemCount: expectedAfter,
		ItemsSHA256: "sha256-" + hex.EncodeToString(itemsHash.Sum(nil)), PagesSHA256: "sha256-" + hex.EncodeToString(digest[:]),
		SignatureAlgorithm: first.SignatureAlgorithm, SigningKeyID: first.SigningKeyID,
		SignatureVerified: true, SignatureTrusted: true,
	}, nil
}
