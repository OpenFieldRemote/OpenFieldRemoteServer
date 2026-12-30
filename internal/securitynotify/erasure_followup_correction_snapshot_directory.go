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
	ErasureFollowUpCorrectionSnapshotPageFormat   = "openfield-account-erasure-follow-up-correction-snapshot-page"
	ErasureFollowUpCorrectionSnapshotPageVersion  = 1
	ErasureFollowUpCorrectionSnapshotChainFormat  = "openfield-account-erasure-follow-up-correction-snapshot-chain"
	ErasureFollowUpCorrectionSnapshotChainVersion = 1

	MaxErasureFollowUpCorrectionSnapshotPages = 4096
)

type erasureFollowUpCorrectionSnapshotPagePayload struct {
	Format                 string                      `json:"format"`
	Version                int                         `json:"version"`
	PageIndex              int                         `json:"pageIndex"`
	CorrectionHighWater    int64                       `json:"correctionHighWater"`
	BaseSnapshotHighWater  int64                       `json:"baseSnapshotHighWater"`
	BaseOpenCount          int64                       `json:"baseOpenCount"`
	BaseRecordedCount      int64                       `json:"baseRecordedCount"`
	BaseItemsSHA256        string                      `json:"baseItemsSha256"`
	AfterSequence          int64                       `json:"afterSequence"`
	ThroughSequence        int64                       `json:"throughSequence"`
	HasMore                bool                        `json:"hasMore"`
	PreviousPageFileSHA256 string                      `json:"previousPageFileSha256,omitempty"`
	ItemCount              int                         `json:"itemCount"`
	ItemsSHA256            string                      `json:"itemsSha256"`
	Items                  []ErasureFollowUpCorrection `json:"items"`
}

// ErasureFollowUpCorrectionSnapshotPageSummary omits follow-up IDs,
// correction IDs, timestamps, reasons, dispositions, evidence digests, and
// filesystem paths.
type ErasureFollowUpCorrectionSnapshotPageSummary struct {
	Format                 string `json:"format"`
	Version                int    `json:"version"`
	PageIndex              int    `json:"pageIndex"`
	CorrectionHighWater    int64  `json:"correctionHighWater"`
	BaseSnapshotHighWater  int64  `json:"baseSnapshotHighWater"`
	BaseOpenCount          int64  `json:"baseOpenCount"`
	BaseRecordedCount      int64  `json:"baseRecordedCount"`
	BaseItemsSHA256        string `json:"baseItemsSha256"`
	AfterSequence          int64  `json:"afterSequence"`
	ThroughSequence        int64  `json:"throughSequence"`
	HasMore                bool   `json:"hasMore"`
	PreviousPageFileSHA256 string `json:"previousPageFileSha256,omitempty"`
	ItemCount              int    `json:"itemCount"`
	ItemsSHA256            string `json:"itemsSha256"`
	FileSHA256             string `json:"fileSha256"`
	PayloadSHA256          string `json:"payloadSha256"`
	SignatureAlgorithm     string `json:"signatureAlgorithm"`
	SigningKeyID           string `json:"signingKeyId"`
	SignatureVerified      bool   `json:"signatureVerified"`
	SignatureTrusted       bool   `json:"signatureTrusted"`
}

// ErasureFollowUpCorrectionSnapshotChainSummary is safe for routine CLI
// output. BaseItemsSHA256 is intentionally public so an auditor can bind this
// chain to a separately verified base follow-up snapshot.
type ErasureFollowUpCorrectionSnapshotChainSummary struct {
	Format                string `json:"format"`
	Version               int    `json:"version"`
	CorrectionHighWater   int64  `json:"correctionHighWater"`
	BaseSnapshotHighWater int64  `json:"baseSnapshotHighWater"`
	BaseOpenCount         int64  `json:"baseOpenCount"`
	BaseRecordedCount     int64  `json:"baseRecordedCount"`
	BaseItemsSHA256       string `json:"baseItemsSha256"`
	PageCount             int    `json:"pageCount"`
	ItemCount             int64  `json:"itemCount"`
	PagesSHA256           string `json:"pagesSha256"`
	SignatureAlgorithm    string `json:"signatureAlgorithm"`
	SigningKeyID          string `json:"signingKeyId"`
	SignatureVerified     bool   `json:"signatureVerified"`
	SignatureTrusted      bool   `json:"signatureTrusted"`
}

type erasureFollowUpCorrectionSnapshotPageDescriptor struct {
	PageIndex              int    `json:"pageIndex"`
	CorrectionHighWater    int64  `json:"correctionHighWater"`
	BaseSnapshotHighWater  int64  `json:"baseSnapshotHighWater"`
	BaseOpenCount          int64  `json:"baseOpenCount"`
	BaseRecordedCount      int64  `json:"baseRecordedCount"`
	BaseItemsSHA256        string `json:"baseItemsSha256"`
	AfterSequence          int64  `json:"afterSequence"`
	ThroughSequence        int64  `json:"throughSequence"`
	HasMore                bool   `json:"hasMore"`
	PreviousPageFileSHA256 string `json:"previousPageFileSha256,omitempty"`
	ItemCount              int    `json:"itemCount"`
	ItemsSHA256            string `json:"itemsSha256"`
	FileSHA256             string `json:"fileSha256"`
	PayloadSHA256          string `json:"payloadSha256"`
	SigningKeyID           string `json:"signingKeyId"`
}

type verifiedErasureFollowUpCorrectionSnapshotPage struct {
	summary ErasureFollowUpCorrectionSnapshotPageSummary
	payload erasureFollowUpCorrectionSnapshotPagePayload
}

// CreateErasureFollowUpCorrectionSnapshotDirectory signs the complete
// correction ledger from one read transaction and binds it to the canonical
// digest of the complete immutable base follow-up ledger from that transaction.
func (s *ReceiverStore) CreateErasureFollowUpCorrectionSnapshotDirectory(ctx context.Context, target string, limit int,
	signer *auditexport.Signer) (ErasureFollowUpCorrectionSnapshotChainSummary, error) {
	if s == nil || s.db == nil || !s.readOnly || !s.hasErasureFollowUps || !s.hasErasureFollowUpCorrections ||
		signer == nil || signer.KeyID() == "" || limit < 1 || limit > MaxErasureFollowUpLimit {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, ErrErasureFollowUpInvalid
	}
	if err := validateReceiverExportPath(target); err != nil {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, err
	}
	parent := filepath.Dir(target)
	parentInfo, err := os.Lstat(parent)
	if err != nil || !privateDirectoryInfo(parentInfo) {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, errors.New("account erasure follow-up correction snapshot target parent must be owner-private")
	}
	if _, err := os.Lstat(target); err == nil {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, ErrReceiverConflict
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, errors.New("inspect account erasure follow-up correction snapshot target")
	}
	staging, err := os.MkdirTemp(parent, ".openfield-erasure-follow-up-correction-snapshot-")
	if err != nil {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, fmt.Errorf("%w: create correction snapshot staging directory", ErrReceiverStorage)
	}
	installed := false
	defer func() {
		if !installed {
			_ = os.RemoveAll(staging)
		}
	}()
	if err := os.Chmod(staging, 0o700); err != nil {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, fmt.Errorf("%w: protect correction snapshot staging directory", ErrReceiverStorage)
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, fmt.Errorf("%w: start correction snapshot chain", ErrReceiverStorage)
	}
	defer tx.Rollback()
	expected, err := expectedErasureFollowUps(ctx, tx)
	if err != nil {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, fmt.Errorf("%w: validate correction snapshot source", ErrReceiverStorage)
	}
	if len(expected) > MaxErasureFollowUpSnapshotChainItems {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, ErrErasureFollowUpInvalid
	}
	if err := validateErasureFollowUps(ctx, tx, expected); err != nil {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, fmt.Errorf("%w: validate correction snapshot base ledger", ErrReceiverStorage)
	}
	if err := validateErasureFollowUpCorrections(ctx, tx); err != nil {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, fmt.Errorf("%w: validate correction snapshot ledger", ErrReceiverStorage)
	}
	baseHighWater := int64(len(expected))
	baseItemsSHA256, baseOpenCount, baseRecordedCount, err := erasureFollowUpBaseLedgerDigest(ctx, tx, baseHighWater)
	if err != nil {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, err
	}
	var correctionHighWater int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_erasure_follow_up_corrections`).Scan(&correctionHighWater); err != nil ||
		correctionHighWater < 0 || correctionHighWater > MaxErasureFollowUpCorrections {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, fmt.Errorf("%w: count correction snapshot ledger", ErrReceiverStorage)
	}
	pageCount := 1
	if correctionHighWater > 0 {
		pageCount = int((correctionHighWater + int64(limit) - 1) / int64(limit))
	}
	if pageCount > MaxErasureFollowUpCorrectionSnapshotPages {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, ErrErasureFollowUpInvalid
	}
	afterSequence := int64(0)
	previousPageSHA256 := ""
	for pageIndex := 1; pageIndex <= pageCount; pageIndex++ {
		if err := ctx.Err(); err != nil {
			return ErasureFollowUpCorrectionSnapshotChainSummary{}, fmt.Errorf("%w: correction snapshot cancelled", ErrReceiverStorage)
		}
		items, err := readErasureFollowUpCorrectionSnapshotPageItems(ctx, tx, afterSequence, limit)
		if err != nil {
			return ErasureFollowUpCorrectionSnapshotChainSummary{}, err
		}
		throughSequence := afterSequence
		if len(items) > 0 {
			throughSequence = items[len(items)-1].Sequence
		}
		_, itemsSHA256 := erasureFollowUpCorrectionSnapshotItemsDigest(items)
		payload := erasureFollowUpCorrectionSnapshotPagePayload{
			Format: ErasureFollowUpCorrectionSnapshotPageFormat, Version: ErasureFollowUpCorrectionSnapshotPageVersion,
			PageIndex: pageIndex, CorrectionHighWater: correctionHighWater,
			BaseSnapshotHighWater: baseHighWater, BaseOpenCount: baseOpenCount, BaseRecordedCount: baseRecordedCount,
			BaseItemsSHA256: baseItemsSHA256, AfterSequence: afterSequence, ThroughSequence: throughSequence,
			HasMore: throughSequence < correctionHighWater, PreviousPageFileSHA256: previousPageSHA256,
			ItemCount: len(items), ItemsSHA256: itemsSHA256, Items: items,
		}
		payloadJSON, err := json.Marshal(payload)
		if err != nil {
			return ErasureFollowUpCorrectionSnapshotChainSummary{}, fmt.Errorf("%w: encode correction snapshot page", ErrReceiverStorage)
		}
		envelope, err := signer.Wrap(payloadJSON)
		if err != nil {
			return ErasureFollowUpCorrectionSnapshotChainSummary{}, errors.New("sign account erasure follow-up correction snapshot page")
		}
		page, err := verifyErasureFollowUpCorrectionSnapshotPage(envelope, []auditexport.TrustKey{signer.TrustKey()})
		if err != nil {
			return ErasureFollowUpCorrectionSnapshotChainSummary{}, errors.New("self-verify account erasure follow-up correction snapshot page")
		}
		pagePath := filepath.Join(staging, fmt.Sprintf("page-%06d.signed.json", pageIndex))
		if err := WriteReceiverExportExclusive(pagePath, envelope); err != nil {
			return ErasureFollowUpCorrectionSnapshotChainSummary{}, fmt.Errorf("%w: write correction snapshot page", ErrReceiverStorage)
		}
		previousPageSHA256 = page.summary.FileSHA256
		afterSequence = throughSequence
	}
	if afterSequence != correctionHighWater {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, fmt.Errorf("%w: correction snapshot chain did not converge", ErrReceiverStorage)
	}
	if err := tx.Commit(); err != nil {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, fmt.Errorf("%w: finish correction snapshot chain", ErrReceiverStorage)
	}
	chain, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(staging, []auditexport.TrustKey{signer.TrustKey()})
	if err != nil || chain.CorrectionHighWater != correctionHighWater || chain.ItemCount != correctionHighWater ||
		chain.BaseSnapshotHighWater != baseHighWater || chain.BaseOpenCount != baseOpenCount ||
		chain.BaseRecordedCount != baseRecordedCount || chain.BaseItemsSHA256 != baseItemsSHA256 || chain.PageCount != pageCount {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, fmt.Errorf("%w: verify staged correction snapshot chain", ErrReceiverStorage)
	}
	if err := syncReceiverExportDirectory(staging); err != nil {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, fmt.Errorf("%w: sync correction snapshot staging directory", ErrReceiverStorage)
	}
	if err := renameReceiverExportDirectoryNoReplace(staging, target); err != nil {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, fmt.Errorf("%w: install correction snapshot directory", ErrReceiverStorage)
	}
	installed = true
	if err := syncReceiverExportDirectory(parent); err != nil {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, fmt.Errorf("%w: sync correction snapshot target parent", ErrReceiverStorage)
	}
	chain.SignatureTrusted = false
	return chain, nil
}

func erasureFollowUpBaseLedgerDigest(ctx context.Context, query erasureFollowUpQuery, highWater int64) (string, int64, int64, error) {
	hash := sha256.New()
	_, _ = hash.Write([]byte{'['})
	after := int64(0)
	var openCount, recordedCount int64
	first := true
	for after < highWater {
		items, pageOpen, pageRecorded, err := readErasureFollowUpSnapshotPageItems(ctx, query, after, MaxErasureFollowUpLimit)
		if err != nil || len(items) == 0 {
			return "", 0, 0, fmt.Errorf("%w: read correction snapshot base binding", ErrReceiverStorage)
		}
		for _, item := range items {
			encoded, err := json.Marshal(item)
			if err != nil {
				return "", 0, 0, fmt.Errorf("%w: encode correction snapshot base binding", ErrReceiverStorage)
			}
			if !first {
				_, _ = hash.Write([]byte{','})
			}
			_, _ = hash.Write(encoded)
			first = false
			after = item.Sequence
		}
		openCount += int64(pageOpen)
		recordedCount += int64(pageRecorded)
	}
	_, _ = hash.Write([]byte{']'})
	if after != highWater || openCount+recordedCount != highWater {
		return "", 0, 0, fmt.Errorf("%w: correction snapshot base binding is incomplete", ErrReceiverStorage)
	}
	return "sha256-" + hex.EncodeToString(hash.Sum(nil)), openCount, recordedCount, nil
}

func readErasureFollowUpCorrectionSnapshotPageItems(ctx context.Context, query erasureFollowUpQuery, afterSequence int64,
	limit int) ([]ErasureFollowUpCorrection, error) {
	rows, err := query.QueryContext(ctx, `SELECT correction_sequence, correction_id, follow_up_id, revision,
		previous_correction_id, reason, disposition, evidence_sha256, recorded_at
		FROM account_erasure_follow_up_corrections WHERE correction_sequence>? ORDER BY correction_sequence LIMIT ?`,
		afterSequence, limit)
	if err != nil {
		return nil, fmt.Errorf("%w: read correction snapshot page", ErrReceiverStorage)
	}
	defer rows.Close()
	items := make([]ErasureFollowUpCorrection, 0, limit)
	for rows.Next() {
		item, err := scanErasureFollowUpCorrection(rows)
		if err != nil {
			return nil, fmt.Errorf("%w: decode correction snapshot page", ErrReceiverStorage)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: read correction snapshot page", ErrReceiverStorage)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("%w: close correction snapshot page", ErrReceiverStorage)
	}
	return items, nil
}

func VerifyErasureFollowUpCorrectionSnapshotPage(data []byte,
	trusted []auditexport.TrustKey) (ErasureFollowUpCorrectionSnapshotPageSummary, error) {
	verified, err := verifyErasureFollowUpCorrectionSnapshotPage(data, trusted)
	return verified.summary, err
}

func verifyErasureFollowUpCorrectionSnapshotPage(data []byte,
	trusted []auditexport.TrustKey) (verifiedErasureFollowUpCorrectionSnapshotPage, error) {
	signed, err := auditexport.VerifySignedPayload(data, trusted)
	if err != nil {
		return verifiedErasureFollowUpCorrectionSnapshotPage{}, errors.New("verify correction snapshot page signature")
	}
	var payload erasureFollowUpCorrectionSnapshotPagePayload
	decoder := json.NewDecoder(bytes.NewReader(signed.Payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return verifiedErasureFollowUpCorrectionSnapshotPage{}, ErrErasureFollowUpInvalid
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return verifiedErasureFollowUpCorrectionSnapshotPage{}, ErrErasureFollowUpInvalid
	}
	canonical, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(canonical, signed.Payload) ||
		payload.Format != ErasureFollowUpCorrectionSnapshotPageFormat || payload.Version != ErasureFollowUpCorrectionSnapshotPageVersion ||
		payload.PageIndex < 1 || payload.PageIndex > MaxErasureFollowUpCorrectionSnapshotPages ||
		payload.CorrectionHighWater < 0 || payload.CorrectionHighWater > MaxErasureFollowUpCorrections ||
		payload.BaseSnapshotHighWater < 0 || payload.BaseSnapshotHighWater > MaxErasureFollowUpSnapshotChainItems ||
		payload.BaseOpenCount < 0 || payload.BaseRecordedCount < 0 ||
		payload.BaseOpenCount+payload.BaseRecordedCount != payload.BaseSnapshotHighWater ||
		!validErasureFollowUpSnapshotSHA256(payload.BaseItemsSHA256) || payload.AfterSequence < 0 ||
		payload.ThroughSequence < payload.AfterSequence || payload.ThroughSequence > payload.CorrectionHighWater ||
		payload.Items == nil || payload.ItemCount != len(payload.Items) || payload.ItemCount < 0 ||
		payload.ItemCount > MaxErasureFollowUpLimit || int64(payload.ItemCount) != payload.ThroughSequence-payload.AfterSequence ||
		payload.HasMore != (payload.ThroughSequence < payload.CorrectionHighWater) {
		return verifiedErasureFollowUpCorrectionSnapshotPage{}, ErrErasureFollowUpInvalid
	}
	if payload.PageIndex == 1 {
		if payload.AfterSequence != 0 || payload.PreviousPageFileSHA256 != "" {
			return verifiedErasureFollowUpCorrectionSnapshotPage{}, ErrErasureFollowUpInvalid
		}
	} else if payload.AfterSequence == 0 || !validErasureFollowUpSnapshotSHA256(payload.PreviousPageFileSHA256) {
		return verifiedErasureFollowUpCorrectionSnapshotPage{}, ErrErasureFollowUpInvalid
	}
	if payload.CorrectionHighWater == 0 {
		if payload.PageIndex != 1 || payload.ItemCount != 0 || payload.ThroughSequence != 0 || payload.HasMore {
			return verifiedErasureFollowUpCorrectionSnapshotPage{}, ErrErasureFollowUpInvalid
		}
	} else if payload.ItemCount == 0 {
		return verifiedErasureFollowUpCorrectionSnapshotPage{}, ErrErasureFollowUpInvalid
	}
	_, itemsSHA256 := erasureFollowUpCorrectionSnapshotItemsDigest(payload.Items)
	if payload.ItemsSHA256 != itemsSHA256 || !validErasureFollowUpSnapshotSHA256(payload.ItemsSHA256) {
		return verifiedErasureFollowUpCorrectionSnapshotPage{}, ErrErasureFollowUpInvalid
	}
	seen := make(map[string]struct{}, len(payload.Items))
	localHeads := make(map[string]erasureCorrectionHead)
	for index, item := range payload.Items {
		if !validErasureFollowUpCorrectionSnapshotItem(item, payload.AfterSequence+int64(index)+1) {
			return verifiedErasureFollowUpCorrectionSnapshotPage{}, ErrErasureFollowUpInvalid
		}
		if _, exists := seen[item.CorrectionID]; exists {
			return verifiedErasureFollowUpCorrectionSnapshotPage{}, ErrErasureFollowUpInvalid
		}
		seen[item.CorrectionID] = struct{}{}
		if head, exists := localHeads[item.FollowUpID]; exists {
			if item.Revision != head.revision+1 || item.PreviousCorrectionID != head.id || item.RecordedAt.Unix() < head.recordedAt {
				return verifiedErasureFollowUpCorrectionSnapshotPage{}, ErrErasureFollowUpInvalid
			}
		}
		localHeads[item.FollowUpID] = erasureCorrectionHead{revision: item.Revision, id: item.CorrectionID, recordedAt: item.RecordedAt.Unix()}
	}
	summary := ErasureFollowUpCorrectionSnapshotPageSummary{
		Format: payload.Format, Version: payload.Version, PageIndex: payload.PageIndex,
		CorrectionHighWater: payload.CorrectionHighWater, BaseSnapshotHighWater: payload.BaseSnapshotHighWater,
		BaseOpenCount: payload.BaseOpenCount, BaseRecordedCount: payload.BaseRecordedCount, BaseItemsSHA256: payload.BaseItemsSHA256,
		AfterSequence: payload.AfterSequence, ThroughSequence: payload.ThroughSequence, HasMore: payload.HasMore,
		PreviousPageFileSHA256: payload.PreviousPageFileSHA256, ItemCount: payload.ItemCount, ItemsSHA256: payload.ItemsSHA256,
		FileSHA256: "sha256-" + signed.FileSHA256, PayloadSHA256: "sha256-" + signed.PayloadSHA256,
		SignatureAlgorithm: signed.SignatureAlgorithm, SigningKeyID: signed.SignatureKeyID,
		SignatureVerified: true, SignatureTrusted: true,
	}
	return verifiedErasureFollowUpCorrectionSnapshotPage{summary: summary, payload: payload}, nil
}

func VerifyErasureFollowUpCorrectionSnapshotDirectory(path string,
	trusted []auditexport.TrustKey) (ErasureFollowUpCorrectionSnapshotChainSummary, error) {
	pages, err := readErasureFollowUpCorrectionSnapshotDirectoryPages(path, trusted)
	if err != nil {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, err
	}
	return summarizeErasureFollowUpCorrectionSnapshotDirectory(pages)
}

func readErasureFollowUpCorrectionSnapshotDirectoryPages(path string,
	trusted []auditexport.TrustKey) ([]verifiedErasureFollowUpCorrectionSnapshotPage, error) {
	if err := validateReceiverExportPath(path); err != nil {
		return nil, err
	}
	directory, err := os.Lstat(path)
	if err != nil || !privateDirectoryInfo(directory) {
		return nil, errors.New("correction snapshot chain must be an owner-private directory")
	}
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) < 1 || len(entries) > MaxErasureFollowUpCorrectionSnapshotPages {
		return nil, errors.New("correction snapshot chain directory is invalid")
	}
	pages := make([]verifiedErasureFollowUpCorrectionSnapshotPage, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil, errors.New("correction snapshot chain contains a non-file entry")
		}
		data, err := ReadReceiverExportFile(filepath.Join(path, entry.Name()))
		if err != nil {
			return nil, errors.New("read correction snapshot chain page")
		}
		page, err := verifyErasureFollowUpCorrectionSnapshotPage(data, trusted)
		if err != nil {
			return nil, errors.New("verify correction snapshot chain page")
		}
		pages = append(pages, page)
	}
	sort.Slice(pages, func(i, j int) bool { return pages[i].summary.PageIndex < pages[j].summary.PageIndex })
	return pages, nil
}

func summarizeErasureFollowUpCorrectionSnapshotDirectory(
	pages []verifiedErasureFollowUpCorrectionSnapshotPage) (ErasureFollowUpCorrectionSnapshotChainSummary, error) {
	first := pages[0].summary
	expectedAfter := int64(0)
	previousPageSHA256 := ""
	seen := make(map[string]struct{}, first.CorrectionHighWater)
	heads := make(map[string]erasureCorrectionHead)
	descriptors := make([]erasureFollowUpCorrectionSnapshotPageDescriptor, 0, len(pages))
	for index, page := range pages {
		summary := page.summary
		last := index == len(pages)-1
		if summary.PageIndex != index+1 || summary.CorrectionHighWater != first.CorrectionHighWater ||
			summary.BaseSnapshotHighWater != first.BaseSnapshotHighWater || summary.BaseOpenCount != first.BaseOpenCount ||
			summary.BaseRecordedCount != first.BaseRecordedCount || summary.BaseItemsSHA256 != first.BaseItemsSHA256 ||
			summary.SignatureAlgorithm != first.SignatureAlgorithm || summary.SigningKeyID != first.SigningKeyID ||
			summary.AfterSequence != expectedAfter || summary.PreviousPageFileSHA256 != previousPageSHA256 ||
			(!last && (!summary.HasMore || summary.ThroughSequence <= summary.AfterSequence)) ||
			(last && (summary.HasMore || summary.ThroughSequence != first.CorrectionHighWater)) {
			return ErasureFollowUpCorrectionSnapshotChainSummary{}, errors.New("correction snapshot chain is not complete and continuous")
		}
		for _, item := range page.payload.Items {
			if _, exists := seen[item.CorrectionID]; exists {
				return ErasureFollowUpCorrectionSnapshotChainSummary{}, errors.New("correction snapshot chain repeats an item")
			}
			seen[item.CorrectionID] = struct{}{}
			head := heads[item.FollowUpID]
			if item.Revision != head.revision+1 ||
				(item.Revision == 1 && item.PreviousCorrectionID != "") ||
				(item.Revision > 1 && (item.PreviousCorrectionID != head.id || item.RecordedAt.Unix() < head.recordedAt)) {
				return ErasureFollowUpCorrectionSnapshotChainSummary{}, errors.New("correction snapshot item chain is invalid")
			}
			heads[item.FollowUpID] = erasureCorrectionHead{revision: item.Revision, id: item.CorrectionID, recordedAt: item.RecordedAt.Unix()}
		}
		expectedAfter = summary.ThroughSequence
		previousPageSHA256 = summary.FileSHA256
		descriptors = append(descriptors, erasureFollowUpCorrectionSnapshotPageDescriptor{
			PageIndex: summary.PageIndex, CorrectionHighWater: summary.CorrectionHighWater,
			BaseSnapshotHighWater: summary.BaseSnapshotHighWater, BaseOpenCount: summary.BaseOpenCount,
			BaseRecordedCount: summary.BaseRecordedCount, BaseItemsSHA256: summary.BaseItemsSHA256,
			AfterSequence: summary.AfterSequence, ThroughSequence: summary.ThroughSequence, HasMore: summary.HasMore,
			PreviousPageFileSHA256: summary.PreviousPageFileSHA256, ItemCount: summary.ItemCount,
			ItemsSHA256: summary.ItemsSHA256, FileSHA256: summary.FileSHA256,
			PayloadSHA256: summary.PayloadSHA256, SigningKeyID: summary.SigningKeyID,
		})
	}
	if expectedAfter != first.CorrectionHighWater || int64(len(seen)) != first.CorrectionHighWater {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, errors.New("correction snapshot chain aggregate is inconsistent")
	}
	canonicalDescriptors, err := json.Marshal(descriptors)
	if err != nil {
		return ErasureFollowUpCorrectionSnapshotChainSummary{}, errors.New("encode correction snapshot chain summary")
	}
	digest := sha256.Sum256(canonicalDescriptors)
	return ErasureFollowUpCorrectionSnapshotChainSummary{
		Format: ErasureFollowUpCorrectionSnapshotChainFormat, Version: ErasureFollowUpCorrectionSnapshotChainVersion,
		CorrectionHighWater: first.CorrectionHighWater, BaseSnapshotHighWater: first.BaseSnapshotHighWater,
		BaseOpenCount: first.BaseOpenCount, BaseRecordedCount: first.BaseRecordedCount, BaseItemsSHA256: first.BaseItemsSHA256,
		PageCount: len(pages), ItemCount: expectedAfter, PagesSHA256: "sha256-" + hex.EncodeToString(digest[:]),
		SignatureAlgorithm: first.SignatureAlgorithm, SigningKeyID: first.SigningKeyID,
		SignatureVerified: true, SignatureTrusted: true,
	}, nil
}

func erasureFollowUpCorrectionSnapshotItemsDigest(items []ErasureFollowUpCorrection) ([]byte, string) {
	data, err := json.Marshal(items)
	if err != nil {
		return nil, ""
	}
	digest := sha256.Sum256(data)
	return data, "sha256-" + hex.EncodeToString(digest[:])
}

func validErasureFollowUpCorrectionSnapshotItem(item ErasureFollowUpCorrection, sequence int64) bool {
	if item.Sequence != sequence || !validErasureCorrectionID(item.CorrectionID) || !validErasureFollowUpID(item.FollowUpID) ||
		item.Revision < 1 || item.Revision > MaxErasureFollowUpCorrections ||
		!validErasureCorrectionReason(item.Reason) || !validErasureDisposition(item.Disposition) ||
		!validEvidenceSHA256(item.EvidenceSHA256) || item.RecordedAt.IsZero() || item.RecordedAt.Location() != time.UTC ||
		item.RecordedAt.Nanosecond() != 0 || (item.Revision == 1 && item.PreviousCorrectionID != "") ||
		(item.Revision > 1 && !validErasureCorrectionID(item.PreviousCorrectionID)) {
		return false
	}
	return item.CorrectionID == erasureFollowUpCorrectionID(item.FollowUpID, item.Revision, item.PreviousCorrectionID,
		item.Reason, item.Disposition, item.EvidenceSHA256)
}
