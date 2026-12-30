package securitynotify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

const (
	ErasureFollowUpEffectiveSnapshotFormat  = "openfield-account-erasure-follow-up-effective-snapshot-verification"
	ErasureFollowUpEffectiveSnapshotVersion = 2
)

// ErasureFollowUpEffectiveSnapshotSummary is safe for routine CLI output. It
// proves that two independently trusted signed directories form one complete
// base-plus-correction statement without exposing any ledger item.
type ErasureFollowUpEffectiveSnapshotSummary struct {
	Format                       string `json:"format"`
	Version                      int    `json:"version"`
	BaseSnapshotHighWater        int64  `json:"baseSnapshotHighWater"`
	BaseOpenCount                int64  `json:"baseOpenCount"`
	BaseRecordedCount            int64  `json:"baseRecordedCount"`
	BaseItemsSHA256              string `json:"baseItemsSha256"`
	BasePageCount                int    `json:"basePageCount"`
	BasePagesSHA256              string `json:"basePagesSha256"`
	BaseSignatureAlgorithm       string `json:"baseSignatureAlgorithm"`
	BaseSigningKeyID             string `json:"baseSigningKeyId"`
	BaseTrustKeySetID            string `json:"baseTrustKeySetId"`
	BaseTrustedKeyCount          int    `json:"baseTrustedKeyCount"`
	CorrectionHighWater          int64  `json:"correctionHighWater"`
	CorrectedFollowUpCount       int64  `json:"correctedFollowUpCount"`
	CorrectionPageCount          int    `json:"correctionPageCount"`
	CorrectionPagesSHA256        string `json:"correctionPagesSha256"`
	CorrectionSignatureAlgorithm string `json:"correctionSignatureAlgorithm"`
	CorrectionSigningKeyID       string `json:"correctionSigningKeyId"`
	CorrectionTrustKeySetID      string `json:"correctionTrustKeySetId"`
	CorrectionTrustedKeyCount    int    `json:"correctionTrustedKeyCount"`
	CombinationSHA256            string `json:"combinationSha256"`
	BaseSignatureTrusted         bool   `json:"baseSignatureTrusted"`
	CorrectionSignatureTrusted   bool   `json:"correctionSignatureTrusted"`
	BaseBindingVerified          bool   `json:"baseBindingVerified"`
	CorrectionReferencesVerified bool   `json:"correctionReferencesVerified"`
}

type erasureFollowUpEffectiveSnapshotBinding struct {
	Format                  string `json:"format"`
	Version                 int    `json:"version"`
	BaseSnapshotHighWater   int64  `json:"baseSnapshotHighWater"`
	BaseOpenCount           int64  `json:"baseOpenCount"`
	BaseRecordedCount       int64  `json:"baseRecordedCount"`
	BaseItemsSHA256         string `json:"baseItemsSha256"`
	BasePagesSHA256         string `json:"basePagesSha256"`
	BaseSigningKeyID        string `json:"baseSigningKeyId"`
	BaseTrustKeySetID       string `json:"baseTrustKeySetId"`
	CorrectionHighWater     int64  `json:"correctionHighWater"`
	CorrectionPagesSHA256   string `json:"correctionPagesSha256"`
	CorrectionSigningKeyID  string `json:"correctionSigningKeyId"`
	CorrectionTrustKeySetID string `json:"correctionTrustKeySetId"`
}

// VerifyErasureFollowUpEffectiveSnapshotDirectories verifies both directories
// from the exact bytes read during this call, then checks their signed base
// binding and every correction-to-base reference. The trust sets may differ to
// support independent keys and key rotation.
func VerifyErasureFollowUpEffectiveSnapshotDirectories(basePath, correctionPath string,
	baseTrusted, correctionTrusted []auditexport.TrustKey) (ErasureFollowUpEffectiveSnapshotSummary, error) {
	baseTrustBundle, err := auditexport.NewTrustBundle(baseTrusted)
	if err != nil {
		return ErasureFollowUpEffectiveSnapshotSummary{}, errors.New("verify effective snapshot base trust set")
	}
	correctionTrustBundle, err := auditexport.NewTrustBundle(correctionTrusted)
	if err != nil {
		return ErasureFollowUpEffectiveSnapshotSummary{}, errors.New("verify effective snapshot correction trust set")
	}
	basePages, err := readErasureFollowUpSnapshotDirectoryPages(basePath, baseTrusted)
	if err != nil {
		return ErasureFollowUpEffectiveSnapshotSummary{}, errors.New("verify effective snapshot base directory")
	}
	base, err := summarizeErasureFollowUpSnapshotDirectory(basePages)
	if err != nil {
		return ErasureFollowUpEffectiveSnapshotSummary{}, errors.New("verify effective snapshot base chain")
	}
	correctionPages, err := readErasureFollowUpCorrectionSnapshotDirectoryPages(correctionPath, correctionTrusted)
	if err != nil {
		return ErasureFollowUpEffectiveSnapshotSummary{}, errors.New("verify effective snapshot correction directory")
	}
	correction, err := summarizeErasureFollowUpCorrectionSnapshotDirectory(correctionPages)
	if err != nil {
		return ErasureFollowUpEffectiveSnapshotSummary{}, errors.New("verify effective snapshot correction chain")
	}
	if base.SnapshotHighWater != correction.BaseSnapshotHighWater || base.OpenCount != correction.BaseOpenCount ||
		base.RecordedCount != correction.BaseRecordedCount || base.ItemsSHA256 != correction.BaseItemsSHA256 {
		return ErasureFollowUpEffectiveSnapshotSummary{}, errors.New("effective snapshot base binding does not match")
	}
	baseItems := make(map[string]ErasureFollowUp, base.SnapshotHighWater)
	for _, page := range basePages {
		for _, item := range page.payload.Items {
			baseItems[item.FollowUpID] = item
		}
	}
	corrected := make(map[string]struct{})
	for _, page := range correctionPages {
		for _, item := range page.payload.Items {
			baseItem, exists := baseItems[item.FollowUpID]
			if !exists || baseItem.State != ErasureFollowUpRecorded || baseItem.RecordedAt == nil ||
				item.RecordedAt.Before(*baseItem.RecordedAt) {
				return ErasureFollowUpEffectiveSnapshotSummary{}, errors.New("effective snapshot correction reference is invalid")
			}
			corrected[item.FollowUpID] = struct{}{}
		}
	}
	binding := erasureFollowUpEffectiveSnapshotBinding{
		Format: ErasureFollowUpEffectiveSnapshotFormat, Version: ErasureFollowUpEffectiveSnapshotVersion,
		BaseSnapshotHighWater: base.SnapshotHighWater, BaseOpenCount: base.OpenCount,
		BaseRecordedCount: base.RecordedCount, BaseItemsSHA256: base.ItemsSHA256,
		BasePagesSHA256: base.PagesSHA256, BaseSigningKeyID: base.SigningKeyID,
		BaseTrustKeySetID:   baseTrustBundle.KeySetID,
		CorrectionHighWater: correction.CorrectionHighWater, CorrectionPagesSHA256: correction.PagesSHA256,
		CorrectionSigningKeyID:  correction.SigningKeyID,
		CorrectionTrustKeySetID: correctionTrustBundle.KeySetID,
	}
	canonical, err := json.Marshal(binding)
	if err != nil {
		return ErasureFollowUpEffectiveSnapshotSummary{}, errors.New("encode effective snapshot binding")
	}
	digest := sha256.Sum256(canonical)
	return ErasureFollowUpEffectiveSnapshotSummary{
		Format: binding.Format, Version: binding.Version,
		BaseSnapshotHighWater: base.SnapshotHighWater, BaseOpenCount: base.OpenCount,
		BaseRecordedCount: base.RecordedCount, BaseItemsSHA256: base.ItemsSHA256,
		BasePageCount: base.PageCount, BasePagesSHA256: base.PagesSHA256,
		BaseSignatureAlgorithm: base.SignatureAlgorithm, BaseSigningKeyID: base.SigningKeyID,
		BaseTrustKeySetID: baseTrustBundle.KeySetID, BaseTrustedKeyCount: len(baseTrustBundle.Keys),
		CorrectionHighWater: correction.CorrectionHighWater, CorrectedFollowUpCount: int64(len(corrected)),
		CorrectionPageCount: correction.PageCount, CorrectionPagesSHA256: correction.PagesSHA256,
		CorrectionSignatureAlgorithm: correction.SignatureAlgorithm, CorrectionSigningKeyID: correction.SigningKeyID,
		CorrectionTrustKeySetID: correctionTrustBundle.KeySetID, CorrectionTrustedKeyCount: len(correctionTrustBundle.Keys),
		CombinationSHA256:    "sha256-" + hex.EncodeToString(digest[:]),
		BaseSignatureTrusted: true, CorrectionSignatureTrusted: true,
		BaseBindingVerified: true, CorrectionReferencesVerified: true,
	}, nil
}
