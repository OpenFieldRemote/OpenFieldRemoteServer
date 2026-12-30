package auditexport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	TrustGovernanceAdoptionTargetFormat            = "openfield-audit-trust-governance-adoption-target"
	TrustGovernanceAdoptionTargetVersion           = 1
	TrustGovernanceAdoptionReceiptFormat           = "openfield-audit-trust-governance-adoption-receipt"
	TrustGovernanceAdoptionSignedReceiptFormat     = "openfield-audit-trust-governance-adoption-receipt-signed"
	TrustGovernanceAdoptionReceiptVersion          = 1
	TrustGovernanceAdoptionReceiptSignaturePayload = "exact compact JSON bytes of audit trust governance adoption receipt"
	TrustGovernanceAdoptionReceiptDirectoryFormat  = "openfield-audit-trust-governance-adoption-receipt-directory-verification"
	TrustGovernanceAdoptionReceiptDirectoryVersion = 1
	TrustGovernanceAdoptionScopeSingle             = "single"
	TrustGovernanceAdoptionScopeEffectivePair      = "effective-pair"
	TrustGovernanceAdoptionModeSingle              = "single"
	TrustGovernanceAdoptionModeBaseDirectory       = "base-directory"
	TrustGovernanceAdoptionModeCorrectionDirectory = "correction-directory"
	TrustGovernanceAdoptionModeEffectivePair       = "effective-pair"
	MaxTrustGovernanceAdoptionBytes                = MaxTrustTransitionApprovalBytes
	MaxTrustGovernanceAdoptionReceipts             = MaxTrustBundleKeys
	trustGovernanceAdoptionTargetIDDomain          = "openfield-audit-trust-governance-adoption-target-id-v1\x00"
	trustGovernanceAdoptionReceiptSignatureDomain  = "openfield-audit-trust-governance-adoption-receipt-v1\x00"
	trustGovernanceAdoptionReceiptDirectoryDomain  = "openfield-audit-trust-governance-adoption-receipt-directory-v1\x00"
)

// TrustGovernanceAdoptionDomain is the exact independently pinned governance
// state that one verifier must derive before it may issue an adoption receipt.
// It deliberately contains identifiers and chain digests, never paths or keys.
type TrustGovernanceAdoptionDomain struct {
	InitialTrustKeySetID                    string `json:"initialTrustKeySetId"`
	EvidenceTransitionChainSHA256           string `json:"evidenceTransitionChainSha256"`
	InitialRoutinePolicyID                  string `json:"initialRoutinePolicyId"`
	RoutinePolicyTransitionChainSHA256      string `json:"routinePolicyTransitionChainSha256"`
	InitialEmergencyAuthorityPolicyID       string `json:"initialEmergencyAuthorityPolicyId"`
	EmergencyAuthorityTransitionChainSHA256 string `json:"emergencyAuthorityTransitionChainSha256"`
	FinalTrustKeySetID                      string `json:"finalTrustKeySetId"`
	FinalRoutinePolicyID                    string `json:"finalRoutinePolicyId"`
	FinalEmergencyAuthorityPolicyID         string `json:"finalEmergencyAuthorityPolicyId"`
}

// TrustGovernanceAdoptionTarget is a public desired-state document. Its ID is
// computed from every field other than the ID itself and must be distributed
// through an independent channel.
type TrustGovernanceAdoptionTarget struct {
	Format     string                         `json:"format"`
	Version    int                            `json:"version"`
	Scope      string                         `json:"scope"`
	TargetID   string                         `json:"targetId"`
	Base       TrustGovernanceAdoptionDomain  `json:"base"`
	Correction *TrustGovernanceAdoptionDomain `json:"correction,omitempty"`
}

type trustGovernanceAdoptionTargetStatement struct {
	Format     string                         `json:"format"`
	Version    int                            `json:"version"`
	Scope      string                         `json:"scope"`
	Base       TrustGovernanceAdoptionDomain  `json:"base"`
	Correction *TrustGovernanceAdoptionDomain `json:"correction,omitempty"`
}

type TrustGovernanceAdoptionArtifact struct {
	Mode           string `json:"mode"`
	SummaryFormat  string `json:"summaryFormat"`
	SummaryVersion int    `json:"summaryVersion"`
	SummarySHA256  string `json:"summarySha256"`
}

type TrustGovernanceAdoptionReceiptDocument struct {
	Format        string                          `json:"format"`
	Version       int                             `json:"version"`
	TargetID      string                          `json:"targetId"`
	TargetScope   string                          `json:"targetScope"`
	Artifact      TrustGovernanceAdoptionArtifact `json:"artifact"`
	VerifiedAt    time.Time                       `json:"verifiedAt"`
	VerifierKeyID string                          `json:"verifierKeyId"`
}

type trustGovernanceAdoptionReceiptSignature struct {
	Algorithm     string `json:"algorithm"`
	KeyID         string `json:"keyId"`
	Payload       string `json:"payload"`
	PayloadSHA256 string `json:"payloadSha256"`
	Value         string `json:"value"`
}

type trustGovernanceAdoptionReceiptEnvelope struct {
	Format    string                                  `json:"format"`
	Version   int                                     `json:"version"`
	Payload   json.RawMessage                         `json:"payload"`
	Signature trustGovernanceAdoptionReceiptSignature `json:"signature"`
}

type TrustGovernanceAdoptionReceiptVerification struct {
	Format             string    `json:"format"`
	Version            int       `json:"version"`
	TargetID           string    `json:"targetId"`
	TargetScope        string    `json:"targetScope"`
	ArtifactMode       string    `json:"artifactMode"`
	SummaryFormat      string    `json:"summaryFormat"`
	SummaryVersion     int       `json:"summaryVersion"`
	SummarySHA256      string    `json:"summarySha256"`
	VerifiedAt         time.Time `json:"verifiedAt"`
	VerifierKeyID      string    `json:"verifierKeyId"`
	FileSHA256         string    `json:"fileSha256"`
	PayloadSHA256      string    `json:"payloadSha256"`
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
	SignatureVerified  bool      `json:"signatureVerified"`
	SignatureTrusted   bool      `json:"signatureTrusted"`
	TargetMatched      bool      `json:"targetMatched"`
}

type TrustGovernanceAdoptionReceiptDirectorySummary struct {
	Format                      string `json:"format"`
	Version                     int    `json:"version"`
	TargetID                    string `json:"targetId"`
	TargetScope                 string `json:"targetScope"`
	ExpectedVerifierKeySetID    string `json:"expectedVerifierKeySetId"`
	ExpectedVerifierCount       int    `json:"expectedVerifierCount"`
	ReceiptCount                int    `json:"receiptCount"`
	SingleCount                 int    `json:"singleCount"`
	BaseDirectoryCount          int    `json:"baseDirectoryCount"`
	CorrectionDirectoryCount    int    `json:"correctionDirectoryCount"`
	EffectivePairCount          int    `json:"effectivePairCount"`
	ReceiptsSHA256              string `json:"receiptsSha256"`
	AllExpectedVerifiersAdopted bool   `json:"allExpectedVerifiersAdopted"`
}

func NewTrustGovernanceAdoptionTarget(scope string, base TrustGovernanceAdoptionDomain,
	correction *TrustGovernanceAdoptionDomain) (TrustGovernanceAdoptionTarget, error) {
	statement := trustGovernanceAdoptionTargetStatement{
		Format: TrustGovernanceAdoptionTargetFormat, Version: TrustGovernanceAdoptionTargetVersion,
		Scope: scope, Base: base, Correction: cloneTrustGovernanceAdoptionDomain(correction),
	}
	if err := validateTrustGovernanceAdoptionTargetStatement(statement); err != nil {
		return TrustGovernanceAdoptionTarget{}, err
	}
	statementJSON, err := json.Marshal(statement)
	if err != nil {
		return TrustGovernanceAdoptionTarget{}, err
	}
	target := TrustGovernanceAdoptionTarget{
		Format: statement.Format, Version: statement.Version, Scope: statement.Scope,
		TargetID: trustGovernanceAdoptionTargetID(statementJSON), Base: statement.Base,
		Correction: cloneTrustGovernanceAdoptionDomain(statement.Correction),
	}
	if err := validateTrustGovernanceAdoptionTarget(target); err != nil {
		return TrustGovernanceAdoptionTarget{}, err
	}
	return target, nil
}

func (target TrustGovernanceAdoptionTarget) PublicJSON() ([]byte, error) {
	if err := validateTrustGovernanceAdoptionTarget(target); err != nil {
		return nil, err
	}
	data, err := json.Marshal(target)
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if len(data) > MaxTrustGovernanceAdoptionBytes {
		return nil, errors.New("trust governance adoption target exceeds size limit")
	}
	return data, nil
}

func ParseTrustGovernanceAdoptionTarget(data []byte) (TrustGovernanceAdoptionTarget, error) {
	if len(data) < 1 || len(data) > MaxTrustGovernanceAdoptionBytes || !utf8.Valid(data) {
		return TrustGovernanceAdoptionTarget{}, errors.New("trust governance adoption target size or UTF-8 is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return TrustGovernanceAdoptionTarget{}, err
	}
	var target TrustGovernanceAdoptionTarget
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&target); err != nil {
		return TrustGovernanceAdoptionTarget{}, errors.New("decode trust governance adoption target")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return TrustGovernanceAdoptionTarget{}, errors.New("trust governance adoption target must contain one document")
	}
	canonical, err := json.Marshal(target)
	if err != nil || !bytes.Equal(data, append(canonical, '\n')) {
		return TrustGovernanceAdoptionTarget{}, errors.New("trust governance adoption target is not canonical")
	}
	if err := validateTrustGovernanceAdoptionTarget(target); err != nil {
		return TrustGovernanceAdoptionTarget{}, err
	}
	return target, nil
}

func SaveTrustGovernanceAdoptionTarget(path string, target TrustGovernanceAdoptionTarget) error {
	data, err := target.PublicJSON()
	if err != nil {
		return err
	}
	return writeTrustTransitionPublicFile(path, data, "trust governance adoption target")
}

func ReadTrustGovernanceAdoptionTarget(path string) (TrustGovernanceAdoptionTarget, error) {
	data, err := readTrustTransitionApprovalPublicFile(path, "trust governance adoption target")
	if err != nil {
		return TrustGovernanceAdoptionTarget{}, err
	}
	return ParseTrustGovernanceAdoptionTarget(data)
}

func MatchTrustGovernanceAdoptionTarget(target TrustGovernanceAdoptionTarget,
	base TrustGovernanceAdoptionDomain, correction *TrustGovernanceAdoptionDomain) error {
	if err := validateTrustGovernanceAdoptionTarget(target); err != nil {
		return err
	}
	if target.Base != base {
		return errors.New("base governance state does not match the independently pinned adoption target")
	}
	switch target.Scope {
	case TrustGovernanceAdoptionScopeSingle:
		if correction != nil {
			return errors.New("single governance adoption target does not accept a correction governance state")
		}
	case TrustGovernanceAdoptionScopeEffectivePair:
		if correction == nil || target.Correction == nil || *target.Correction != *correction {
			return errors.New("correction governance state does not match the independently pinned adoption target")
		}
	default:
		return errors.New("trust governance adoption target scope is invalid")
	}
	return nil
}

func CreateTrustGovernanceAdoptionReceipt(target TrustGovernanceAdoptionTarget, mode, summaryFormat string,
	summaryVersion int, summarySHA256 string, verifiedAt time.Time, signer *Signer) ([]byte,
	TrustGovernanceAdoptionReceiptVerification, error) {
	if signer == nil || signer.KeyID() == "" {
		return nil, TrustGovernanceAdoptionReceiptVerification{}, errors.New("governance adoption receipt signer is not initialized")
	}
	document := TrustGovernanceAdoptionReceiptDocument{
		Format: TrustGovernanceAdoptionReceiptFormat, Version: TrustGovernanceAdoptionReceiptVersion,
		TargetID: target.TargetID, TargetScope: target.Scope,
		Artifact: TrustGovernanceAdoptionArtifact{Mode: mode, SummaryFormat: summaryFormat,
			SummaryVersion: summaryVersion, SummarySHA256: summarySHA256},
		VerifiedAt: verifiedAt.UTC(), VerifierKeyID: signer.KeyID(),
	}
	if err := validateTrustGovernanceAdoptionTarget(target); err != nil {
		return nil, TrustGovernanceAdoptionReceiptVerification{}, err
	}
	if err := validateTrustGovernanceAdoptionReceiptDocument(document); err != nil {
		return nil, TrustGovernanceAdoptionReceiptVerification{}, err
	}
	payload, err := json.Marshal(document)
	if err != nil {
		return nil, TrustGovernanceAdoptionReceiptVerification{}, err
	}
	payloadDigest := sha256.Sum256(payload)
	signature := ed25519.Sign(signer.privateKey, trustGovernanceAdoptionReceiptSigningMessage(payload))
	envelope := trustGovernanceAdoptionReceiptEnvelope{
		Format: TrustGovernanceAdoptionSignedReceiptFormat, Version: TrustGovernanceAdoptionReceiptVersion,
		Payload: payload,
		Signature: trustGovernanceAdoptionReceiptSignature{
			Algorithm: SignatureAlgorithm, KeyID: signer.KeyID(),
			Payload:       TrustGovernanceAdoptionReceiptSignaturePayload,
			PayloadSHA256: hex.EncodeToString(payloadDigest[:]),
			Value:         base64.RawURLEncoding.EncodeToString(signature),
		},
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		return nil, TrustGovernanceAdoptionReceiptVerification{}, err
	}
	data = append(data, '\n')
	if len(data) > MaxTrustGovernanceAdoptionBytes {
		return nil, TrustGovernanceAdoptionReceiptVerification{}, errors.New("governance adoption receipt exceeds size limit")
	}
	verification, err := VerifyTrustGovernanceAdoptionReceipt(data, target, "", []TrustKey{signer.TrustKey()})
	if err != nil {
		return nil, TrustGovernanceAdoptionReceiptVerification{}, fmt.Errorf("self-verify governance adoption receipt: %w", err)
	}
	return data, verification, nil
}

func VerifyTrustGovernanceAdoptionReceipt(data []byte, target TrustGovernanceAdoptionTarget,
	expectedFileSHA256 string, trusted []TrustKey) (TrustGovernanceAdoptionReceiptVerification, error) {
	if err := validateTrustGovernanceAdoptionTarget(target); err != nil {
		return TrustGovernanceAdoptionReceiptVerification{}, err
	}
	envelope, document, err := parseTrustGovernanceAdoptionReceipt(data)
	if err != nil {
		return TrustGovernanceAdoptionReceiptVerification{}, err
	}
	if document.TargetID != target.TargetID || document.TargetScope != target.Scope {
		return TrustGovernanceAdoptionReceiptVerification{}, errors.New("governance adoption receipt does not match the independently supplied target")
	}
	payloadDigest := sha256.Sum256(envelope.Payload)
	declaredPayloadDigest, err := decodeLowerHexDigest(envelope.Signature.PayloadSHA256)
	if err != nil || subtle.ConstantTimeCompare(payloadDigest[:], declaredPayloadDigest) != 1 {
		return TrustGovernanceAdoptionReceiptVerification{}, errors.New("governance adoption receipt payload digest does not match")
	}
	signature, err := decodeCanonicalBase64URL(envelope.Signature.Value, ed25519.SignatureSize)
	if err != nil {
		return TrustGovernanceAdoptionReceiptVerification{}, errors.New("governance adoption receipt signature is invalid")
	}
	publicKey, err := trustedPublicKey(envelope.Signature.KeyID, trusted)
	if err != nil {
		return TrustGovernanceAdoptionReceiptVerification{}, err
	}
	if document.VerifierKeyID != envelope.Signature.KeyID ||
		!ed25519.Verify(publicKey, trustGovernanceAdoptionReceiptSigningMessage(envelope.Payload), signature) {
		return TrustGovernanceAdoptionReceiptVerification{}, errors.New("governance adoption receipt signature verification failed")
	}
	fileDigest := sha256.Sum256(data)
	if expectedFileSHA256 != "" {
		if !validTrustGovernanceAdoptionDigest(expectedFileSHA256) ||
			subtle.ConstantTimeCompare(fileDigest[:], mustDecodeTrustGovernanceAdoptionDigest(expectedFileSHA256)) != 1 {
			return TrustGovernanceAdoptionReceiptVerification{}, errors.New("governance adoption receipt file digest does not match the expected value")
		}
	}
	return TrustGovernanceAdoptionReceiptVerification{
		Format: document.Format, Version: document.Version, TargetID: document.TargetID,
		TargetScope: document.TargetScope, ArtifactMode: document.Artifact.Mode,
		SummaryFormat: document.Artifact.SummaryFormat, SummaryVersion: document.Artifact.SummaryVersion,
		SummarySHA256: document.Artifact.SummarySHA256, VerifiedAt: document.VerifiedAt,
		VerifierKeyID: document.VerifierKeyID, FileSHA256: trustGovernanceAdoptionDigest(fileDigest[:]),
		PayloadSHA256: envelope.Signature.PayloadSHA256, SignatureAlgorithm: SignatureAlgorithm,
		SignatureVerified: true, SignatureTrusted: true, TargetMatched: true,
	}, nil
}

func SaveTrustGovernanceAdoptionReceipt(path string, data []byte) error {
	if _, _, err := parseTrustGovernanceAdoptionReceipt(data); err != nil {
		return errors.New("governance adoption receipt output is invalid")
	}
	return writeTrustTransitionPublicFile(path, data, "governance adoption receipt")
}

func ReadTrustGovernanceAdoptionReceipt(path string) ([]byte, error) {
	return readTrustTransitionApprovalPublicFile(path, "governance adoption receipt")
}

func VerifyTrustGovernanceAdoptionReceiptDirectory(directory string, target TrustGovernanceAdoptionTarget,
	trusted []TrustKey) (TrustGovernanceAdoptionReceiptDirectorySummary, error) {
	bundle, err := NewTrustBundle(trusted)
	if err != nil {
		return TrustGovernanceAdoptionReceiptDirectorySummary{}, errors.New("governance adoption verifier trust set is invalid")
	}
	files, err := readTrustGovernanceAdoptionReceiptDirectory(directory, len(bundle.Keys))
	if err != nil {
		return TrustGovernanceAdoptionReceiptDirectorySummary{}, err
	}
	verifications := make([]TrustGovernanceAdoptionReceiptVerification, 0, len(files))
	seen := make(map[string]struct{}, len(files))
	for _, data := range files {
		verification, verifyErr := VerifyTrustGovernanceAdoptionReceipt(data, target, "", bundle.Keys)
		if verifyErr != nil {
			return TrustGovernanceAdoptionReceiptDirectorySummary{}, verifyErr
		}
		if _, duplicate := seen[verification.VerifierKeyID]; duplicate {
			return TrustGovernanceAdoptionReceiptDirectorySummary{}, errors.New("governance adoption receipt directory repeats a verifier")
		}
		seen[verification.VerifierKeyID] = struct{}{}
		verifications = append(verifications, verification)
	}
	for _, key := range bundle.Keys {
		if _, exists := seen[key.KeyID]; !exists {
			return TrustGovernanceAdoptionReceiptDirectorySummary{}, errors.New("governance adoption receipt directory is missing an expected verifier")
		}
	}
	sort.Slice(verifications, func(left, right int) bool {
		return verifications[left].VerifierKeyID < verifications[right].VerifierKeyID
	})
	type digestItem struct {
		VerifierKeyID string `json:"verifierKeyId"`
		FileSHA256    string `json:"fileSha256"`
		Mode          string `json:"mode"`
	}
	items := make([]digestItem, 0, len(verifications))
	summary := TrustGovernanceAdoptionReceiptDirectorySummary{
		Format:   TrustGovernanceAdoptionReceiptDirectoryFormat,
		Version:  TrustGovernanceAdoptionReceiptDirectoryVersion,
		TargetID: target.TargetID, TargetScope: target.Scope,
		ExpectedVerifierKeySetID: bundle.KeySetID, ExpectedVerifierCount: len(bundle.Keys),
		ReceiptCount: len(verifications), AllExpectedVerifiersAdopted: true,
	}
	for _, verification := range verifications {
		items = append(items, digestItem{VerifierKeyID: verification.VerifierKeyID,
			FileSHA256: verification.FileSHA256, Mode: verification.ArtifactMode})
		switch verification.ArtifactMode {
		case TrustGovernanceAdoptionModeSingle:
			summary.SingleCount++
		case TrustGovernanceAdoptionModeBaseDirectory:
			summary.BaseDirectoryCount++
		case TrustGovernanceAdoptionModeCorrectionDirectory:
			summary.CorrectionDirectoryCount++
		case TrustGovernanceAdoptionModeEffectivePair:
			summary.EffectivePairCount++
		}
	}
	itemsJSON, err := json.Marshal(items)
	if err != nil {
		return TrustGovernanceAdoptionReceiptDirectorySummary{}, err
	}
	digest := sha256.Sum256(append([]byte(trustGovernanceAdoptionReceiptDirectoryDomain), itemsJSON...))
	summary.ReceiptsSHA256 = trustGovernanceAdoptionDigest(digest[:])
	return summary, nil
}

func TrustGovernanceAdoptionSummarySHA256(summaryJSON []byte) (string, error) {
	if len(summaryJSON) < 2 || len(summaryJSON) > MaxTrustGovernanceAdoptionBytes || !utf8.Valid(summaryJSON) {
		return "", errors.New("governance adoption verification summary is invalid")
	}
	var value any
	decoder := json.NewDecoder(bytes.NewReader(summaryJSON))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return "", errors.New("decode governance adoption verification summary")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return "", errors.New("governance adoption verification summary must contain one document")
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(summaryJSON, canonical) {
		return "", errors.New("governance adoption verification summary must be canonical compact JSON")
	}
	digest := sha256.Sum256(summaryJSON)
	return trustGovernanceAdoptionDigest(digest[:]), nil
}

func validateTrustGovernanceAdoptionTarget(target TrustGovernanceAdoptionTarget) error {
	statement := trustGovernanceAdoptionTargetStatement{
		Format: target.Format, Version: target.Version, Scope: target.Scope, Base: target.Base,
		Correction: cloneTrustGovernanceAdoptionDomain(target.Correction),
	}
	if err := validateTrustGovernanceAdoptionTargetStatement(statement); err != nil {
		return err
	}
	data, err := json.Marshal(statement)
	if err != nil || target.TargetID != trustGovernanceAdoptionTargetID(data) {
		return errors.New("trust governance adoption target ID does not match its exact state")
	}
	return nil
}

func validateTrustGovernanceAdoptionTargetStatement(statement trustGovernanceAdoptionTargetStatement) error {
	if statement.Format != TrustGovernanceAdoptionTargetFormat ||
		statement.Version != TrustGovernanceAdoptionTargetVersion || !validTrustGovernanceAdoptionDomain(statement.Base) {
		return errors.New("trust governance adoption target metadata or base state is invalid")
	}
	switch statement.Scope {
	case TrustGovernanceAdoptionScopeSingle:
		if statement.Correction != nil {
			return errors.New("single governance adoption target cannot contain correction state")
		}
	case TrustGovernanceAdoptionScopeEffectivePair:
		if statement.Correction == nil || !validTrustGovernanceAdoptionDomain(*statement.Correction) {
			return errors.New("effective-pair governance adoption target requires valid correction state")
		}
	default:
		return errors.New("trust governance adoption target scope is invalid")
	}
	return nil
}

func validTrustGovernanceAdoptionDomain(domain TrustGovernanceAdoptionDomain) bool {
	return validTrustKeySetID(domain.InitialTrustKeySetID) &&
		validTrustGovernanceAdoptionChainSHA256(domain.EvidenceTransitionChainSHA256) &&
		validTrustTransitionApprovalPolicyID(domain.InitialRoutinePolicyID) &&
		validTrustGovernanceAdoptionChainSHA256(domain.RoutinePolicyTransitionChainSHA256) &&
		validTrustTransitionApprovalPolicyID(domain.InitialEmergencyAuthorityPolicyID) &&
		validTrustGovernanceAdoptionChainSHA256(domain.EmergencyAuthorityTransitionChainSHA256) &&
		validTrustKeySetID(domain.FinalTrustKeySetID) &&
		validTrustTransitionApprovalPolicyID(domain.FinalRoutinePolicyID) &&
		validTrustTransitionApprovalPolicyID(domain.FinalEmergencyAuthorityPolicyID) &&
		domain.InitialTrustKeySetID != domain.FinalTrustKeySetID &&
		domain.InitialRoutinePolicyID != domain.FinalRoutinePolicyID &&
		domain.InitialEmergencyAuthorityPolicyID != domain.FinalEmergencyAuthorityPolicyID
}

func validTrustGovernanceAdoptionChainSHA256(value string) bool {
	return strings.HasPrefix(value, "sha256-") && validLowerHexSHA256(strings.TrimPrefix(value, "sha256-"))
}

func validateTrustGovernanceAdoptionReceiptDocument(document TrustGovernanceAdoptionReceiptDocument) error {
	if document.Format != TrustGovernanceAdoptionReceiptFormat ||
		document.Version != TrustGovernanceAdoptionReceiptVersion ||
		!validTrustGovernanceAdoptionTargetID(document.TargetID) ||
		(document.TargetScope != TrustGovernanceAdoptionScopeSingle &&
			document.TargetScope != TrustGovernanceAdoptionScopeEffectivePair) ||
		!validTrustKeyID(document.VerifierKeyID) || !canonicalTrustGovernanceAdoptionTime(document.VerifiedAt) ||
		!validTrustGovernanceAdoptionSummaryFormat(document.Artifact.SummaryFormat) ||
		document.Artifact.SummaryVersion < 1 || document.Artifact.SummaryVersion > 32 ||
		!validTrustGovernanceAdoptionDigest(document.Artifact.SummarySHA256) {
		return errors.New("governance adoption receipt metadata is invalid")
	}
	switch document.TargetScope {
	case TrustGovernanceAdoptionScopeSingle:
		if document.Artifact.Mode != TrustGovernanceAdoptionModeSingle &&
			document.Artifact.Mode != TrustGovernanceAdoptionModeBaseDirectory &&
			document.Artifact.Mode != TrustGovernanceAdoptionModeCorrectionDirectory {
			return errors.New("single governance adoption receipt mode is invalid")
		}
	case TrustGovernanceAdoptionScopeEffectivePair:
		if document.Artifact.Mode != TrustGovernanceAdoptionModeEffectivePair {
			return errors.New("effective-pair governance adoption receipt mode is invalid")
		}
	}
	return nil
}

func parseTrustGovernanceAdoptionReceipt(data []byte) (trustGovernanceAdoptionReceiptEnvelope,
	TrustGovernanceAdoptionReceiptDocument, error) {
	if len(data) < 1 || len(data) > MaxTrustGovernanceAdoptionBytes || !utf8.Valid(data) {
		return trustGovernanceAdoptionReceiptEnvelope{}, TrustGovernanceAdoptionReceiptDocument{},
			errors.New("governance adoption receipt size or UTF-8 is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return trustGovernanceAdoptionReceiptEnvelope{}, TrustGovernanceAdoptionReceiptDocument{}, err
	}
	var envelope trustGovernanceAdoptionReceiptEnvelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return envelope, TrustGovernanceAdoptionReceiptDocument{}, errors.New("decode governance adoption receipt")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return envelope, TrustGovernanceAdoptionReceiptDocument{}, errors.New("governance adoption receipt must contain one document")
	}
	if envelope.Format != TrustGovernanceAdoptionSignedReceiptFormat ||
		envelope.Version != TrustGovernanceAdoptionReceiptVersion || len(envelope.Payload) == 0 ||
		envelope.Signature.Algorithm != SignatureAlgorithm ||
		envelope.Signature.Payload != TrustGovernanceAdoptionReceiptSignaturePayload ||
		envelope.Signature.KeyID == "" {
		return envelope, TrustGovernanceAdoptionReceiptDocument{}, errors.New("governance adoption receipt envelope is invalid")
	}
	var document TrustGovernanceAdoptionReceiptDocument
	payloadDecoder := json.NewDecoder(bytes.NewReader(envelope.Payload))
	payloadDecoder.DisallowUnknownFields()
	if err := payloadDecoder.Decode(&document); err != nil {
		return envelope, document, errors.New("decode governance adoption receipt payload")
	}
	if err := payloadDecoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return envelope, document, errors.New("governance adoption receipt payload must contain one document")
	}
	canonicalPayload, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonicalPayload, envelope.Payload) {
		return envelope, document, errors.New("governance adoption receipt payload is not canonical")
	}
	if err := validateTrustGovernanceAdoptionReceiptDocument(document); err != nil {
		return envelope, document, err
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(data, append(canonical, '\n')) {
		return envelope, document, errors.New("governance adoption receipt is not canonical")
	}
	return envelope, document, nil
}

func readTrustGovernanceAdoptionReceiptDirectory(path string, expectedCount int) ([][]byte, error) {
	if path == "" || path != filepath.Clean(path) || path == "." || expectedCount < 1 ||
		expectedCount > MaxTrustGovernanceAdoptionReceipts {
		return nil, errors.New("governance adoption receipt directory path or expected count is invalid")
	}
	before, err := os.Lstat(path)
	if err != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("governance adoption receipt path must be a directory, not a symlink")
	}
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) != expectedCount {
		return nil, errors.New("governance adoption receipt directory does not contain exactly the expected verifier count")
	}
	names := make([]string, len(entries))
	files := make([][]byte, 0, len(entries))
	for index, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil, errors.New("governance adoption receipt directory contains a non-regular entry")
		}
		names[index] = entry.Name()
		data, readErr := ReadTrustGovernanceAdoptionReceipt(filepath.Join(path, entry.Name()))
		if readErr != nil {
			return nil, readErr
		}
		files = append(files, data)
	}
	after, err := os.Lstat(path)
	if err != nil || !after.IsDir() || !os.SameFile(before, after) {
		return nil, errors.New("governance adoption receipt directory changed while it was read")
	}
	afterEntries, err := os.ReadDir(path)
	if err != nil || len(afterEntries) != len(names) {
		return nil, errors.New("governance adoption receipt directory changed while it was read")
	}
	for index, entry := range afterEntries {
		if entry.Name() != names[index] {
			return nil, errors.New("governance adoption receipt directory changed while it was read")
		}
	}
	return files, nil
}

func trustGovernanceAdoptionTargetID(statement []byte) string {
	digest := sha256.Sum256(append([]byte(trustGovernanceAdoptionTargetIDDomain), statement...))
	return "governance-target-sha256-" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func validTrustGovernanceAdoptionTargetID(value string) bool {
	const prefix = "governance-target-sha256-"
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	decoded, err := decodeCanonicalBase64URL(strings.TrimPrefix(value, prefix), sha256.Size)
	return err == nil && prefix+base64.RawURLEncoding.EncodeToString(decoded) == value
}

func trustGovernanceAdoptionDigest(digest []byte) string {
	return "sha256-" + base64.RawURLEncoding.EncodeToString(digest)
}

func validTrustGovernanceAdoptionDigest(value string) bool {
	if !strings.HasPrefix(value, "sha256-") {
		return false
	}
	decoded, err := decodeCanonicalBase64URL(strings.TrimPrefix(value, "sha256-"), sha256.Size)
	return err == nil && trustGovernanceAdoptionDigest(decoded) == value
}

func mustDecodeTrustGovernanceAdoptionDigest(value string) []byte {
	decoded, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, "sha256-"))
	return decoded
}

func trustGovernanceAdoptionReceiptSigningMessage(payload []byte) []byte {
	message := make([]byte, 0, len(trustGovernanceAdoptionReceiptSignatureDomain)+8+len(payload))
	message = append(message, trustGovernanceAdoptionReceiptSignatureDomain...)
	length := make([]byte, 8)
	binary.BigEndian.PutUint64(length, uint64(len(payload)))
	message = append(message, length...)
	return append(message, payload...)
}

func canonicalTrustGovernanceAdoptionTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond() == 0 &&
		value.Year() >= 2000 && value.Year() <= 3000
}

func validTrustGovernanceAdoptionSummaryFormat(value string) bool {
	if len(value) < 1 || len(value) > 128 || value != strings.TrimSpace(value) || !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if !(character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-') {
			return false
		}
	}
	return true
}

func cloneTrustGovernanceAdoptionDomain(domain *TrustGovernanceAdoptionDomain) *TrustGovernanceAdoptionDomain {
	if domain == nil {
		return nil
	}
	copy := *domain
	return &copy
}
