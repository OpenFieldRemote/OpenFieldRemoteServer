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
	"strings"
	"time"
	"unicode/utf8"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

const (
	RolloutAgentEvidenceFormat                 = "openfield-team-host-policy-rollout-agent-evidence-bundle"
	RolloutAgentEvidenceVersion                = 1
	SignedRolloutAgentEvidenceFormat           = "openfield-team-host-policy-rollout-agent-evidence-bundle-signed"
	SignedRolloutAgentEvidenceVersion          = 1
	RolloutAgentEvidenceSignaturePayload       = "exact compact JSON bytes of team Host policy rollout Agent evidence bundle"
	MaxRolloutAgentEvidenceBytes         int64 = 4 << 20

	rolloutAgentEvidenceSignatureDomain = "openfield-team-host-policy-rollout-agent-evidence-bundle-v1\x00"
)

type RolloutAgentEvidenceSource struct {
	InstanceID      string
	RolloutID       string
	ApprovalID      string
	FileSHA256      string
	PoliciesSHA256  string
	RevisionsSHA256 string
	CompletedAt     time.Time
	ObservedAt      time.Time
	Targets         []RolloutAgentEvidenceTargetSource
}

type RolloutAgentEvidenceTargetSource struct {
	DeviceID            string
	Enforced            bool
	MaxTrustLease       string
	MaxSessionDuration  string
	AllowedCapabilities []string
	PreviousRevision    int64
	AppliedRevision     int64
	Changed             bool
	EvidenceTiming      string
	Receipt             *AgentPolicyReceiptSource
}

type RolloutAgentEvidenceDocument struct {
	Format                   string                       `json:"format"`
	Version                  int                          `json:"version"`
	InstanceDigest           string                       `json:"instanceDigest"`
	Rollout                  RolloutAgentEvidenceRollout  `json:"rollout"`
	Plan                     ApprovalReceiptPlan          `json:"plan"`
	ObservedAt               time.Time                    `json:"observedAt"`
	Summary                  RolloutAgentEvidenceSummary  `json:"summary"`
	Targets                  []RolloutAgentEvidenceTarget `json:"targets"`
	CurrentComplianceProven  bool                         `json:"currentComplianceProven"`
	DeliveryEvidenceIncluded bool                         `json:"deliveryEvidenceIncluded"`
}

type RolloutAgentEvidenceRollout struct {
	RolloutID   string    `json:"rolloutId"`
	ApprovalID  string    `json:"approvalId"`
	Status      string    `json:"status"`
	CompletedAt time.Time `json:"completedAt"`
}

type RolloutAgentEvidenceSummary struct {
	TargetCount       int  `json:"targetCount"`
	MatchedCount      int  `json:"matchedCount"`
	MissingCount      int  `json:"missingCount"`
	AllTargetsMatched bool `json:"allTargetsMatched"`
}

type RolloutAgentEvidenceTarget struct {
	DeviceID         string                            `json:"deviceId"`
	DesiredPolicy    RolloutAgentEvidenceDesiredPolicy `json:"desiredPolicy"`
	PreviousRevision int64                             `json:"previousRevision"`
	AppliedRevision  int64                             `json:"appliedRevision"`
	Changed          bool                              `json:"changed"`
	EvidenceStatus   string                            `json:"evidenceStatus"`
	EvidenceTiming   string                            `json:"evidenceTiming,omitempty"`
	AgentReceipt     *AgentPolicyReceiptDocument       `json:"agentReceipt,omitempty"`
}

type RolloutAgentEvidenceDesiredPolicy struct {
	Enforced            bool     `json:"enforced"`
	MaxTrustLease       string   `json:"maxTrustLease"`
	MaxSessionDuration  string   `json:"maxSessionDuration"`
	AllowedCapabilities []string `json:"allowedCapabilities"`
}

type signedRolloutAgentEvidenceEnvelope struct {
	Format    string                           `json:"format"`
	Version   int                              `json:"version"`
	Payload   json.RawMessage                  `json:"payload"`
	Signature signedApprovalReceiptEnvelopeSig `json:"signature"`
}

type RolloutAgentEvidenceVerification struct {
	Format                       string    `json:"format"`
	Version                      int       `json:"version"`
	InstanceDigest               string    `json:"instanceDigest"`
	RolloutID                    string    `json:"rolloutId"`
	ApprovalID                   string    `json:"approvalId"`
	FileSHA256                   string    `json:"planFileSha256"`
	PoliciesSHA256               string    `json:"policiesSha256"`
	RevisionsSHA256              string    `json:"revisionsSha256"`
	CompletedAt                  time.Time `json:"completedAt"`
	ObservedAt                   time.Time `json:"observedAt"`
	TargetCount                  int       `json:"targetCount"`
	MatchedCount                 int       `json:"matchedCount"`
	MissingCount                 int       `json:"missingCount"`
	AllTargetsMatched            bool      `json:"allTargetsMatched"`
	AgentSignaturesVerified      int       `json:"agentSignaturesVerified"`
	AgentKeysIndependentlyPinned int       `json:"agentKeysIndependentlyPinned"`
	ReceiptSigningKeyID          string    `json:"receiptSigningKeyId"`
	FileDigestSHA256             string    `json:"fileSha256"`
	ExpectedFileSHA256           string    `json:"expectedFileSha256,omitempty"`
	CurrentComplianceProven      bool      `json:"currentComplianceProven"`
	DeliveryEvidenceIncluded     bool      `json:"deliveryEvidenceIncluded"`
}

func (s *Signer) SignRolloutAgentEvidence(source RolloutAgentEvidenceSource) ([]byte, RolloutAgentEvidenceVerification, error) {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize || s.keyID == "" {
		return nil, RolloutAgentEvidenceVerification{}, errors.New("audit signer is not initialized")
	}
	document, err := rolloutAgentEvidenceDocument(source)
	if err != nil {
		return nil, RolloutAgentEvidenceVerification{}, err
	}
	payload, err := json.Marshal(document)
	if err != nil {
		return nil, RolloutAgentEvidenceVerification{}, err
	}
	digest := sha256.Sum256(payload)
	signature := ed25519.Sign(s.privateKey, rolloutAgentEvidenceSignatureMessage(payload))
	signatureJSON, err := json.Marshal(signedApprovalReceiptEnvelopeSig{Algorithm: SignatureAlgorithm, KeyID: s.keyID,
		Payload: RolloutAgentEvidenceSignaturePayload, PayloadSHA256: hex.EncodeToString(digest[:]),
		Value: base64.RawURLEncoding.EncodeToString(signature)})
	if err != nil {
		return nil, RolloutAgentEvidenceVerification{}, err
	}
	result := append([]byte(`{"format":"openfield-team-host-policy-rollout-agent-evidence-bundle-signed","version":1,"payload":`), payload...)
	result = append(result, `,"signature":`...)
	result = append(result, signatureJSON...)
	result = append(result, '}', '\n')
	verified, err := VerifyRolloutAgentEvidence(result, "", []TrustKey{s.TrustKey()}, nil)
	if err != nil {
		return nil, RolloutAgentEvidenceVerification{}, fmt.Errorf("verify newly signed rollout Agent evidence: %w", err)
	}
	return result, verified, nil
}

func VerifyRolloutAgentEvidence(data []byte, expectedFileDigest string, trusted []TrustKey, trustedAgentFingerprints map[string]string) (RolloutAgentEvidenceVerification, error) {
	if len(data) == 0 || int64(len(data)) > MaxRolloutAgentEvidenceBytes || !utf8.Valid(data) {
		return RolloutAgentEvidenceVerification{}, errors.New("rollout Agent evidence size or UTF-8 is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return RolloutAgentEvidenceVerification{}, err
	}
	var envelope signedRolloutAgentEvidenceEnvelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return RolloutAgentEvidenceVerification{}, fmt.Errorf("decode signed rollout Agent evidence: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return RolloutAgentEvidenceVerification{}, errors.New("signed rollout Agent evidence must contain exactly one JSON document")
	}
	if envelope.Format != SignedRolloutAgentEvidenceFormat || envelope.Version != SignedRolloutAgentEvidenceVersion || len(envelope.Payload) == 0 ||
		envelope.Signature.Algorithm != SignatureAlgorithm || envelope.Signature.Payload != RolloutAgentEvidenceSignaturePayload || envelope.Signature.KeyID == "" {
		return RolloutAgentEvidenceVerification{}, errors.New("signed rollout Agent evidence contract is invalid")
	}
	payloadDigest := sha256.Sum256(envelope.Payload)
	declaredDigest, err := decodeLowerHexDigest(envelope.Signature.PayloadSHA256)
	if err != nil || subtle.ConstantTimeCompare(payloadDigest[:], declaredDigest) != 1 {
		return RolloutAgentEvidenceVerification{}, errors.New("rollout Agent evidence payload digest does not match")
	}
	signature, err := decodeCanonicalBase64URL(envelope.Signature.Value, ed25519.SignatureSize)
	if err != nil {
		return RolloutAgentEvidenceVerification{}, errors.New("rollout Agent evidence signature is invalid")
	}
	publicKey, err := trustedPublicKey(envelope.Signature.KeyID, trusted)
	if err != nil {
		return RolloutAgentEvidenceVerification{}, err
	}
	if !ed25519.Verify(publicKey, rolloutAgentEvidenceSignatureMessage(envelope.Payload), signature) {
		return RolloutAgentEvidenceVerification{}, errors.New("rollout Agent evidence signature verification failed")
	}
	var document RolloutAgentEvidenceDocument
	payloadDecoder := json.NewDecoder(bytes.NewReader(envelope.Payload))
	payloadDecoder.DisallowUnknownFields()
	if err := payloadDecoder.Decode(&document); err != nil {
		return RolloutAgentEvidenceVerification{}, fmt.Errorf("decode rollout Agent evidence payload: %w", err)
	}
	if err := payloadDecoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return RolloutAgentEvidenceVerification{}, errors.New("rollout Agent evidence payload must contain exactly one JSON document")
	}
	canonicalPayload, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonicalPayload, envelope.Payload) {
		return RolloutAgentEvidenceVerification{}, errors.New("rollout Agent evidence payload is not canonical JSON")
	}
	pinned, err := validateRolloutAgentEvidenceDocument(document, trustedAgentFingerprints)
	if err != nil {
		return RolloutAgentEvidenceVerification{}, err
	}
	canonicalSignature, _ := json.Marshal(envelope.Signature)
	canonicalFile := append([]byte(`{"format":"openfield-team-host-policy-rollout-agent-evidence-bundle-signed","version":1,"payload":`), envelope.Payload...)
	canonicalFile = append(canonicalFile, `,"signature":`...)
	canonicalFile = append(canonicalFile, canonicalSignature...)
	canonicalFile = append(canonicalFile, '}', '\n')
	if !bytes.Equal(canonicalFile, data) {
		return RolloutAgentEvidenceVerification{}, errors.New("signed rollout Agent evidence is not canonical JSON")
	}
	fileDigest := sha256.Sum256(data)
	expected, normalized, err := parseExpectedFileDigest(expectedFileDigest)
	if err != nil {
		return RolloutAgentEvidenceVerification{}, err
	}
	if expected != nil && subtle.ConstantTimeCompare(fileDigest[:], expected) != 1 {
		return RolloutAgentEvidenceVerification{}, errors.New("rollout Agent evidence file digest does not match the expected value")
	}
	return RolloutAgentEvidenceVerification{Format: document.Format, Version: document.Version, InstanceDigest: document.InstanceDigest,
		RolloutID: document.Rollout.RolloutID, ApprovalID: document.Rollout.ApprovalID, FileSHA256: document.Plan.FileSHA256,
		PoliciesSHA256: document.Plan.PoliciesSHA256, RevisionsSHA256: document.Plan.RevisionsSHA256,
		CompletedAt: document.Rollout.CompletedAt, ObservedAt: document.ObservedAt, TargetCount: document.Summary.TargetCount,
		MatchedCount: document.Summary.MatchedCount, MissingCount: document.Summary.MissingCount,
		AllTargetsMatched: document.Summary.AllTargetsMatched, AgentSignaturesVerified: document.Summary.MatchedCount,
		AgentKeysIndependentlyPinned: pinned, ReceiptSigningKeyID: envelope.Signature.KeyID,
		FileDigestSHA256: hex.EncodeToString(fileDigest[:]), ExpectedFileSHA256: normalized,
		CurrentComplianceProven: false, DeliveryEvidenceIncluded: false}, nil
}

func rolloutAgentEvidenceDocument(source RolloutAgentEvidenceSource) (RolloutAgentEvidenceDocument, error) {
	document := RolloutAgentEvidenceDocument{Format: RolloutAgentEvidenceFormat, Version: RolloutAgentEvidenceVersion,
		InstanceDigest: agentPolicyInstanceDigest(source.InstanceID),
		Rollout:        RolloutAgentEvidenceRollout{RolloutID: source.RolloutID, ApprovalID: source.ApprovalID, Status: "applied", CompletedAt: source.CompletedAt.UTC()},
		Plan: ApprovalReceiptPlan{FileSHA256: source.FileSHA256, PoliciesSHA256: source.PoliciesSHA256,
			RevisionsSHA256: source.RevisionsSHA256, TargetCount: len(source.Targets)},
		ObservedAt: source.ObservedAt.UTC(), Targets: make([]RolloutAgentEvidenceTarget, len(source.Targets))}
	for index, sourceTarget := range source.Targets {
		target := RolloutAgentEvidenceTarget{DeviceID: sourceTarget.DeviceID,
			DesiredPolicy: RolloutAgentEvidenceDesiredPolicy{Enforced: sourceTarget.Enforced, MaxTrustLease: sourceTarget.MaxTrustLease,
				MaxSessionDuration: sourceTarget.MaxSessionDuration, AllowedCapabilities: cloneRolloutEvidenceStrings(sourceTarget.AllowedCapabilities)},
			PreviousRevision: sourceTarget.PreviousRevision, AppliedRevision: sourceTarget.AppliedRevision, Changed: sourceTarget.Changed,
			EvidenceStatus: "missing"}
		if sourceTarget.Receipt != nil {
			receipt, err := agentPolicyReceiptDocument(*sourceTarget.Receipt)
			if err != nil {
				return RolloutAgentEvidenceDocument{}, err
			}
			target.EvidenceStatus, target.EvidenceTiming, target.AgentReceipt = "matched", sourceTarget.EvidenceTiming, &receipt
			document.Summary.MatchedCount++
		} else {
			document.Summary.MissingCount++
		}
		document.Targets[index] = target
	}
	document.Summary.TargetCount = len(document.Targets)
	document.Summary.AllTargetsMatched = len(document.Targets) > 0 && document.Summary.MissingCount == 0
	if strings.TrimSpace(source.InstanceID) == "" {
		return RolloutAgentEvidenceDocument{}, errors.New("rollout Agent evidence instance is invalid")
	}
	if _, err := validateRolloutAgentEvidenceDocument(document, nil); err != nil {
		return RolloutAgentEvidenceDocument{}, err
	}
	return document, nil
}

func validateRolloutAgentEvidenceDocument(document RolloutAgentEvidenceDocument, trustedAgentFingerprints map[string]string) (int, error) {
	if document.Format != RolloutAgentEvidenceFormat || document.Version != RolloutAgentEvidenceVersion ||
		len(document.InstanceDigest) != 64 || !validRolloutReceiptIdentifier(document.Rollout.RolloutID) ||
		!validApprovalReceiptIdentifier(document.Rollout.ApprovalID) || document.Rollout.Status != "applied" ||
		!canonicalApprovalReceiptTime(document.Rollout.CompletedAt) || !canonicalApprovalReceiptTime(document.ObservedAt) ||
		document.ObservedAt.Before(document.Rollout.CompletedAt) || document.CurrentComplianceProven || document.DeliveryEvidenceIncluded ||
		len(document.Targets) == 0 || len(document.Targets) > 1000 || document.Plan.TargetCount != len(document.Targets) ||
		document.Summary.TargetCount != len(document.Targets) {
		return 0, errors.New("rollout Agent evidence payload contract is invalid")
	}
	if decoded, err := hex.DecodeString(document.InstanceDigest); err != nil || len(decoded) != sha256.Size || strings.ToLower(document.InstanceDigest) != document.InstanceDigest {
		return 0, errors.New("rollout Agent evidence instance digest is invalid")
	}
	if !validApprovalReceiptDigest(document.Plan.FileSHA256) || !validApprovalReceiptDigest(document.Plan.PoliciesSHA256) ||
		!validApprovalReceiptDigest(document.Plan.RevisionsSHA256) {
		return 0, errors.New("rollout Agent evidence plan digest is invalid")
	}
	seen := make(map[string]struct{}, len(document.Targets))
	matchedDevices := make(map[string]struct{}, len(document.Targets))
	matched, missing, pinned := 0, 0, 0
	for _, target := range document.Targets {
		if _, exists := seen[target.DeviceID]; exists || !validAgentPolicyDeviceID(target.DeviceID) ||
			target.PreviousRevision < 1 || target.AppliedRevision != target.PreviousRevision+rolloutEvidenceRevisionIncrement(target.Changed) ||
			!validRolloutEvidenceDesiredPolicy(target.DesiredPolicy) {
			return 0, errors.New("rollout Agent evidence target contract is invalid")
		}
		seen[target.DeviceID] = struct{}{}
		switch target.EvidenceStatus {
		case "missing":
			if target.EvidenceTiming != "" || target.AgentReceipt != nil {
				return 0, errors.New("missing rollout Agent evidence contains a receipt")
			}
			missing++
		case "matched":
			if target.AgentReceipt == nil || (target.EvidenceTiming != "post_rollout_acceptance" && target.EvidenceTiming != "preexisting_acceptance") ||
				target.Changed && target.EvidenceTiming != "post_rollout_acceptance" {
				return 0, errors.New("matched rollout Agent evidence contract is invalid")
			}
			ack, publicKey, signature, err := validateAgentPolicyReceiptDocument(*target.AgentReceipt)
			if err != nil || target.AgentReceipt.InstanceDigest != document.InstanceDigest || ack.DeviceID != target.DeviceID ||
				ack.Revision != target.AppliedRevision || !rolloutEvidenceExecutionMatches(target.DesiredPolicy, ack) ||
				!ed25519.Verify(publicKey, protocol.TeamTrustPolicyAckPayload(ack), signature) ||
				target.AgentReceipt.ServerWitness.RecordedAt.After(document.ObservedAt) {
				return 0, errors.New("matched rollout Agent acknowledgement is invalid")
			}
			recordedAt := target.AgentReceipt.ServerWitness.RecordedAt
			if target.EvidenceTiming == "post_rollout_acceptance" && recordedAt.Before(document.Rollout.CompletedAt) ||
				target.EvidenceTiming == "preexisting_acceptance" && !recordedAt.Before(document.Rollout.CompletedAt) {
				return 0, errors.New("rollout Agent evidence timing is invalid")
			}
			if expected, ok := trustedAgentFingerprints[target.DeviceID]; ok {
				if expected != agentPolicyFingerprint(publicKey) {
					return 0, errors.New("rollout Agent identity does not match independently pinned fingerprint")
				}
				pinned++
			}
			matched++
			matchedDevices[target.DeviceID] = struct{}{}
		default:
			return 0, errors.New("rollout Agent evidence status is invalid")
		}
	}
	if len(trustedAgentFingerprints) > 0 {
		for deviceID := range trustedAgentFingerprints {
			if _, exists := matchedDevices[deviceID]; !exists {
				return 0, errors.New("independently pinned Agent fingerprint does not name a matched rollout target")
			}
		}
	}
	if document.Summary.MatchedCount != matched || document.Summary.MissingCount != missing || matched+missing != len(document.Targets) ||
		document.Summary.AllTargetsMatched != (missing == 0) {
		return 0, errors.New("rollout Agent evidence summary does not match targets")
	}
	policiesDigest, revisionsDigest, err := rolloutEvidencePlanDigests(document.Targets)
	if err != nil || policiesDigest != document.Plan.PoliciesSHA256 || revisionsDigest != document.Plan.RevisionsSHA256 {
		return 0, errors.New("rollout Agent evidence targets do not match plan digests")
	}
	return pinned, nil
}

func rolloutEvidencePlanDigests(targets []RolloutAgentEvidenceTarget) (string, string, error) {
	type policy struct {
		DeviceID            string   `json:"deviceId"`
		Enforced            bool     `json:"enforced"`
		MaxTrustLease       string   `json:"maxTrustLease"`
		MaxSessionDuration  string   `json:"maxSessionDuration"`
		AllowedCapabilities []string `json:"allowedCapabilities"`
	}
	type revision struct {
		DeviceID         string `json:"deviceId"`
		ExpectedRevision int64  `json:"expectedRevision"`
	}
	policies := make([]policy, len(targets))
	revisions := make([]revision, len(targets))
	for index, target := range targets {
		policies[index] = policy{DeviceID: target.DeviceID, Enforced: target.DesiredPolicy.Enforced,
			MaxTrustLease: target.DesiredPolicy.MaxTrustLease, MaxSessionDuration: target.DesiredPolicy.MaxSessionDuration,
			AllowedCapabilities: cloneRolloutEvidenceStrings(target.DesiredPolicy.AllowedCapabilities)}
		revisions[index] = revision{DeviceID: target.DeviceID, ExpectedRevision: target.PreviousRevision}
	}
	policyJSON, err := json.Marshal(policies)
	if err != nil {
		return "", "", err
	}
	revisionJSON, err := json.Marshal(revisions)
	if err != nil {
		return "", "", err
	}
	policyDigest := sha256.Sum256(policyJSON)
	revisionHash := sha256.New()
	_, _ = revisionHash.Write([]byte("openfield-team-host-policy-plan-revisions-v1\x00"))
	_, _ = revisionHash.Write(revisionJSON)
	return hex.EncodeToString(policyDigest[:]), hex.EncodeToString(revisionHash.Sum(nil)), nil
}

func validRolloutEvidenceDesiredPolicy(policy RolloutAgentEvidenceDesiredPolicy) bool {
	if !policy.Enforced {
		return policy.MaxTrustLease == "" && policy.MaxSessionDuration == "" && len(policy.AllowedCapabilities) == 0
	}
	if rolloutEvidenceTrustLeaseRank(policy.MaxTrustLease) > 3 || rolloutEvidenceSessionDurationRank(policy.MaxSessionDuration) > 3 {
		return false
	}
	normalized, valid := protocol.NormalizeCapabilities(policy.AllowedCapabilities)
	if !valid || len(normalized) != len(policy.AllowedCapabilities) {
		return false
	}
	for index := range normalized {
		if normalized[index] != policy.AllowedCapabilities[index] {
			return false
		}
	}
	return true
}

func rolloutEvidenceExecutionMatches(policy RolloutAgentEvidenceDesiredPolicy, ack protocol.TeamTrustPolicyAck) bool {
	if ack.Version != 2 {
		return false
	}
	if !policy.Enforced {
		return ack.State == "removed"
	}
	if ack.State != "enforced" || rolloutEvidenceTrustLeaseRank(ack.EffectiveMaxTrustLease) > rolloutEvidenceTrustLeaseRank(policy.MaxTrustLease) ||
		rolloutEvidenceSessionDurationRank(ack.EffectiveMaxSessionDuration) > rolloutEvidenceSessionDurationRank(policy.MaxSessionDuration) {
		return false
	}
	for _, capability := range ack.EffectiveCapabilities {
		if !protocol.HasCapability(policy.AllowedCapabilities, capability) {
			return false
		}
	}
	return true
}

func rolloutEvidenceTrustLeaseRank(value string) int {
	switch value {
	case "8h":
		return 0
	case "7d":
		return 1
	case "30d":
		return 2
	case "manual":
		return 3
	default:
		return 100
	}
}

func rolloutEvidenceSessionDurationRank(value string) int {
	switch value {
	case "30m":
		return 0
	case "1h":
		return 1
	case "4h":
		return 2
	case "manual":
		return 3
	default:
		return 100
	}
}

func rolloutEvidenceRevisionIncrement(changed bool) int64 {
	if changed {
		return 1
	}
	return 0
}

func cloneRolloutEvidenceStrings(values []string) []string {
	result := make([]string, len(values))
	copy(result, values)
	return result
}

func rolloutAgentEvidenceSignatureMessage(payload []byte) []byte {
	result := make([]byte, 0, len(rolloutAgentEvidenceSignatureDomain)+8+len(payload))
	result = append(result, rolloutAgentEvidenceSignatureDomain...)
	length := make([]byte, 8)
	binary.BigEndian.PutUint64(length, uint64(len(payload)))
	result = append(result, length...)
	return append(result, payload...)
}
