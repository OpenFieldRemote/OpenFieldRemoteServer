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
	PolicyComplianceObservationFormat                 = "openfield-team-host-policy-compliance-observation"
	PolicyComplianceObservationVersion                = 1
	SignedPolicyComplianceObservationFormat           = "openfield-team-host-policy-compliance-observation-signed"
	SignedPolicyComplianceObservationVersion          = 1
	PolicyComplianceObservationSignaturePayload       = "exact compact JSON bytes of team Host policy compliance observation"
	MaxPolicyComplianceObservationBytes         int64 = 4 << 20
	MaxPolicyComplianceObservationValidity            = 60 * time.Second
	maxPolicyComplianceObservationSampling            = 30 * time.Second

	policyComplianceObservationSignatureDomain = "openfield-team-host-policy-compliance-observation-v1\x00"
)

type PolicyComplianceObservationSource struct {
	InstanceID      string
	SampleStartedAt time.Time
	ObservedAt      time.Time
	ValidUntil      time.Time
	Targets         []PolicyComplianceObservationTargetSource
}

type PolicyComplianceObservationTargetSource struct {
	DeviceID            string
	Configured          bool
	Enforced            bool
	MaxTrustLease       string
	MaxSessionDuration  string
	AllowedCapabilities []string
	Revision            int64
	Online              bool
	Receipt             *AgentPolicyReceiptSource
}

type PolicyComplianceObservationDocument struct {
	Format                    string                              `json:"format"`
	Version                   int                                 `json:"version"`
	InstanceDigest            string                              `json:"instanceDigest"`
	SampleStartedAt           time.Time                           `json:"sampleStartedAt"`
	ObservedAt                time.Time                           `json:"observedAt"`
	ValidUntil                time.Time                           `json:"validUntil"`
	Summary                   PolicyComplianceObservationSummary  `json:"summary"`
	Targets                   []PolicyComplianceObservationTarget `json:"targets"`
	TrustedTimeProven         bool                                `json:"trustedTimeProven"`
	RemoteAttestationProven   bool                                `json:"remoteAttestationProven"`
	ContinuedComplianceProven bool                                `json:"continuedComplianceProven"`
}

type PolicyComplianceObservationSummary struct {
	ActiveDeviceCount int `json:"activeDeviceCount"`
	MatchedCount      int `json:"matchedCount"`
	AwaitingAckCount  int `json:"awaitingAckCount"`
	MismatchCount     int `json:"mismatchCount"`
	OfflineCount      int `json:"offlineCount"`
}

type PolicyComplianceObservationTarget struct {
	DeviceID               string                                   `json:"deviceId"`
	DesiredPolicy          PolicyComplianceObservationDesiredPolicy `json:"desiredPolicy"`
	Online                 bool                                     `json:"online"`
	Status                 string                                   `json:"status"`
	CurrentAcknowledgement *AgentPolicyReceiptDocument              `json:"currentAcknowledgement,omitempty"`
}

type PolicyComplianceObservationDesiredPolicy struct {
	Configured          bool     `json:"configured"`
	Enforced            bool     `json:"enforced"`
	MaxTrustLease       string   `json:"maxTrustLease"`
	MaxSessionDuration  string   `json:"maxSessionDuration"`
	AllowedCapabilities []string `json:"allowedCapabilities"`
	Revision            int64    `json:"revision"`
}

type signedPolicyComplianceObservationEnvelope struct {
	Format    string                           `json:"format"`
	Version   int                              `json:"version"`
	Payload   json.RawMessage                  `json:"payload"`
	Signature signedApprovalReceiptEnvelopeSig `json:"signature"`
}

type PolicyComplianceObservationVerification struct {
	Format                       string        `json:"format"`
	Version                      int           `json:"version"`
	InstanceDigest               string        `json:"instanceDigest"`
	SampleStartedAt              time.Time     `json:"sampleStartedAt"`
	ObservedAt                   time.Time     `json:"observedAt"`
	ValidUntil                   time.Time     `json:"validUntil"`
	SamplingDuration             time.Duration `json:"samplingDuration"`
	ActiveDeviceCount            int           `json:"activeDeviceCount"`
	MatchedCount                 int           `json:"matchedCount"`
	AwaitingAckCount             int           `json:"awaitingAckCount"`
	MismatchCount                int           `json:"mismatchCount"`
	OfflineCount                 int           `json:"offlineCount"`
	AgentSignaturesVerified      int           `json:"agentSignaturesVerified"`
	AgentKeysIndependentlyPinned int           `json:"agentKeysIndependentlyPinned"`
	ObservationSigningKeyID      string        `json:"observationSigningKeyId"`
	FileDigestSHA256             string        `json:"fileSha256"`
	ExpectedFileSHA256           string        `json:"expectedFileSha256,omitempty"`
	FreshnessEvaluated           bool          `json:"freshnessEvaluated"`
	FreshAtEvaluation            bool          `json:"freshAtEvaluation"`
	EvaluationTime               *time.Time    `json:"evaluationTime,omitempty"`
	TrustedTimeProven            bool          `json:"trustedTimeProven"`
	RemoteAttestationProven      bool          `json:"remoteAttestationProven"`
	ContinuedComplianceProven    bool          `json:"continuedComplianceProven"`
}

func (s *Signer) SignPolicyComplianceObservation(source PolicyComplianceObservationSource) ([]byte, PolicyComplianceObservationVerification, error) {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize || s.keyID == "" {
		return nil, PolicyComplianceObservationVerification{}, errors.New("audit signer is not initialized")
	}
	document, err := policyComplianceObservationDocument(source)
	if err != nil {
		return nil, PolicyComplianceObservationVerification{}, err
	}
	payload, err := json.Marshal(document)
	if err != nil {
		return nil, PolicyComplianceObservationVerification{}, err
	}
	digest := sha256.Sum256(payload)
	signature := ed25519.Sign(s.privateKey, policyComplianceObservationSignatureMessage(payload))
	signatureJSON, err := json.Marshal(signedApprovalReceiptEnvelopeSig{Algorithm: SignatureAlgorithm, KeyID: s.keyID,
		Payload: PolicyComplianceObservationSignaturePayload, PayloadSHA256: hex.EncodeToString(digest[:]),
		Value: base64.RawURLEncoding.EncodeToString(signature)})
	if err != nil {
		return nil, PolicyComplianceObservationVerification{}, err
	}
	result := append([]byte(`{"format":"openfield-team-host-policy-compliance-observation-signed","version":1,"payload":`), payload...)
	result = append(result, `,"signature":`...)
	result = append(result, signatureJSON...)
	result = append(result, '}', '\n')
	verified, err := VerifyPolicyComplianceObservation(result, "", []TrustKey{s.TrustKey()}, nil, nil)
	if err != nil {
		return nil, PolicyComplianceObservationVerification{}, fmt.Errorf("verify newly signed policy compliance observation: %w", err)
	}
	return result, verified, nil
}

// BuildPolicyComplianceObservation validates and canonicalizes an unsigned
// observation for a same-origin UI summary. Portable evidence must use the
// separately signed envelope returned by SignPolicyComplianceObservation.
func BuildPolicyComplianceObservation(source PolicyComplianceObservationSource) (PolicyComplianceObservationDocument, error) {
	return policyComplianceObservationDocument(source)
}

func VerifyPolicyComplianceObservation(data []byte, expectedFileDigest string, trusted []TrustKey, trustedAgentFingerprints map[string]string, evaluatedAt *time.Time) (PolicyComplianceObservationVerification, error) {
	if len(data) == 0 || int64(len(data)) > MaxPolicyComplianceObservationBytes || !utf8.Valid(data) {
		return PolicyComplianceObservationVerification{}, errors.New("policy compliance observation size or UTF-8 is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return PolicyComplianceObservationVerification{}, err
	}
	var envelope signedPolicyComplianceObservationEnvelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return PolicyComplianceObservationVerification{}, fmt.Errorf("decode signed policy compliance observation: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return PolicyComplianceObservationVerification{}, errors.New("signed policy compliance observation must contain exactly one JSON document")
	}
	if envelope.Format != SignedPolicyComplianceObservationFormat || envelope.Version != SignedPolicyComplianceObservationVersion || len(envelope.Payload) == 0 ||
		envelope.Signature.Algorithm != SignatureAlgorithm || envelope.Signature.Payload != PolicyComplianceObservationSignaturePayload || envelope.Signature.KeyID == "" {
		return PolicyComplianceObservationVerification{}, errors.New("signed policy compliance observation contract is invalid")
	}
	payloadDigest := sha256.Sum256(envelope.Payload)
	declaredDigest, err := decodeLowerHexDigest(envelope.Signature.PayloadSHA256)
	if err != nil || subtle.ConstantTimeCompare(payloadDigest[:], declaredDigest) != 1 {
		return PolicyComplianceObservationVerification{}, errors.New("policy compliance observation payload digest does not match")
	}
	signature, err := decodeCanonicalBase64URL(envelope.Signature.Value, ed25519.SignatureSize)
	if err != nil {
		return PolicyComplianceObservationVerification{}, errors.New("policy compliance observation signature is invalid")
	}
	publicKey, err := trustedPublicKey(envelope.Signature.KeyID, trusted)
	if err != nil {
		return PolicyComplianceObservationVerification{}, err
	}
	if !ed25519.Verify(publicKey, policyComplianceObservationSignatureMessage(envelope.Payload), signature) {
		return PolicyComplianceObservationVerification{}, errors.New("policy compliance observation signature verification failed")
	}
	var document PolicyComplianceObservationDocument
	payloadDecoder := json.NewDecoder(bytes.NewReader(envelope.Payload))
	payloadDecoder.DisallowUnknownFields()
	if err := payloadDecoder.Decode(&document); err != nil {
		return PolicyComplianceObservationVerification{}, fmt.Errorf("decode policy compliance observation payload: %w", err)
	}
	if err := payloadDecoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return PolicyComplianceObservationVerification{}, errors.New("policy compliance observation payload must contain exactly one JSON document")
	}
	canonicalPayload, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonicalPayload, envelope.Payload) {
		return PolicyComplianceObservationVerification{}, errors.New("policy compliance observation payload is not canonical JSON")
	}
	agentSignatures, pinned, err := validatePolicyComplianceObservationDocument(document, trustedAgentFingerprints)
	if err != nil {
		return PolicyComplianceObservationVerification{}, err
	}
	canonicalSignature, _ := json.Marshal(envelope.Signature)
	canonicalFile := append([]byte(`{"format":"openfield-team-host-policy-compliance-observation-signed","version":1,"payload":`), envelope.Payload...)
	canonicalFile = append(canonicalFile, `,"signature":`...)
	canonicalFile = append(canonicalFile, canonicalSignature...)
	canonicalFile = append(canonicalFile, '}', '\n')
	if !bytes.Equal(canonicalFile, data) {
		return PolicyComplianceObservationVerification{}, errors.New("signed policy compliance observation is not canonical JSON")
	}
	fileDigest := sha256.Sum256(data)
	expected, normalized, err := parseExpectedFileDigest(expectedFileDigest)
	if err != nil {
		return PolicyComplianceObservationVerification{}, err
	}
	if expected != nil && subtle.ConstantTimeCompare(fileDigest[:], expected) != 1 {
		return PolicyComplianceObservationVerification{}, errors.New("policy compliance observation file digest does not match the expected value")
	}
	verification := PolicyComplianceObservationVerification{Format: document.Format, Version: document.Version, InstanceDigest: document.InstanceDigest,
		SampleStartedAt: document.SampleStartedAt, ObservedAt: document.ObservedAt, ValidUntil: document.ValidUntil,
		SamplingDuration: document.ObservedAt.Sub(document.SampleStartedAt), ActiveDeviceCount: document.Summary.ActiveDeviceCount,
		MatchedCount: document.Summary.MatchedCount, AwaitingAckCount: document.Summary.AwaitingAckCount,
		MismatchCount: document.Summary.MismatchCount, OfflineCount: document.Summary.OfflineCount,
		AgentSignaturesVerified: agentSignatures, AgentKeysIndependentlyPinned: pinned,
		ObservationSigningKeyID: envelope.Signature.KeyID, FileDigestSHA256: hex.EncodeToString(fileDigest[:]), ExpectedFileSHA256: normalized,
		TrustedTimeProven: false, RemoteAttestationProven: false, ContinuedComplianceProven: false}
	if evaluatedAt != nil {
		value := evaluatedAt.UTC()
		verification.FreshnessEvaluated = true
		verification.EvaluationTime = &value
		verification.FreshAtEvaluation = !value.Before(document.ObservedAt) && !value.After(document.ValidUntil)
	}
	return verification, nil
}

func policyComplianceObservationDocument(source PolicyComplianceObservationSource) (PolicyComplianceObservationDocument, error) {
	document := PolicyComplianceObservationDocument{Format: PolicyComplianceObservationFormat, Version: PolicyComplianceObservationVersion,
		InstanceDigest: agentPolicyInstanceDigest(source.InstanceID), SampleStartedAt: source.SampleStartedAt.UTC(),
		ObservedAt: source.ObservedAt.UTC(), ValidUntil: source.ValidUntil.UTC(), Targets: make([]PolicyComplianceObservationTarget, len(source.Targets))}
	for index, sourceTarget := range source.Targets {
		if !sourceTarget.Online && sourceTarget.Receipt != nil {
			return PolicyComplianceObservationDocument{}, errors.New("offline policy compliance source contains a current acknowledgement")
		}
		target := PolicyComplianceObservationTarget{DeviceID: sourceTarget.DeviceID, Online: sourceTarget.Online,
			DesiredPolicy: PolicyComplianceObservationDesiredPolicy{Configured: sourceTarget.Configured, Enforced: sourceTarget.Enforced,
				MaxTrustLease: sourceTarget.MaxTrustLease, MaxSessionDuration: sourceTarget.MaxSessionDuration,
				AllowedCapabilities: cloneRolloutEvidenceStrings(sourceTarget.AllowedCapabilities), Revision: sourceTarget.Revision}}
		switch {
		case !sourceTarget.Online:
			target.Status = "offline"
			document.Summary.OfflineCount++
		case sourceTarget.Receipt == nil:
			target.Status = "awaiting_ack"
			document.Summary.AwaitingAckCount++
		default:
			receipt, err := agentPolicyReceiptDocument(*sourceTarget.Receipt)
			if err != nil {
				return PolicyComplianceObservationDocument{}, err
			}
			ack, publicKey, signature, err := validateAgentPolicyReceiptDocument(receipt)
			if err != nil || !ed25519.Verify(publicKey, protocol.TeamTrustPolicyAckPayload(ack), signature) {
				return PolicyComplianceObservationDocument{}, errors.New("current Agent acknowledgement signature is invalid")
			}
			target.CurrentAcknowledgement = &receipt
			if policyComplianceAcknowledgementMatches(target.DesiredPolicy, ack, document.ObservedAt) {
				target.Status = "matched"
				document.Summary.MatchedCount++
			} else {
				target.Status = "mismatch"
				document.Summary.MismatchCount++
			}
		}
		document.Targets[index] = target
	}
	document.Summary.ActiveDeviceCount = len(document.Targets)
	if _, _, err := validatePolicyComplianceObservationDocument(document, nil); err != nil {
		return PolicyComplianceObservationDocument{}, err
	}
	return document, nil
}

func validatePolicyComplianceObservationDocument(document PolicyComplianceObservationDocument, trustedAgentFingerprints map[string]string) (int, int, error) {
	if document.Format != PolicyComplianceObservationFormat || document.Version != PolicyComplianceObservationVersion || len(document.InstanceDigest) != 64 ||
		!canonicalApprovalReceiptTime(document.SampleStartedAt) || !canonicalApprovalReceiptTime(document.ObservedAt) || !canonicalApprovalReceiptTime(document.ValidUntil) ||
		document.ObservedAt.Before(document.SampleStartedAt) || document.ObservedAt.Sub(document.SampleStartedAt) > maxPolicyComplianceObservationSampling ||
		!document.ValidUntil.After(document.ObservedAt) || document.ValidUntil.Sub(document.ObservedAt) > MaxPolicyComplianceObservationValidity ||
		document.TrustedTimeProven || document.RemoteAttestationProven || document.ContinuedComplianceProven || len(document.Targets) > 1000 {
		return 0, 0, errors.New("policy compliance observation payload contract is invalid")
	}
	if _, err := hex.DecodeString(document.InstanceDigest); err != nil || document.InstanceDigest != strings.ToLower(document.InstanceDigest) {
		return 0, 0, errors.New("policy compliance observation instance digest is invalid")
	}
	seen := make(map[string]struct{}, len(document.Targets))
	acknowledged := make(map[string]string)
	matched, awaiting, mismatch, offline, signatures, pinned := 0, 0, 0, 0, 0, 0
	previous := ""
	for _, target := range document.Targets {
		if !validAgentPolicyDeviceID(target.DeviceID) || target.DeviceID <= previous || target.DesiredPolicy.Revision < 1 || !validPolicyComplianceDesiredPolicy(target.DesiredPolicy) {
			return 0, 0, errors.New("policy compliance observation target contract is invalid")
		}
		if _, duplicate := seen[target.DeviceID]; duplicate {
			return 0, 0, errors.New("policy compliance observation repeats a target")
		}
		seen[target.DeviceID] = struct{}{}
		previous = target.DeviceID
		if !target.Online {
			if target.Status != "offline" || target.CurrentAcknowledgement != nil {
				return 0, 0, errors.New("offline policy compliance target contains live evidence")
			}
			offline++
			continue
		}
		if target.CurrentAcknowledgement == nil {
			if target.Status != "awaiting_ack" {
				return 0, 0, errors.New("online policy compliance target without acknowledgement has invalid status")
			}
			awaiting++
			continue
		}
		ack, publicKey, signature, err := validateAgentPolicyReceiptDocument(*target.CurrentAcknowledgement)
		if err != nil || target.CurrentAcknowledgement.InstanceDigest != document.InstanceDigest || ack.DeviceID != target.DeviceID ||
			!target.CurrentAcknowledgement.ServerWitness.RecordedAt.Equal(document.ObservedAt) ||
			!ed25519.Verify(publicKey, protocol.TeamTrustPolicyAckPayload(ack), signature) {
			return 0, 0, errors.New("current policy compliance Agent acknowledgement is invalid")
		}
		signatures++
		fingerprint := agentPolicyFingerprint(publicKey)
		acknowledged[target.DeviceID] = fingerprint
		isMatch := policyComplianceAcknowledgementMatches(target.DesiredPolicy, ack, document.ObservedAt)
		if isMatch && target.Status == "matched" {
			matched++
		} else if !isMatch && target.Status == "mismatch" {
			mismatch++
		} else {
			return 0, 0, errors.New("policy compliance status does not match evidence")
		}
		if expected, ok := trustedAgentFingerprints[target.DeviceID]; ok {
			if expected != fingerprint {
				return 0, 0, errors.New("policy compliance Agent identity does not match independently pinned fingerprint")
			}
			pinned++
		}
	}
	for deviceID := range trustedAgentFingerprints {
		if _, ok := acknowledged[deviceID]; !ok {
			return 0, 0, errors.New("independently pinned Agent fingerprint does not name an acknowledged target")
		}
	}
	if document.Summary.ActiveDeviceCount != len(document.Targets) || document.Summary.MatchedCount != matched ||
		document.Summary.AwaitingAckCount != awaiting || document.Summary.MismatchCount != mismatch || document.Summary.OfflineCount != offline ||
		matched+awaiting+mismatch+offline != len(document.Targets) {
		return 0, 0, errors.New("policy compliance observation summary does not match targets")
	}
	return signatures, pinned, nil
}

func validPolicyComplianceDesiredPolicy(policy PolicyComplianceObservationDesiredPolicy) bool {
	if !policy.Configured {
		return policy.Revision == 1 && !policy.Enforced && policy.MaxTrustLease == "" && policy.MaxSessionDuration == "" && len(policy.AllowedCapabilities) == 0
	}
	if policy.Revision < 2 {
		return false
	}
	return validRolloutEvidenceDesiredPolicy(RolloutAgentEvidenceDesiredPolicy{Enforced: policy.Enforced, MaxTrustLease: policy.MaxTrustLease,
		MaxSessionDuration: policy.MaxSessionDuration, AllowedCapabilities: policy.AllowedCapabilities})
}

func policyComplianceAcknowledgementMatches(policy PolicyComplianceObservationDesiredPolicy, ack protocol.TeamTrustPolicyAck, observedAt time.Time) bool {
	return ack.DeviceID != "" && ack.Revision == policy.Revision && ack.PolicyExpiresAt > observedAt.Unix() &&
		ack.AcceptedAt <= observedAt.Add(5*time.Minute).Unix() && rolloutEvidenceExecutionMatches(RolloutAgentEvidenceDesiredPolicy{
		Enforced: policy.Enforced, MaxTrustLease: policy.MaxTrustLease, MaxSessionDuration: policy.MaxSessionDuration,
		AllowedCapabilities: policy.AllowedCapabilities}, ack)
}

func policyComplianceObservationSignatureMessage(payload []byte) []byte {
	result := make([]byte, 0, len(policyComplianceObservationSignatureDomain)+8+len(payload))
	result = append(result, policyComplianceObservationSignatureDomain...)
	length := make([]byte, 8)
	binary.BigEndian.PutUint64(length, uint64(len(payload)))
	result = append(result, length...)
	return append(result, payload...)
}
