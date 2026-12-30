package serveridentity

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	RecoveryApprovalEmergencyPayloadFormat   = "openfield-server-identity-recovery-approval-emergency-payload"
	RecoveryApprovalEmergencyEnvelopeFormat  = "openfield-server-identity-recovery-approval-emergency-envelope"
	RecoveryApprovalEmergencyVersion         = 1
	RecoveryApprovalEmergencyPinVersion      = 7
	MaxRecoveryApprovalEmergencySequence     = 16
	maxRecoveryApprovalEmergencyBytes        = 32 << 10
	maxRecoveryApprovalEmergencyLifetime     = 7 * 24 * time.Hour
	recoveryApprovalEmergencyAuthorizeDomain = "openfield/server-identity/recovery-approval-emergency/authorize/v1\x00"
	recoveryApprovalEmergencyAcceptDomain    = "openfield/server-identity/recovery-approval-emergency/accept/v1\x00"
)

type RecoveryApprovalEmergencyPayload struct {
	Format                   string                      `json:"format"`
	Version                  int                         `json:"version"`
	Origin                   string                      `json:"origin"`
	InstanceLineageID        string                      `json:"instanceLineageId"`
	Revision                 uint64                      `json:"revision"`
	EmergencySequence        uint64                      `json:"emergencySequence"`
	PreviousBundleID         string                      `json:"previousBundleId"`
	PreviousThreshold        int                         `json:"previousThreshold"`
	PreviousKeys             []RecoveryApprovalPublicKey `json:"previousKeys"`
	BundleID                 string                      `json:"bundleId"`
	Threshold                int                         `json:"threshold"`
	Keys                     []RecoveryApprovalPublicKey `json:"keys"`
	EmergencyBundleID        string                      `json:"emergencyBundleId"`
	EmergencyThreshold       int                         `json:"emergencyThreshold"`
	EmergencyKeys            []RecoveryApprovalPublicKey `json:"emergencyKeys"`
	RecoveryCheckpointDigest string                      `json:"recoveryCheckpointDigest"`
	NotBefore                int64                       `json:"notBefore"`
	ExpiresAt                int64                       `json:"expiresAt"`
}

type recoveryApprovalEmergencyEnvelope struct {
	Format               string                              `json:"format"`
	Version              int                                 `json:"version"`
	Algorithm            string                              `json:"algorithm"`
	Payload              string                              `json:"payload"`
	EmergencySignatures  []recoveryApprovalRotationSignature `json:"emergencySignatures"`
	AcceptanceSignatures []recoveryApprovalRotationSignature `json:"acceptanceSignatures"`
}

type RecoveryApprovalEmergencyAuthorityEvidence struct {
	approvalBundleID string
	bundleID         string
	threshold        int
}

func (e RecoveryApprovalEmergencyAuthorityEvidence) BundleID() string { return e.bundleID }
func (e RecoveryApprovalEmergencyAuthorityEvidence) Threshold() int   { return e.threshold }

func (e RecoveryApprovalEmergencyAuthorityEvidence) valid() bool {
	return ValidFingerprint(e.approvalBundleID) && ValidFingerprint(e.bundleID) && e.approvalBundleID != e.bundleID &&
		e.threshold >= 2 && e.threshold <= MaxRecoveryApprovalKeys
}

type RecoveryApprovalEmergencyRecovery struct {
	Origin                   string
	InstanceLineageID        string
	Revision                 uint64
	EmergencySequence        uint64
	PreviousBundleID         string
	PreviousThreshold        int
	PreviousKeys             []RecoveryApprovalPublicKey
	BundleID                 string
	Threshold                int
	Keys                     []RecoveryApprovalPublicKey
	EmergencyBundleID        string
	EmergencyThreshold       int
	EmergencyKeys            []RecoveryApprovalPublicKey
	RecoveryCheckpointDigest string
	NotBefore                int64
	ExpiresAt                int64
	document                 []byte
}

func VerifyRecoveryApprovalEmergencyAuthority(approval, emergency *RecoveryApprovalBundle,
	expectedEmergencyBundleID string) (RecoveryApprovalEmergencyAuthorityEvidence, error) {
	if approval == nil || emergency == nil || !ValidFingerprint(expectedEmergencyBundleID) ||
		emergency.bundleID != expectedEmergencyBundleID || approval.bundleID == emergency.bundleID ||
		!disjointRecoveryApprovalKeys(approval.keys, emergency.keys) {
		return RecoveryApprovalEmergencyAuthorityEvidence{}, errors.New("Server identity recovery approval emergency authority is invalid or not independent")
	}
	return RecoveryApprovalEmergencyAuthorityEvidence{
		approvalBundleID: approval.bundleID, bundleID: emergency.bundleID, threshold: emergency.threshold,
	}, nil
}

func CreateRecoveryApprovalEmergencyRecovery(previous, next, emergency *RecoveryApprovalBundle,
	emergencySigners, nextSigners []*RecoveryApprovalSigner, checkpoint RecoveryCheckpoint,
	revision, emergencySequence uint64, notBefore, expiresAt time.Time) ([]byte, error) {
	if previous == nil || next == nil || emergency == nil || previous.bundleID == next.bundleID ||
		revision < 2 || revision > MaxRecoveryApprovalRevision || emergencySequence == 0 ||
		emergencySequence > MaxRecoveryApprovalEmergencySequence || notBefore.IsZero() || expiresAt.IsZero() ||
		notBefore.Unix() <= 0 || expiresAt.Unix() <= notBefore.Unix() ||
		expiresAt.Unix()-notBefore.Unix() > int64(maxRecoveryApprovalEmergencyLifetime/time.Second) ||
		emergency.bundleID == previous.bundleID || emergency.bundleID == next.bundleID ||
		!disjointRecoveryApprovalKeys(emergency.keys, previous.keys) || !disjointRecoveryApprovalKeys(emergency.keys, next.keys) {
		return nil, errors.New("Server identity recovery approval emergency context is invalid or not independent")
	}
	if canonical, err := ValidateOrigin(checkpoint.Origin); err != nil || canonical != checkpoint.Origin ||
		!ValidLineageID(checkpoint.InstanceLineageID) {
		return nil, errors.New("Server identity recovery approval emergency checkpoint deployment is invalid")
	}
	digest, err := RecoveryCheckpointDigest(checkpoint)
	if err != nil {
		return nil, err
	}
	payload := RecoveryApprovalEmergencyPayload{
		Format: RecoveryApprovalEmergencyPayloadFormat, Version: RecoveryApprovalEmergencyVersion,
		Origin: checkpoint.Origin, InstanceLineageID: checkpoint.InstanceLineageID,
		Revision: revision, EmergencySequence: emergencySequence,
		PreviousBundleID: previous.bundleID, PreviousThreshold: previous.threshold, PreviousKeys: previous.Keys(),
		BundleID: next.bundleID, Threshold: next.threshold, Keys: next.Keys(),
		EmergencyBundleID: emergency.bundleID, EmergencyThreshold: emergency.threshold, EmergencyKeys: emergency.Keys(),
		RecoveryCheckpointDigest: digest, NotBefore: notBefore.UTC().Unix(), ExpiresAt: expiresAt.UTC().Unix(),
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode Server identity recovery approval emergency payload: %w", err)
	}
	emergencySignatures, err := recoveryApprovalRotationSignatures(emergency, emergencySigners, payloadBytes,
		recoveryApprovalEmergencyAuthorizeDomain)
	if err != nil {
		return nil, err
	}
	acceptanceSignatures, err := recoveryApprovalRotationSignatures(next, nextSigners, payloadBytes,
		recoveryApprovalEmergencyAcceptDomain)
	if err != nil {
		return nil, err
	}
	document, err := json.Marshal(recoveryApprovalEmergencyEnvelope{
		Format: RecoveryApprovalEmergencyEnvelopeFormat, Version: RecoveryApprovalEmergencyVersion, Algorithm: Algorithm,
		Payload: encode(payloadBytes), EmergencySignatures: emergencySignatures, AcceptanceSignatures: acceptanceSignatures,
	})
	if err != nil || len(document) > maxRecoveryApprovalEmergencyBytes {
		return nil, errors.New("encode Server identity recovery approval emergency failed or exceeded its limit")
	}
	return document, nil
}

func SaveRecoveryApprovalEmergencyRecovery(path string, document []byte) (*RecoveryApprovalEmergencyRecovery, error) {
	recovery, err := parseRecoveryApprovalEmergencyRecovery(bytes.TrimSuffix(document, []byte{'\n'}))
	if err != nil {
		return nil, err
	}
	if err := writeExclusive(path, append(bytes.TrimSuffix(document, []byte{'\n'}), '\n')); err != nil {
		return nil, err
	}
	return recovery, nil
}

func LoadRecoveryApprovalEmergencyRecovery(path string) (*RecoveryApprovalEmergencyRecovery, error) {
	document, err := readOwnerFile(path, maxRecoveryApprovalEmergencyBytes, "Server identity recovery approval emergency recovery")
	if err != nil {
		return nil, err
	}
	return parseRecoveryApprovalEmergencyRecovery(bytes.TrimSuffix(document, []byte{'\n'}))
}

func parseRecoveryApprovalEmergencyRecovery(document []byte) (*RecoveryApprovalEmergencyRecovery, error) {
	if len(document) == 0 || len(document) > maxRecoveryApprovalEmergencyBytes {
		return nil, errors.New("Server identity recovery approval emergency file is empty or oversized")
	}
	var envelope recoveryApprovalEmergencyEnvelope
	if err := decodeStrict(document, &envelope); err != nil {
		return nil, fmt.Errorf("decode Server identity recovery approval emergency envelope: %w", err)
	}
	canonicalEnvelope, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonicalEnvelope, document) || envelope.Format != RecoveryApprovalEmergencyEnvelopeFormat ||
		envelope.Version != RecoveryApprovalEmergencyVersion || envelope.Algorithm != Algorithm {
		return nil, errors.New("Server identity recovery approval emergency envelope is invalid or not canonical")
	}
	payloadBytes, err := decodeBounded(envelope.Payload, maxRecoveryApprovalEmergencyBytes, "recovery approval emergency payload")
	if err != nil {
		return nil, err
	}
	var payload RecoveryApprovalEmergencyPayload
	if err := decodeStrict(payloadBytes, &payload); err != nil {
		return nil, fmt.Errorf("decode Server identity recovery approval emergency payload: %w", err)
	}
	canonicalPayload, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(canonicalPayload, payloadBytes) || payload.Format != RecoveryApprovalEmergencyPayloadFormat ||
		payload.Version != RecoveryApprovalEmergencyVersion || payload.Revision < 2 || payload.Revision > MaxRecoveryApprovalRevision ||
		payload.EmergencySequence == 0 || payload.EmergencySequence > MaxRecoveryApprovalEmergencySequence ||
		payload.NotBefore <= 0 || payload.ExpiresAt <= payload.NotBefore ||
		payload.ExpiresAt-payload.NotBefore > int64(maxRecoveryApprovalEmergencyLifetime/time.Second) ||
		!ValidFingerprint(payload.RecoveryCheckpointDigest) || !ValidLineageID(payload.InstanceLineageID) {
		return nil, errors.New("Server identity recovery approval emergency payload metadata is invalid")
	}
	if origin, err := ValidateOrigin(payload.Origin); err != nil || origin != payload.Origin {
		return nil, errors.New("Server identity recovery approval emergency origin is invalid")
	}
	previous, err := newRecoveryApprovalBundle(payload.PreviousThreshold, payload.PreviousKeys)
	if err != nil || previous.bundleID != payload.PreviousBundleID || !sameRecoveryApprovalKeys(previous.keys, payload.PreviousKeys) {
		return nil, errors.New("Server identity recovery approval emergency previous policy is invalid")
	}
	next, err := newRecoveryApprovalBundle(payload.Threshold, payload.Keys)
	if err != nil || next.bundleID != payload.BundleID || !sameRecoveryApprovalKeys(next.keys, payload.Keys) || next.bundleID == previous.bundleID {
		return nil, errors.New("Server identity recovery approval emergency next policy is invalid")
	}
	emergency, err := newRecoveryApprovalBundle(payload.EmergencyThreshold, payload.EmergencyKeys)
	if err != nil || emergency.bundleID != payload.EmergencyBundleID || !sameRecoveryApprovalKeys(emergency.keys, payload.EmergencyKeys) ||
		emergency.bundleID == previous.bundleID || emergency.bundleID == next.bundleID ||
		!disjointRecoveryApprovalKeys(emergency.keys, previous.keys) || !disjointRecoveryApprovalKeys(emergency.keys, next.keys) {
		return nil, errors.New("Server identity recovery approval emergency authority policy is invalid or not independent")
	}
	if err := verifyRecoveryApprovalRotationSignatures(emergency, envelope.EmergencySignatures, payloadBytes,
		recoveryApprovalEmergencyAuthorizeDomain); err != nil {
		return nil, err
	}
	if err := verifyRecoveryApprovalRotationSignatures(next, envelope.AcceptanceSignatures, payloadBytes,
		recoveryApprovalEmergencyAcceptDomain); err != nil {
		return nil, err
	}
	return &RecoveryApprovalEmergencyRecovery{
		Origin: payload.Origin, InstanceLineageID: payload.InstanceLineageID, Revision: payload.Revision,
		EmergencySequence: payload.EmergencySequence,
		PreviousBundleID:  payload.PreviousBundleID, PreviousThreshold: payload.PreviousThreshold, PreviousKeys: previous.Keys(),
		BundleID: payload.BundleID, Threshold: payload.Threshold, Keys: next.Keys(),
		EmergencyBundleID: payload.EmergencyBundleID, EmergencyThreshold: payload.EmergencyThreshold,
		EmergencyKeys: emergency.Keys(), RecoveryCheckpointDigest: payload.RecoveryCheckpointDigest,
		NotBefore: payload.NotBefore, ExpiresAt: payload.ExpiresAt,
		document: append([]byte(nil), document...),
	}, nil
}

func ValidateRecoveryApprovalEmergencyRecovery(pin Pin, recovery *RecoveryApprovalEmergencyRecovery,
	target *RecoveryApprovalBundle, checkpoint RecoveryCheckpoint, now time.Time) (uint64, uint64, error) {
	if err := validatePin(pin); err != nil || pin.Version != RecoveryApprovalEmergencyPinVersion || recovery == nil ||
		target == nil || now.IsZero() || len(recovery.document) == 0 {
		return 0, 0, errors.New("Server identity recovery approval emergency adoption context is invalid")
	}
	verified, err := parseRecoveryApprovalEmergencyRecovery(recovery.document)
	if err != nil || !sameRecoveryApprovalEmergencyRecovery(recovery, verified) {
		return 0, 0, errors.New("Server identity recovery approval emergency evidence changed after signature verification")
	}
	recovery = verified
	digest, err := RecoveryCheckpointDigest(checkpoint)
	if err != nil {
		return 0, 0, err
	}
	if recovery.Origin != pin.Origin || recovery.InstanceLineageID != pin.InstanceLineageID ||
		recovery.PreviousBundleID != pin.RecoveryApprovalBundleID || recovery.PreviousThreshold != pin.RecoveryApprovalThreshold ||
		recovery.Revision != RecoveryApprovalRevision(pin)+1 || recovery.EmergencySequence != pin.RecoveryApprovalEmergencySequence+1 ||
		recovery.EmergencyBundleID != pin.RecoveryApprovalEmergencyBundleID ||
		recovery.EmergencyThreshold != pin.RecoveryApprovalEmergencyThreshold ||
		recovery.BundleID != target.bundleID || recovery.Threshold != target.threshold ||
		recovery.RecoveryCheckpointDigest != digest ||
		checkpoint.Origin != pin.Origin || checkpoint.InstanceLineageID != pin.InstanceLineageID {
		return 0, 0, errors.New("Server identity recovery approval emergency does not match the pinned authority, policy, or checkpoint")
	}
	nowUnix := now.UTC().Unix()
	if nowUnix < recovery.NotBefore || nowUnix > recovery.ExpiresAt {
		return 0, 0, errors.New("Server identity recovery approval emergency authorization is not currently valid")
	}
	return recovery.Revision, recovery.EmergencySequence, nil
}

func sameRecoveryApprovalEmergencyRecovery(left, right *RecoveryApprovalEmergencyRecovery) bool {
	if left == nil || right == nil || left.Origin != right.Origin || left.InstanceLineageID != right.InstanceLineageID ||
		left.Revision != right.Revision || left.EmergencySequence != right.EmergencySequence ||
		left.PreviousBundleID != right.PreviousBundleID || left.PreviousThreshold != right.PreviousThreshold ||
		left.BundleID != right.BundleID || left.Threshold != right.Threshold ||
		left.EmergencyBundleID != right.EmergencyBundleID || left.EmergencyThreshold != right.EmergencyThreshold ||
		left.RecoveryCheckpointDigest != right.RecoveryCheckpointDigest || left.NotBefore != right.NotBefore ||
		left.ExpiresAt != right.ExpiresAt {
		return false
	}
	return sameRecoveryApprovalKeys(left.PreviousKeys, right.PreviousKeys) &&
		sameRecoveryApprovalKeys(left.Keys, right.Keys) && sameRecoveryApprovalKeys(left.EmergencyKeys, right.EmergencyKeys)
}

func disjointRecoveryApprovalKeys(left, right []RecoveryApprovalPublicKey) bool {
	seen := make(map[string]struct{}, len(left))
	for _, key := range left {
		seen[key.Fingerprint] = struct{}{}
	}
	for _, key := range right {
		if _, exists := seen[key.Fingerprint]; exists {
			return false
		}
	}
	return true
}
