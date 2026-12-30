package serveridentity

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	RecoveryApprovalEmergencyAuthorityRotationPayloadFormat  = "openfield-server-identity-recovery-approval-emergency-authority-rotation-payload"
	RecoveryApprovalEmergencyAuthorityRotationEnvelopeFormat = "openfield-server-identity-recovery-approval-emergency-authority-rotation-envelope"
	RecoveryApprovalEmergencyAuthorityRotationVersion        = 1
	maxRecoveryApprovalEmergencyAuthorityRotationBytes       = 32 << 10
	recoveryApprovalEmergencyAuthorityRoutineDomain          = "openfield/server-identity/recovery-approval-emergency-authority-rotation/routine/v1\x00"
	recoveryApprovalEmergencyAuthorityAuthorizeDomain        = "openfield/server-identity/recovery-approval-emergency-authority-rotation/authorize/v1\x00"
	recoveryApprovalEmergencyAuthorityAcceptDomain           = "openfield/server-identity/recovery-approval-emergency-authority-rotation/accept/v1\x00"
)

type RecoveryApprovalEmergencyAuthorityRotationPayload struct {
	Format                     string                      `json:"format"`
	Version                    int                         `json:"version"`
	Origin                     string                      `json:"origin"`
	InstanceLineageID          string                      `json:"instanceLineageId"`
	EmergencySequence          uint64                      `json:"emergencySequence"`
	ApprovalBundleID           string                      `json:"approvalBundleId"`
	ApprovalThreshold          int                         `json:"approvalThreshold"`
	ApprovalKeys               []RecoveryApprovalPublicKey `json:"approvalKeys"`
	PreviousEmergencyBundleID  string                      `json:"previousEmergencyBundleId"`
	PreviousEmergencyThreshold int                         `json:"previousEmergencyThreshold"`
	PreviousEmergencyKeys      []RecoveryApprovalPublicKey `json:"previousEmergencyKeys"`
	EmergencyBundleID          string                      `json:"emergencyBundleId"`
	EmergencyThreshold         int                         `json:"emergencyThreshold"`
	EmergencyKeys              []RecoveryApprovalPublicKey `json:"emergencyKeys"`
	RecoveryCheckpointDigest   string                      `json:"recoveryCheckpointDigest"`
	NotBefore                  int64                       `json:"notBefore"`
	ExpiresAt                  int64                       `json:"expiresAt"`
}

type recoveryApprovalEmergencyAuthorityRotationEnvelope struct {
	Format                string                              `json:"format"`
	Version               int                                 `json:"version"`
	Algorithm             string                              `json:"algorithm"`
	Payload               string                              `json:"payload"`
	RoutineSignatures     []recoveryApprovalRotationSignature `json:"routineSignatures"`
	AuthorizingSignatures []recoveryApprovalRotationSignature `json:"authorizingSignatures"`
	AcceptanceSignatures  []recoveryApprovalRotationSignature `json:"acceptanceSignatures"`
}

type RecoveryApprovalEmergencyAuthorityRotation struct {
	Origin                     string
	InstanceLineageID          string
	EmergencySequence          uint64
	ApprovalBundleID           string
	ApprovalThreshold          int
	ApprovalKeys               []RecoveryApprovalPublicKey
	PreviousEmergencyBundleID  string
	PreviousEmergencyThreshold int
	PreviousEmergencyKeys      []RecoveryApprovalPublicKey
	EmergencyBundleID          string
	EmergencyThreshold         int
	EmergencyKeys              []RecoveryApprovalPublicKey
	RecoveryCheckpointDigest   string
	NotBefore                  int64
	ExpiresAt                  int64
	document                   []byte
}

func CreateRecoveryApprovalEmergencyAuthorityRotation(approval, previous, next *RecoveryApprovalBundle,
	routineSigners, previousSigners, nextSigners []*RecoveryApprovalSigner, checkpoint RecoveryCheckpoint,
	emergencySequence uint64, notBefore, expiresAt time.Time) ([]byte, error) {
	if approval == nil || previous == nil || next == nil || previous.bundleID == next.bundleID ||
		emergencySequence == 0 || emergencySequence > MaxRecoveryApprovalEmergencySequence ||
		notBefore.IsZero() || expiresAt.IsZero() || notBefore.Unix() <= 0 || expiresAt.Unix() <= notBefore.Unix() ||
		expiresAt.Unix()-notBefore.Unix() > int64(maxRecoveryApprovalEmergencyLifetime/time.Second) ||
		approval.bundleID == previous.bundleID || approval.bundleID == next.bundleID ||
		!disjointRecoveryApprovalKeys(approval.keys, previous.keys) || !disjointRecoveryApprovalKeys(approval.keys, next.keys) {
		return nil, errors.New("Server identity recovery approval emergency authority rotation context is invalid or not independent")
	}
	if canonical, err := ValidateOrigin(checkpoint.Origin); err != nil || canonical != checkpoint.Origin ||
		!ValidLineageID(checkpoint.InstanceLineageID) {
		return nil, errors.New("Server identity recovery approval emergency authority rotation checkpoint deployment is invalid")
	}
	digest, err := RecoveryCheckpointDigest(checkpoint)
	if err != nil {
		return nil, err
	}
	payload := RecoveryApprovalEmergencyAuthorityRotationPayload{
		Format: RecoveryApprovalEmergencyAuthorityRotationPayloadFormat, Version: RecoveryApprovalEmergencyAuthorityRotationVersion,
		Origin: checkpoint.Origin, InstanceLineageID: checkpoint.InstanceLineageID, EmergencySequence: emergencySequence,
		ApprovalBundleID: approval.bundleID, ApprovalThreshold: approval.threshold, ApprovalKeys: approval.Keys(),
		PreviousEmergencyBundleID: previous.bundleID, PreviousEmergencyThreshold: previous.threshold, PreviousEmergencyKeys: previous.Keys(),
		EmergencyBundleID: next.bundleID, EmergencyThreshold: next.threshold, EmergencyKeys: next.Keys(),
		RecoveryCheckpointDigest: digest, NotBefore: notBefore.UTC().Unix(), ExpiresAt: expiresAt.UTC().Unix(),
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode Server identity recovery approval emergency authority rotation payload: %w", err)
	}
	routineSignatures, err := recoveryApprovalRotationSignatures(approval, routineSigners, payloadBytes,
		recoveryApprovalEmergencyAuthorityRoutineDomain)
	if err != nil {
		return nil, err
	}
	authorizing, err := recoveryApprovalRotationSignatures(previous, previousSigners, payloadBytes,
		recoveryApprovalEmergencyAuthorityAuthorizeDomain)
	if err != nil {
		return nil, err
	}
	acceptance, err := recoveryApprovalRotationSignatures(next, nextSigners, payloadBytes,
		recoveryApprovalEmergencyAuthorityAcceptDomain)
	if err != nil {
		return nil, err
	}
	document, err := json.Marshal(recoveryApprovalEmergencyAuthorityRotationEnvelope{
		Format: RecoveryApprovalEmergencyAuthorityRotationEnvelopeFormat, Version: RecoveryApprovalEmergencyAuthorityRotationVersion,
		Algorithm: Algorithm, Payload: encode(payloadBytes), RoutineSignatures: routineSignatures,
		AuthorizingSignatures: authorizing, AcceptanceSignatures: acceptance,
	})
	if err != nil || len(document) > maxRecoveryApprovalEmergencyAuthorityRotationBytes {
		return nil, errors.New("encode Server identity recovery approval emergency authority rotation failed or exceeded its limit")
	}
	return document, nil
}

func SaveRecoveryApprovalEmergencyAuthorityRotation(path string, document []byte) (*RecoveryApprovalEmergencyAuthorityRotation, error) {
	rotation, err := parseRecoveryApprovalEmergencyAuthorityRotation(bytes.TrimSuffix(document, []byte{'\n'}))
	if err != nil {
		return nil, err
	}
	if err := writeExclusive(path, append(bytes.TrimSuffix(document, []byte{'\n'}), '\n')); err != nil {
		return nil, err
	}
	return rotation, nil
}

func LoadRecoveryApprovalEmergencyAuthorityRotation(path string) (*RecoveryApprovalEmergencyAuthorityRotation, error) {
	document, err := readOwnerFile(path, maxRecoveryApprovalEmergencyAuthorityRotationBytes,
		"Server identity recovery approval emergency authority rotation")
	if err != nil {
		return nil, err
	}
	return parseRecoveryApprovalEmergencyAuthorityRotation(bytes.TrimSuffix(document, []byte{'\n'}))
}

func parseRecoveryApprovalEmergencyAuthorityRotation(document []byte) (*RecoveryApprovalEmergencyAuthorityRotation, error) {
	if len(document) == 0 || len(document) > maxRecoveryApprovalEmergencyAuthorityRotationBytes {
		return nil, errors.New("Server identity recovery approval emergency authority rotation file is empty or oversized")
	}
	var envelope recoveryApprovalEmergencyAuthorityRotationEnvelope
	if err := decodeStrict(document, &envelope); err != nil {
		return nil, fmt.Errorf("decode Server identity recovery approval emergency authority rotation envelope: %w", err)
	}
	canonicalEnvelope, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonicalEnvelope, document) ||
		envelope.Format != RecoveryApprovalEmergencyAuthorityRotationEnvelopeFormat ||
		envelope.Version != RecoveryApprovalEmergencyAuthorityRotationVersion || envelope.Algorithm != Algorithm {
		return nil, errors.New("Server identity recovery approval emergency authority rotation envelope is invalid or not canonical")
	}
	payloadBytes, err := decodeBounded(envelope.Payload, maxRecoveryApprovalEmergencyAuthorityRotationBytes,
		"recovery approval emergency authority rotation payload")
	if err != nil {
		return nil, err
	}
	var payload RecoveryApprovalEmergencyAuthorityRotationPayload
	if err := decodeStrict(payloadBytes, &payload); err != nil {
		return nil, fmt.Errorf("decode Server identity recovery approval emergency authority rotation payload: %w", err)
	}
	canonicalPayload, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(canonicalPayload, payloadBytes) ||
		payload.Format != RecoveryApprovalEmergencyAuthorityRotationPayloadFormat ||
		payload.Version != RecoveryApprovalEmergencyAuthorityRotationVersion || payload.EmergencySequence == 0 ||
		payload.EmergencySequence > MaxRecoveryApprovalEmergencySequence || payload.NotBefore <= 0 ||
		payload.ExpiresAt <= payload.NotBefore || payload.ExpiresAt-payload.NotBefore > int64(maxRecoveryApprovalEmergencyLifetime/time.Second) ||
		!ValidFingerprint(payload.RecoveryCheckpointDigest) || !ValidLineageID(payload.InstanceLineageID) {
		return nil, errors.New("Server identity recovery approval emergency authority rotation payload metadata is invalid")
	}
	if origin, err := ValidateOrigin(payload.Origin); err != nil || origin != payload.Origin {
		return nil, errors.New("Server identity recovery approval emergency authority rotation origin is invalid")
	}
	approval, err := newRecoveryApprovalBundle(payload.ApprovalThreshold, payload.ApprovalKeys)
	if err != nil || approval.bundleID != payload.ApprovalBundleID || !sameRecoveryApprovalKeys(approval.keys, payload.ApprovalKeys) {
		return nil, errors.New("Server identity recovery approval emergency authority rotation routine policy is invalid")
	}
	previous, err := newRecoveryApprovalBundle(payload.PreviousEmergencyThreshold, payload.PreviousEmergencyKeys)
	if err != nil || previous.bundleID != payload.PreviousEmergencyBundleID ||
		!sameRecoveryApprovalKeys(previous.keys, payload.PreviousEmergencyKeys) {
		return nil, errors.New("Server identity recovery approval emergency authority rotation previous policy is invalid")
	}
	next, err := newRecoveryApprovalBundle(payload.EmergencyThreshold, payload.EmergencyKeys)
	if err != nil || next.bundleID != payload.EmergencyBundleID || !sameRecoveryApprovalKeys(next.keys, payload.EmergencyKeys) ||
		next.bundleID == previous.bundleID || approval.bundleID == previous.bundleID || approval.bundleID == next.bundleID ||
		!disjointRecoveryApprovalKeys(approval.keys, previous.keys) || !disjointRecoveryApprovalKeys(approval.keys, next.keys) {
		return nil, errors.New("Server identity recovery approval emergency authority rotation next policy is invalid or not independent")
	}
	if err := verifyRecoveryApprovalRotationSignatures(approval, envelope.RoutineSignatures, payloadBytes,
		recoveryApprovalEmergencyAuthorityRoutineDomain); err != nil {
		return nil, err
	}
	if err := verifyRecoveryApprovalRotationSignatures(previous, envelope.AuthorizingSignatures, payloadBytes,
		recoveryApprovalEmergencyAuthorityAuthorizeDomain); err != nil {
		return nil, err
	}
	if err := verifyRecoveryApprovalRotationSignatures(next, envelope.AcceptanceSignatures, payloadBytes,
		recoveryApprovalEmergencyAuthorityAcceptDomain); err != nil {
		return nil, err
	}
	return &RecoveryApprovalEmergencyAuthorityRotation{
		Origin: payload.Origin, InstanceLineageID: payload.InstanceLineageID, EmergencySequence: payload.EmergencySequence,
		ApprovalBundleID: approval.bundleID, ApprovalThreshold: approval.threshold, ApprovalKeys: approval.Keys(),
		PreviousEmergencyBundleID: previous.bundleID, PreviousEmergencyThreshold: previous.threshold,
		PreviousEmergencyKeys: previous.Keys(), EmergencyBundleID: next.bundleID, EmergencyThreshold: next.threshold,
		EmergencyKeys: next.Keys(), RecoveryCheckpointDigest: payload.RecoveryCheckpointDigest,
		NotBefore: payload.NotBefore, ExpiresAt: payload.ExpiresAt, document: append([]byte(nil), document...),
	}, nil
}

func ValidateRecoveryApprovalEmergencyAuthorityRotation(pin Pin, rotation *RecoveryApprovalEmergencyAuthorityRotation,
	approval *RecoveryApprovalBundle, checkpoint RecoveryCheckpoint, now time.Time) (string, int, uint64, error) {
	if err := validatePin(pin); err != nil || pin.Version != RecoveryApprovalEmergencyPinVersion || rotation == nil ||
		approval == nil || now.IsZero() || len(rotation.document) == 0 {
		return "", 0, 0, errors.New("Server identity recovery approval emergency authority rotation context is invalid")
	}
	verified, err := parseRecoveryApprovalEmergencyAuthorityRotation(rotation.document)
	if err != nil || !sameRecoveryApprovalEmergencyAuthorityRotation(rotation, verified) {
		return "", 0, 0, errors.New("Server identity recovery approval emergency authority rotation evidence changed after signature verification")
	}
	rotation = verified
	digest, err := RecoveryCheckpointDigest(checkpoint)
	if err != nil {
		return "", 0, 0, err
	}
	if rotation.Origin != pin.Origin || rotation.InstanceLineageID != pin.InstanceLineageID ||
		rotation.ApprovalBundleID != pin.RecoveryApprovalBundleID || rotation.ApprovalThreshold != pin.RecoveryApprovalThreshold ||
		rotation.ApprovalBundleID != approval.bundleID || rotation.ApprovalThreshold != approval.threshold ||
		rotation.PreviousEmergencyBundleID != pin.RecoveryApprovalEmergencyBundleID ||
		rotation.PreviousEmergencyThreshold != pin.RecoveryApprovalEmergencyThreshold ||
		rotation.EmergencySequence != pin.RecoveryApprovalEmergencySequence+1 ||
		rotation.RecoveryCheckpointDigest != digest || checkpoint.Origin != pin.Origin ||
		checkpoint.InstanceLineageID != pin.InstanceLineageID {
		return "", 0, 0, errors.New("Server identity recovery approval emergency authority rotation does not match the pinned policies or checkpoint")
	}
	nowUnix := now.UTC().Unix()
	if nowUnix < rotation.NotBefore || nowUnix > rotation.ExpiresAt {
		return "", 0, 0, errors.New("Server identity recovery approval emergency authority rotation is not currently valid")
	}
	return rotation.EmergencyBundleID, rotation.EmergencyThreshold, rotation.EmergencySequence, nil
}

func sameRecoveryApprovalEmergencyAuthorityRotation(left, right *RecoveryApprovalEmergencyAuthorityRotation) bool {
	if left == nil || right == nil || left.Origin != right.Origin || left.InstanceLineageID != right.InstanceLineageID ||
		left.EmergencySequence != right.EmergencySequence || left.ApprovalBundleID != right.ApprovalBundleID ||
		left.ApprovalThreshold != right.ApprovalThreshold || left.PreviousEmergencyBundleID != right.PreviousEmergencyBundleID ||
		left.PreviousEmergencyThreshold != right.PreviousEmergencyThreshold || left.EmergencyBundleID != right.EmergencyBundleID ||
		left.EmergencyThreshold != right.EmergencyThreshold || left.RecoveryCheckpointDigest != right.RecoveryCheckpointDigest ||
		left.NotBefore != right.NotBefore || left.ExpiresAt != right.ExpiresAt {
		return false
	}
	return sameRecoveryApprovalKeys(left.ApprovalKeys, right.ApprovalKeys) &&
		sameRecoveryApprovalKeys(left.PreviousEmergencyKeys, right.PreviousEmergencyKeys) &&
		sameRecoveryApprovalKeys(left.EmergencyKeys, right.EmergencyKeys)
}
