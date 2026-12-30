package serveridentity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

const (
	RecoveryKeyFormat          = "openfield-server-identity-recovery-key"
	RecoveryCheckpointFormat   = "openfield-server-identity-recovery-checkpoint"
	RecoveryPayloadFormat      = "openfield-server-identity-recovery-payload"
	RecoveryResponseFormat     = "openfield-server-identity-recovery-response"
	RecoveryVersion            = 1
	RecoveryPinVersion         = 3
	MaxRecoveryCheckpointBytes = 16 << 10
	maxRecoveryLifetime        = 32 * 24 * time.Hour
	recoverySignatureDomain    = "openfield/server-identity/recovery/v1\x00"
)

type recoveryKeyFile struct {
	Format      string    `json:"format"`
	Version     int       `json:"version"`
	Algorithm   string    `json:"algorithm"`
	Fingerprint string    `json:"fingerprint"`
	CreatedAt   time.Time `json:"createdAt"`
	PublicKey   string    `json:"publicKey"`
	PrivateSeed string    `json:"privateSeed"`
}

type RecoverySigner struct {
	fingerprint string
	createdAt   time.Time
	privateKey  ed25519.PrivateKey
}

type RecoveryPayload struct {
	Format              string `json:"format"`
	Version             int    `json:"version"`
	Origin              string `json:"origin"`
	InstanceLineageID   string `json:"instanceLineageId"`
	Sequence            uint64 `json:"sequence"`
	IdentityRevision    uint64 `json:"identityRevision"`
	IdentityPublicKey   string `json:"identityPublicKey"`
	IdentityFingerprint string `json:"identityFingerprint"`
	NotBefore           int64  `json:"notBefore"`
	ExpiresAt           int64  `json:"expiresAt"`
}

type recoveryEnvelope struct {
	Format          string `json:"format"`
	Version         int    `json:"version"`
	Algorithm       string `json:"algorithm"`
	RootPublicKey   string `json:"rootPublicKey"`
	RootFingerprint string `json:"rootFingerprint"`
	Payload         string `json:"payload"`
	Signature       string `json:"signature"`
}

type RecoveryCheckpoint struct {
	Origin              string
	InstanceLineageID   string
	Sequence            uint64
	IdentityRevision    uint64
	IdentityPublicKey   string
	IdentityFingerprint string
	RootPublicKey       string
	RootFingerprint     string
	NotBefore           int64
	ExpiresAt           int64
	signature           string
	encoded             string
}

type RecoveryResponse struct {
	Format      string `json:"format"`
	Version     int    `json:"version"`
	Attestation string `json:"attestation"`
	Checkpoint  string `json:"checkpoint"`
}

func GenerateRecoveryKey(path string, now time.Time) (string, error) {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) || now.IsZero() {
		return "", errors.New("Server identity recovery key requires an absolute path and creation time")
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate Server identity recovery key: %w", err)
	}
	defer zero(privateKey)
	fingerprint := Fingerprint(publicKey)
	document := recoveryKeyFile{
		Format: RecoveryKeyFormat, Version: RecoveryVersion, Algorithm: Algorithm,
		Fingerprint: fingerprint, CreatedAt: now.UTC(), PublicKey: encode(publicKey), PrivateSeed: encode(privateKey.Seed()),
	}
	payload, err := json.Marshal(document)
	if err != nil {
		return "", fmt.Errorf("encode Server identity recovery key: %w", err)
	}
	if err := writeExclusive(path, append(payload, '\n')); err != nil {
		return "", err
	}
	return fingerprint, nil
}

func LoadRecoverySigner(path string) (*RecoverySigner, error) {
	payload, err := readOwnerFile(path, privateFileMaxBytes, "Server identity recovery key")
	if err != nil {
		return nil, err
	}
	var document recoveryKeyFile
	if err := decodeStrict(payload, &document); err != nil {
		return nil, fmt.Errorf("decode Server identity recovery key: %w", err)
	}
	if document.Format != RecoveryKeyFormat || document.Version != RecoveryVersion || document.Algorithm != Algorithm || document.CreatedAt.IsZero() {
		return nil, errors.New("Server identity recovery key metadata is invalid")
	}
	seed, err := decodeExact(document.PrivateSeed, ed25519.SeedSize, "recovery private seed")
	if err != nil {
		return nil, err
	}
	defer zero(seed)
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	if encode(publicKey) != document.PublicKey || subtle.ConstantTimeCompare([]byte(Fingerprint(publicKey)), []byte(document.Fingerprint)) != 1 {
		zero(privateKey)
		return nil, errors.New("Server identity recovery key public metadata does not match its private seed")
	}
	return &RecoverySigner{fingerprint: document.Fingerprint, createdAt: document.CreatedAt.UTC(), privateKey: privateKey}, nil
}

func (s *RecoverySigner) Fingerprint() string {
	if s == nil {
		return ""
	}
	return s.fingerprint
}

func (s *RecoverySigner) PublicKey() string {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize {
		return ""
	}
	return encode(s.privateKey.Public().(ed25519.PublicKey))
}

func (s *RecoverySigner) CreatedAt() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.createdAt
}

func CreateRecoveryCheckpoint(root *RecoverySigner, identity *Signer, origin, lineageID string, sequence, identityRevision uint64, notBefore, expiresAt time.Time) ([]byte, error) {
	if root == nil || identity == nil || len(root.privateKey) != ed25519.PrivateKeySize || len(identity.privateKey) != ed25519.PrivateKeySize ||
		sequence == 0 || sequence > 1<<53-1 || identityRevision == 0 || identityRevision > MaxIdentityRevision ||
		notBefore.IsZero() || expiresAt.IsZero() || notBefore.Unix() <= 0 || expiresAt.Unix() <= notBefore.Unix() ||
		expiresAt.Unix()-notBefore.Unix() > int64(maxRecoveryLifetime/time.Second) {
		return nil, errors.New("Server identity recovery checkpoint context is invalid")
	}
	canonicalOrigin, err := ValidateOrigin(origin)
	if err != nil || !ValidLineageID(lineageID) {
		return nil, errors.New("Server identity recovery origin or lineage is invalid")
	}
	payload := RecoveryPayload{
		Format: RecoveryPayloadFormat, Version: RecoveryVersion, Origin: canonicalOrigin, InstanceLineageID: lineageID,
		Sequence: sequence, IdentityRevision: identityRevision, IdentityPublicKey: identity.PublicKey(),
		IdentityFingerprint: identity.Fingerprint(), NotBefore: notBefore.UTC().Unix(), ExpiresAt: expiresAt.UTC().Unix(),
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode Server identity recovery payload: %w", err)
	}
	envelope, err := json.Marshal(recoveryEnvelope{
		Format: RecoveryCheckpointFormat, Version: RecoveryVersion, Algorithm: Algorithm,
		RootPublicKey: root.PublicKey(), RootFingerprint: root.Fingerprint(), Payload: encode(payloadBytes),
		Signature: encode(ed25519.Sign(root.privateKey, recoverySigningPayload(payloadBytes))),
	})
	if err != nil || len(envelope) > MaxRecoveryCheckpointBytes {
		return nil, errors.New("encode Server identity recovery checkpoint failed or exceeded its limit")
	}
	return envelope, nil
}

func SaveRecoveryCheckpoint(path, previousPath string, payload []byte) (RecoveryCheckpoint, error) {
	return SaveRecoveryCheckpointWithRootRotation(path, previousPath, payload, nil)
}

func SaveRecoveryCheckpointWithRootRotation(path, previousPath string, payload []byte, rootRotations *RecoveryRootRotationChain) (RecoveryCheckpoint, error) {
	checkpoint, err := ParseRecoveryCheckpoint(payload)
	if err != nil {
		return RecoveryCheckpoint{}, err
	}
	if checkpoint.Sequence == 1 {
		if strings.TrimSpace(previousPath) != "" || rootRotations != nil {
			return RecoveryCheckpoint{}, errors.New("initial Server identity recovery checkpoint must not have a previous checkpoint")
		}
	} else {
		if strings.TrimSpace(previousPath) == "" {
			return RecoveryCheckpoint{}, errors.New("later Server identity recovery checkpoint requires the immediately previous checkpoint")
		}
		previous, err := LoadRecoveryCheckpoint(previousPath)
		if err != nil {
			return RecoveryCheckpoint{}, err
		}
		if checkpoint.Sequence != previous.Sequence+1 || checkpoint.Origin != previous.Origin ||
			checkpoint.InstanceLineageID != previous.InstanceLineageID || checkpoint.IdentityRevision < previous.IdentityRevision ||
			checkpoint.IdentityRevision == previous.IdentityRevision &&
				(checkpoint.IdentityPublicKey != previous.IdentityPublicKey || checkpoint.IdentityFingerprint != previous.IdentityFingerprint) {
			return RecoveryCheckpoint{}, errors.New("Server identity recovery checkpoint does not continue from the previous checkpoint")
		}
		rootChanged := checkpoint.RootPublicKey != previous.RootPublicKey || checkpoint.RootFingerprint != previous.RootFingerprint
		if rootChanged {
			previousRootRevision, found := rootRotations.revisionForRoot(previous.RootPublicKey, previous.RootFingerprint)
			if !found || rootRotations.origin != checkpoint.Origin || rootRotations.lineageID != checkpoint.InstanceLineageID ||
				rootRotations.revision <= previousRootRevision || rootRotations.activeKey != checkpoint.RootPublicKey ||
				rootRotations.activePrint != checkpoint.RootFingerprint {
				return RecoveryCheckpoint{}, errors.New("Server identity recovery checkpoint root change is not authorized by the supplied rotation chain")
			}
		} else if rootRotations != nil && (rootRotations.origin != checkpoint.Origin || rootRotations.lineageID != checkpoint.InstanceLineageID ||
			rootRotations.activeKey != checkpoint.RootPublicKey || rootRotations.activePrint != checkpoint.RootFingerprint) {
			return RecoveryCheckpoint{}, errors.New("Server identity recovery checkpoint does not match the supplied root rotation chain")
		}
	}
	canonical, err := checkpointBytes(checkpoint)
	if err != nil {
		return RecoveryCheckpoint{}, err
	}
	if !bytes.Equal(canonical, payload) {
		return RecoveryCheckpoint{}, errors.New("Server identity recovery checkpoint is not canonical")
	}
	if err := writeExclusive(path, append(payload, '\n')); err != nil {
		return RecoveryCheckpoint{}, err
	}
	return checkpoint, nil
}

func LoadRecoveryCheckpoint(path string) (RecoveryCheckpoint, error) {
	payload, err := readOwnerFile(path, MaxRecoveryCheckpointBytes, "Server identity recovery checkpoint")
	if err != nil {
		return RecoveryCheckpoint{}, err
	}
	payload = bytes.TrimSuffix(payload, []byte{'\n'})
	checkpoint, err := ParseRecoveryCheckpoint(payload)
	if err != nil {
		return RecoveryCheckpoint{}, err
	}
	canonical, err := checkpointBytes(checkpoint)
	if err != nil || !bytes.Equal(canonical, payload) {
		return RecoveryCheckpoint{}, errors.New("Server identity recovery checkpoint is not canonical")
	}
	return checkpoint, nil
}

func ParseRecoveryCheckpoint(data []byte) (RecoveryCheckpoint, error) {
	if len(data) == 0 || len(data) > MaxRecoveryCheckpointBytes {
		return RecoveryCheckpoint{}, errors.New("Server identity recovery checkpoint size is invalid")
	}
	var envelope recoveryEnvelope
	if err := decodeStrict(data, &envelope); err != nil {
		return RecoveryCheckpoint{}, fmt.Errorf("decode Server identity recovery checkpoint: %w", err)
	}
	if envelope.Format != RecoveryCheckpointFormat || envelope.Version != RecoveryVersion || envelope.Algorithm != Algorithm {
		return RecoveryCheckpoint{}, errors.New("Server identity recovery checkpoint metadata is invalid")
	}
	rootKey, rootErr := decodeExact(envelope.RootPublicKey, ed25519.PublicKeySize, "recovery root public key")
	signature, signatureErr := decodeExact(envelope.Signature, ed25519.SignatureSize, "recovery signature")
	payloadBytes, payloadErr := decodeBounded(envelope.Payload, MaxRecoveryCheckpointBytes, "recovery payload")
	if rootErr != nil || signatureErr != nil || payloadErr != nil || !ValidFingerprint(envelope.RootFingerprint) ||
		subtle.ConstantTimeCompare([]byte(Fingerprint(rootKey)), []byte(envelope.RootFingerprint)) != 1 ||
		!ed25519.Verify(ed25519.PublicKey(rootKey), recoverySigningPayload(payloadBytes), signature) {
		return RecoveryCheckpoint{}, errors.New("Server identity recovery root metadata or signature is invalid")
	}
	var payload RecoveryPayload
	if err := decodeStrict(payloadBytes, &payload); err != nil {
		return RecoveryCheckpoint{}, fmt.Errorf("decode Server identity recovery payload: %w", err)
	}
	if payload.Format != RecoveryPayloadFormat || payload.Version != RecoveryVersion || payload.Sequence == 0 || payload.Sequence > 1<<53-1 ||
		payload.IdentityRevision == 0 || payload.IdentityRevision > MaxIdentityRevision || !ValidLineageID(payload.InstanceLineageID) ||
		payload.NotBefore <= 0 || payload.ExpiresAt <= payload.NotBefore || payload.ExpiresAt-payload.NotBefore > int64(maxRecoveryLifetime/time.Second) {
		return RecoveryCheckpoint{}, errors.New("Server identity recovery payload metadata is invalid")
	}
	if origin, err := ValidateOrigin(payload.Origin); err != nil || origin != payload.Origin {
		return RecoveryCheckpoint{}, errors.New("Server identity recovery origin is invalid")
	}
	identityKey, keyErr := decodeExact(payload.IdentityPublicKey, ed25519.PublicKeySize, "recovery identity public key")
	if keyErr != nil || !ValidFingerprint(payload.IdentityFingerprint) ||
		subtle.ConstantTimeCompare([]byte(Fingerprint(identityKey)), []byte(payload.IdentityFingerprint)) != 1 {
		return RecoveryCheckpoint{}, errors.New("Server identity recovery identity key metadata is invalid")
	}
	return RecoveryCheckpoint{
		Origin: payload.Origin, InstanceLineageID: payload.InstanceLineageID, Sequence: payload.Sequence,
		IdentityRevision: payload.IdentityRevision, IdentityPublicKey: payload.IdentityPublicKey,
		IdentityFingerprint: payload.IdentityFingerprint, RootPublicKey: envelope.RootPublicKey,
		RootFingerprint: envelope.RootFingerprint, NotBefore: payload.NotBefore, ExpiresAt: payload.ExpiresAt,
		signature: envelope.Signature, encoded: encode(data),
	}, nil
}

func (checkpoint RecoveryCheckpoint) Current(now time.Time) error {
	if now.IsZero() || now.UTC().Unix() > checkpoint.ExpiresAt || now.UTC().Add(clockSkew).Unix() < checkpoint.NotBefore {
		return errors.New("Server identity recovery checkpoint is expired or not yet valid")
	}
	return nil
}

func (checkpoint RecoveryCheckpoint) MatchesSigner(signer *Signer) error {
	if signer == nil || signer.Fingerprint() != checkpoint.IdentityFingerprint || signer.PublicKey() != checkpoint.IdentityPublicKey {
		return errors.New("Server identity recovery checkpoint does not match the active signing key")
	}
	return nil
}

func (s *Signer) SignRecoveryResponse(checkpoint RecoveryCheckpoint, origin, lineageID, challenge string, now time.Time) ([]byte, error) {
	if err := checkpoint.MatchesSigner(s); err != nil || checkpoint.Origin != origin || checkpoint.InstanceLineageID != lineageID {
		return nil, errors.New("Server identity recovery checkpoint does not match the signing context")
	}
	if err := checkpoint.Current(now); err != nil {
		return nil, err
	}
	attestation, err := s.Sign(origin, lineageID, challenge, now)
	if err != nil {
		return nil, err
	}
	response, err := json.Marshal(RecoveryResponse{
		Format: RecoveryResponseFormat, Version: RecoveryVersion, Attestation: encode(attestation), Checkpoint: checkpoint.encoded,
	})
	if err != nil || len(response) > MaxResponseBytes {
		return nil, errors.New("encode Server identity recovery response failed or exceeded its limit")
	}
	return response, nil
}

func VerifyRecoveryResponse(data []byte, expectedOrigin, expectedChallenge string, now time.Time, local RecoveryCheckpoint) (Verification, uint64, RecoveryCheckpoint, error) {
	if len(data) == 0 || len(data) > MaxResponseBytes {
		return Verification{}, 0, RecoveryCheckpoint{}, errors.New("Server identity recovery response size is invalid")
	}
	var response RecoveryResponse
	if err := decodeStrict(data, &response); err != nil {
		return Verification{}, 0, RecoveryCheckpoint{}, fmt.Errorf("decode Server identity recovery response: %w", err)
	}
	if response.Format != RecoveryResponseFormat || response.Version != RecoveryVersion || response.Checkpoint != local.encoded {
		return Verification{}, 0, RecoveryCheckpoint{}, errors.New("Server identity recovery response does not contain the supplied checkpoint")
	}
	if err := local.Current(now); err != nil {
		return Verification{}, 0, RecoveryCheckpoint{}, err
	}
	attestation, err := decodeBounded(response.Attestation, MaxAttestationBytes, "recovery attestation")
	if err != nil {
		return Verification{}, 0, RecoveryCheckpoint{}, err
	}
	verification, err := Verify(attestation, expectedOrigin, expectedChallenge, now)
	if err != nil {
		return Verification{}, 0, RecoveryCheckpoint{}, err
	}
	if local.Origin != verification.Origin || local.InstanceLineageID != verification.InstanceLineageID ||
		local.IdentityFingerprint != verification.Fingerprint || local.IdentityPublicKey != verification.PublicKey {
		return Verification{}, 0, RecoveryCheckpoint{}, errors.New("Server identity recovery checkpoint does not authorize the active Server")
	}
	return verification, local.IdentityRevision, local, nil
}

func SaveRecoveryPin(path string, verification Verification, revision uint64, expectedIdentityFingerprint string, checkpoint RecoveryCheckpoint, expectedRootFingerprint string, now time.Time) (Pin, error) {
	return SaveRecoveryPinWithApprovals(path, verification, revision, expectedIdentityFingerprint, checkpoint, expectedRootFingerprint, RecoveryApprovalEvidence{}, now)
}

func SaveRecoveryPinWithApprovals(path string, verification Verification, revision uint64, expectedIdentityFingerprint string, checkpoint RecoveryCheckpoint,
	expectedRootFingerprint string, approvals RecoveryApprovalEvidence, now time.Time) (Pin, error) {
	return SaveRecoveryPinWithApprovalsAndEmergencyAuthority(path, verification, revision, expectedIdentityFingerprint, checkpoint,
		expectedRootFingerprint, approvals, RecoveryApprovalEmergencyAuthorityEvidence{}, now)
}

func SaveRecoveryPinWithApprovalsAndEmergencyAuthority(path string, verification Verification, revision uint64,
	expectedIdentityFingerprint string, checkpoint RecoveryCheckpoint, expectedRootFingerprint string,
	approvals RecoveryApprovalEvidence, emergencyAuthority RecoveryApprovalEmergencyAuthorityEvidence, now time.Time) (Pin, error) {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) || !ValidFingerprint(expectedIdentityFingerprint) ||
		!ValidFingerprint(expectedRootFingerprint) || now.IsZero() || verification.Fingerprint != expectedIdentityFingerprint ||
		checkpoint.RootFingerprint != expectedRootFingerprint {
		return Pin{}, errors.New("Server identity recovery pin adoption context is invalid")
	}
	if err := validateRecoveryApprovalBinding(Pin{}, approvals); err != nil {
		return Pin{}, err
	}
	if emergencyAuthority != (RecoveryApprovalEmergencyAuthorityEvidence{}) &&
		(!emergencyAuthority.valid() || !approvals.valid() || emergencyAuthority.approvalBundleID != approvals.BundleID()) {
		return Pin{}, errors.New("Server identity recovery approval emergency authority does not match the adopted approval bundle")
	}
	rootRevision, err := validateRecoveryBinding(Pin{}, verification, revision, checkpoint, nil, now)
	if err != nil {
		return Pin{}, err
	}
	pin := recoveryPinCandidate(Pin{}, verification, revision, checkpoint, rootRevision, approvals, 1,
		emergencyAuthority.BundleID(), emergencyAuthority.Threshold(), 0, now)
	if err := validatePin(pin); err != nil {
		return Pin{}, err
	}
	payload, err := json.Marshal(pin)
	if err != nil {
		return Pin{}, err
	}
	if err := writeExclusive(path, append(payload, '\n')); err != nil {
		return Pin{}, err
	}
	return pin, nil
}

func AdvanceRecoveryPin(path string, expected Pin, verification Verification, revision uint64, checkpoint RecoveryCheckpoint, now time.Time) (Pin, bool, error) {
	return AdvanceRecoveryPinWithRootRotationAndApprovals(path, expected, verification, revision, checkpoint, nil, RecoveryApprovalEvidence{}, now)
}

func AdvanceRecoveryPinWithRootRotation(path string, expected Pin, verification Verification, revision uint64, checkpoint RecoveryCheckpoint, rootRotations *RecoveryRootRotationChain, now time.Time) (Pin, bool, error) {
	return AdvanceRecoveryPinWithRootRotationAndApprovals(path, expected, verification, revision, checkpoint, rootRotations, RecoveryApprovalEvidence{}, now)
}

func AdvanceRecoveryPinWithRootRotationAndApprovals(path string, expected Pin, verification Verification, revision uint64, checkpoint RecoveryCheckpoint,
	rootRotations *RecoveryRootRotationChain, approvals RecoveryApprovalEvidence, now time.Time) (Pin, bool, error) {
	return AdvanceRecoveryPinWithRotationsAndApprovals(path, expected, verification, revision, checkpoint, rootRotations, nil, approvals, now)
}

func AdvanceRecoveryPinWithRotationsAndApprovals(path string, expected Pin, verification Verification, revision uint64, checkpoint RecoveryCheckpoint,
	rootRotations *RecoveryRootRotationChain, approvalRotations *RecoveryApprovalRotationChain, approvals RecoveryApprovalEvidence,
	now time.Time) (Pin, bool, error) {
	return AdvanceRecoveryPinWithAuthorities(path, expected, verification, revision, checkpoint, rootRotations, approvalRotations,
		nil, approvals, RecoveryApprovalEmergencyAuthorityEvidence{}, now)
}

func AdvanceRecoveryPinWithAuthorities(path string, expected Pin, verification Verification, revision uint64, checkpoint RecoveryCheckpoint,
	rootRotations *RecoveryRootRotationChain, approvalRotations *RecoveryApprovalRotationChain,
	emergencyRecovery *RecoveryApprovalEmergencyRecovery, approvals RecoveryApprovalEvidence,
	emergencyAuthority RecoveryApprovalEmergencyAuthorityEvidence, now time.Time) (Pin, bool, error) {
	return AdvanceRecoveryPinWithAllAuthorities(path, expected, verification, revision, checkpoint, rootRotations,
		approvalRotations, emergencyRecovery, nil, approvals, emergencyAuthority, now)
}

func AdvanceRecoveryPinWithAllAuthorities(path string, expected Pin, verification Verification, revision uint64,
	checkpoint RecoveryCheckpoint, rootRotations *RecoveryRootRotationChain,
	approvalRotations *RecoveryApprovalRotationChain, emergencyRecovery *RecoveryApprovalEmergencyRecovery,
	emergencyAuthorityRotation *RecoveryApprovalEmergencyAuthorityRotation, approvals RecoveryApprovalEvidence,
	emergencyAuthority RecoveryApprovalEmergencyAuthorityEvidence, now time.Time) (Pin, bool, error) {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) || now.IsZero() {
		return Pin{}, false, errors.New("Server identity recovery pin advance context is invalid")
	}
	if err := validatePin(expected); err != nil {
		return Pin{}, false, errors.New("Server identity recovery pin advance would violate the current pin")
	}
	approvalRevision, emergencyBundleID, emergencyThreshold, emergencySequence, err := validateRecoveryApprovalAuthorities(
		expected, approvals, approvalRotations, emergencyRecovery, emergencyAuthorityRotation, emergencyAuthority, checkpoint,
		verification.Origin, verification.InstanceLineageID, now)
	if err != nil {
		return Pin{}, false, err
	}
	rootRevision, err := validateRecoveryBinding(expected, verification, revision, checkpoint, rootRotations, now)
	if err != nil {
		return Pin{}, false, err
	}
	candidate := recoveryPinCandidate(expected, verification, revision, checkpoint, rootRevision, approvals, approvalRevision,
		emergencyBundleID, emergencyThreshold, emergencySequence, now)
	if err := validatePin(candidate); err != nil {
		return Pin{}, false, err
	}
	lock, err := acquirePinLock(path + ".lock")
	if err != nil {
		return Pin{}, false, err
	}
	defer releasePinLock(lock)
	current, err := LoadPin(path)
	if err != nil {
		return Pin{}, false, err
	}
	if current != expected {
		if recoveryPinVersion(current.Version) && PinRevision(current) == revision && current.RecoverySequence == checkpoint.Sequence &&
			current.RecoveryRootFingerprint == checkpoint.RootFingerprint && current.RecoveryRootPublicKey == checkpoint.RootPublicKey &&
			RecoveryRootRevision(current) == rootRevision &&
			current.RecoveryNotBefore == checkpoint.NotBefore && current.RecoveryExpiresAt == checkpoint.ExpiresAt &&
			current.RecoveryApprovalBundleID == candidate.RecoveryApprovalBundleID &&
			current.RecoveryApprovalThreshold == candidate.RecoveryApprovalThreshold &&
			RecoveryApprovalRevision(current) == RecoveryApprovalRevision(candidate) &&
			current.RecoveryApprovalEmergencyBundleID == candidate.RecoveryApprovalEmergencyBundleID &&
			current.RecoveryApprovalEmergencyThreshold == candidate.RecoveryApprovalEmergencyThreshold &&
			current.RecoveryApprovalEmergencySequence == candidate.RecoveryApprovalEmergencySequence &&
			verifyPinnedRevision(current, verification, revision) == nil {
			return current, false, nil
		}
		return Pin{}, false, errors.New("Server identity pin changed during recovery checkpoint adoption")
	}
	if sameRecoveryPinState(current, candidate) {
		return current, false, nil
	}
	payload, err := json.Marshal(candidate)
	if err != nil {
		return Pin{}, false, err
	}
	if err := writeReplacing(path, append(payload, '\n')); err != nil {
		return Pin{}, false, err
	}
	return candidate, true, nil
}

func validateRecoveryBinding(current Pin, verification Verification, revision uint64, checkpoint RecoveryCheckpoint, rootRotations *RecoveryRootRotationChain, now time.Time) (uint64, error) {
	if revision == 0 || revision > MaxIdentityRevision || checkpoint.IdentityRevision != revision ||
		checkpoint.Origin != verification.Origin || checkpoint.InstanceLineageID != verification.InstanceLineageID ||
		checkpoint.IdentityFingerprint != verification.Fingerprint || checkpoint.IdentityPublicKey != verification.PublicKey {
		return 0, errors.New("Server identity recovery checkpoint does not bind the verified Server identity")
	}
	if err := checkpoint.Current(now); err != nil {
		return 0, err
	}
	if current.Format == "" {
		if rootRotations != nil {
			return 0, errors.New("initial Server identity recovery pin adoption does not accept a root rotation chain")
		}
		return 1, nil
	}
	if current.Origin != verification.Origin || current.InstanceLineageID != verification.InstanceLineageID {
		return 0, errors.New("Server identity recovery checkpoint changed the pinned origin or database lineage")
	}
	if PinRevision(current) > revision {
		return 0, errors.New("Server identity recovery checkpoint would roll back the identity revision")
	}
	if !recoveryPinVersion(current.Version) {
		if rootRotations != nil {
			return 0, errors.New("non-recovery Server identity pin adoption does not accept a root rotation chain")
		}
		return 1, nil
	}
	currentRootRevision := RecoveryRootRevision(current)
	rootChanged := current.RecoveryRootFingerprint != checkpoint.RootFingerprint || current.RecoveryRootPublicKey != checkpoint.RootPublicKey
	targetRootRevision := currentRootRevision
	if rootChanged {
		if checkpoint.Sequence <= current.RecoverySequence {
			return 0, errors.New("Server identity recovery root rotation did not advance the checkpoint sequence")
		}
		var err error
		targetRootRevision, err = rootRotations.authorize(current.RecoveryRootPublicKey, current.RecoveryRootFingerprint, currentRootRevision, checkpoint, now)
		if err != nil {
			return 0, err
		}
	} else if rootRotations != nil {
		rootKey, rootFingerprint, ok := rootRotations.rootAtRevision(currentRootRevision)
		if !ok || rootRotations.origin != checkpoint.Origin || rootRotations.lineageID != checkpoint.InstanceLineageID ||
			rootRotations.revision < currentRootRevision || rootKey != checkpoint.RootPublicKey || rootFingerprint != checkpoint.RootFingerprint {
			return 0, errors.New("Server identity recovery root rotation chain does not match the pinned root revision")
		}
	}
	if checkpoint.Sequence < current.RecoverySequence {
		return 0, errors.New("Server identity recovery checkpoint sequence rolled back")
	}
	if checkpoint.Sequence == current.RecoverySequence &&
		(current.RecoveryNotBefore != checkpoint.NotBefore || current.RecoveryExpiresAt != checkpoint.ExpiresAt ||
			PinRevision(current) != revision || current.Fingerprint != verification.Fingerprint || current.PublicKey != verification.PublicKey || rootChanged) {
		return 0, errors.New("Server identity recovery checkpoint sequence was reused for different state")
	}
	return targetRootRevision, nil
}

func recoveryPinCandidate(current Pin, verification Verification, revision uint64, checkpoint RecoveryCheckpoint, rootRevision uint64,
	approvals RecoveryApprovalEvidence, approvalRevision uint64, emergencyBundleID string, emergencyThreshold int,
	emergencySequence uint64, now time.Time) Pin {
	pinnedAt := now.UTC()
	if !current.PinnedAt.IsZero() {
		pinnedAt = current.PinnedAt.UTC()
	}
	pinVersion := RecoveryPinVersion
	storedRootRevision := uint64(0)
	if rootRevision > 1 {
		pinVersion = RecoveryRootRotationPinVersion
		storedRootRevision = rootRevision
	}
	approvalBundleID := ""
	approvalThreshold := 0
	storedApprovalRevision := uint64(0)
	if approvals.valid() {
		pinVersion = RecoveryApprovalPinVersion
		storedRootRevision = rootRevision
		approvalBundleID = approvals.BundleID()
		approvalThreshold = approvals.Threshold()
		if approvalRevision > 1 {
			pinVersion = RecoveryApprovalRotationPinVersion
			storedApprovalRevision = approvalRevision
		}
	}
	if ValidFingerprint(emergencyBundleID) && emergencyThreshold >= 2 && emergencyThreshold <= MaxRecoveryApprovalKeys {
		pinVersion = RecoveryApprovalEmergencyPinVersion
		storedRootRevision = rootRevision
		storedApprovalRevision = approvalRevision
	}
	return Pin{
		Format: PinFormat, Version: pinVersion, Algorithm: Algorithm, Origin: verification.Origin,
		InstanceLineageID: verification.InstanceLineageID, Fingerprint: verification.Fingerprint,
		PublicKey: verification.PublicKey, Revision: revision, PinnedAt: pinnedAt, UpdatedAt: now.UTC(),
		RecoveryRootFingerprint: checkpoint.RootFingerprint, RecoveryRootPublicKey: checkpoint.RootPublicKey,
		RecoveryRootRevision: storedRootRevision,
		RecoverySequence:     checkpoint.Sequence, RecoveryNotBefore: checkpoint.NotBefore, RecoveryExpiresAt: checkpoint.ExpiresAt,
		RecoveryApprovalBundleID: approvalBundleID, RecoveryApprovalThreshold: approvalThreshold,
		RecoveryApprovalRevision:          storedApprovalRevision,
		RecoveryApprovalEmergencyBundleID: emergencyBundleID, RecoveryApprovalEmergencyThreshold: emergencyThreshold,
		RecoveryApprovalEmergencySequence: emergencySequence,
	}
}

func validateRecoveryApprovalAuthorities(current Pin, approvals RecoveryApprovalEvidence, rotations *RecoveryApprovalRotationChain,
	emergencyRecovery *RecoveryApprovalEmergencyRecovery,
	emergencyAuthorityRotation *RecoveryApprovalEmergencyAuthorityRotation,
	emergencyAuthority RecoveryApprovalEmergencyAuthorityEvidence,
	checkpoint RecoveryCheckpoint, origin, lineageID string, now time.Time) (uint64, string, int, uint64, error) {
	if emergencyRecovery != nil {
		if rotations != nil || emergencyAuthorityRotation != nil ||
			emergencyAuthority != (RecoveryApprovalEmergencyAuthorityEvidence{}) || !approvals.valid() {
			return 0, "", 0, 0, errors.New("Server identity recovery approval emergency cannot be combined with another approval authority change")
		}
		target := &RecoveryApprovalBundle{bundleID: approvals.BundleID(), threshold: approvals.Threshold()}
		revision, sequence, err := ValidateRecoveryApprovalEmergencyRecovery(current, emergencyRecovery, target, checkpoint, now)
		if err != nil {
			return 0, "", 0, 0, err
		}
		return revision, current.RecoveryApprovalEmergencyBundleID, current.RecoveryApprovalEmergencyThreshold, sequence, nil
	}
	if emergencyAuthorityRotation != nil {
		if rotations != nil || emergencyAuthority != (RecoveryApprovalEmergencyAuthorityEvidence{}) || !approvals.valid() {
			return 0, "", 0, 0, errors.New("Server identity recovery approval emergency authority rotation cannot be combined with another approval authority change")
		}
		target := &RecoveryApprovalBundle{bundleID: approvals.BundleID(), threshold: approvals.Threshold()}
		bundleID, threshold, sequence, err := ValidateRecoveryApprovalEmergencyAuthorityRotation(current,
			emergencyAuthorityRotation, target, checkpoint, now)
		if err != nil {
			return 0, "", 0, 0, err
		}
		return RecoveryApprovalRevision(current), bundleID, threshold, sequence, nil
	}
	approvalRevision, err := validateRecoveryApprovalRotationBinding(current, approvals, rotations, origin, lineageID, now)
	if err != nil {
		return 0, "", 0, 0, err
	}
	if current.Version == RecoveryApprovalEmergencyPinVersion {
		policyChanged := approvals.BundleID() != current.RecoveryApprovalBundleID ||
			approvals.Threshold() != current.RecoveryApprovalThreshold
		if policyChanged && emergencyAuthority == (RecoveryApprovalEmergencyAuthorityEvidence{}) {
			return 0, "", 0, 0, errors.New("Server identity recovery approval bundle rotation must prove separation from the pinned emergency authority")
		}
		if emergencyAuthority != (RecoveryApprovalEmergencyAuthorityEvidence{}) &&
			(!emergencyAuthority.valid() || emergencyAuthority.approvalBundleID != approvals.BundleID() ||
				emergencyAuthority.BundleID() != current.RecoveryApprovalEmergencyBundleID ||
				emergencyAuthority.Threshold() != current.RecoveryApprovalEmergencyThreshold) {
			return 0, "", 0, 0, errors.New("Server identity recovery approval emergency policy evidence does not match the pinned authority")
		}
		return approvalRevision, current.RecoveryApprovalEmergencyBundleID, current.RecoveryApprovalEmergencyThreshold,
			current.RecoveryApprovalEmergencySequence, nil
	}
	if emergencyAuthority == (RecoveryApprovalEmergencyAuthorityEvidence{}) {
		return approvalRevision, "", 0, 0, nil
	}
	if !emergencyAuthority.valid() || !approvals.valid() || emergencyAuthority.approvalBundleID != approvals.BundleID() {
		return 0, "", 0, 0, errors.New("Server identity recovery approval emergency authority does not match the active approval bundle")
	}
	return approvalRevision, emergencyAuthority.BundleID(), emergencyAuthority.Threshold(), 0, nil
}

func validateRecoveryApprovalBinding(current Pin, approvals RecoveryApprovalEvidence) error {
	if current.Version == RecoveryApprovalPinVersion || current.Version == RecoveryApprovalRotationPinVersion ||
		current.Version == RecoveryApprovalEmergencyPinVersion {
		if !approvals.valid() || approvals.BundleID() != current.RecoveryApprovalBundleID || approvals.Threshold() != current.RecoveryApprovalThreshold {
			return errors.New("Server identity recovery checkpoint approval quorum does not match the pinned bundle")
		}
		return nil
	}
	if approvals == (RecoveryApprovalEvidence{}) {
		return nil
	}
	if !approvals.valid() {
		return errors.New("Server identity recovery checkpoint approval quorum is invalid")
	}
	return nil
}

func validateRecoveryApprovalRotationBinding(current Pin, approvals RecoveryApprovalEvidence, rotations *RecoveryApprovalRotationChain,
	origin, lineageID string, now time.Time) (uint64, error) {
	if current.Version != RecoveryApprovalPinVersion && current.Version != RecoveryApprovalRotationPinVersion &&
		current.Version != RecoveryApprovalEmergencyPinVersion {
		if rotations != nil {
			return 0, errors.New("initial Server identity recovery approval adoption does not accept a bundle rotation chain")
		}
		if err := validateRecoveryApprovalBinding(current, approvals); err != nil {
			return 0, err
		}
		if approvals.valid() {
			return 1, nil
		}
		return 0, nil
	}
	if !approvals.valid() {
		return 0, errors.New("Server identity recovery checkpoint approval quorum is required by the pinned bundle")
	}
	currentRevision := RecoveryApprovalRevision(current)
	if approvals.BundleID() == current.RecoveryApprovalBundleID && approvals.Threshold() == current.RecoveryApprovalThreshold {
		if rotations == nil {
			return currentRevision, nil
		}
		bundle := &RecoveryApprovalBundle{bundleID: approvals.BundleID(), threshold: approvals.Threshold()}
		return rotations.authorize(current.RecoveryApprovalBundleID, current.RecoveryApprovalThreshold, currentRevision,
			bundle, origin, lineageID, now)
	}
	if rotations == nil {
		return 0, errors.New("Server identity recovery approval bundle change requires its out-of-band rotation chain")
	}
	target := &RecoveryApprovalBundle{bundleID: approvals.BundleID(), threshold: approvals.Threshold()}
	return rotations.authorize(current.RecoveryApprovalBundleID, current.RecoveryApprovalThreshold, currentRevision,
		target, origin, lineageID, now)
}

func ValidateRecoveryApprovalBundleRotation(current Pin, bundle *RecoveryApprovalBundle, rotations *RecoveryApprovalRotationChain,
	now time.Time) (uint64, error) {
	if err := validatePin(current); err != nil || bundle == nil || now.IsZero() {
		return 0, errors.New("Server identity recovery approval bundle rotation context is invalid")
	}
	if current.Version != RecoveryApprovalPinVersion && current.Version != RecoveryApprovalRotationPinVersion &&
		current.Version != RecoveryApprovalEmergencyPinVersion {
		return 0, errors.New("Server identity recovery approval bundle rotation requires a quorum-protected pin")
	}
	evidence := RecoveryApprovalEvidence{bundleID: bundle.bundleID, threshold: bundle.threshold, verified: bundle.threshold}
	return validateRecoveryApprovalRotationBinding(current, evidence, rotations, current.Origin, current.InstanceLineageID, now)
}

func recoveryPinVersion(version int) bool {
	return version == RecoveryPinVersion || version == RecoveryRootRotationPinVersion || version == RecoveryApprovalPinVersion ||
		version == RecoveryApprovalRotationPinVersion || version == RecoveryApprovalEmergencyPinVersion
}

func RecoveryRootRevision(pin Pin) uint64 {
	if pin.Version == RecoveryPinVersion {
		return 1
	}
	if pin.Version == RecoveryRootRotationPinVersion {
		return pin.RecoveryRootRevision
	}
	if pin.Version == RecoveryApprovalPinVersion {
		return pin.RecoveryRootRevision
	}
	if pin.Version == RecoveryApprovalRotationPinVersion {
		return pin.RecoveryRootRevision
	}
	if pin.Version == RecoveryApprovalEmergencyPinVersion {
		return pin.RecoveryRootRevision
	}
	return 0
}

func RecoveryApprovalRevision(pin Pin) uint64 {
	if pin.Version == RecoveryApprovalPinVersion {
		return 1
	}
	if pin.Version == RecoveryApprovalRotationPinVersion {
		return pin.RecoveryApprovalRevision
	}
	if pin.Version == RecoveryApprovalEmergencyPinVersion {
		return pin.RecoveryApprovalRevision
	}
	return 0
}

func sameRecoveryPinState(left, right Pin) bool {
	left.UpdatedAt = right.UpdatedAt
	return left == right
}

func checkpointBytes(checkpoint RecoveryCheckpoint) ([]byte, error) {
	payload, err := json.Marshal(RecoveryPayload{
		Format: RecoveryPayloadFormat, Version: RecoveryVersion, Origin: checkpoint.Origin,
		InstanceLineageID: checkpoint.InstanceLineageID, Sequence: checkpoint.Sequence,
		IdentityRevision: checkpoint.IdentityRevision, IdentityPublicKey: checkpoint.IdentityPublicKey,
		IdentityFingerprint: checkpoint.IdentityFingerprint, NotBefore: checkpoint.NotBefore, ExpiresAt: checkpoint.ExpiresAt,
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(recoveryEnvelope{
		Format: RecoveryCheckpointFormat, Version: RecoveryVersion, Algorithm: Algorithm,
		RootPublicKey: checkpoint.RootPublicKey, RootFingerprint: checkpoint.RootFingerprint,
		Payload: encode(payload), Signature: checkpoint.signature,
	})
}

func recoverySigningPayload(payload []byte) []byte {
	result := make([]byte, 0, len(recoverySignatureDomain)+len(payload))
	result = append(result, recoverySignatureDomain...)
	return append(result, payload...)
}
