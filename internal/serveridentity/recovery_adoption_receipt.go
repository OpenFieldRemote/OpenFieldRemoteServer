package serveridentity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"
)

const (
	RecoveryAdoptionWitnessKeyFormat      = "openfield-server-identity-recovery-adoption-witness-key"
	RecoveryAdoptionWitnessBundleFormat   = "openfield-server-identity-recovery-adoption-witness-bundle"
	RecoveryAdoptionReceiptPayloadFormat  = "openfield-server-identity-recovery-adoption-receipt-payload"
	RecoveryAdoptionReceiptEnvelopeFormat = "openfield-server-identity-recovery-adoption-receipt"
	RecoveryAdoptionReceiptVersion        = 1
	MaxRecoveryAdoptionWitnesses          = 64
	maxRecoveryAdoptionWitnessKeyBytes    = 2 << 10
	maxRecoveryAdoptionWitnessBundleBytes = 32 << 10
	maxRecoveryAdoptionReceiptBytes       = 8 << 10
	recoveryAdoptionWitnessBundleDomain   = "openfield/server-identity/recovery-adoption-witness-bundle/v1\x00"
	recoveryAdoptionReceiptDomain         = "openfield/server-identity/recovery-adoption-receipt/v1\x00"
)

var recoveryAdoptionViewerIDPattern = regexp.MustCompile(`^viewer-[A-Za-z0-9_-]{24}$`)

type RecoveryAdoptionWitnessPublicKey struct {
	ViewerID  string `json:"viewerId"`
	KeyID     string `json:"keyId"`
	PublicKey string `json:"publicKey"`
}

type recoveryAdoptionWitnessKeyFile struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	RecoveryAdoptionWitnessPublicKey
}

type recoveryAdoptionWitnessBundleFile struct {
	Format    string                             `json:"format"`
	Version   int                                `json:"version"`
	Algorithm string                             `json:"algorithm"`
	BundleID  string                             `json:"bundleId"`
	Witnesses []RecoveryAdoptionWitnessPublicKey `json:"witnesses"`
}

type recoveryAdoptionWitnessBundleIdentity struct {
	Format    string                             `json:"format"`
	Version   int                                `json:"version"`
	Algorithm string                             `json:"algorithm"`
	Witnesses []RecoveryAdoptionWitnessPublicKey `json:"witnesses"`
}

type RecoveryAdoptionWitnessBundle struct {
	bundleID  string
	witnesses []RecoveryAdoptionWitnessPublicKey
	public    map[string]ed25519.PublicKey
}

type RecoveryAdoptionReceiptPayload struct {
	Format                   string `json:"format"`
	Version                  int    `json:"version"`
	Origin                   string `json:"origin"`
	InstanceLineageID        string `json:"instanceLineageId"`
	ServerFingerprint        string `json:"serverFingerprint"`
	IdentityRevision         uint64 `json:"identityRevision"`
	RecoveryCheckpointDigest string `json:"recoveryCheckpointDigest"`
	RecoverySequence         uint64 `json:"recoverySequence"`
	RecoveryRootFingerprint  string `json:"recoveryRootFingerprint"`
	RecoveryRootRevision     uint64 `json:"recoveryRootRevision"`
	ApprovalBundleID         string `json:"approvalBundleId"`
	ApprovalThreshold        int    `json:"approvalThreshold"`
	ApprovalRevision         uint64 `json:"approvalRevision"`
	EmergencyBundleID        string `json:"emergencyBundleId"`
	EmergencyThreshold       int    `json:"emergencyThreshold"`
	EmergencySequence        uint64 `json:"emergencySequence"`
	WitnessViewerID          string `json:"witnessViewerId"`
	WitnessKeyID             string `json:"witnessKeyId"`
	WitnessPublicKey         string `json:"witnessPublicKey"`
}

type recoveryAdoptionReceiptEnvelope struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type RecoveryAdoptionReceipt struct {
	RecoveryAdoptionReceiptPayload
	document []byte
}

type RecoveryAdoptionFleetEvidence struct {
	bundleID          string
	verified          int
	origin            string
	lineageID         string
	emergencyBundleID string
	emergencySequence uint64
}

func SaveRecoveryAdoptionWitnessPublicKey(path, viewerID, publicKey string) (RecoveryAdoptionWitnessPublicKey, error) {
	witness, _, err := validateRecoveryAdoptionWitness(viewerID, publicKey)
	if err != nil {
		return RecoveryAdoptionWitnessPublicKey{}, err
	}
	document, err := json.Marshal(recoveryAdoptionWitnessKeyFile{
		Format: RecoveryAdoptionWitnessKeyFormat, Version: RecoveryAdoptionReceiptVersion, Algorithm: Algorithm,
		RecoveryAdoptionWitnessPublicKey: witness,
	})
	if err != nil || len(document) > maxRecoveryAdoptionWitnessKeyBytes {
		return RecoveryAdoptionWitnessPublicKey{}, errors.New("encode Server identity recovery adoption witness key failed")
	}
	if err := writeExclusive(path, append(document, '\n')); err != nil {
		return RecoveryAdoptionWitnessPublicKey{}, err
	}
	return witness, nil
}

func LoadRecoveryAdoptionWitnessPublicKey(path string) (RecoveryAdoptionWitnessPublicKey, error) {
	document, err := readOwnerFile(path, maxRecoveryAdoptionWitnessKeyBytes, "Server identity recovery adoption witness key")
	if err != nil {
		return RecoveryAdoptionWitnessPublicKey{}, err
	}
	document = bytes.TrimSuffix(document, []byte{'\n'})
	var file recoveryAdoptionWitnessKeyFile
	if err := decodeStrict(document, &file); err != nil {
		return RecoveryAdoptionWitnessPublicKey{}, fmt.Errorf("decode Server identity recovery adoption witness key: %w", err)
	}
	canonical, err := json.Marshal(file)
	if err != nil || !bytes.Equal(canonical, document) || file.Format != RecoveryAdoptionWitnessKeyFormat ||
		file.Version != RecoveryAdoptionReceiptVersion || file.Algorithm != Algorithm {
		return RecoveryAdoptionWitnessPublicKey{}, errors.New("Server identity recovery adoption witness key is invalid or not canonical")
	}
	witness, _, err := validateRecoveryAdoptionWitness(file.ViewerID, file.PublicKey)
	if err != nil || witness.KeyID != file.KeyID {
		return RecoveryAdoptionWitnessPublicKey{}, errors.New("Server identity recovery adoption witness key does not match its identity")
	}
	return witness, nil
}

func SaveRecoveryAdoptionWitnessBundle(path string, witnesses []RecoveryAdoptionWitnessPublicKey) (*RecoveryAdoptionWitnessBundle, error) {
	bundle, err := newRecoveryAdoptionWitnessBundle(witnesses)
	if err != nil {
		return nil, err
	}
	document, err := json.Marshal(recoveryAdoptionWitnessBundleFile{
		Format: RecoveryAdoptionWitnessBundleFormat, Version: RecoveryAdoptionReceiptVersion, Algorithm: Algorithm,
		BundleID: bundle.bundleID, Witnesses: bundle.Witnesses(),
	})
	if err != nil || len(document) > maxRecoveryAdoptionWitnessBundleBytes {
		return nil, errors.New("encode Server identity recovery adoption witness bundle failed or exceeded its limit")
	}
	if err := writeExclusive(path, append(document, '\n')); err != nil {
		return nil, err
	}
	return bundle, nil
}

func LoadRecoveryAdoptionWitnessBundle(path string) (*RecoveryAdoptionWitnessBundle, error) {
	document, err := readOwnerFile(path, maxRecoveryAdoptionWitnessBundleBytes, "Server identity recovery adoption witness bundle")
	if err != nil {
		return nil, err
	}
	document = bytes.TrimSuffix(document, []byte{'\n'})
	var file recoveryAdoptionWitnessBundleFile
	if err := decodeStrict(document, &file); err != nil {
		return nil, fmt.Errorf("decode Server identity recovery adoption witness bundle: %w", err)
	}
	canonical, err := json.Marshal(file)
	if err != nil || !bytes.Equal(canonical, document) || file.Format != RecoveryAdoptionWitnessBundleFormat ||
		file.Version != RecoveryAdoptionReceiptVersion || file.Algorithm != Algorithm {
		return nil, errors.New("Server identity recovery adoption witness bundle is invalid or not canonical")
	}
	bundle, err := newRecoveryAdoptionWitnessBundle(file.Witnesses)
	if err != nil || bundle.bundleID != file.BundleID {
		return nil, errors.New("Server identity recovery adoption witness bundle ID does not match its policy")
	}
	return bundle, nil
}

func newRecoveryAdoptionWitnessBundle(witnesses []RecoveryAdoptionWitnessPublicKey) (*RecoveryAdoptionWitnessBundle, error) {
	if len(witnesses) == 0 || len(witnesses) > MaxRecoveryAdoptionWitnesses {
		return nil, errors.New("Server identity recovery adoption witness bundle size is invalid")
	}
	items := append([]RecoveryAdoptionWitnessPublicKey(nil), witnesses...)
	public := make(map[string]ed25519.PublicKey, len(items))
	viewerIDs := make(map[string]struct{}, len(items))
	for index, item := range items {
		validated, raw, err := validateRecoveryAdoptionWitness(item.ViewerID, item.PublicKey)
		if err != nil || validated.KeyID != item.KeyID {
			return nil, errors.New("Server identity recovery adoption witness bundle contains an invalid witness")
		}
		items[index] = validated
		if _, exists := public[validated.KeyID]; exists {
			return nil, errors.New("Server identity recovery adoption witness bundle contains a duplicate key")
		}
		if _, exists := viewerIDs[validated.ViewerID]; exists {
			return nil, errors.New("Server identity recovery adoption witness bundle contains a duplicate Viewer")
		}
		public[validated.KeyID] = raw
		viewerIDs[validated.ViewerID] = struct{}{}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].KeyID < items[j].KeyID })
	identity, err := json.Marshal(recoveryAdoptionWitnessBundleIdentity{
		Format: RecoveryAdoptionWitnessBundleFormat, Version: RecoveryAdoptionReceiptVersion,
		Algorithm: Algorithm, Witnesses: items,
	})
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(append([]byte(recoveryAdoptionWitnessBundleDomain), identity...))
	return &RecoveryAdoptionWitnessBundle{bundleID: "SHA256:" + encode(digest[:]), witnesses: items, public: public}, nil
}

func validateRecoveryAdoptionWitness(viewerID, publicKey string) (RecoveryAdoptionWitnessPublicKey, ed25519.PublicKey, error) {
	raw, err := decodeExact(publicKey, ed25519.PublicKeySize, "recovery adoption witness public key")
	if err != nil || !recoveryAdoptionViewerIDPattern.MatchString(viewerID) {
		return RecoveryAdoptionWitnessPublicKey{}, nil, errors.New("Server identity recovery adoption witness identity is invalid")
	}
	digest := sha256.Sum256(raw)
	if viewerID != "viewer-"+encode(digest[:18]) {
		return RecoveryAdoptionWitnessPublicKey{}, nil, errors.New("Server identity recovery adoption witness Viewer ID does not match its key")
	}
	witness := RecoveryAdoptionWitnessPublicKey{ViewerID: viewerID, KeyID: Fingerprint(raw), PublicKey: publicKey}
	return witness, ed25519.PublicKey(append([]byte(nil), raw...)), nil
}

func (bundle *RecoveryAdoptionWitnessBundle) BundleID() string {
	if bundle == nil {
		return ""
	}
	return bundle.bundleID
}

func (bundle *RecoveryAdoptionWitnessBundle) Witnesses() []RecoveryAdoptionWitnessPublicKey {
	if bundle == nil {
		return nil
	}
	return append([]RecoveryAdoptionWitnessPublicKey(nil), bundle.witnesses...)
}

func CreateRecoveryAdoptionReceipt(pin Pin, checkpoint RecoveryCheckpoint, viewerID, publicKey string,
	privateKey ed25519.PrivateKey, now time.Time) ([]byte, error) {
	witness, rawPublic, err := validateRecoveryAdoptionWitness(viewerID, publicKey)
	if err != nil || len(privateKey) != ed25519.PrivateKeySize || !bytes.Equal(rawPublic, privateKey.Public().(ed25519.PublicKey)) ||
		validatePin(pin) != nil || pin.Version != RecoveryApprovalEmergencyPinVersion || now.IsZero() || checkpoint.Current(now.UTC()) != nil {
		return nil, errors.New("Server identity recovery adoption receipt context is invalid")
	}
	if checkpoint.Origin != pin.Origin || checkpoint.InstanceLineageID != pin.InstanceLineageID ||
		checkpoint.IdentityRevision != PinRevision(pin) || checkpoint.IdentityFingerprint != pin.Fingerprint ||
		checkpoint.IdentityPublicKey != pin.PublicKey || checkpoint.RootFingerprint != pin.RecoveryRootFingerprint ||
		checkpoint.RootPublicKey != pin.RecoveryRootPublicKey || checkpoint.Sequence != pin.RecoverySequence ||
		checkpoint.NotBefore != pin.RecoveryNotBefore || checkpoint.ExpiresAt != pin.RecoveryExpiresAt {
		return nil, errors.New("Server identity recovery adoption receipt checkpoint does not match the pin")
	}
	checkpointDigest, err := RecoveryCheckpointDigest(checkpoint)
	if err != nil {
		return nil, err
	}
	payload := RecoveryAdoptionReceiptPayload{
		Format: RecoveryAdoptionReceiptPayloadFormat, Version: RecoveryAdoptionReceiptVersion,
		Origin: pin.Origin, InstanceLineageID: pin.InstanceLineageID, ServerFingerprint: pin.Fingerprint,
		IdentityRevision: PinRevision(pin), RecoveryCheckpointDigest: checkpointDigest,
		RecoverySequence: pin.RecoverySequence, RecoveryRootFingerprint: pin.RecoveryRootFingerprint,
		RecoveryRootRevision: RecoveryRootRevision(pin), ApprovalBundleID: pin.RecoveryApprovalBundleID,
		ApprovalThreshold: pin.RecoveryApprovalThreshold, ApprovalRevision: RecoveryApprovalRevision(pin),
		EmergencyBundleID:  pin.RecoveryApprovalEmergencyBundleID,
		EmergencyThreshold: pin.RecoveryApprovalEmergencyThreshold,
		EmergencySequence:  pin.RecoveryApprovalEmergencySequence,
		WitnessViewerID:    witness.ViewerID, WitnessKeyID: witness.KeyID, WitnessPublicKey: witness.PublicKey,
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	document, err := json.Marshal(recoveryAdoptionReceiptEnvelope{
		Format: RecoveryAdoptionReceiptEnvelopeFormat, Version: RecoveryAdoptionReceiptVersion, Algorithm: Algorithm,
		Payload: encode(payloadBytes), Signature: encode(ed25519.Sign(privateKey, recoveryAdoptionReceiptSigningPayload(payloadBytes))),
	})
	if err != nil || len(document) > maxRecoveryAdoptionReceiptBytes {
		return nil, errors.New("encode Server identity recovery adoption receipt failed or exceeded its limit")
	}
	return document, nil
}

func SaveRecoveryAdoptionReceipt(path string, document []byte) (*RecoveryAdoptionReceipt, error) {
	canonical := append([]byte(nil), bytes.TrimSuffix(document, []byte{'\n'})...)
	receipt, err := parseRecoveryAdoptionReceipt(canonical)
	if err != nil {
		return nil, err
	}
	if err := writeExclusive(path, append(canonical, '\n')); err != nil {
		return nil, err
	}
	return receipt, nil
}

func LoadRecoveryAdoptionReceipt(path string) (*RecoveryAdoptionReceipt, error) {
	document, err := readOwnerFile(path, maxRecoveryAdoptionReceiptBytes, "Server identity recovery adoption receipt")
	if err != nil {
		return nil, err
	}
	return parseRecoveryAdoptionReceipt(bytes.TrimSuffix(document, []byte{'\n'}))
}

func parseRecoveryAdoptionReceipt(document []byte) (*RecoveryAdoptionReceipt, error) {
	if len(document) == 0 || len(document) > maxRecoveryAdoptionReceiptBytes {
		return nil, errors.New("Server identity recovery adoption receipt is empty or oversized")
	}
	var envelope recoveryAdoptionReceiptEnvelope
	if err := decodeStrict(document, &envelope); err != nil {
		return nil, fmt.Errorf("decode Server identity recovery adoption receipt: %w", err)
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonical, document) || envelope.Format != RecoveryAdoptionReceiptEnvelopeFormat ||
		envelope.Version != RecoveryAdoptionReceiptVersion || envelope.Algorithm != Algorithm {
		return nil, errors.New("Server identity recovery adoption receipt envelope is invalid or not canonical")
	}
	payloadBytes, err := decodeBounded(envelope.Payload, maxRecoveryAdoptionReceiptBytes, "recovery adoption receipt payload")
	if err != nil {
		return nil, err
	}
	var payload RecoveryAdoptionReceiptPayload
	if err := decodeStrict(payloadBytes, &payload); err != nil {
		return nil, fmt.Errorf("decode Server identity recovery adoption receipt payload: %w", err)
	}
	canonicalPayload, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(canonicalPayload, payloadBytes) || payload.Format != RecoveryAdoptionReceiptPayloadFormat ||
		payload.Version != RecoveryAdoptionReceiptVersion || !ValidFingerprint(payload.ServerFingerprint) ||
		!ValidFingerprint(payload.RecoveryCheckpointDigest) || !ValidFingerprint(payload.RecoveryRootFingerprint) ||
		!ValidFingerprint(payload.ApprovalBundleID) || !ValidFingerprint(payload.EmergencyBundleID) ||
		payload.IdentityRevision == 0 || payload.IdentityRevision > MaxIdentityRevision || payload.RecoverySequence == 0 ||
		payload.RecoveryRootRevision == 0 || payload.ApprovalRevision == 0 ||
		payload.ApprovalThreshold < 2 || payload.ApprovalThreshold > MaxRecoveryApprovalKeys ||
		payload.EmergencyThreshold < 2 || payload.EmergencyThreshold > MaxRecoveryApprovalKeys ||
		payload.EmergencySequence > MaxRecoveryApprovalEmergencySequence || !ValidLineageID(payload.InstanceLineageID) {
		return nil, errors.New("Server identity recovery adoption receipt payload is invalid")
	}
	if origin, err := ValidateOrigin(payload.Origin); err != nil || origin != payload.Origin {
		return nil, errors.New("Server identity recovery adoption receipt origin is invalid")
	}
	witness, publicKey, err := validateRecoveryAdoptionWitness(payload.WitnessViewerID, payload.WitnessPublicKey)
	if err != nil || witness.KeyID != payload.WitnessKeyID {
		return nil, errors.New("Server identity recovery adoption receipt witness is invalid")
	}
	signature, err := decodeExact(envelope.Signature, ed25519.SignatureSize, "recovery adoption receipt signature")
	if err != nil || !ed25519.Verify(publicKey, recoveryAdoptionReceiptSigningPayload(payloadBytes), signature) {
		return nil, errors.New("Server identity recovery adoption receipt signature is invalid")
	}
	return &RecoveryAdoptionReceipt{RecoveryAdoptionReceiptPayload: payload, document: append([]byte(nil), document...)}, nil
}

func VerifyRecoveryAdoptionFleet(bundle *RecoveryAdoptionWitnessBundle, receipts []*RecoveryAdoptionReceipt,
	expectedWitnessBundleID, expectedOrigin, expectedLineageID, expectedEmergencyBundleID string,
	expectedEmergencySequence uint64) (RecoveryAdoptionFleetEvidence, error) {
	if bundle == nil || len(receipts) != len(bundle.witnesses) || expectedEmergencySequence == 0 ||
		expectedEmergencySequence > MaxRecoveryApprovalEmergencySequence || !ValidFingerprint(expectedEmergencyBundleID) ||
		!ValidFingerprint(expectedWitnessBundleID) || bundle.bundleID != expectedWitnessBundleID || !ValidLineageID(expectedLineageID) {
		return RecoveryAdoptionFleetEvidence{}, errors.New("Server identity recovery adoption fleet verification context is invalid")
	}
	if origin, err := ValidateOrigin(expectedOrigin); err != nil || origin != expectedOrigin {
		return RecoveryAdoptionFleetEvidence{}, errors.New("Server identity recovery adoption fleet origin is invalid")
	}
	seen := make(map[string]struct{}, len(receipts))
	for _, supplied := range receipts {
		if supplied == nil || len(supplied.document) == 0 {
			return RecoveryAdoptionFleetEvidence{}, errors.New("Server identity recovery adoption fleet receipt is missing")
		}
		receipt, err := parseRecoveryAdoptionReceipt(supplied.document)
		if err != nil || !sameRecoveryAdoptionReceipt(supplied, receipt) {
			return RecoveryAdoptionFleetEvidence{}, errors.New("Server identity recovery adoption fleet receipt changed after verification")
		}
		publicKey, exists := bundle.public[receipt.WitnessKeyID]
		if !exists || receipt.WitnessViewerID == "" || !bytes.Equal(publicKey, mustDecodeRecoveryAdoptionPublicKey(receipt.WitnessPublicKey)) ||
			receipt.Origin != expectedOrigin || receipt.InstanceLineageID != expectedLineageID ||
			receipt.EmergencyBundleID != expectedEmergencyBundleID || receipt.EmergencySequence != expectedEmergencySequence {
			return RecoveryAdoptionFleetEvidence{}, errors.New("Server identity recovery adoption fleet receipt does not match the trusted witness or target policy")
		}
		if _, duplicate := seen[receipt.WitnessKeyID]; duplicate {
			return RecoveryAdoptionFleetEvidence{}, errors.New("Server identity recovery adoption fleet contains a duplicate witness")
		}
		seen[receipt.WitnessKeyID] = struct{}{}
	}
	if len(seen) != len(bundle.witnesses) {
		return RecoveryAdoptionFleetEvidence{}, errors.New("Server identity recovery adoption fleet is incomplete")
	}
	return RecoveryAdoptionFleetEvidence{bundleID: bundle.bundleID, verified: len(seen), origin: expectedOrigin,
		lineageID: expectedLineageID, emergencyBundleID: expectedEmergencyBundleID,
		emergencySequence: expectedEmergencySequence}, nil
}

func mustDecodeRecoveryAdoptionPublicKey(encoded string) []byte {
	raw, _ := decodeExact(encoded, ed25519.PublicKeySize, "recovery adoption witness public key")
	return raw
}

func sameRecoveryAdoptionReceipt(left, right *RecoveryAdoptionReceipt) bool {
	return left != nil && right != nil && left.RecoveryAdoptionReceiptPayload == right.RecoveryAdoptionReceiptPayload
}

func recoveryAdoptionReceiptSigningPayload(payload []byte) []byte {
	result := make([]byte, 0, len(recoveryAdoptionReceiptDomain)+len(payload))
	result = append(result, recoveryAdoptionReceiptDomain...)
	return append(result, payload...)
}

func (e RecoveryAdoptionFleetEvidence) BundleID() string          { return e.bundleID }
func (e RecoveryAdoptionFleetEvidence) Verified() int             { return e.verified }
func (e RecoveryAdoptionFleetEvidence) Origin() string            { return e.origin }
func (e RecoveryAdoptionFleetEvidence) InstanceLineageID() string { return e.lineageID }
func (e RecoveryAdoptionFleetEvidence) EmergencyBundleID() string { return e.emergencyBundleID }
func (e RecoveryAdoptionFleetEvidence) EmergencySequence() uint64 { return e.emergencySequence }
