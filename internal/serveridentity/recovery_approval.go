package serveridentity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	RecoveryApprovalPrivateKeyFormat = "openfield-server-identity-recovery-approval-private-key"
	RecoveryApprovalPublicKeyFormat  = "openfield-server-identity-recovery-approval-public-key"
	RecoveryApprovalBundleFormat     = "openfield-server-identity-recovery-approval-bundle"
	RecoveryApprovalPayloadFormat    = "openfield-server-identity-recovery-checkpoint-approval-payload"
	RecoveryApprovalEnvelopeFormat   = "openfield-server-identity-recovery-checkpoint-approval"
	RecoveryApprovalVersion          = 1
	RecoveryApprovalPinVersion       = 5
	MinRecoveryApprovalKeys          = 3
	MaxRecoveryApprovalKeys          = 5
	maxRecoveryApprovalFileBytes     = 8 << 10
	recoveryApprovalBundleDomain     = "openfield/server-identity/recovery-approval-bundle/v1\x00"
	recoveryCheckpointApprovalDomain = "openfield/server-identity/recovery-checkpoint-approval/v1\x00"
)

type recoveryApprovalPrivateKeyFile struct {
	Format      string    `json:"format"`
	Version     int       `json:"version"`
	Algorithm   string    `json:"algorithm"`
	Fingerprint string    `json:"fingerprint"`
	CreatedAt   time.Time `json:"createdAt"`
	PublicKey   string    `json:"publicKey"`
	PrivateSeed string    `json:"privateSeed"`
}

type recoveryApprovalPublicKeyFile struct {
	Format      string    `json:"format"`
	Version     int       `json:"version"`
	Algorithm   string    `json:"algorithm"`
	Fingerprint string    `json:"fingerprint"`
	CreatedAt   time.Time `json:"createdAt"`
	PublicKey   string    `json:"publicKey"`
}

type RecoveryApprovalPublicKey struct {
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"publicKey"`
}

type recoveryApprovalBundleFile struct {
	Format    string                      `json:"format"`
	Version   int                         `json:"version"`
	Algorithm string                      `json:"algorithm"`
	BundleID  string                      `json:"bundleId"`
	Threshold int                         `json:"threshold"`
	Keys      []RecoveryApprovalPublicKey `json:"keys"`
}

type recoveryApprovalBundleIdentity struct {
	Format    string                      `json:"format"`
	Version   int                         `json:"version"`
	Algorithm string                      `json:"algorithm"`
	Threshold int                         `json:"threshold"`
	Keys      []RecoveryApprovalPublicKey `json:"keys"`
}

type RecoveryApprovalSigner struct {
	fingerprint string
	createdAt   time.Time
	privateKey  ed25519.PrivateKey
}

type RecoveryApprovalBundle struct {
	bundleID  string
	threshold int
	keys      []RecoveryApprovalPublicKey
	public    map[string]ed25519.PublicKey
}

type RecoveryApprovalEvidence struct {
	bundleID  string
	threshold int
	verified  int
}

type recoveryCheckpointApprovalPayload struct {
	Format            string `json:"format"`
	Version           int    `json:"version"`
	BundleID          string `json:"bundleId"`
	CheckpointDigest  string `json:"checkpointDigest"`
	SignerFingerprint string `json:"signerFingerprint"`
}

type recoveryCheckpointApprovalEnvelope struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

func GenerateRecoveryApprovalKey(privatePath, publicPath string, now time.Time) (RecoveryApprovalPublicKey, error) {
	if strings.TrimSpace(privatePath) == "" || strings.TrimSpace(publicPath) == "" || !filepath.IsAbs(privatePath) ||
		!filepath.IsAbs(publicPath) || filepath.Clean(privatePath) == filepath.Clean(publicPath) || now.IsZero() {
		return RecoveryApprovalPublicKey{}, errors.New("Server identity recovery approval key requires distinct absolute private and public paths plus a creation time")
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return RecoveryApprovalPublicKey{}, fmt.Errorf("generate Server identity recovery approval key: %w", err)
	}
	defer zero(privateKey)
	fingerprint := Fingerprint(publicKey)
	privateDocument := recoveryApprovalPrivateKeyFile{
		Format: RecoveryApprovalPrivateKeyFormat, Version: RecoveryApprovalVersion, Algorithm: Algorithm,
		Fingerprint: fingerprint, CreatedAt: now.UTC(), PublicKey: encode(publicKey), PrivateSeed: encode(privateKey.Seed()),
	}
	publicDocument := recoveryApprovalPublicKeyFile{
		Format: RecoveryApprovalPublicKeyFormat, Version: RecoveryApprovalVersion, Algorithm: Algorithm,
		Fingerprint: fingerprint, CreatedAt: now.UTC(), PublicKey: encode(publicKey),
	}
	privateBytes, privateErr := json.Marshal(privateDocument)
	publicBytes, publicErr := json.Marshal(publicDocument)
	if privateErr != nil || publicErr != nil {
		return RecoveryApprovalPublicKey{}, errors.New("encode Server identity recovery approval key failed")
	}
	if err := writeExclusive(privatePath, append(privateBytes, '\n')); err != nil {
		return RecoveryApprovalPublicKey{}, err
	}
	if err := writeExclusive(publicPath, append(publicBytes, '\n')); err != nil {
		_ = os.Remove(privatePath)
		return RecoveryApprovalPublicKey{}, err
	}
	return RecoveryApprovalPublicKey{Fingerprint: fingerprint, PublicKey: encode(publicKey)}, nil
}

func LoadRecoveryApprovalSigner(path string) (*RecoveryApprovalSigner, error) {
	payload, err := readOwnerFile(path, privateFileMaxBytes, "Server identity recovery approval private key")
	if err != nil {
		return nil, err
	}
	payload = bytes.TrimSuffix(payload, []byte{'\n'})
	var document recoveryApprovalPrivateKeyFile
	if err := decodeStrict(payload, &document); err != nil {
		return nil, fmt.Errorf("decode Server identity recovery approval private key: %w", err)
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonical, payload) || document.Format != RecoveryApprovalPrivateKeyFormat ||
		document.Version != RecoveryApprovalVersion || document.Algorithm != Algorithm || document.CreatedAt.IsZero() {
		return nil, errors.New("Server identity recovery approval private key is invalid or not canonical")
	}
	seed, err := decodeExact(document.PrivateSeed, ed25519.SeedSize, "recovery approval private seed")
	if err != nil {
		return nil, err
	}
	defer zero(seed)
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	if encode(publicKey) != document.PublicKey || subtle.ConstantTimeCompare([]byte(Fingerprint(publicKey)), []byte(document.Fingerprint)) != 1 {
		zero(privateKey)
		return nil, errors.New("Server identity recovery approval key public metadata does not match its private seed")
	}
	return &RecoveryApprovalSigner{fingerprint: document.Fingerprint, createdAt: document.CreatedAt.UTC(), privateKey: privateKey}, nil
}

func LoadRecoveryApprovalPublicKey(path string) (RecoveryApprovalPublicKey, error) {
	payload, err := readOwnerFile(path, privateFileMaxBytes, "Server identity recovery approval public key")
	if err != nil {
		return RecoveryApprovalPublicKey{}, err
	}
	payload = bytes.TrimSuffix(payload, []byte{'\n'})
	var document recoveryApprovalPublicKeyFile
	if err := decodeStrict(payload, &document); err != nil {
		return RecoveryApprovalPublicKey{}, fmt.Errorf("decode Server identity recovery approval public key: %w", err)
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonical, payload) || document.Format != RecoveryApprovalPublicKeyFormat ||
		document.Version != RecoveryApprovalVersion || document.Algorithm != Algorithm || document.CreatedAt.IsZero() {
		return RecoveryApprovalPublicKey{}, errors.New("Server identity recovery approval public key is invalid or not canonical")
	}
	key, err := validateRecoveryApprovalPublicKey(RecoveryApprovalPublicKey{Fingerprint: document.Fingerprint, PublicKey: document.PublicKey})
	if err != nil {
		return RecoveryApprovalPublicKey{}, err
	}
	return key, nil
}

func (s *RecoveryApprovalSigner) Fingerprint() string {
	if s == nil {
		return ""
	}
	return s.fingerprint
}

func (s *RecoveryApprovalSigner) PublicKey() string {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize {
		return ""
	}
	return encode(s.privateKey.Public().(ed25519.PublicKey))
}

func (s *RecoveryApprovalSigner) CreatedAt() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.createdAt
}

func SaveRecoveryApprovalBundle(path string, threshold int, keys []RecoveryApprovalPublicKey) (*RecoveryApprovalBundle, error) {
	bundle, err := newRecoveryApprovalBundle(threshold, keys)
	if err != nil {
		return nil, err
	}
	document := recoveryApprovalBundleFile{
		Format: RecoveryApprovalBundleFormat, Version: RecoveryApprovalVersion, Algorithm: Algorithm,
		BundleID: bundle.bundleID, Threshold: bundle.threshold, Keys: append([]RecoveryApprovalPublicKey(nil), bundle.keys...),
	}
	payload, err := json.Marshal(document)
	if err != nil || len(payload) > maxRecoveryApprovalFileBytes {
		return nil, errors.New("encode Server identity recovery approval bundle failed or exceeded its limit")
	}
	if err := writeExclusive(path, append(payload, '\n')); err != nil {
		return nil, err
	}
	return bundle, nil
}

func LoadRecoveryApprovalBundle(path string) (*RecoveryApprovalBundle, error) {
	payload, err := readOwnerFile(path, maxRecoveryApprovalFileBytes, "Server identity recovery approval bundle")
	if err != nil {
		return nil, err
	}
	payload = bytes.TrimSuffix(payload, []byte{'\n'})
	var document recoveryApprovalBundleFile
	if err := decodeStrict(payload, &document); err != nil {
		return nil, fmt.Errorf("decode Server identity recovery approval bundle: %w", err)
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonical, payload) || document.Format != RecoveryApprovalBundleFormat ||
		document.Version != RecoveryApprovalVersion || document.Algorithm != Algorithm {
		return nil, errors.New("Server identity recovery approval bundle is invalid or not canonical")
	}
	bundle, err := newRecoveryApprovalBundle(document.Threshold, document.Keys)
	if err != nil {
		return nil, err
	}
	if document.BundleID != bundle.bundleID {
		return nil, errors.New("Server identity recovery approval bundle ID does not match its policy")
	}
	return bundle, nil
}

func (bundle *RecoveryApprovalBundle) BundleID() string {
	if bundle == nil {
		return ""
	}
	return bundle.bundleID
}

func (bundle *RecoveryApprovalBundle) Threshold() int {
	if bundle == nil {
		return 0
	}
	return bundle.threshold
}

func (bundle *RecoveryApprovalBundle) Keys() []RecoveryApprovalPublicKey {
	if bundle == nil {
		return nil
	}
	return append([]RecoveryApprovalPublicKey(nil), bundle.keys...)
}

func (e RecoveryApprovalEvidence) BundleID() string {
	return e.bundleID
}

func (e RecoveryApprovalEvidence) Threshold() int {
	return e.threshold
}

func (e RecoveryApprovalEvidence) Verified() int {
	return e.verified
}

func SaveRecoveryCheckpointApproval(path string, checkpoint RecoveryCheckpoint, bundle *RecoveryApprovalBundle, signer *RecoveryApprovalSigner) error {
	if bundle == nil || signer == nil || len(signer.privateKey) != ed25519.PrivateKeySize {
		return errors.New("Server identity recovery checkpoint approval context is invalid")
	}
	if _, exists := bundle.public[signer.Fingerprint()]; !exists {
		return errors.New("Server identity recovery checkpoint approver is not in the supplied bundle")
	}
	digest, err := RecoveryCheckpointDigest(checkpoint)
	if err != nil {
		return err
	}
	payload := recoveryCheckpointApprovalPayload{
		Format: RecoveryApprovalPayloadFormat, Version: RecoveryApprovalVersion, BundleID: bundle.bundleID,
		CheckpointDigest: digest, SignerFingerprint: signer.Fingerprint(),
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	document, err := json.Marshal(recoveryCheckpointApprovalEnvelope{
		Format: RecoveryApprovalEnvelopeFormat, Version: RecoveryApprovalVersion, Algorithm: Algorithm,
		Payload: encode(payloadBytes), Signature: encode(ed25519.Sign(signer.privateKey, recoveryCheckpointApprovalSigningPayload(payloadBytes))),
	})
	if err != nil || len(document) > maxRecoveryApprovalFileBytes {
		return errors.New("encode Server identity recovery checkpoint approval failed or exceeded its limit")
	}
	return writeExclusive(path, append(document, '\n'))
}

func VerifyRecoveryCheckpointApprovals(bundle *RecoveryApprovalBundle, checkpoint RecoveryCheckpoint, approvalPaths []string) (RecoveryApprovalEvidence, error) {
	if bundle == nil || len(approvalPaths) < bundle.threshold || len(approvalPaths) > len(bundle.keys) {
		return RecoveryApprovalEvidence{}, errors.New("Server identity recovery checkpoint does not have the required approval quorum")
	}
	digest, err := RecoveryCheckpointDigest(checkpoint)
	if err != nil {
		return RecoveryApprovalEvidence{}, err
	}
	seen := make(map[string]struct{}, len(approvalPaths))
	for _, path := range approvalPaths {
		payloadBytes, payload, signature, err := loadRecoveryCheckpointApproval(path)
		if err != nil {
			return RecoveryApprovalEvidence{}, err
		}
		publicKey, exists := bundle.public[payload.SignerFingerprint]
		if !exists || payload.BundleID != bundle.bundleID || payload.CheckpointDigest != digest {
			return RecoveryApprovalEvidence{}, errors.New("Server identity recovery checkpoint approval does not match the bundle or checkpoint")
		}
		if _, duplicate := seen[payload.SignerFingerprint]; duplicate {
			return RecoveryApprovalEvidence{}, errors.New("Server identity recovery checkpoint approval reused one approver")
		}
		if !ed25519.Verify(publicKey, recoveryCheckpointApprovalSigningPayload(payloadBytes), signature) {
			return RecoveryApprovalEvidence{}, errors.New("Server identity recovery checkpoint approval signature is invalid")
		}
		seen[payload.SignerFingerprint] = struct{}{}
	}
	return RecoveryApprovalEvidence{bundleID: bundle.bundleID, threshold: bundle.threshold, verified: len(seen)}, nil
}

func RecoveryCheckpointDigest(checkpoint RecoveryCheckpoint) (string, error) {
	payload, err := checkpointBytes(checkpoint)
	if err != nil {
		return "", err
	}
	return Fingerprint(payload), nil
}

func (e RecoveryApprovalEvidence) valid() bool {
	return ValidFingerprint(e.bundleID) && e.threshold >= 2 && e.threshold <= MaxRecoveryApprovalKeys &&
		e.verified >= e.threshold && e.verified <= MaxRecoveryApprovalKeys
}

func newRecoveryApprovalBundle(threshold int, keys []RecoveryApprovalPublicKey) (*RecoveryApprovalBundle, error) {
	if len(keys) < MinRecoveryApprovalKeys || len(keys) > MaxRecoveryApprovalKeys || threshold < 2 || threshold > len(keys) {
		return nil, errors.New("Server identity recovery approval bundle requires 3..5 keys and a threshold of 2..N")
	}
	canonical := make([]RecoveryApprovalPublicKey, len(keys))
	for index, key := range keys {
		validated, err := validateRecoveryApprovalPublicKey(key)
		if err != nil {
			return nil, err
		}
		canonical[index] = validated
	}
	sort.Slice(canonical, func(left, right int) bool { return canonical[left].Fingerprint < canonical[right].Fingerprint })
	public := make(map[string]ed25519.PublicKey, len(canonical))
	previous := ""
	for _, key := range canonical {
		if previous != "" && key.Fingerprint <= previous {
			return nil, errors.New("Server identity recovery approval bundle keys must be distinct")
		}
		decoded, _ := decodeExact(key.PublicKey, ed25519.PublicKeySize, "recovery approval public key")
		public[key.Fingerprint] = ed25519.PublicKey(decoded)
		previous = key.Fingerprint
	}
	identity, err := json.Marshal(recoveryApprovalBundleIdentity{
		Format: RecoveryApprovalBundleFormat, Version: RecoveryApprovalVersion, Algorithm: Algorithm,
		Threshold: threshold, Keys: canonical,
	})
	if err != nil {
		return nil, err
	}
	bundleID := Fingerprint(append([]byte(recoveryApprovalBundleDomain), identity...))
	return &RecoveryApprovalBundle{bundleID: bundleID, threshold: threshold, keys: canonical, public: public}, nil
}

func validateRecoveryApprovalPublicKey(key RecoveryApprovalPublicKey) (RecoveryApprovalPublicKey, error) {
	decoded, err := decodeExact(key.PublicKey, ed25519.PublicKeySize, "recovery approval public key")
	if err != nil || !ValidFingerprint(key.Fingerprint) || subtle.ConstantTimeCompare([]byte(Fingerprint(decoded)), []byte(key.Fingerprint)) != 1 {
		return RecoveryApprovalPublicKey{}, errors.New("Server identity recovery approval public key metadata is invalid")
	}
	return key, nil
}

func loadRecoveryCheckpointApproval(path string) ([]byte, recoveryCheckpointApprovalPayload, []byte, error) {
	documentBytes, err := readOwnerFile(path, maxRecoveryApprovalFileBytes, "Server identity recovery checkpoint approval")
	if err != nil {
		return nil, recoveryCheckpointApprovalPayload{}, nil, err
	}
	documentBytes = bytes.TrimSuffix(documentBytes, []byte{'\n'})
	var document recoveryCheckpointApprovalEnvelope
	if err := decodeStrict(documentBytes, &document); err != nil {
		return nil, recoveryCheckpointApprovalPayload{}, nil, fmt.Errorf("decode Server identity recovery checkpoint approval: %w", err)
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonical, documentBytes) || document.Format != RecoveryApprovalEnvelopeFormat ||
		document.Version != RecoveryApprovalVersion || document.Algorithm != Algorithm {
		return nil, recoveryCheckpointApprovalPayload{}, nil, errors.New("Server identity recovery checkpoint approval is invalid or not canonical")
	}
	payloadBytes, payloadErr := decodeBounded(document.Payload, maxRecoveryApprovalFileBytes, "recovery checkpoint approval payload")
	signature, signatureErr := decodeExact(document.Signature, ed25519.SignatureSize, "recovery checkpoint approval signature")
	if payloadErr != nil || signatureErr != nil {
		return nil, recoveryCheckpointApprovalPayload{}, nil, errors.New("Server identity recovery checkpoint approval encoding is invalid")
	}
	var payload recoveryCheckpointApprovalPayload
	if err := decodeStrict(payloadBytes, &payload); err != nil {
		return nil, recoveryCheckpointApprovalPayload{}, nil, fmt.Errorf("decode Server identity recovery checkpoint approval payload: %w", err)
	}
	canonicalPayload, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(canonicalPayload, payloadBytes) || payload.Format != RecoveryApprovalPayloadFormat ||
		payload.Version != RecoveryApprovalVersion || !ValidFingerprint(payload.BundleID) ||
		!ValidFingerprint(payload.CheckpointDigest) || !ValidFingerprint(payload.SignerFingerprint) {
		return nil, recoveryCheckpointApprovalPayload{}, nil, errors.New("Server identity recovery checkpoint approval payload is invalid or not canonical")
	}
	return payloadBytes, payload, signature, nil
}

func recoveryCheckpointApprovalSigningPayload(payload []byte) []byte {
	result := make([]byte, 0, len(recoveryCheckpointApprovalDomain)+len(payload))
	result = append(result, recoveryCheckpointApprovalDomain...)
	return append(result, payload...)
}
