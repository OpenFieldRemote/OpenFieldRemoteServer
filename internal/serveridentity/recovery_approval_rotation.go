package serveridentity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	RecoveryApprovalRotationPayloadFormat  = "openfield-server-identity-recovery-approval-bundle-rotation-payload"
	RecoveryApprovalRotationEnvelopeFormat = "openfield-server-identity-recovery-approval-bundle-rotation-envelope"
	RecoveryApprovalRotationChainFormat    = "openfield-server-identity-recovery-approval-bundle-rotation-chain"
	RecoveryApprovalRotationVersion        = 1
	RecoveryApprovalRotationSuffixVersion  = 2
	RecoveryApprovalRotationPinVersion     = 6
	MaxRecoveryApprovalRevision            = 16
	maxRecoveryApprovalRotationBytes       = 24 << 10
	maxRecoveryApprovalRotationChainBytes  = 256 << 10
	maxRecoveryApprovalRotationLifetime    = 366 * 24 * time.Hour
	recoveryApprovalAuthorizingDomain      = "openfield/server-identity/recovery-approval-bundle-rotation/authorize/v1\x00"
	recoveryApprovalAcceptanceDomain       = "openfield/server-identity/recovery-approval-bundle-rotation/accept/v1\x00"
)

type RecoveryApprovalRotationPayload struct {
	Format            string                      `json:"format"`
	Version           int                         `json:"version"`
	Origin            string                      `json:"origin"`
	InstanceLineageID string                      `json:"instanceLineageId"`
	Revision          uint64                      `json:"revision"`
	PreviousBundleID  string                      `json:"previousBundleId"`
	PreviousThreshold int                         `json:"previousThreshold"`
	PreviousKeys      []RecoveryApprovalPublicKey `json:"previousKeys"`
	BundleID          string                      `json:"bundleId"`
	Threshold         int                         `json:"threshold"`
	Keys              []RecoveryApprovalPublicKey `json:"keys"`
	NotBefore         int64                       `json:"notBefore"`
	ExpiresAt         int64                       `json:"expiresAt"`
}

type recoveryApprovalRotationSignature struct {
	SignerFingerprint string `json:"signerFingerprint"`
	Signature         string `json:"signature"`
}

type recoveryApprovalRotationEnvelope struct {
	Format                string                              `json:"format"`
	Version               int                                 `json:"version"`
	Algorithm             string                              `json:"algorithm"`
	Payload               string                              `json:"payload"`
	AuthorizingSignatures []recoveryApprovalRotationSignature `json:"authorizingSignatures"`
	AcceptanceSignatures  []recoveryApprovalRotationSignature `json:"acceptanceSignatures"`
}

type recoveryApprovalRotationChainFile struct {
	Format       string   `json:"format"`
	Version      int      `json:"version"`
	Algorithm    string   `json:"algorithm"`
	BaseRevision uint64   `json:"baseRevision,omitempty"`
	Transitions  []string `json:"transitions"`
}

type RecoveryApprovalRotation struct {
	Origin            string
	InstanceLineageID string
	Revision          uint64
	PreviousBundleID  string
	PreviousThreshold int
	PreviousKeys      []RecoveryApprovalPublicKey
	BundleID          string
	Threshold         int
	Keys              []RecoveryApprovalPublicKey
	NotBefore         int64
	ExpiresAt         int64
	encoded           string
}

type RecoveryApprovalRotationChain struct {
	version      int
	baseRevision uint64
	origin       string
	lineageID    string
	revision     uint64
	bundleID     string
	threshold    int
	keys         []RecoveryApprovalPublicKey
	transitions  []RecoveryApprovalRotation
}

func (chain *RecoveryApprovalRotationChain) BaseRevision() uint64 {
	if chain == nil {
		return 1
	}
	return chain.baseRevision
}

func (chain *RecoveryApprovalRotationChain) Revision() uint64 {
	if chain == nil {
		return 1
	}
	return chain.revision
}

func (chain *RecoveryApprovalRotationChain) Origin() string {
	if chain == nil {
		return ""
	}
	return chain.origin
}

func (chain *RecoveryApprovalRotationChain) InstanceLineageID() string {
	if chain == nil {
		return ""
	}
	return chain.lineageID
}

func (chain *RecoveryApprovalRotationChain) BundleID() string {
	if chain == nil {
		return ""
	}
	return chain.bundleID
}

func (chain *RecoveryApprovalRotationChain) Threshold() int {
	if chain == nil {
		return 0
	}
	return chain.threshold
}

func CreateRecoveryApprovalRotation(previous, next *RecoveryApprovalBundle, previousSigners, nextSigners []*RecoveryApprovalSigner,
	origin, lineageID string, revision uint64, notBefore, expiresAt time.Time) ([]byte, error) {
	if previous == nil || next == nil || previous.bundleID == next.bundleID || revision < 2 || revision > MaxRecoveryApprovalRevision ||
		notBefore.IsZero() || expiresAt.IsZero() || notBefore.Unix() <= 0 || expiresAt.Unix() <= notBefore.Unix() ||
		expiresAt.Unix()-notBefore.Unix() > int64(maxRecoveryApprovalRotationLifetime/time.Second) {
		return nil, errors.New("Server identity recovery approval bundle rotation context is invalid")
	}
	canonicalOrigin, err := ValidateOrigin(origin)
	if err != nil || !ValidLineageID(lineageID) {
		return nil, errors.New("Server identity recovery approval bundle rotation origin or lineage is invalid")
	}
	payload := RecoveryApprovalRotationPayload{
		Format: RecoveryApprovalRotationPayloadFormat, Version: RecoveryApprovalRotationVersion,
		Origin: canonicalOrigin, InstanceLineageID: lineageID, Revision: revision,
		PreviousBundleID: previous.bundleID, PreviousThreshold: previous.threshold, PreviousKeys: previous.Keys(),
		BundleID: next.bundleID, Threshold: next.threshold, Keys: next.Keys(),
		NotBefore: notBefore.UTC().Unix(), ExpiresAt: expiresAt.UTC().Unix(),
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode Server identity recovery approval bundle rotation payload: %w", err)
	}
	authorizing, err := recoveryApprovalRotationSignatures(previous, previousSigners, payloadBytes, recoveryApprovalAuthorizingDomain)
	if err != nil {
		return nil, err
	}
	acceptance, err := recoveryApprovalRotationSignatures(next, nextSigners, payloadBytes, recoveryApprovalAcceptanceDomain)
	if err != nil {
		return nil, err
	}
	envelope, err := json.Marshal(recoveryApprovalRotationEnvelope{
		Format: RecoveryApprovalRotationEnvelopeFormat, Version: RecoveryApprovalRotationVersion, Algorithm: Algorithm,
		Payload: encode(payloadBytes), AuthorizingSignatures: authorizing, AcceptanceSignatures: acceptance,
	})
	if err != nil || len(envelope) > maxRecoveryApprovalRotationBytes {
		return nil, errors.New("encode Server identity recovery approval bundle rotation failed or exceeded its limit")
	}
	return envelope, nil
}

func SaveRecoveryApprovalRotationChain(path, previousPath string, transition []byte, previous, active *RecoveryApprovalBundle) (*RecoveryApprovalRotationChain, error) {
	if previous == nil || active == nil || len(transition) == 0 || len(transition) > maxRecoveryApprovalRotationBytes {
		return nil, errors.New("Server identity recovery approval bundle rotation chain creation context is invalid")
	}
	encoded := make([]string, 0, MaxRecoveryApprovalRevision-1)
	baseRevision := uint64(0)
	chainVersion := RecoveryApprovalRotationVersion
	if strings.TrimSpace(previousPath) != "" {
		prior, err := LoadRecoveryApprovalRotationChain(previousPath)
		if err != nil {
			return nil, err
		}
		if prior.bundleID != previous.bundleID || prior.threshold != previous.threshold {
			return nil, errors.New("Server identity recovery approval bundle rotation chain does not end at the supplied previous bundle")
		}
		for _, item := range prior.transitions {
			encoded = append(encoded, item.encoded)
		}
		baseRevision, chainVersion = prior.baseRevision, prior.version
	} else {
		parsed, err := parseRecoveryApprovalRotation(encode(transition))
		if err != nil {
			return nil, err
		}
		baseRevision = parsed.Revision - 1
		if baseRevision > 1 {
			chainVersion = RecoveryApprovalRotationSuffixVersion
		}
	}
	encoded = append(encoded, encode(transition))
	chain, err := validateRecoveryApprovalRotationChain(encoded, baseRevision, chainVersion)
	if err != nil {
		return nil, err
	}
	last := chain.transitions[len(chain.transitions)-1]
	if last.PreviousBundleID != previous.bundleID || last.PreviousThreshold != previous.threshold ||
		last.BundleID != active.bundleID || last.Threshold != active.threshold {
		return nil, errors.New("Server identity recovery approval bundle rotation does not match the supplied bundles")
	}
	document, err := json.Marshal(recoveryApprovalRotationChainFile{
		Format: RecoveryApprovalRotationChainFormat, Version: chainVersion,
		Algorithm: Algorithm, BaseRevision: func() uint64 {
			if chainVersion == RecoveryApprovalRotationSuffixVersion {
				return baseRevision
			}
			return 0
		}(), Transitions: encoded,
	})
	if err != nil || len(document) > maxRecoveryApprovalRotationChainBytes {
		return nil, errors.New("encode Server identity recovery approval bundle rotation chain failed or exceeded its limit")
	}
	if err := writeExclusive(path, append(document, '\n')); err != nil {
		return nil, err
	}
	return chain, nil
}

func LoadRecoveryApprovalRotationChain(path string) (*RecoveryApprovalRotationChain, error) {
	payload, err := readOwnerFile(path, maxRecoveryApprovalRotationChainBytes, "Server identity recovery approval bundle rotation chain")
	if err != nil {
		return nil, err
	}
	payload = bytes.TrimSuffix(payload, []byte{'\n'})
	var document recoveryApprovalRotationChainFile
	if err := decodeStrict(payload, &document); err != nil {
		return nil, fmt.Errorf("decode Server identity recovery approval bundle rotation chain: %w", err)
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonical, payload) || document.Format != RecoveryApprovalRotationChainFormat ||
		(document.Version != RecoveryApprovalRotationVersion && document.Version != RecoveryApprovalRotationSuffixVersion) ||
		document.Algorithm != Algorithm || document.Version == RecoveryApprovalRotationVersion && document.BaseRevision != 0 ||
		document.Version == RecoveryApprovalRotationSuffixVersion && (document.BaseRevision < 2 || document.BaseRevision >= MaxRecoveryApprovalRevision) {
		return nil, errors.New("Server identity recovery approval bundle rotation chain metadata is invalid or not canonical")
	}
	baseRevision := uint64(1)
	if document.Version == RecoveryApprovalRotationSuffixVersion {
		baseRevision = document.BaseRevision
	}
	return validateRecoveryApprovalRotationChain(document.Transitions, baseRevision, document.Version)
}

func (chain *RecoveryApprovalRotationChain) bundleAtRevision(revision uint64) (*RecoveryApprovalBundle, bool) {
	if chain == nil || revision < chain.baseRevision || revision > chain.revision || len(chain.transitions) == 0 {
		return nil, false
	}
	var threshold int
	var keys []RecoveryApprovalPublicKey
	if revision == chain.baseRevision {
		threshold, keys = chain.transitions[0].PreviousThreshold, chain.transitions[0].PreviousKeys
	} else {
		item := chain.transitions[revision-chain.baseRevision-1]
		threshold, keys = item.Threshold, item.Keys
	}
	bundle, err := newRecoveryApprovalBundle(threshold, keys)
	return bundle, err == nil
}

func (chain *RecoveryApprovalRotationChain) revisionForBundle(bundle *RecoveryApprovalBundle) (uint64, bool) {
	if chain == nil || bundle == nil {
		return 0, false
	}
	for revision := chain.baseRevision; revision <= chain.revision; revision++ {
		candidate, ok := chain.bundleAtRevision(revision)
		if ok && candidate.bundleID == bundle.bundleID && candidate.threshold == bundle.threshold {
			return revision, true
		}
	}
	return 0, false
}

func (chain *RecoveryApprovalRotationChain) authorize(previousBundleID string, previousThreshold int, previousRevision uint64,
	target *RecoveryApprovalBundle, origin, lineageID string, now time.Time) (uint64, error) {
	if chain == nil || target == nil || now.IsZero() || chain.origin != origin || chain.lineageID != lineageID {
		return 0, errors.New("Server identity recovery approval bundle rotation chain does not match the pinned deployment")
	}
	pinned, ok := chain.bundleAtRevision(previousRevision)
	if !ok || pinned.bundleID != previousBundleID || pinned.threshold != previousThreshold {
		return 0, errors.New("Server identity recovery approval bundle rotation chain does not continue from the pinned bundle")
	}
	targetRevision, ok := chain.revisionForBundle(target)
	if !ok || targetRevision < previousRevision {
		return 0, errors.New("Server identity recovery approval bundle rotation chain does not authorize the supplied bundle")
	}
	if targetRevision == previousRevision {
		return previousRevision, nil
	}
	nowUnix := now.UTC().Unix()
	for _, item := range chain.transitions[previousRevision-chain.baseRevision : targetRevision-chain.baseRevision] {
		if nowUnix < item.NotBefore || nowUnix > item.ExpiresAt {
			return 0, errors.New("Server identity recovery approval bundle rotation authorization is not currently valid")
		}
	}
	return targetRevision, nil
}

func validateRecoveryApprovalRotationChain(encoded []string, baseRevision uint64, version int) (*RecoveryApprovalRotationChain, error) {
	if len(encoded) == 0 || baseRevision == 0 || baseRevision >= MaxRecoveryApprovalRevision ||
		len(encoded) > int(MaxRecoveryApprovalRevision-baseRevision) ||
		(version != RecoveryApprovalRotationVersion && version != RecoveryApprovalRotationSuffixVersion) {
		return nil, errors.New("Server identity recovery approval bundle rotation chain length is invalid")
	}
	if version == RecoveryApprovalRotationVersion && baseRevision != 1 || version == RecoveryApprovalRotationSuffixVersion && baseRevision < 2 {
		return nil, errors.New("Server identity recovery approval bundle rotation chain base revision is invalid")
	}
	chain := &RecoveryApprovalRotationChain{version: version, baseRevision: baseRevision, transitions: make([]RecoveryApprovalRotation, 0, len(encoded))}
	seenBundles := make(map[string]struct{}, len(encoded)+1)
	for index, item := range encoded {
		rotation, err := parseRecoveryApprovalRotation(item)
		if err != nil {
			return nil, err
		}
		if rotation.Revision != baseRevision+uint64(index)+1 {
			return nil, errors.New("Server identity recovery approval bundle rotation revisions are not contiguous from the chain base")
		}
		if index == 0 {
			chain.origin, chain.lineageID = rotation.Origin, rotation.InstanceLineageID
			seenBundles[rotation.PreviousBundleID] = struct{}{}
		} else {
			previous := chain.transitions[index-1]
			if rotation.Origin != chain.origin || rotation.InstanceLineageID != chain.lineageID ||
				rotation.PreviousBundleID != previous.BundleID || rotation.PreviousThreshold != previous.Threshold ||
				!sameRecoveryApprovalKeys(rotation.PreviousKeys, previous.Keys) {
				return nil, errors.New("Server identity recovery approval bundle rotation chain continuity is invalid")
			}
		}
		if _, exists := seenBundles[rotation.BundleID]; exists {
			return nil, errors.New("Server identity recovery approval bundle rotation chain reused a bundle")
		}
		seenBundles[rotation.BundleID] = struct{}{}
		chain.transitions = append(chain.transitions, rotation)
	}
	last := chain.transitions[len(chain.transitions)-1]
	chain.revision, chain.bundleID, chain.threshold, chain.keys = last.Revision, last.BundleID, last.Threshold, append([]RecoveryApprovalPublicKey(nil), last.Keys...)
	return chain, nil
}

func parseRecoveryApprovalRotation(value string) (RecoveryApprovalRotation, error) {
	envelopeBytes, err := decodeBounded(value, maxRecoveryApprovalRotationBytes, "recovery approval bundle rotation envelope")
	if err != nil {
		return RecoveryApprovalRotation{}, err
	}
	var envelope recoveryApprovalRotationEnvelope
	if err := decodeStrict(envelopeBytes, &envelope); err != nil {
		return RecoveryApprovalRotation{}, fmt.Errorf("decode Server identity recovery approval bundle rotation envelope: %w", err)
	}
	canonicalEnvelope, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonicalEnvelope, envelopeBytes) || envelope.Format != RecoveryApprovalRotationEnvelopeFormat ||
		envelope.Version != RecoveryApprovalRotationVersion || envelope.Algorithm != Algorithm {
		return RecoveryApprovalRotation{}, errors.New("Server identity recovery approval bundle rotation envelope metadata is invalid or not canonical")
	}
	payloadBytes, err := decodeBounded(envelope.Payload, maxRecoveryApprovalRotationBytes, "recovery approval bundle rotation payload")
	if err != nil {
		return RecoveryApprovalRotation{}, err
	}
	var payload RecoveryApprovalRotationPayload
	if err := decodeStrict(payloadBytes, &payload); err != nil {
		return RecoveryApprovalRotation{}, fmt.Errorf("decode Server identity recovery approval bundle rotation payload: %w", err)
	}
	canonicalPayload, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(canonicalPayload, payloadBytes) || payload.Format != RecoveryApprovalRotationPayloadFormat ||
		payload.Version != RecoveryApprovalRotationVersion || payload.Revision < 2 || payload.Revision > MaxRecoveryApprovalRevision ||
		!ValidLineageID(payload.InstanceLineageID) || payload.NotBefore <= 0 || payload.ExpiresAt <= payload.NotBefore ||
		payload.ExpiresAt-payload.NotBefore > int64(maxRecoveryApprovalRotationLifetime/time.Second) {
		return RecoveryApprovalRotation{}, errors.New("Server identity recovery approval bundle rotation payload metadata is invalid")
	}
	if origin, err := ValidateOrigin(payload.Origin); err != nil || origin != payload.Origin {
		return RecoveryApprovalRotation{}, errors.New("Server identity recovery approval bundle rotation origin is invalid")
	}
	previous, err := newRecoveryApprovalBundle(payload.PreviousThreshold, payload.PreviousKeys)
	if err != nil || previous.bundleID != payload.PreviousBundleID || !sameRecoveryApprovalKeys(previous.keys, payload.PreviousKeys) {
		return RecoveryApprovalRotation{}, errors.New("Server identity recovery approval bundle rotation previous policy is invalid or not canonical")
	}
	next, err := newRecoveryApprovalBundle(payload.Threshold, payload.Keys)
	if err != nil || next.bundleID != payload.BundleID || !sameRecoveryApprovalKeys(next.keys, payload.Keys) || next.bundleID == previous.bundleID {
		return RecoveryApprovalRotation{}, errors.New("Server identity recovery approval bundle rotation next policy is invalid or not canonical")
	}
	if err := verifyRecoveryApprovalRotationSignatures(previous, envelope.AuthorizingSignatures, payloadBytes, recoveryApprovalAuthorizingDomain); err != nil {
		return RecoveryApprovalRotation{}, err
	}
	if err := verifyRecoveryApprovalRotationSignatures(next, envelope.AcceptanceSignatures, payloadBytes, recoveryApprovalAcceptanceDomain); err != nil {
		return RecoveryApprovalRotation{}, err
	}
	return RecoveryApprovalRotation{
		Origin: payload.Origin, InstanceLineageID: payload.InstanceLineageID, Revision: payload.Revision,
		PreviousBundleID: payload.PreviousBundleID, PreviousThreshold: payload.PreviousThreshold, PreviousKeys: previous.Keys(),
		BundleID: payload.BundleID, Threshold: payload.Threshold, Keys: next.Keys(),
		NotBefore: payload.NotBefore, ExpiresAt: payload.ExpiresAt, encoded: value,
	}, nil
}

func recoveryApprovalRotationSignatures(bundle *RecoveryApprovalBundle, signers []*RecoveryApprovalSigner, payload []byte,
	domain string) ([]recoveryApprovalRotationSignature, error) {
	if bundle == nil || len(signers) < bundle.threshold || len(signers) > len(bundle.keys) {
		return nil, errors.New("Server identity recovery approval bundle rotation does not have the required signing quorum")
	}
	seen := make(map[string]struct{}, len(signers))
	result := make([]recoveryApprovalRotationSignature, 0, len(signers))
	for _, signer := range signers {
		if signer == nil || len(signer.privateKey) != ed25519.PrivateKeySize {
			return nil, errors.New("Server identity recovery approval bundle rotation signer is invalid")
		}
		public, exists := bundle.public[signer.fingerprint]
		if !exists || !bytes.Equal(public, signer.privateKey.Public().(ed25519.PublicKey)) {
			return nil, errors.New("Server identity recovery approval bundle rotation signer is outside its bundle")
		}
		if _, duplicate := seen[signer.fingerprint]; duplicate {
			return nil, errors.New("Server identity recovery approval bundle rotation reused one signer")
		}
		seen[signer.fingerprint] = struct{}{}
		result = append(result, recoveryApprovalRotationSignature{
			SignerFingerprint: signer.fingerprint,
			Signature:         encode(ed25519.Sign(signer.privateKey, recoveryApprovalRotationSigningPayload(domain, payload))),
		})
	}
	sort.Slice(result, func(left, right int) bool { return result[left].SignerFingerprint < result[right].SignerFingerprint })
	return result, nil
}

func verifyRecoveryApprovalRotationSignatures(bundle *RecoveryApprovalBundle, signatures []recoveryApprovalRotationSignature,
	payload []byte, domain string) error {
	if bundle == nil || len(signatures) < bundle.threshold || len(signatures) > len(bundle.keys) {
		return errors.New("Server identity recovery approval bundle rotation signature quorum is invalid")
	}
	previous := ""
	for _, item := range signatures {
		public, exists := bundle.public[item.SignerFingerprint]
		signature, err := decodeExact(item.Signature, ed25519.SignatureSize, "recovery approval bundle rotation signature")
		if !exists || err != nil || !ValidFingerprint(item.SignerFingerprint) ||
			previous != "" && item.SignerFingerprint <= previous ||
			!ed25519.Verify(public, recoveryApprovalRotationSigningPayload(domain, payload), signature) {
			return errors.New("Server identity recovery approval bundle rotation signatures are invalid or not canonical")
		}
		previous = item.SignerFingerprint
	}
	return nil
}

func recoveryApprovalRotationSigningPayload(domain string, payload []byte) []byte {
	result := make([]byte, 0, len(domain)+len(payload))
	result = append(result, domain...)
	return append(result, payload...)
}

func sameRecoveryApprovalKeys(left, right []RecoveryApprovalPublicKey) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
