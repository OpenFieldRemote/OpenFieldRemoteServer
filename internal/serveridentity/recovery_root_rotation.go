package serveridentity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	RecoveryRootRotationPayloadFormat  = "openfield-server-identity-recovery-root-rotation-payload"
	RecoveryRootRotationEnvelopeFormat = "openfield-server-identity-recovery-root-rotation-envelope"
	RecoveryRootRotationChainFormat    = "openfield-server-identity-recovery-root-rotation-chain"
	RecoveryRootRotationVersion        = 1
	RecoveryRootRotationPinVersion     = 4
	MaxRecoveryRootRevision            = 16
	maxRecoveryRootRotationBytes       = 16 << 10
	maxRecoveryRootRotationLifetime    = 366 * 24 * time.Hour
	recoveryRootAuthorizingDomain      = "openfield/server-identity/recovery-root-rotation/authorize/v1\x00"
	recoveryRootAcceptanceDomain       = "openfield/server-identity/recovery-root-rotation/accept/v1\x00"
)

type RecoveryRootRotationPayload struct {
	Format                  string `json:"format"`
	Version                 int    `json:"version"`
	Origin                  string `json:"origin"`
	InstanceLineageID       string `json:"instanceLineageId"`
	Revision                uint64 `json:"revision"`
	PreviousRootPublicKey   string `json:"previousRootPublicKey"`
	PreviousRootFingerprint string `json:"previousRootFingerprint"`
	RootPublicKey           string `json:"rootPublicKey"`
	RootFingerprint         string `json:"rootFingerprint"`
	NotBefore               int64  `json:"notBefore"`
	ExpiresAt               int64  `json:"expiresAt"`
}

type recoveryRootRotationEnvelope struct {
	Format               string `json:"format"`
	Version              int    `json:"version"`
	Algorithm            string `json:"algorithm"`
	Payload              string `json:"payload"`
	AuthorizingSignature string `json:"authorizingSignature"`
	AcceptanceSignature  string `json:"acceptanceSignature"`
}

type recoveryRootRotationChainFile struct {
	Format      string   `json:"format"`
	Version     int      `json:"version"`
	Algorithm   string   `json:"algorithm"`
	Transitions []string `json:"transitions"`
}

type RecoveryRootRotation struct {
	Origin                  string
	InstanceLineageID       string
	Revision                uint64
	PreviousRootPublicKey   string
	PreviousRootFingerprint string
	RootPublicKey           string
	RootFingerprint         string
	NotBefore               int64
	ExpiresAt               int64
	encoded                 string
}

type RecoveryRootRotationChain struct {
	origin      string
	lineageID   string
	revision    uint64
	activeKey   string
	activePrint string
	transitions []RecoveryRootRotation
}

func (chain *RecoveryRootRotationChain) Revision() uint64 {
	if chain == nil {
		return 1
	}
	return chain.revision
}

func (chain *RecoveryRootRotationChain) Origin() string {
	if chain == nil {
		return ""
	}
	return chain.origin
}

func (chain *RecoveryRootRotationChain) InstanceLineageID() string {
	if chain == nil {
		return ""
	}
	return chain.lineageID
}

func (chain *RecoveryRootRotationChain) RootPublicKey() string {
	if chain == nil {
		return ""
	}
	return chain.activeKey
}

func (chain *RecoveryRootRotationChain) RootFingerprint() string {
	if chain == nil {
		return ""
	}
	return chain.activePrint
}

func CreateRecoveryRootRotation(previous, next *RecoverySigner, origin, lineageID string, revision uint64, notBefore, expiresAt time.Time) ([]byte, error) {
	if previous == nil || next == nil || len(previous.privateKey) != ed25519.PrivateKeySize || len(next.privateKey) != ed25519.PrivateKeySize ||
		revision < 2 || revision > MaxRecoveryRootRevision || notBefore.IsZero() || expiresAt.IsZero() ||
		notBefore.Unix() <= 0 || expiresAt.Unix() <= notBefore.Unix() ||
		expiresAt.Unix()-notBefore.Unix() > int64(maxRecoveryRootRotationLifetime/time.Second) ||
		previous.Fingerprint() == next.Fingerprint() {
		return nil, errors.New("Server identity recovery root rotation context is invalid")
	}
	canonicalOrigin, err := ValidateOrigin(origin)
	if err != nil || !ValidLineageID(lineageID) {
		return nil, errors.New("Server identity recovery root rotation origin or lineage is invalid")
	}
	payload := RecoveryRootRotationPayload{
		Format: RecoveryRootRotationPayloadFormat, Version: RecoveryRootRotationVersion,
		Origin: canonicalOrigin, InstanceLineageID: lineageID, Revision: revision,
		PreviousRootPublicKey: previous.PublicKey(), PreviousRootFingerprint: previous.Fingerprint(),
		RootPublicKey: next.PublicKey(), RootFingerprint: next.Fingerprint(),
		NotBefore: notBefore.UTC().Unix(), ExpiresAt: expiresAt.UTC().Unix(),
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode Server identity recovery root rotation payload: %w", err)
	}
	envelope, err := json.Marshal(recoveryRootRotationEnvelope{
		Format: RecoveryRootRotationEnvelopeFormat, Version: RecoveryRootRotationVersion, Algorithm: Algorithm,
		Payload:              encode(payloadBytes),
		AuthorizingSignature: encode(ed25519.Sign(previous.privateKey, recoveryRootAuthorizingPayload(payloadBytes))),
		AcceptanceSignature:  encode(ed25519.Sign(next.privateKey, recoveryRootAcceptancePayload(payloadBytes))),
	})
	if err != nil || len(envelope) > maxRecoveryRootRotationBytes {
		return nil, errors.New("encode Server identity recovery root rotation failed or exceeded its limit")
	}
	return envelope, nil
}

func SaveRecoveryRootRotationChain(path, previousPath string, transition []byte, previous, active *RecoverySigner) (*RecoveryRootRotationChain, error) {
	if previous == nil || active == nil || len(transition) == 0 || len(transition) > maxRecoveryRootRotationBytes {
		return nil, errors.New("Server identity recovery root rotation chain creation context is invalid")
	}
	encoded := make([]string, 0, MaxRecoveryRootRevision-1)
	if strings.TrimSpace(previousPath) != "" {
		prior, err := LoadRecoveryRootRotationChain(previousPath)
		if err != nil {
			return nil, err
		}
		if prior.activeKey != previous.PublicKey() || prior.activePrint != previous.Fingerprint() {
			return nil, errors.New("Server identity recovery root rotation chain does not end at the supplied previous root")
		}
		for _, item := range prior.transitions {
			encoded = append(encoded, item.encoded)
		}
	}
	encoded = append(encoded, encode(transition))
	chain, err := validateRecoveryRootRotationChain(encoded)
	if err != nil {
		return nil, err
	}
	last := chain.transitions[len(chain.transitions)-1]
	if last.PreviousRootPublicKey != previous.PublicKey() || last.PreviousRootFingerprint != previous.Fingerprint() ||
		last.RootPublicKey != active.PublicKey() || last.RootFingerprint != active.Fingerprint() {
		return nil, errors.New("Server identity recovery root rotation does not match the supplied roots")
	}
	document, err := json.Marshal(recoveryRootRotationChainFile{
		Format: RecoveryRootRotationChainFormat, Version: RecoveryRootRotationVersion,
		Algorithm: Algorithm, Transitions: encoded,
	})
	if err != nil || len(document) > MaxResponseBytes {
		return nil, errors.New("encode Server identity recovery root rotation chain failed or exceeded its limit")
	}
	if err := writeExclusive(path, append(document, '\n')); err != nil {
		return nil, err
	}
	return chain, nil
}

func LoadRecoveryRootRotationChain(path string) (*RecoveryRootRotationChain, error) {
	payload, err := readOwnerFile(path, MaxResponseBytes, "Server identity recovery root rotation chain")
	if err != nil {
		return nil, err
	}
	payload = bytes.TrimSuffix(payload, []byte{'\n'})
	var document recoveryRootRotationChainFile
	if err := decodeStrict(payload, &document); err != nil {
		return nil, fmt.Errorf("decode Server identity recovery root rotation chain: %w", err)
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonical, payload) || document.Format != RecoveryRootRotationChainFormat ||
		document.Version != RecoveryRootRotationVersion || document.Algorithm != Algorithm {
		return nil, errors.New("Server identity recovery root rotation chain metadata is invalid or not canonical")
	}
	return validateRecoveryRootRotationChain(document.Transitions)
}

func (chain *RecoveryRootRotationChain) rootAtRevision(revision uint64) (string, string, bool) {
	if chain == nil || revision == 0 || revision > chain.revision || len(chain.transitions) == 0 {
		return "", "", false
	}
	if revision == 1 {
		first := chain.transitions[0]
		return first.PreviousRootPublicKey, first.PreviousRootFingerprint, true
	}
	item := chain.transitions[revision-2]
	return item.RootPublicKey, item.RootFingerprint, true
}

func (chain *RecoveryRootRotationChain) revisionForRoot(publicKey, fingerprint string) (uint64, bool) {
	if chain == nil {
		return 0, false
	}
	for revision := uint64(1); revision <= chain.revision; revision++ {
		key, print, ok := chain.rootAtRevision(revision)
		if ok && key == publicKey && print == fingerprint {
			return revision, true
		}
	}
	return 0, false
}

func (chain *RecoveryRootRotationChain) authorize(previousKey, previousFingerprint string, previousRevision uint64, checkpoint RecoveryCheckpoint, now time.Time) (uint64, error) {
	if chain == nil || now.IsZero() || chain.origin != checkpoint.Origin || chain.lineageID != checkpoint.InstanceLineageID ||
		chain.activeKey != checkpoint.RootPublicKey || chain.activePrint != checkpoint.RootFingerprint || chain.revision <= previousRevision {
		return 0, errors.New("Server identity recovery root rotation chain does not authorize the checkpoint root")
	}
	pinnedKey, pinnedFingerprint, ok := chain.rootAtRevision(previousRevision)
	if !ok || pinnedKey != previousKey || pinnedFingerprint != previousFingerprint {
		return 0, errors.New("Server identity recovery root rotation chain does not continue from the pinned root")
	}
	nowUnix := now.UTC().Unix()
	for _, item := range chain.transitions[previousRevision-1:] {
		if nowUnix < item.NotBefore || nowUnix > item.ExpiresAt {
			return 0, errors.New("Server identity recovery root rotation authorization is not currently valid")
		}
	}
	return chain.revision, nil
}

func validateRecoveryRootRotationChain(encoded []string) (*RecoveryRootRotationChain, error) {
	if len(encoded) == 0 || len(encoded) >= MaxRecoveryRootRevision {
		return nil, errors.New("Server identity recovery root rotation chain length is invalid")
	}
	chain := &RecoveryRootRotationChain{transitions: make([]RecoveryRootRotation, 0, len(encoded))}
	seenRoots := make(map[string]struct{}, len(encoded)+1)
	for index, item := range encoded {
		rotation, err := parseRecoveryRootRotation(item)
		if err != nil {
			return nil, err
		}
		if rotation.Revision != uint64(index+2) {
			return nil, errors.New("Server identity recovery root rotation revisions are not contiguous from revision 2")
		}
		if index == 0 {
			chain.origin, chain.lineageID = rotation.Origin, rotation.InstanceLineageID
			seenRoots[rotation.PreviousRootPublicKey] = struct{}{}
		} else {
			previous := chain.transitions[index-1]
			if rotation.Origin != chain.origin || rotation.InstanceLineageID != chain.lineageID ||
				rotation.PreviousRootPublicKey != previous.RootPublicKey || rotation.PreviousRootFingerprint != previous.RootFingerprint {
				return nil, errors.New("Server identity recovery root rotation chain continuity is invalid")
			}
		}
		if _, exists := seenRoots[rotation.RootPublicKey]; exists {
			return nil, errors.New("Server identity recovery root rotation chain reused a root key")
		}
		seenRoots[rotation.RootPublicKey] = struct{}{}
		chain.transitions = append(chain.transitions, rotation)
	}
	last := chain.transitions[len(chain.transitions)-1]
	chain.revision, chain.activeKey, chain.activePrint = last.Revision, last.RootPublicKey, last.RootFingerprint
	return chain, nil
}

func parseRecoveryRootRotation(value string) (RecoveryRootRotation, error) {
	envelopeBytes, err := decodeBounded(value, maxRecoveryRootRotationBytes, "recovery root rotation envelope")
	if err != nil {
		return RecoveryRootRotation{}, err
	}
	var envelope recoveryRootRotationEnvelope
	if err := decodeStrict(envelopeBytes, &envelope); err != nil {
		return RecoveryRootRotation{}, fmt.Errorf("decode Server identity recovery root rotation envelope: %w", err)
	}
	canonicalEnvelope, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonicalEnvelope, envelopeBytes) || envelope.Format != RecoveryRootRotationEnvelopeFormat ||
		envelope.Version != RecoveryRootRotationVersion || envelope.Algorithm != Algorithm {
		return RecoveryRootRotation{}, errors.New("Server identity recovery root rotation envelope metadata is invalid or not canonical")
	}
	payloadBytes, err := decodeBounded(envelope.Payload, maxRecoveryRootRotationBytes, "recovery root rotation payload")
	if err != nil {
		return RecoveryRootRotation{}, err
	}
	var payload RecoveryRootRotationPayload
	if err := decodeStrict(payloadBytes, &payload); err != nil {
		return RecoveryRootRotation{}, fmt.Errorf("decode Server identity recovery root rotation payload: %w", err)
	}
	canonicalPayload, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(canonicalPayload, payloadBytes) || payload.Format != RecoveryRootRotationPayloadFormat ||
		payload.Version != RecoveryRootRotationVersion || payload.Revision < 2 || payload.Revision > MaxRecoveryRootRevision ||
		!ValidLineageID(payload.InstanceLineageID) || payload.NotBefore <= 0 || payload.ExpiresAt <= payload.NotBefore ||
		payload.ExpiresAt-payload.NotBefore > int64(maxRecoveryRootRotationLifetime/time.Second) {
		return RecoveryRootRotation{}, errors.New("Server identity recovery root rotation payload metadata is invalid")
	}
	if origin, err := ValidateOrigin(payload.Origin); err != nil || origin != payload.Origin {
		return RecoveryRootRotation{}, errors.New("Server identity recovery root rotation origin is invalid")
	}
	previousKey, previousErr := decodeExact(payload.PreviousRootPublicKey, ed25519.PublicKeySize, "previous recovery root public key")
	rootKey, rootErr := decodeExact(payload.RootPublicKey, ed25519.PublicKeySize, "recovery root public key")
	authorizingSignature, authorizingErr := decodeExact(envelope.AuthorizingSignature, ed25519.SignatureSize, "recovery root authorizing signature")
	acceptanceSignature, acceptanceErr := decodeExact(envelope.AcceptanceSignature, ed25519.SignatureSize, "recovery root acceptance signature")
	if previousErr != nil || rootErr != nil || authorizingErr != nil || acceptanceErr != nil || bytes.Equal(previousKey, rootKey) ||
		!ValidFingerprint(payload.PreviousRootFingerprint) || !ValidFingerprint(payload.RootFingerprint) ||
		subtle.ConstantTimeCompare([]byte(Fingerprint(previousKey)), []byte(payload.PreviousRootFingerprint)) != 1 ||
		subtle.ConstantTimeCompare([]byte(Fingerprint(rootKey)), []byte(payload.RootFingerprint)) != 1 ||
		!ed25519.Verify(ed25519.PublicKey(previousKey), recoveryRootAuthorizingPayload(payloadBytes), authorizingSignature) ||
		!ed25519.Verify(ed25519.PublicKey(rootKey), recoveryRootAcceptancePayload(payloadBytes), acceptanceSignature) {
		return RecoveryRootRotation{}, errors.New("Server identity recovery root rotation key metadata or signatures are invalid")
	}
	return RecoveryRootRotation{
		Origin: payload.Origin, InstanceLineageID: payload.InstanceLineageID, Revision: payload.Revision,
		PreviousRootPublicKey: payload.PreviousRootPublicKey, PreviousRootFingerprint: payload.PreviousRootFingerprint,
		RootPublicKey: payload.RootPublicKey, RootFingerprint: payload.RootFingerprint,
		NotBefore: payload.NotBefore, ExpiresAt: payload.ExpiresAt, encoded: value,
	}, nil
}

func recoveryRootAuthorizingPayload(payload []byte) []byte {
	result := make([]byte, 0, len(recoveryRootAuthorizingDomain)+len(payload))
	result = append(result, recoveryRootAuthorizingDomain...)
	return append(result, payload...)
}

func recoveryRootAcceptancePayload(payload []byte) []byte {
	result := make([]byte, 0, len(recoveryRootAcceptanceDomain)+len(payload))
	result = append(result, recoveryRootAcceptanceDomain...)
	return append(result, payload...)
}
