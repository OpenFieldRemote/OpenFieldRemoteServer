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
	ResponseFormat          = "openfield-server-identity-response"
	ResponseVersion         = 2
	RotationPayloadFormat   = "openfield-server-identity-rotation-payload"
	RotationEnvelopeFormat  = "openfield-server-identity-rotation-envelope"
	RotationChainFormat     = "openfield-server-identity-rotation-chain"
	RotationVersion         = 1
	maxRotationBytes        = 16 << 10
	maxRotationLifetime     = 366 * 24 * time.Hour
	rotationSignatureDomain = "openfield/server-identity/rotation/v1\x00"
)

type RotationPayload struct {
	Format              string `json:"format"`
	Version             int    `json:"version"`
	Origin              string `json:"origin"`
	InstanceLineageID   string `json:"instanceLineageId"`
	Revision            uint64 `json:"revision"`
	PreviousPublicKey   string `json:"previousPublicKey"`
	PreviousFingerprint string `json:"previousFingerprint"`
	PublicKey           string `json:"publicKey"`
	Fingerprint         string `json:"fingerprint"`
	NotBefore           int64  `json:"notBefore"`
	ExpiresAt           int64  `json:"expiresAt"`
}

type RotationEnvelope struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type rotationChainFile struct {
	Format      string   `json:"format"`
	Version     int      `json:"version"`
	Algorithm   string   `json:"algorithm"`
	Transitions []string `json:"transitions"`
}

type Response struct {
	Format      string   `json:"format"`
	Version     int      `json:"version"`
	Revision    uint64   `json:"revision"`
	Attestation string   `json:"attestation"`
	Transitions []string `json:"transitions"`
}

type Rotation struct {
	Origin              string
	InstanceLineageID   string
	Revision            uint64
	PreviousPublicKey   string
	PreviousFingerprint string
	PublicKey           string
	Fingerprint         string
	NotBefore           int64
	ExpiresAt           int64
	encoded             string
}

type RotationChain struct {
	origin      string
	lineageID   string
	revision    uint64
	activeKey   string
	activePrint string
	transitions []Rotation
}

func (chain *RotationChain) Revision() uint64 {
	if chain == nil {
		return 1
	}
	return chain.revision
}

func (chain *RotationChain) Origin() string {
	if chain == nil {
		return ""
	}
	return chain.origin
}

func (chain *RotationChain) InstanceLineageID() string {
	if chain == nil {
		return ""
	}
	return chain.lineageID
}

func CreateRotation(previous, next *Signer, origin, lineageID string, revision uint64, notBefore, expiresAt time.Time) ([]byte, error) {
	if previous == nil || next == nil || len(previous.privateKey) != ed25519.PrivateKeySize || len(next.privateKey) != ed25519.PrivateKeySize ||
		revision < 2 || revision > MaxIdentityRevision || notBefore.IsZero() || expiresAt.IsZero() ||
		notBefore.Unix() <= 0 || expiresAt.Unix() <= notBefore.Unix() ||
		expiresAt.Unix()-notBefore.Unix() > int64(maxRotationLifetime/time.Second) || previous.Fingerprint() == next.Fingerprint() {
		return nil, errors.New("Server identity rotation context is invalid")
	}
	canonicalOrigin, err := ValidateOrigin(origin)
	if err != nil || !ValidLineageID(lineageID) {
		return nil, errors.New("Server identity rotation origin or lineage is invalid")
	}
	payload := RotationPayload{
		Format: RotationPayloadFormat, Version: RotationVersion, Origin: canonicalOrigin, InstanceLineageID: lineageID,
		Revision: revision, PreviousPublicKey: previous.PublicKey(), PreviousFingerprint: previous.Fingerprint(),
		PublicKey: next.PublicKey(), Fingerprint: next.Fingerprint(), NotBefore: notBefore.UTC().Unix(), ExpiresAt: expiresAt.UTC().Unix(),
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("encode Server identity rotation payload: %w", err)
	}
	envelope, err := json.Marshal(RotationEnvelope{
		Format: RotationEnvelopeFormat, Version: RotationVersion, Algorithm: Algorithm,
		Payload: encode(payloadBytes), Signature: encode(ed25519.Sign(previous.privateKey, rotationSigningPayload(payloadBytes))),
	})
	if err != nil || len(envelope) > maxRotationBytes {
		return nil, errors.New("encode Server identity rotation envelope failed or exceeded its limit")
	}
	return envelope, nil
}

func LoadRotationChain(path string, active *Signer) (*RotationChain, error) {
	payload, err := readOwnerFile(path, MaxResponseBytes, "Server identity rotation chain")
	if err != nil {
		return nil, err
	}
	var document rotationChainFile
	if err := decodeStrict(payload, &document); err != nil {
		return nil, fmt.Errorf("decode Server identity rotation chain: %w", err)
	}
	if document.Format != RotationChainFormat || document.Version != RotationVersion || document.Algorithm != Algorithm {
		return nil, errors.New("Server identity rotation chain metadata is invalid")
	}
	return validateRotationChain(document.Transitions, active)
}

func SaveRotationChain(path, previousPath string, transition []byte, previous, active *Signer) (*RotationChain, error) {
	if previous == nil || active == nil || len(transition) == 0 || len(transition) > maxRotationBytes {
		return nil, errors.New("Server identity rotation chain creation context is invalid")
	}
	encoded := make([]string, 0, MaxIdentityRevision-1)
	if strings.TrimSpace(previousPath) != "" {
		prior, err := LoadRotationChain(previousPath, previous)
		if err != nil {
			return nil, err
		}
		for _, item := range prior.transitions {
			encoded = append(encoded, item.encoded)
		}
	}
	encoded = append(encoded, encode(transition))
	chain, err := validateRotationChain(encoded, active)
	if err != nil {
		return nil, err
	}
	last := chain.transitions[len(chain.transitions)-1]
	if last.PreviousFingerprint != previous.Fingerprint() || last.PreviousPublicKey != previous.PublicKey() {
		return nil, errors.New("Server identity rotation does not continue from the supplied previous key")
	}
	document, err := json.Marshal(rotationChainFile{
		Format: RotationChainFormat, Version: RotationVersion, Algorithm: Algorithm, Transitions: encoded,
	})
	if err != nil || len(document) > MaxResponseBytes {
		return nil, errors.New("encode Server identity rotation chain failed or exceeded its limit")
	}
	if err := writeExclusive(path, append(document, '\n')); err != nil {
		return nil, err
	}
	return chain, nil
}

func (s *Signer) SignResponse(chain *RotationChain, origin, lineageID, challenge string, now time.Time) ([]byte, error) {
	attestation, err := s.Sign(origin, lineageID, challenge, now)
	if err != nil {
		return nil, err
	}
	revision := uint64(1)
	transitions := []string{}
	if chain != nil {
		if chain.origin != origin || chain.lineageID != lineageID || chain.activePrint != s.Fingerprint() || chain.activeKey != s.PublicKey() {
			return nil, errors.New("Server identity rotation chain does not match the active signing context")
		}
		revision = chain.revision
		transitions = make([]string, 0, len(chain.transitions))
		for _, item := range chain.transitions {
			transitions = append(transitions, item.encoded)
		}
	}
	response, err := json.Marshal(Response{
		Format: ResponseFormat, Version: ResponseVersion, Revision: revision,
		Attestation: encode(attestation), Transitions: transitions,
	})
	if err != nil || len(response) > MaxResponseBytes {
		return nil, errors.New("encode Server identity response failed or exceeded its limit")
	}
	return response, nil
}

func VerifyResponse(data []byte, expectedOrigin, expectedChallenge string, now time.Time, pin *Pin) (Verification, uint64, error) {
	if len(data) == 0 || len(data) > MaxResponseBytes {
		return Verification{}, 0, errors.New("Server identity response size is invalid")
	}
	var response Response
	if err := decodeStrict(data, &response); err != nil {
		return Verification{}, 0, fmt.Errorf("decode Server identity response: %w", err)
	}
	if response.Format != ResponseFormat || response.Version != ResponseVersion || response.Revision == 0 || response.Revision > MaxIdentityRevision ||
		len(response.Transitions) != int(response.Revision-1) {
		return Verification{}, 0, errors.New("Server identity response metadata is invalid")
	}
	attestation, err := decodeBounded(response.Attestation, MaxAttestationBytes, "attestation")
	if err != nil {
		return Verification{}, 0, err
	}
	verification, err := Verify(attestation, expectedOrigin, expectedChallenge, now)
	if err != nil {
		return Verification{}, 0, err
	}
	if response.Revision == 1 {
		if pin != nil && verifyPinnedRevision(*pin, verification, 1) != nil {
			return Verification{}, 0, errors.New("Server identity response rolled back or changed the pinned key")
		}
		return verification, 1, nil
	}
	chain, err := validateRotationChain(response.Transitions, nil)
	if err != nil || chain.revision != response.Revision || chain.origin != verification.Origin ||
		chain.lineageID != verification.InstanceLineageID || chain.activePrint != verification.Fingerprint || chain.activeKey != verification.PublicKey {
		return Verification{}, 0, errors.New("Server identity response rotation chain is invalid")
	}
	if pin == nil {
		return verification, response.Revision, nil
	}
	if err := verifyPinnedRotation(*pin, verification, chain, now); err != nil {
		return Verification{}, 0, err
	}
	return verification, response.Revision, nil
}

func validateRotationChain(encoded []string, active *Signer) (*RotationChain, error) {
	if len(encoded) == 0 || len(encoded) >= MaxIdentityRevision {
		return nil, errors.New("Server identity rotation chain length is invalid")
	}
	chain := &RotationChain{transitions: make([]Rotation, 0, len(encoded))}
	for index, item := range encoded {
		rotation, err := parseRotation(item)
		if err != nil {
			return nil, err
		}
		wantRevision := uint64(index + 2)
		if rotation.Revision != wantRevision {
			return nil, errors.New("Server identity rotation revisions are not contiguous from revision 2")
		}
		if index == 0 {
			chain.origin, chain.lineageID = rotation.Origin, rotation.InstanceLineageID
		} else {
			previous := chain.transitions[index-1]
			if rotation.Origin != chain.origin || rotation.InstanceLineageID != chain.lineageID ||
				rotation.PreviousPublicKey != previous.PublicKey || rotation.PreviousFingerprint != previous.Fingerprint {
				return nil, errors.New("Server identity rotation chain continuity is invalid")
			}
		}
		chain.transitions = append(chain.transitions, rotation)
	}
	last := chain.transitions[len(chain.transitions)-1]
	chain.revision, chain.activeKey, chain.activePrint = last.Revision, last.PublicKey, last.Fingerprint
	if active != nil && (chain.activeKey != active.PublicKey() || chain.activePrint != active.Fingerprint()) {
		return nil, errors.New("Server identity rotation chain does not end at the active key")
	}
	return chain, nil
}

func parseRotation(value string) (Rotation, error) {
	envelopeBytes, err := decodeBounded(value, maxRotationBytes, "rotation envelope")
	if err != nil {
		return Rotation{}, err
	}
	var envelope RotationEnvelope
	if err := decodeStrict(envelopeBytes, &envelope); err != nil {
		return Rotation{}, fmt.Errorf("decode Server identity rotation envelope: %w", err)
	}
	if envelope.Format != RotationEnvelopeFormat || envelope.Version != RotationVersion || envelope.Algorithm != Algorithm {
		return Rotation{}, errors.New("Server identity rotation envelope metadata is invalid")
	}
	payloadBytes, err := decodeBounded(envelope.Payload, maxRotationBytes, "rotation payload")
	if err != nil {
		return Rotation{}, err
	}
	var payload RotationPayload
	if err := decodeStrict(payloadBytes, &payload); err != nil {
		return Rotation{}, fmt.Errorf("decode Server identity rotation payload: %w", err)
	}
	canonical, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(canonical, payloadBytes) || payload.Format != RotationPayloadFormat || payload.Version != RotationVersion ||
		payload.Revision < 2 || payload.Revision > MaxIdentityRevision || !ValidLineageID(payload.InstanceLineageID) || payload.NotBefore <= 0 ||
		payload.ExpiresAt <= payload.NotBefore || payload.ExpiresAt-payload.NotBefore > int64(maxRotationLifetime/time.Second) {
		return Rotation{}, errors.New("Server identity rotation payload metadata is invalid")
	}
	if origin, err := ValidateOrigin(payload.Origin); err != nil || origin != payload.Origin {
		return Rotation{}, errors.New("Server identity rotation origin is invalid")
	}
	previousKey, previousErr := decodeExact(payload.PreviousPublicKey, ed25519.PublicKeySize, "previous rotation public key")
	publicKey, publicErr := decodeExact(payload.PublicKey, ed25519.PublicKeySize, "rotation public key")
	signature, signatureErr := decodeExact(envelope.Signature, ed25519.SignatureSize, "rotation signature")
	if previousErr != nil || publicErr != nil || signatureErr != nil || bytes.Equal(previousKey, publicKey) ||
		!ValidFingerprint(payload.PreviousFingerprint) || !ValidFingerprint(payload.Fingerprint) ||
		subtle.ConstantTimeCompare([]byte(Fingerprint(previousKey)), []byte(payload.PreviousFingerprint)) != 1 ||
		subtle.ConstantTimeCompare([]byte(Fingerprint(publicKey)), []byte(payload.Fingerprint)) != 1 ||
		!ed25519.Verify(ed25519.PublicKey(previousKey), rotationSigningPayload(payloadBytes), signature) {
		return Rotation{}, errors.New("Server identity rotation key metadata or signature is invalid")
	}
	return Rotation{
		Origin: payload.Origin, InstanceLineageID: payload.InstanceLineageID, Revision: payload.Revision,
		PreviousPublicKey: payload.PreviousPublicKey, PreviousFingerprint: payload.PreviousFingerprint,
		PublicKey: payload.PublicKey, Fingerprint: payload.Fingerprint, NotBefore: payload.NotBefore,
		ExpiresAt: payload.ExpiresAt, encoded: value,
	}, nil
}

func verifyPinnedRevision(pin Pin, verification Verification, revision uint64) error {
	if err := validatePin(pin); err != nil || PinRevision(pin) != revision || pin.Origin != verification.Origin ||
		pin.InstanceLineageID != verification.InstanceLineageID || pin.Fingerprint != verification.Fingerprint || pin.PublicKey != verification.PublicKey {
		return errors.New("Server identity does not match the pinned revision")
	}
	return nil
}

func verifyPinnedRotation(pin Pin, verification Verification, chain *RotationChain, now time.Time) error {
	if err := validatePin(pin); err != nil || pin.Origin != verification.Origin || pin.InstanceLineageID != verification.InstanceLineageID {
		return errors.New("Server identity rotation does not match the pinned origin or lineage")
	}
	pinnedRevision := PinRevision(pin)
	if chain.revision < pinnedRevision {
		return errors.New("Server identity rotation revision rolled back")
	}
	if chain.revision == pinnedRevision {
		return verifyPinnedRevision(pin, verification, pinnedRevision)
	}
	start := int(pinnedRevision - 1)
	if start < 0 || start >= len(chain.transitions) {
		return errors.New("Server identity rotation chain does not contain the pinned revision")
	}
	first := chain.transitions[start]
	if first.PreviousPublicKey != pin.PublicKey || first.PreviousFingerprint != pin.Fingerprint {
		return errors.New("Server identity rotation chain does not continue from the pinned key")
	}
	nowUnix := now.UTC().Unix()
	for _, item := range chain.transitions[start:] {
		if nowUnix < item.NotBefore || nowUnix > item.ExpiresAt {
			return errors.New("Server identity rotation authorization is not currently valid")
		}
	}
	return nil
}

func rotationSigningPayload(payload []byte) []byte {
	result := make([]byte, 0, len(rotationSignatureDomain)+len(payload))
	result = append(result, rotationSignatureDomain...)
	return append(result, payload...)
}
