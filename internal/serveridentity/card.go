package serveridentity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

const (
	IdentityCardFormat        = "openfield-server-identity-card"
	IdentityCardPayloadFormat = "openfield-server-identity-card-payload"
	IdentityCardVersion       = 1
	IdentityCardTLSCAVersion  = 2
	MaxIdentityCardBytes      = 64 << 10
	MaxIdentityCardTLSCABytes = 32 << 10
	identityCardDomain        = "openfield/server-identity/card/v1\x00"
)

type identityCardPayload struct {
	Format            string `json:"format"`
	Version           int    `json:"version"`
	Origin            string `json:"origin"`
	InstanceLineageID string `json:"instanceLineageId"`
	Revision          uint64 `json:"revision"`
	PublicKey         string `json:"publicKey"`
	Fingerprint       string `json:"fingerprint"`
	TLSCAPEM          string `json:"tlsCaPem,omitempty"`
	TLSCAFingerprint  string `json:"tlsCaFingerprint,omitempty"`
}

type identityCardFile struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// IdentityCard is public deployment identity material delivered through an
// independent channel. verified is deliberately unexported so callers cannot
// manufacture a trust anchor by constructing the public fields themselves.
type IdentityCard struct {
	Origin            string `json:"origin"`
	InstanceLineageID string `json:"instanceLineageId"`
	Revision          uint64 `json:"revision"`
	PublicKey         string `json:"publicKey"`
	Fingerprint       string `json:"fingerprint"`
	version           int
	tlsCAPEM          string
	tlsCAFingerprint  string
	verified          bool
}

func SaveIdentityCard(path string, signer *Signer, origin, lineageID string, revision uint64) (IdentityCard, error) {
	card, payload, err := createIdentityCard(signer, origin, lineageID, revision)
	if err != nil {
		return IdentityCard{}, err
	}
	if err := writeExclusive(path, payload); err != nil {
		return IdentityCard{}, err
	}
	return card, nil
}

// SaveIdentityCardWithTLSCA emits a v2 identity card whose signed payload also
// binds a canonical private-CA bundle. The CA is public bootstrap material; it
// never changes an operating-system trust store.
func SaveIdentityCardWithTLSCA(path string, signer *Signer, origin, lineageID string, revision uint64, tlsCAPEM []byte) (IdentityCard, error) {
	card, payload, err := createIdentityCardWithTLSCA(signer, origin, lineageID, revision, tlsCAPEM)
	if err != nil {
		return IdentityCard{}, err
	}
	if err := writeExclusive(path, payload); err != nil {
		return IdentityCard{}, err
	}
	return card, nil
}

func LoadIdentityCard(path string) (IdentityCard, error) {
	payload, err := readOwnerFile(path, MaxIdentityCardBytes, "Server identity card")
	if err != nil {
		return IdentityCard{}, err
	}
	return ParseIdentityCard(payload)
}

func ParseIdentityCard(data []byte) (IdentityCard, error) {
	if len(data) == 0 || len(data) > MaxIdentityCardBytes {
		return IdentityCard{}, errors.New("Server identity card size is invalid")
	}
	var document identityCardFile
	if err := decodeStrict(data, &document); err != nil {
		return IdentityCard{}, fmt.Errorf("decode Server identity card: %w", err)
	}
	canonicalDocument, err := json.Marshal(document)
	if err != nil || !bytes.Equal(data, append(canonicalDocument, '\n')) {
		return IdentityCard{}, errors.New("Server identity card is not canonical")
	}
	if document.Format != IdentityCardFormat || document.Algorithm != Algorithm ||
		document.Version != IdentityCardVersion && document.Version != IdentityCardTLSCAVersion {
		return IdentityCard{}, errors.New("Server identity card metadata is invalid")
	}
	payloadBytes, err := decodeBounded(document.Payload, MaxIdentityCardBytes, "card payload")
	if err != nil {
		return IdentityCard{}, err
	}
	var payload identityCardPayload
	if err := decodeStrict(payloadBytes, &payload); err != nil {
		return IdentityCard{}, fmt.Errorf("decode Server identity card payload: %w", err)
	}
	canonicalPayload, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(payloadBytes, canonicalPayload) {
		return IdentityCard{}, errors.New("Server identity card payload is not canonical")
	}
	if payload.Format != IdentityCardPayloadFormat || payload.Version != document.Version ||
		payload.Revision == 0 || payload.Revision > MaxIdentityRevision || !ValidLineageID(payload.InstanceLineageID) {
		return IdentityCard{}, errors.New("Server identity card payload metadata is invalid")
	}
	if canonical, err := ValidateOrigin(payload.Origin); err != nil || canonical != payload.Origin {
		return IdentityCard{}, errors.New("Server identity card origin is invalid")
	}
	publicKey, err := decodeExact(payload.PublicKey, ed25519.PublicKeySize, "card public key")
	if err != nil || !ValidFingerprint(payload.Fingerprint) ||
		subtle.ConstantTimeCompare([]byte(Fingerprint(publicKey)), []byte(payload.Fingerprint)) != 1 {
		return IdentityCard{}, errors.New("Server identity card public key and fingerprint do not match")
	}
	var tlsCAPEM, tlsCAFingerprint string
	if document.Version == IdentityCardVersion {
		if payload.TLSCAPEM != "" || payload.TLSCAFingerprint != "" {
			return IdentityCard{}, errors.New("Server identity card v1 contains private CA material")
		}
	} else {
		canonicalCA, fingerprint, err := ParseIdentityCardTLSCA([]byte(payload.TLSCAPEM))
		if err != nil || fingerprint != payload.TLSCAFingerprint {
			return IdentityCard{}, errors.New("Server identity card private CA binding is invalid")
		}
		tlsCAPEM, tlsCAFingerprint = string(canonicalCA), fingerprint
	}
	signature, err := decodeExact(document.Signature, ed25519.SignatureSize, "card signature")
	if err != nil || !ed25519.Verify(ed25519.PublicKey(publicKey), identityCardSigningPayload(payloadBytes), signature) {
		return IdentityCard{}, errors.New("Server identity card signature is invalid")
	}
	return IdentityCard{
		Origin: payload.Origin, InstanceLineageID: payload.InstanceLineageID, Revision: payload.Revision,
		PublicKey: payload.PublicKey, Fingerprint: payload.Fingerprint, version: document.Version,
		tlsCAPEM: tlsCAPEM, tlsCAFingerprint: tlsCAFingerprint, verified: true,
	}, nil
}

func (card IdentityCard) Version() int { return card.version }

// TLSCAPEM returns a defensive copy of the signed canonical private-CA bundle.
func (card IdentityCard) TLSCAPEM() []byte { return append([]byte(nil), []byte(card.tlsCAPEM)...) }

func (card IdentityCard) TLSCAFingerprint() string { return card.tlsCAFingerprint }

// Pin creates an in-memory daily-use pin anchor. It performs no I/O and does
// not persist the card; the caller must still verify a fresh online response
// before publishing any current-user pin.
func (card IdentityCard) Pin(now time.Time) (Pin, error) {
	if !card.verified || now.IsZero() {
		return Pin{}, errors.New("Server identity card has not been verified")
	}
	pin := Pin{
		Format: PinFormat, Version: PinVersion, Algorithm: Algorithm, Origin: card.Origin,
		InstanceLineageID: card.InstanceLineageID, Fingerprint: card.Fingerprint, PublicKey: card.PublicKey,
		Revision: card.Revision, PinnedAt: now.UTC(), UpdatedAt: now.UTC(),
	}
	if err := validatePin(pin); err != nil {
		return Pin{}, err
	}
	return pin, nil
}

func createIdentityCard(signer *Signer, origin, lineageID string, revision uint64) (IdentityCard, []byte, error) {
	return createIdentityCardVersion(signer, origin, lineageID, revision, nil)
}

func createIdentityCardWithTLSCA(signer *Signer, origin, lineageID string, revision uint64, tlsCAPEM []byte) (IdentityCard, []byte, error) {
	if len(tlsCAPEM) == 0 {
		return IdentityCard{}, nil, errors.New("Server identity card private CA bundle is empty")
	}
	return createIdentityCardVersion(signer, origin, lineageID, revision, tlsCAPEM)
}

func createIdentityCardVersion(signer *Signer, origin, lineageID string, revision uint64, tlsCAPEM []byte) (IdentityCard, []byte, error) {
	if signer == nil || len(signer.privateKey) != ed25519.PrivateKeySize || revision == 0 || revision > MaxIdentityRevision || !ValidLineageID(lineageID) {
		return IdentityCard{}, nil, errors.New("Server identity card creation context is invalid")
	}
	canonicalOrigin, err := ValidateOrigin(origin)
	if err != nil || canonicalOrigin != origin {
		return IdentityCard{}, nil, errors.New("Server identity card origin is invalid")
	}
	version := IdentityCardVersion
	var canonicalCA []byte
	var caFingerprint string
	if len(tlsCAPEM) > 0 {
		canonicalCA, caFingerprint, err = ParseIdentityCardTLSCA(tlsCAPEM)
		if err != nil {
			return IdentityCard{}, nil, err
		}
		version = IdentityCardTLSCAVersion
	}
	payload := identityCardPayload{
		Format: IdentityCardPayloadFormat, Version: version, Origin: canonicalOrigin,
		InstanceLineageID: lineageID, Revision: revision, PublicKey: signer.PublicKey(), Fingerprint: signer.Fingerprint(),
		TLSCAPEM: string(canonicalCA), TLSCAFingerprint: caFingerprint,
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return IdentityCard{}, nil, err
	}
	document := identityCardFile{
		Format: IdentityCardFormat, Version: version, Algorithm: Algorithm,
		Payload: encode(payloadBytes), Signature: encode(ed25519.Sign(signer.privateKey, identityCardSigningPayload(payloadBytes))),
	}
	documentBytes, err := json.Marshal(document)
	if err != nil || len(documentBytes)+1 > MaxIdentityCardBytes {
		return IdentityCard{}, nil, errors.New("encode Server identity card failed or exceeded its limit")
	}
	return IdentityCard{
		Origin: payload.Origin, InstanceLineageID: payload.InstanceLineageID, Revision: payload.Revision,
		PublicKey: payload.PublicKey, Fingerprint: payload.Fingerprint, version: version,
		tlsCAPEM: string(canonicalCA), tlsCAFingerprint: caFingerprint, verified: true,
	}, append(documentBytes, '\n'), nil
}

// LoadIdentityCardTLSCA reads an owner-only CA file for Admin card export.
func LoadIdentityCardTLSCA(path string) ([]byte, string, error) {
	payload, err := readOwnerFile(path, MaxIdentityCardTLSCABytes, "Server identity card private CA bundle")
	if err != nil {
		return nil, "", err
	}
	return ParseIdentityCardTLSCA(payload)
}

// ParseIdentityCardTLSCA accepts only canonical CERTIFICATE PEM blocks. Every
// certificate must be a CA; filenames, comments and unrelated PEM blocks are
// deliberately excluded from the signed trust material.
func ParseIdentityCardTLSCA(data []byte) ([]byte, string, error) {
	if len(data) == 0 || len(data) > MaxIdentityCardTLSCABytes {
		return nil, "", errors.New("Server identity card private CA bundle size is invalid")
	}
	rest := data
	canonical := make([]byte, 0, len(data))
	seen := make(map[[32]byte]struct{})
	count := 0
	for len(rest) > 0 {
		block, remaining := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, "", errors.New("Server identity card private CA bundle is not canonical certificate PEM")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !certificate.BasicConstraintsValid || !certificate.IsCA ||
			certificate.KeyUsage != 0 && certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, "", errors.New("Server identity card private CA bundle contains a non-CA certificate")
		}
		digest := sha256.Sum256(block.Bytes)
		if _, exists := seen[digest]; exists {
			return nil, "", errors.New("Server identity card private CA bundle contains a duplicate certificate")
		}
		seen[digest] = struct{}{}
		canonical = append(canonical, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})...)
		count++
		if count > 16 {
			return nil, "", errors.New("Server identity card private CA bundle contains too many certificates")
		}
		rest = remaining
	}
	if count == 0 || !bytes.Equal(data, canonical) {
		return nil, "", errors.New("Server identity card private CA bundle is not canonical")
	}
	digest := sha256.Sum256(canonical)
	return canonical, "SHA256:" + encode(digest[:]), nil
}

func identityCardSigningPayload(payload []byte) []byte {
	result := make([]byte, 0, len(identityCardDomain)+len(payload))
	result = append(result, identityCardDomain...)
	return append(result, payload...)
}

// MarshalIdentityCard returns the same canonical signed document as
// SaveIdentityCard without writing public downloads to a temporary file.
func MarshalIdentityCard(signer *Signer, origin, lineage string, revision uint64) ([]byte, error) {
	_, document, err := createIdentityCard(signer, origin, lineage, revision)
	return document, err
}
