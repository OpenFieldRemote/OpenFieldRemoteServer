// Package serveridentity implements an independently pinned Server signing
// identity. It is deliberately separate from TLS, database lineage, Agent
// identity, audit signing and team-policy signing.
package serveridentity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	AttestationPath     = "/.well-known/openfield-server-identity"
	KeyFormat           = "openfield-server-identity-key"
	PinFormat           = "openfield-server-identity-pin"
	PinVersion          = 2
	EnvelopeFormat      = "openfield-server-identity-envelope"
	PayloadFormat       = "openfield-server-identity-payload"
	Version             = 1
	Algorithm           = "Ed25519"
	MaxAttestationBytes = 16 << 10
	MaxResponseBytes    = 64 << 10
	MaxIdentityRevision = 16
	attestationLifetime = 30 * time.Second
	clockSkew           = 5 * time.Second
	signatureDomain     = "openfield/server-identity/attestation/v1\x00"
	fingerprintPrefix   = "SHA256:"
	privateFileMaxBytes = 4096
	pinFileMaxBytes     = 4096
)

var (
	challengePattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	fingerprintPattern = regexp.MustCompile(`^SHA256:[A-Za-z0-9_-]{43}$`)
	lineagePattern     = regexp.MustCompile(`^ofi-[A-Za-z0-9_-]{32}$`)
)

type keyFile struct {
	Format      string    `json:"format"`
	Version     int       `json:"version"`
	Algorithm   string    `json:"algorithm"`
	Fingerprint string    `json:"fingerprint"`
	CreatedAt   time.Time `json:"createdAt"`
	PublicKey   string    `json:"publicKey"`
	PrivateSeed string    `json:"privateSeed"`
}

type Signer struct {
	fingerprint string
	createdAt   time.Time
	privateKey  ed25519.PrivateKey
}

type Payload struct {
	Format            string `json:"format"`
	Version           int    `json:"version"`
	Origin            string `json:"origin"`
	InstanceLineageID string `json:"instanceLineageId"`
	Challenge         string `json:"challenge"`
	IssuedAt          int64  `json:"issuedAt"`
	ExpiresAt         int64  `json:"expiresAt"`
	PublicKey         string `json:"publicKey"`
	Fingerprint       string `json:"fingerprint"`
}

type Envelope struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type Verification struct {
	Origin            string `json:"origin"`
	InstanceLineageID string `json:"instanceLineageId"`
	Fingerprint       string `json:"fingerprint"`
	PublicKey         string `json:"publicKey"`
	IssuedAt          int64  `json:"issuedAt"`
	ExpiresAt         int64  `json:"expiresAt"`
}

type Pin struct {
	Format                             string    `json:"format"`
	Version                            int       `json:"version"`
	Algorithm                          string    `json:"algorithm"`
	Origin                             string    `json:"origin"`
	InstanceLineageID                  string    `json:"instanceLineageId"`
	Fingerprint                        string    `json:"fingerprint"`
	PublicKey                          string    `json:"publicKey"`
	Revision                           uint64    `json:"revision,omitempty"`
	PinnedAt                           time.Time `json:"pinnedAt"`
	UpdatedAt                          time.Time `json:"updatedAt,omitempty"`
	RecoveryRootFingerprint            string    `json:"recoveryRootFingerprint,omitempty"`
	RecoveryRootPublicKey              string    `json:"recoveryRootPublicKey,omitempty"`
	RecoveryRootRevision               uint64    `json:"recoveryRootRevision,omitempty"`
	RecoverySequence                   uint64    `json:"recoverySequence,omitempty"`
	RecoveryNotBefore                  int64     `json:"recoveryNotBefore,omitempty"`
	RecoveryExpiresAt                  int64     `json:"recoveryExpiresAt,omitempty"`
	RecoveryApprovalBundleID           string    `json:"recoveryApprovalBundleId,omitempty"`
	RecoveryApprovalThreshold          int       `json:"recoveryApprovalThreshold,omitempty"`
	RecoveryApprovalRevision           uint64    `json:"recoveryApprovalBundleRevision,omitempty"`
	RecoveryApprovalEmergencyBundleID  string    `json:"recoveryApprovalEmergencyBundleId,omitempty"`
	RecoveryApprovalEmergencyThreshold int       `json:"recoveryApprovalEmergencyThreshold,omitempty"`
	RecoveryApprovalEmergencySequence  uint64    `json:"recoveryApprovalEmergencySequence,omitempty"`
}

func GenerateKey(path string, now time.Time) (string, error) {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) || now.IsZero() {
		return "", errors.New("Server identity key requires an absolute path and creation time")
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate Server identity key: %w", err)
	}
	defer zero(privateKey)
	fingerprint := Fingerprint(publicKey)
	document := keyFile{
		Format: KeyFormat, Version: Version, Algorithm: Algorithm, Fingerprint: fingerprint,
		CreatedAt: now.UTC(), PublicKey: encode(publicKey), PrivateSeed: encode(privateKey.Seed()),
	}
	payload, err := json.Marshal(document)
	if err != nil {
		return "", fmt.Errorf("encode Server identity key: %w", err)
	}
	if err := writeExclusive(path, append(payload, '\n')); err != nil {
		return "", err
	}
	return fingerprint, nil
}

func LoadSigner(path string) (*Signer, error) {
	payload, err := readOwnerFile(path, privateFileMaxBytes, "Server identity key")
	if err != nil {
		return nil, err
	}
	var document keyFile
	if err := decodeStrict(payload, &document); err != nil {
		return nil, fmt.Errorf("decode Server identity key: %w", err)
	}
	if document.Format != KeyFormat || document.Version != Version || document.Algorithm != Algorithm || document.CreatedAt.IsZero() {
		return nil, errors.New("Server identity key metadata is invalid")
	}
	seed, err := decodeExact(document.PrivateSeed, ed25519.SeedSize, "private seed")
	if err != nil {
		return nil, err
	}
	defer zero(seed)
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	if encode(publicKey) != document.PublicKey || subtle.ConstantTimeCompare([]byte(Fingerprint(publicKey)), []byte(document.Fingerprint)) != 1 {
		zero(privateKey)
		return nil, errors.New("Server identity key public metadata does not match its private seed")
	}
	return &Signer{fingerprint: document.Fingerprint, createdAt: document.CreatedAt.UTC(), privateKey: privateKey}, nil
}

func (s *Signer) Fingerprint() string {
	if s == nil {
		return ""
	}
	return s.fingerprint
}

func (s *Signer) CreatedAt() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.createdAt
}

func (s *Signer) PublicKey() string {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize {
		return ""
	}
	return encode(s.privateKey.Public().(ed25519.PublicKey))
}

func (s *Signer) Sign(origin, lineageID, challenge string, now time.Time) ([]byte, error) {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize || !ValidChallenge(challenge) || !ValidLineageID(lineageID) || now.IsZero() {
		return nil, errors.New("Server identity signing context is invalid")
	}
	canonicalOrigin, err := ValidateOrigin(origin)
	if err != nil {
		return nil, err
	}
	publicKey := s.privateKey.Public().(ed25519.PublicKey)
	payload := Payload{
		Format: PayloadFormat, Version: Version, Origin: canonicalOrigin, InstanceLineageID: lineageID,
		Challenge: challenge, IssuedAt: now.UTC().Unix(), ExpiresAt: now.UTC().Add(attestationLifetime).Unix(),
		PublicKey: encode(publicKey), Fingerprint: s.fingerprint,
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	signature := ed25519.Sign(s.privateKey, signingPayload(payloadBytes))
	envelopeBytes, err := json.Marshal(Envelope{
		Format: EnvelopeFormat, Version: Version, Algorithm: Algorithm,
		Payload: encode(payloadBytes), Signature: encode(signature),
	})
	if err != nil {
		return nil, err
	}
	if len(envelopeBytes) > MaxAttestationBytes {
		return nil, errors.New("Server identity attestation is too large")
	}
	return envelopeBytes, nil
}

func Verify(data []byte, expectedOrigin, expectedChallenge string, now time.Time) (Verification, error) {
	if len(data) == 0 || len(data) > MaxAttestationBytes || !ValidChallenge(expectedChallenge) || now.IsZero() {
		return Verification{}, errors.New("Server identity verification context is invalid")
	}
	canonicalOrigin, err := ValidateOrigin(expectedOrigin)
	if err != nil {
		return Verification{}, err
	}
	var envelope Envelope
	if err := decodeStrict(data, &envelope); err != nil {
		return Verification{}, fmt.Errorf("decode Server identity envelope: %w", err)
	}
	if envelope.Format != EnvelopeFormat || envelope.Version != Version || envelope.Algorithm != Algorithm {
		return Verification{}, errors.New("unsupported Server identity envelope")
	}
	payloadBytes, err := decodeBounded(envelope.Payload, MaxAttestationBytes, "payload")
	if err != nil {
		return Verification{}, err
	}
	var payload Payload
	if err := decodeStrict(payloadBytes, &payload); err != nil {
		return Verification{}, fmt.Errorf("decode Server identity payload: %w", err)
	}
	if payload.Format != PayloadFormat || payload.Version != Version || payload.Origin != canonicalOrigin ||
		payload.Challenge != expectedChallenge || !ValidLineageID(payload.InstanceLineageID) {
		return Verification{}, errors.New("Server identity attestation is not bound to this request")
	}
	if payload.ExpiresAt-payload.IssuedAt != int64(attestationLifetime/time.Second) ||
		now.UTC().Unix() > payload.ExpiresAt || now.UTC().Add(clockSkew).Unix() < payload.IssuedAt {
		return Verification{}, errors.New("Server identity attestation is expired or not yet valid")
	}
	publicKey, err := decodeExact(payload.PublicKey, ed25519.PublicKeySize, "public key")
	if err != nil || !ValidFingerprint(payload.Fingerprint) ||
		subtle.ConstantTimeCompare([]byte(Fingerprint(publicKey)), []byte(payload.Fingerprint)) != 1 {
		return Verification{}, errors.New("Server identity public key and fingerprint do not match")
	}
	signature, err := decodeExact(envelope.Signature, ed25519.SignatureSize, "signature")
	if err != nil || !ed25519.Verify(ed25519.PublicKey(publicKey), signingPayload(payloadBytes), signature) {
		return Verification{}, errors.New("Server identity signature is invalid")
	}
	return Verification{
		Origin: payload.Origin, InstanceLineageID: payload.InstanceLineageID, Fingerprint: payload.Fingerprint,
		PublicKey: payload.PublicKey, IssuedAt: payload.IssuedAt, ExpiresAt: payload.ExpiresAt,
	}, nil
}

func NewChallenge() (string, error) {
	var raw [32]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", fmt.Errorf("generate Server identity challenge: %w", err)
	}
	return encode(raw[:]), nil
}

func ValidChallenge(value string) bool {
	if !challengePattern.MatchString(value) {
		return false
	}
	_, err := decodeExact(value, 32, "challenge")
	return err == nil
}

func ValidFingerprint(value string) bool {
	if !fingerprintPattern.MatchString(value) {
		return false
	}
	_, err := decodeExact(strings.TrimPrefix(value, fingerprintPrefix), sha256.Size, "fingerprint")
	return err == nil
}

func ValidLineageID(value string) bool {
	if !lineagePattern.MatchString(value) {
		return false
	}
	_, err := decodeExact(strings.TrimPrefix(value, "ofi-"), 24, "instance lineage")
	return err == nil
}

func Fingerprint(publicKey []byte) string {
	digest := sha256.Sum256(publicKey)
	return fingerprintPrefix + encode(digest[:])
}

func ValidateOrigin(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > 300 {
		return "", errors.New("Server identity origin length is invalid")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || parsed.Host == "" || parsed.Opaque != "" || parsed.RawQuery != "" || parsed.Fragment != "" ||
		(parsed.Path != "" && parsed.Path != "/") || parsed.Scheme != "https" && parsed.Scheme != "http" {
		return "", errors.New("Server identity origin must be an exact HTTP(S) origin")
	}
	if parsed.Scheme == "http" {
		host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New("plaintext Server identity origin is allowed only on loopback")
		}
	}
	parsed.Path = ""
	canonical := parsed.String()
	if canonical != raw {
		return "", errors.New("Server identity origin is not canonical")
	}
	return canonical, nil
}

func SavePin(path string, verification Verification, expectedFingerprint string, now time.Time) (Pin, error) {
	return SavePinAtRevision(path, verification, 1, expectedFingerprint, now)
}

func SavePinAtRevision(path string, verification Verification, revision uint64, expectedFingerprint string, now time.Time) (Pin, error) {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) || !ValidFingerprint(expectedFingerprint) || now.IsZero() ||
		revision == 0 || revision > MaxIdentityRevision ||
		subtle.ConstantTimeCompare([]byte(verification.Fingerprint), []byte(expectedFingerprint)) != 1 {
		return Pin{}, errors.New("Server identity pin adoption context is invalid")
	}
	pin := Pin{
		Format: PinFormat, Version: PinVersion, Algorithm: Algorithm, Origin: verification.Origin,
		InstanceLineageID: verification.InstanceLineageID, Fingerprint: verification.Fingerprint,
		PublicKey: verification.PublicKey, Revision: revision, PinnedAt: now.UTC(), UpdatedAt: now.UTC(),
	}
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

func AdvancePin(path string, expected Pin, verification Verification, revision uint64, now time.Time) (Pin, bool, error) {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) || now.IsZero() || revision == 0 || revision > MaxIdentityRevision {
		return Pin{}, false, errors.New("Server identity pin advance context is invalid")
	}
	candidate := Pin{
		Format: PinFormat, Version: PinVersion, Algorithm: Algorithm, Origin: verification.Origin,
		InstanceLineageID: verification.InstanceLineageID, Fingerprint: verification.Fingerprint,
		PublicKey: verification.PublicKey, Revision: revision, PinnedAt: expected.PinnedAt.UTC(), UpdatedAt: now.UTC(),
	}
	if err := validatePin(expected); err != nil {
		return Pin{}, false, errors.New("Server identity pin advance would violate the pinned revision")
	}
	if err := validatePin(candidate); err != nil || PinRevision(expected) > revision {
		return Pin{}, false, errors.New("Server identity pin advance would violate the pinned revision")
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
		if current.Version == PinVersion && PinRevision(current) == revision && verifyPinnedRevision(current, verification, revision) == nil {
			return current, false, nil
		}
		return Pin{}, false, errors.New("Server identity pin changed during rotation adoption")
	}
	if current.Version == PinVersion && PinRevision(current) == revision && verifyPinnedRevision(current, verification, revision) == nil {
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

func LoadPin(path string) (Pin, error) {
	payload, err := readOwnerFile(path, pinFileMaxBytes, "Server identity pin")
	if err != nil {
		return Pin{}, err
	}
	var pin Pin
	if err := decodeStrict(payload, &pin); err != nil {
		return Pin{}, fmt.Errorf("decode Server identity pin: %w", err)
	}
	if err := validatePin(pin); err != nil {
		return Pin{}, err
	}
	return pin, nil
}

func VerifyPin(pin Pin, verification Verification) error {
	// Verification must already have passed Verify, including the Ed25519
	// signature and freshness checks. This comparison binds that verified
	// response to the locally stored origin, lineage and full public key.
	if err := validatePin(pin); err != nil {
		return err
	}
	if pin.Origin != verification.Origin || pin.InstanceLineageID != verification.InstanceLineageID ||
		subtle.ConstantTimeCompare([]byte(pin.Fingerprint), []byte(verification.Fingerprint)) != 1 ||
		subtle.ConstantTimeCompare([]byte(pin.PublicKey), []byte(verification.PublicKey)) != 1 {
		return errors.New("Server identity does not match the pinned origin, lineage and key")
	}
	return nil
}

func PinRevision(pin Pin) uint64 {
	return pin.Revision
}

func validatePin(pin Pin) error {
	current := pin.Version == PinVersion && pin.Revision > 0 && pin.Revision <= MaxIdentityRevision && !pin.UpdatedAt.IsZero() &&
		pin.RecoveryRootFingerprint == "" && pin.RecoveryRootPublicKey == "" && pin.RecoveryRootRevision == 0 &&
		pin.RecoverySequence == 0 && pin.RecoveryNotBefore == 0 && pin.RecoveryExpiresAt == 0 &&
		pin.RecoveryApprovalBundleID == "" && pin.RecoveryApprovalThreshold == 0 && pin.RecoveryApprovalRevision == 0 &&
		pin.RecoveryApprovalEmergencyBundleID == "" && pin.RecoveryApprovalEmergencyThreshold == 0 && pin.RecoveryApprovalEmergencySequence == 0
	recovery := pin.Version == RecoveryPinVersion && pin.Revision > 0 && pin.Revision <= MaxIdentityRevision && !pin.UpdatedAt.IsZero() &&
		pin.RecoveryRootRevision == 0 &&
		pin.RecoverySequence > 0 && pin.RecoverySequence <= 1<<53-1 && pin.RecoveryNotBefore > 0 &&
		pin.RecoveryExpiresAt > pin.RecoveryNotBefore && pin.RecoveryExpiresAt-pin.RecoveryNotBefore <= int64(maxRecoveryLifetime/time.Second) &&
		ValidFingerprint(pin.RecoveryRootFingerprint) && pin.RecoveryApprovalBundleID == "" && pin.RecoveryApprovalThreshold == 0 &&
		pin.RecoveryApprovalRevision == 0 && pin.RecoveryApprovalEmergencyBundleID == "" &&
		pin.RecoveryApprovalEmergencyThreshold == 0 && pin.RecoveryApprovalEmergencySequence == 0
	rootRotation := pin.Version == RecoveryRootRotationPinVersion && pin.Revision > 0 && pin.Revision <= MaxIdentityRevision && !pin.UpdatedAt.IsZero() &&
		pin.RecoveryRootRevision >= 2 && pin.RecoveryRootRevision <= MaxRecoveryRootRevision &&
		pin.RecoverySequence > 0 && pin.RecoverySequence <= 1<<53-1 && pin.RecoveryNotBefore > 0 &&
		pin.RecoveryExpiresAt > pin.RecoveryNotBefore && pin.RecoveryExpiresAt-pin.RecoveryNotBefore <= int64(maxRecoveryLifetime/time.Second) &&
		ValidFingerprint(pin.RecoveryRootFingerprint) && pin.RecoveryApprovalBundleID == "" && pin.RecoveryApprovalThreshold == 0 &&
		pin.RecoveryApprovalRevision == 0 && pin.RecoveryApprovalEmergencyBundleID == "" &&
		pin.RecoveryApprovalEmergencyThreshold == 0 && pin.RecoveryApprovalEmergencySequence == 0
	quorum := pin.Version == RecoveryApprovalPinVersion && pin.Revision > 0 && pin.Revision <= MaxIdentityRevision && !pin.UpdatedAt.IsZero() &&
		pin.RecoveryRootRevision >= 1 && pin.RecoveryRootRevision <= MaxRecoveryRootRevision &&
		pin.RecoverySequence > 0 && pin.RecoverySequence <= 1<<53-1 && pin.RecoveryNotBefore > 0 &&
		pin.RecoveryExpiresAt > pin.RecoveryNotBefore && pin.RecoveryExpiresAt-pin.RecoveryNotBefore <= int64(maxRecoveryLifetime/time.Second) &&
		ValidFingerprint(pin.RecoveryRootFingerprint) && ValidFingerprint(pin.RecoveryApprovalBundleID) &&
		pin.RecoveryApprovalThreshold >= 2 && pin.RecoveryApprovalThreshold <= MaxRecoveryApprovalKeys && pin.RecoveryApprovalRevision == 0 &&
		pin.RecoveryApprovalEmergencyBundleID == "" && pin.RecoveryApprovalEmergencyThreshold == 0 && pin.RecoveryApprovalEmergencySequence == 0
	quorumRotation := pin.Version == RecoveryApprovalRotationPinVersion && pin.Revision > 0 && pin.Revision <= MaxIdentityRevision && !pin.UpdatedAt.IsZero() &&
		pin.RecoveryRootRevision >= 1 && pin.RecoveryRootRevision <= MaxRecoveryRootRevision &&
		pin.RecoverySequence > 0 && pin.RecoverySequence <= 1<<53-1 && pin.RecoveryNotBefore > 0 &&
		pin.RecoveryExpiresAt > pin.RecoveryNotBefore && pin.RecoveryExpiresAt-pin.RecoveryNotBefore <= int64(maxRecoveryLifetime/time.Second) &&
		ValidFingerprint(pin.RecoveryRootFingerprint) && ValidFingerprint(pin.RecoveryApprovalBundleID) &&
		pin.RecoveryApprovalThreshold >= 2 && pin.RecoveryApprovalThreshold <= MaxRecoveryApprovalKeys &&
		pin.RecoveryApprovalRevision >= 2 && pin.RecoveryApprovalRevision <= MaxRecoveryApprovalRevision &&
		pin.RecoveryApprovalEmergencyBundleID == "" && pin.RecoveryApprovalEmergencyThreshold == 0 && pin.RecoveryApprovalEmergencySequence == 0
	emergency := pin.Version == RecoveryApprovalEmergencyPinVersion && pin.Revision > 0 && pin.Revision <= MaxIdentityRevision && !pin.UpdatedAt.IsZero() &&
		pin.RecoveryRootRevision >= 1 && pin.RecoveryRootRevision <= MaxRecoveryRootRevision &&
		pin.RecoverySequence > 0 && pin.RecoverySequence <= 1<<53-1 && pin.RecoveryNotBefore > 0 &&
		pin.RecoveryExpiresAt > pin.RecoveryNotBefore && pin.RecoveryExpiresAt-pin.RecoveryNotBefore <= int64(maxRecoveryLifetime/time.Second) &&
		ValidFingerprint(pin.RecoveryRootFingerprint) && ValidFingerprint(pin.RecoveryApprovalBundleID) &&
		pin.RecoveryApprovalThreshold >= 2 && pin.RecoveryApprovalThreshold <= MaxRecoveryApprovalKeys &&
		pin.RecoveryApprovalRevision >= 1 && pin.RecoveryApprovalRevision <= MaxRecoveryApprovalRevision &&
		ValidFingerprint(pin.RecoveryApprovalEmergencyBundleID) && pin.RecoveryApprovalEmergencyBundleID != pin.RecoveryApprovalBundleID &&
		pin.RecoveryApprovalEmergencyThreshold >= 2 && pin.RecoveryApprovalEmergencyThreshold <= MaxRecoveryApprovalKeys &&
		pin.RecoveryApprovalEmergencySequence <= MaxRecoveryApprovalEmergencySequence
	if pin.Format != PinFormat || (!current && !recovery && !rootRotation && !quorum && !quorumRotation && !emergency) || pin.Algorithm != Algorithm || pin.PinnedAt.IsZero() ||
		!ValidLineageID(pin.InstanceLineageID) || !ValidFingerprint(pin.Fingerprint) {
		return errors.New("Server identity pin metadata is invalid")
	}
	if canonical, err := ValidateOrigin(pin.Origin); err != nil || canonical != pin.Origin {
		return errors.New("Server identity pin origin is invalid")
	}
	publicKey, err := decodeExact(pin.PublicKey, ed25519.PublicKeySize, "pinned public key")
	if err != nil || subtle.ConstantTimeCompare([]byte(Fingerprint(publicKey)), []byte(pin.Fingerprint)) != 1 {
		return errors.New("Server identity pin public key and fingerprint do not match")
	}
	if recovery || rootRotation || quorum || quorumRotation || emergency {
		recoveryKey, err := decodeExact(pin.RecoveryRootPublicKey, ed25519.PublicKeySize, "pinned recovery root public key")
		if err != nil || subtle.ConstantTimeCompare([]byte(Fingerprint(recoveryKey)), []byte(pin.RecoveryRootFingerprint)) != 1 {
			return errors.New("Server identity pin recovery root public key and fingerprint do not match")
		}
	}
	return nil
}

func writeReplacing(path string, payload []byte) error {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) {
		return errors.New("Server identity replacement path must be absolute")
	}
	directory := filepath.Dir(path)
	if err := validateOwnerDirectory(directory, "Server identity replacement"); err != nil {
		return err
	}
	var random [12]byte
	if _, err := io.ReadFull(rand.Reader, random[:]); err != nil {
		return fmt.Errorf("generate Server identity replacement staging name: %w", err)
	}
	staging := filepath.Join(directory, "."+filepath.Base(path)+".replace-"+encode(random[:]))
	file, err := os.OpenFile(staging, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create Server identity replacement staging file: %w", err)
	}
	remove := true
	defer func() {
		_ = file.Close()
		if remove {
			_ = os.Remove(staging)
		}
	}()
	if _, err := file.Write(payload); err != nil {
		return fmt.Errorf("write Server identity replacement: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync Server identity replacement: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close Server identity replacement: %w", err)
	}
	if err := replacePinFile(staging, path); err != nil {
		return fmt.Errorf("replace Server identity pin: %w", err)
	}
	remove = false
	return syncIdentityDirectory(directory)
}

func signingPayload(payload []byte) []byte {
	result := make([]byte, 0, len(signatureDomain)+len(payload))
	result = append(result, signatureDomain...)
	return append(result, payload...)
}

func encode(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func decodeExact(value string, length int, label string) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != length || encode(decoded) != value {
		return nil, fmt.Errorf("Server identity %s is invalid", label)
	}
	return decoded, nil
}

func decodeBounded(value string, maximum int, label string) ([]byte, error) {
	if len(value) == 0 || len(value) > base64.RawURLEncoding.EncodedLen(maximum) {
		return nil, fmt.Errorf("Server identity %s size is invalid", label)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) == 0 || len(decoded) > maximum || encode(decoded) != value {
		return nil, fmt.Errorf("Server identity %s is invalid", label)
	}
	return decoded, nil
}

func decodeStrict(data []byte, target any) error {
	if err := rejectAmbiguousJSON(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("expected exactly one JSON value")
	}
	return nil
}

func rejectAmbiguousJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	type frame struct {
		object    bool
		expectKey bool
		keys      map[string]struct{}
	}
	var stack []frame
	markValueConsumed := func() {
		if len(stack) > 0 && stack[len(stack)-1].object && !stack[len(stack)-1].expectKey {
			stack[len(stack)-1].expectKey = true
		}
	}
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch value := token.(type) {
		case json.Delim:
			switch value {
			case '{':
				if len(stack) >= 16 {
					return errors.New("JSON nesting is too deep")
				}
				stack = append(stack, frame{object: true, expectKey: true, keys: map[string]struct{}{}})
			case '[':
				if len(stack) >= 16 {
					return errors.New("JSON nesting is too deep")
				}
				stack = append(stack, frame{})
			case '}', ']':
				if len(stack) == 0 {
					return errors.New("unexpected JSON delimiter")
				}
				stack = stack[:len(stack)-1]
				markValueConsumed()
			}
		case string:
			if len(stack) > 0 && stack[len(stack)-1].object && stack[len(stack)-1].expectKey {
				current := &stack[len(stack)-1]
				if _, exists := current.keys[value]; exists {
					return fmt.Errorf("duplicate JSON field %q", value)
				}
				current.keys[value] = struct{}{}
				current.expectKey = false
			} else {
				markValueConsumed()
			}
		default:
			markValueConsumed()
		}
	}
}

func readOwnerFile(path string, maximum int64, label string) ([]byte, error) {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%s path must be absolute", label)
	}
	if err := validateOwnerDirectory(filepath.Dir(path), label); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", label, err)
	}
	if !privateFileInfo(info) || info.Size() <= 0 || info.Size() > maximum {
		return nil, fmt.Errorf("%s must be a bounded owner-only regular file", label)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", label, err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("%s changed while opening", label)
	}
	payload, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil || int64(len(payload)) > maximum {
		return nil, fmt.Errorf("read %s: invalid size or content", label)
	}
	return payload, nil
}

func writeExclusive(path string, payload []byte) error {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) {
		return errors.New("Server identity output path must be absolute")
	}
	directory := filepath.Dir(path)
	if err := validateOwnerDirectory(directory, "Server identity output"); err != nil {
		return err
	}
	var random [12]byte
	if _, err := io.ReadFull(rand.Reader, random[:]); err != nil {
		return fmt.Errorf("generate Server identity staging name: %w", err)
	}
	staging := filepath.Join(directory, "."+filepath.Base(path)+".tmp-"+encode(random[:]))
	file, err := os.OpenFile(staging, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create Server identity staging file: %w", err)
	}
	installed, complete := false, false
	defer func() {
		_ = file.Close()
		_ = os.Remove(staging)
		if installed && !complete {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(payload); err != nil {
		return fmt.Errorf("write Server identity file: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync Server identity file: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close Server identity file: %w", err)
	}
	if err := os.Link(staging, path); err != nil {
		return fmt.Errorf("install Server identity file without replacement: %w", err)
	}
	installed = true
	if err := syncIdentityDirectory(directory); err != nil {
		return err
	}
	complete = true
	return nil
}

func validateOwnerDirectory(path, label string) error {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !privateDirectoryInfo(info) {
		return fmt.Errorf("%s directory must be an owner-controlled non-symlink directory", label)
	}
	return nil
}

func zero(data []byte) {
	for index := range data {
		data[index] = 0
	}
}
