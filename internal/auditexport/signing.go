package auditexport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	SignedFormat             = "openfield-audit-signed-export"
	SignedVersion            = 1
	SignatureAlgorithm       = "Ed25519"
	SignaturePayloadContract = "exact UTF-8 bytes of payload JSON value"
	SigningKeyFormat         = "openfield-audit-signing-key"
	TrustKeyFormat           = "openfield-audit-trust-key"
	SigningKeyVersion        = 1
	maxAuditKeyFileBytes     = 4096
	signatureDomain          = "openfield-audit-signed-export-v1\x00"
	keyIDDomain              = "openfield-audit-ed25519-key-v1\x00"
)

type signingKeyFile struct {
	Format      string    `json:"format"`
	Version     int       `json:"version"`
	Algorithm   string    `json:"algorithm"`
	KeyID       string    `json:"keyId"`
	CreatedAt   time.Time `json:"createdAt"`
	PrivateSeed string    `json:"privateSeed"`
}

// TrustKey is an out-of-band trust anchor for signed audit exports. The
// public key is deliberately not learned from an export being verified.
type TrustKey struct {
	Format    string    `json:"format"`
	Version   int       `json:"version"`
	Algorithm string    `json:"algorithm"`
	KeyID     string    `json:"keyId"`
	CreatedAt time.Time `json:"createdAt"`
	PublicKey string    `json:"publicKey"`

	decoded ed25519.PublicKey
}

// Signer holds one deployment signing identity loaded at process startup.
// Rotation is an explicit new-key plus restart operation; old public trust
// keys remain useful for previously exported files.
type Signer struct {
	keyID      string
	createdAt  time.Time
	privateKey ed25519.PrivateKey
}

// Valid reports whether a TrustKey was fully parsed and its public fields
// still match the decoded Ed25519 key. Callers must not accept a struct that
// was assembled from untrusted JSON without ReadTrustKey validation.
func (k TrustKey) Valid() bool {
	if k.Format != TrustKeyFormat || k.Version != SigningKeyVersion || k.Algorithm != SignatureAlgorithm ||
		k.CreatedAt.IsZero() || len(k.decoded) != ed25519.PublicKeySize {
		return false
	}
	decoded, err := decodeCanonicalBase64URL(k.PublicKey, ed25519.PublicKeySize)
	if err != nil || subtle.ConstantTimeCompare(decoded, k.decoded) != 1 {
		return false
	}
	return k.KeyID == keyIDForPublicKey(k.decoded)
}

type signedEnvelope struct {
	Format    string          `json:"format"`
	Version   int             `json:"version"`
	Payload   json.RawMessage `json:"payload"`
	Signature envelopeSig     `json:"signature"`
}

type envelopeSig struct {
	Algorithm     string `json:"algorithm"`
	KeyID         string `json:"keyId"`
	Payload       string `json:"payload"`
	PayloadSHA256 string `json:"payloadSha256"`
	Value         string `json:"value"`
}

// SignedPayloadVerification is the low-level result of authenticating one
// signed envelope against independently supplied trust. Payload still needs
// a domain-specific strict verifier before it can be adopted.
type SignedPayloadVerification struct {
	Payload            []byte
	FileSHA256         string
	PayloadSHA256      string
	SignatureAlgorithm string
	SignatureKeyID     string
}

func (s *Signer) KeyID() string {
	if s == nil {
		return ""
	}
	return s.keyID
}

func (s *Signer) CreatedAt() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.createdAt
}

// TrustKey returns the public half of this signer. It lets a caller verify
// bytes recovered from an interrupted local write without learning trust from
// the file being recovered.
func (s *Signer) TrustKey() TrustKey {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize {
		return TrustKey{}
	}
	publicKey := append(ed25519.PublicKey(nil), s.privateKey.Public().(ed25519.PublicKey)...)
	return TrustKey{
		Format: TrustKeyFormat, Version: SigningKeyVersion, Algorithm: SignatureAlgorithm,
		KeyID: s.keyID, CreatedAt: s.createdAt, PublicKey: base64.RawURLEncoding.EncodeToString(publicKey),
		decoded: publicKey,
	}
}

// GenerateSigningKeyPair creates an exclusive owner-only private key and a
// public trust file. Neither existing path is overwritten. The pair is
// removed if either file cannot be durably completed.
func GenerateSigningKeyPair(privatePath, publicPath string, now time.Time) (TrustKey, error) {
	if err := validateKeyOutputPaths(privatePath, publicPath); err != nil {
		return TrustKey{}, err
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return TrustKey{}, fmt.Errorf("generate audit signing key: %w", err)
	}
	defer zeroBytes(privateKey)
	createdAt := now.UTC()
	if createdAt.IsZero() {
		return TrustKey{}, errors.New("audit signing key creation time is required")
	}
	keyID := keyIDForPublicKey(publicKey)
	privateDocument := signingKeyFile{
		Format: SigningKeyFormat, Version: SigningKeyVersion, Algorithm: SignatureAlgorithm,
		KeyID: keyID, CreatedAt: createdAt,
		PrivateSeed: base64.RawURLEncoding.EncodeToString(privateKey.Seed()),
	}
	publicDocument := TrustKey{
		Format: TrustKeyFormat, Version: SigningKeyVersion, Algorithm: SignatureAlgorithm,
		KeyID: keyID, CreatedAt: createdAt,
		PublicKey: base64.RawURLEncoding.EncodeToString(publicKey),
	}
	privateJSON, err := json.Marshal(privateDocument)
	if err != nil {
		return TrustKey{}, fmt.Errorf("encode audit signing key: %w", err)
	}
	publicJSON, err := json.Marshal(publicDocument)
	if err != nil {
		return TrustKey{}, fmt.Errorf("encode audit trust key: %w", err)
	}
	privateJSON = append(privateJSON, '\n')
	publicJSON = append(publicJSON, '\n')
	if err := writeExclusiveKeyPair(privatePath, privateJSON, publicPath, publicJSON); err != nil {
		return TrustKey{}, err
	}
	publicDocument.decoded = append(ed25519.PublicKey(nil), publicKey...)
	return publicDocument, nil
}

// EnsureSigningKeyPair creates a pair only when both paths are absent. If
// both already exist, it strictly validates that the private and public files
// describe the same key.
func EnsureSigningKeyPair(privatePath, publicPath string, now time.Time) (TrustKey, bool, error) {
	if err := validateKeyOutputPaths(privatePath, publicPath); err != nil {
		return TrustKey{}, false, err
	}
	privateInfo, privateErr := os.Lstat(privatePath)
	publicInfo, publicErr := os.Lstat(publicPath)
	privateMissing := errors.Is(privateErr, os.ErrNotExist)
	publicMissing := errors.Is(publicErr, os.ErrNotExist)
	switch {
	case privateMissing && publicMissing:
		key, err := GenerateSigningKeyPair(privatePath, publicPath, now)
		return key, err == nil, err
	case privateErr != nil:
		return TrustKey{}, false, fmt.Errorf("inspect audit signing key: %w", privateErr)
	case publicErr != nil:
		return TrustKey{}, false, fmt.Errorf("inspect audit trust key: %w", publicErr)
	case privateInfo == nil || publicInfo == nil:
		return TrustKey{}, false, errors.New("audit key pair is incomplete")
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		return TrustKey{}, false, err
	}
	trust, err := ReadTrustKey(publicPath)
	if err != nil {
		return TrustKey{}, false, err
	}
	if signer.KeyID() != trust.KeyID {
		return TrustKey{}, false, errors.New("audit signing and trust key files do not match")
	}
	return trust, false, nil
}

func LoadSigner(path string) (*Signer, error) {
	data, err := readStrictKeyFile(path, true)
	if err != nil {
		return nil, err
	}
	var document signingKeyFile
	if err := decodeStrictKeyJSON(data, &document); err != nil {
		return nil, fmt.Errorf("decode audit signing key: %w", err)
	}
	if document.Format != SigningKeyFormat || document.Version != SigningKeyVersion ||
		document.Algorithm != SignatureAlgorithm || document.CreatedAt.IsZero() {
		return nil, errors.New("audit signing key metadata is invalid")
	}
	seed, err := decodeCanonicalBase64URL(document.PrivateSeed, ed25519.SeedSize)
	if err != nil {
		return nil, errors.New("audit signing private seed is invalid")
	}
	defer zeroBytes(seed)
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	if expected := keyIDForPublicKey(publicKey); document.KeyID != expected {
		zeroBytes(privateKey)
		return nil, errors.New("audit signing key ID does not match its public key")
	}
	return &Signer{keyID: document.KeyID, createdAt: document.CreatedAt.UTC(), privateKey: privateKey}, nil
}

func ReadTrustKey(path string) (TrustKey, error) {
	data, err := readStrictKeyFile(path, false)
	if err != nil {
		return TrustKey{}, err
	}
	var document TrustKey
	if err := decodeStrictKeyJSON(data, &document); err != nil {
		return TrustKey{}, fmt.Errorf("decode audit trust key: %w", err)
	}
	if document.Format != TrustKeyFormat || document.Version != SigningKeyVersion ||
		document.Algorithm != SignatureAlgorithm || document.CreatedAt.IsZero() {
		return TrustKey{}, errors.New("audit trust key metadata is invalid")
	}
	publicKey, err := decodeCanonicalBase64URL(document.PublicKey, ed25519.PublicKeySize)
	if err != nil {
		return TrustKey{}, errors.New("audit trust public key is invalid")
	}
	if expected := keyIDForPublicKey(publicKey); document.KeyID != expected {
		return TrustKey{}, errors.New("audit trust key ID does not match its public key")
	}
	document.decoded = ed25519.PublicKey(publicKey)
	return document, nil
}

// PublicJSON returns the portable trust anchor and never includes private key
// material.
func (k TrustKey) PublicJSON() ([]byte, error) {
	copy := k
	copy.decoded = nil
	data, err := json.Marshal(copy)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Wrap signs the exact JSON bytes used as the envelope payload. The public
// key is intentionally omitted, forcing verifiers to use an independently
// pinned TrustKey.
func (s *Signer) Wrap(payload []byte) ([]byte, error) {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize || s.keyID == "" {
		return nil, errors.New("audit signer is not initialized")
	}
	if len(payload) == 0 || !json.Valid(payload) {
		return nil, errors.New("audit signature payload must be one valid JSON value")
	}
	payloadDigest := sha256.Sum256(payload)
	signature := ed25519.Sign(s.privateKey, signatureMessage(payload))
	signatureJSON, err := json.Marshal(envelopeSig{
		Algorithm: SignatureAlgorithm, KeyID: s.keyID, Payload: SignaturePayloadContract,
		PayloadSHA256: hex.EncodeToString(payloadDigest[:]), Value: base64.RawURLEncoding.EncodeToString(signature),
	})
	if err != nil {
		return nil, fmt.Errorf("encode audit signature: %w", err)
	}
	result := make([]byte, 0, len(payload)+len(signatureJSON)+128)
	result = append(result, `{"format":"openfield-audit-signed-export","version":1,"payload":`...)
	result = append(result, payload...)
	result = append(result, `,"signature":`...)
	result = append(result, signatureJSON...)
	result = append(result, '}', '\n')
	return result, nil
}

func verifySignedEnvelope(data []byte, expectedFileDigest string, trusted []TrustKey) (Verification, error) {
	signed, err := VerifySignedPayload(data, trusted)
	if err != nil {
		return Verification{}, err
	}
	envelopePayload := signed.Payload
	var probe struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(envelopePayload, &probe); err != nil {
		return Verification{}, errors.New("signed audit payload format is invalid")
	}
	var verified Verification
	if probe.Format == ArchiveFormat {
		verified, err = verifyArchivePayload(envelopePayload)
	} else if probe.Format == CheckpointFormat {
		verified, err = verifyArchiveCheckpointPayload(envelopePayload)
	} else {
		verified, err = Verify(envelopePayload, "")
	}
	if err != nil {
		return Verification{}, fmt.Errorf("verify signed audit payload: %w", err)
	}
	if verified.Checkpoint && verified.ArchiveSigningKeyID != signed.SignatureKeyID {
		return Verification{}, errors.New("audit archive checkpoint signing key does not match its envelope")
	}
	expectedDigest, normalizedExpected, err := parseExpectedFileDigest(expectedFileDigest)
	if err != nil {
		return Verification{}, err
	}
	fileDigest, err := hex.DecodeString(signed.FileSHA256)
	if err != nil {
		return Verification{}, errors.New("signed audit file digest is invalid")
	}
	if expectedDigest != nil && subtle.ConstantTimeCompare(fileDigest, expectedDigest) != 1 {
		return Verification{}, errors.New("audit file digest does not match the expected value")
	}
	verified.FileSHA256 = signed.FileSHA256
	verified.ExpectedFileSHA256 = normalizedExpected
	verified.Signed = true
	verified.SignatureVerified = true
	verified.SignatureTrusted = true
	verified.SignatureAlgorithm = signed.SignatureAlgorithm
	verified.SignatureKeyID = signed.SignatureKeyID
	verified.PayloadSHA256 = signed.PayloadSHA256
	return verified, nil
}

// VerifySignedPayload authenticates an envelope and returns its exact payload
// bytes. It deliberately does not interpret the payload. Callers must apply a
// strict domain-specific schema and canonical-byte check before adoption.
func VerifySignedPayload(data []byte, trusted []TrustKey) (SignedPayloadVerification, error) {
	if len(data) == 0 {
		return SignedPayloadVerification{}, errors.New("signed audit export is empty")
	}
	if len(data) > MaxBytes {
		return SignedPayloadVerification{}, fmt.Errorf("signed audit export exceeds %d bytes", MaxBytes)
	}
	if !utf8.Valid(data) {
		return SignedPayloadVerification{}, errors.New("signed audit export is not valid UTF-8")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return SignedPayloadVerification{}, err
	}
	var envelope signedEnvelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return SignedPayloadVerification{}, fmt.Errorf("decode signed audit export: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return SignedPayloadVerification{}, errors.New("signed audit export must contain exactly one JSON document")
	}
	if envelope.Format != SignedFormat || envelope.Version != SignedVersion || len(envelope.Payload) == 0 {
		return SignedPayloadVerification{}, errors.New("unsupported signed audit export format or version")
	}
	if envelope.Signature.Algorithm != SignatureAlgorithm || envelope.Signature.Payload != SignaturePayloadContract ||
		envelope.Signature.KeyID == "" {
		return SignedPayloadVerification{}, errors.New("signed audit export signature contract is invalid")
	}
	payloadDigest := sha256.Sum256(envelope.Payload)
	declaredDigest, err := decodeLowerHexDigest(envelope.Signature.PayloadSHA256)
	if err != nil || subtle.ConstantTimeCompare(payloadDigest[:], declaredDigest) != 1 {
		return SignedPayloadVerification{}, errors.New("signed audit payload digest does not match")
	}
	signature, err := decodeCanonicalBase64URL(envelope.Signature.Value, ed25519.SignatureSize)
	if err != nil {
		return SignedPayloadVerification{}, errors.New("signed audit export signature is invalid")
	}
	publicKey, err := trustedPublicKey(envelope.Signature.KeyID, trusted)
	if err != nil {
		return SignedPayloadVerification{}, err
	}
	if !ed25519.Verify(publicKey, signatureMessage(envelope.Payload), signature) {
		return SignedPayloadVerification{}, errors.New("signed audit export signature verification failed")
	}
	fileDigest := sha256.Sum256(data)
	return SignedPayloadVerification{
		Payload: append([]byte(nil), envelope.Payload...), FileSHA256: hex.EncodeToString(fileDigest[:]),
		PayloadSHA256: envelope.Signature.PayloadSHA256, SignatureAlgorithm: SignatureAlgorithm,
		SignatureKeyID: envelope.Signature.KeyID,
	}, nil
}

func trustedPublicKey(keyID string, trusted []TrustKey) (ed25519.PublicKey, error) {
	if len(trusted) == 0 {
		return nil, errors.New("signed audit export requires an independently trusted public key")
	}
	for _, key := range trusted {
		if key.KeyID != keyID {
			continue
		}
		if len(key.decoded) != ed25519.PublicKeySize || keyIDForPublicKey(key.decoded) != key.KeyID {
			return nil, errors.New("audit trust key is invalid")
		}
		return key.decoded, nil
	}
	return nil, fmt.Errorf("no trusted audit public key matches key ID %q", keyID)
}

func signatureMessage(payload []byte) []byte {
	message := make([]byte, 0, len(signatureDomain)+8+len(payload))
	message = append(message, signatureDomain...)
	length := make([]byte, 8)
	binary.BigEndian.PutUint64(length, uint64(len(payload)))
	message = append(message, length...)
	message = append(message, payload...)
	return message
}

func keyIDForPublicKey(publicKey []byte) string {
	digest := sha256.New()
	_, _ = digest.Write([]byte(keyIDDomain))
	_, _ = digest.Write(publicKey)
	return "ed25519-" + base64.RawURLEncoding.EncodeToString(digest.Sum(nil))
}

func decodeCanonicalBase64URL(value string, size int) ([]byte, error) {
	if value == "" || strings.Contains(value, "=") {
		return nil, errors.New("invalid base64url value")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != size || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("invalid base64url value")
	}
	return decoded, nil
}

func decodeStrictKeyJSON(data []byte, target any) error {
	if len(data) == 0 || len(data) > maxAuditKeyFileBytes {
		return errors.New("audit key file size is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("audit key file must contain exactly one JSON document")
	}
	return nil
}

func readStrictKeyFile(path string, private bool) ([]byte, error) {
	if path == "" || path != filepath.Clean(path) || path == "." {
		return nil, errors.New("audit key path must be a non-empty clean path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect audit key file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("audit key path must be a regular file, not a symlink")
	}
	if private && info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("audit signing key file must not be accessible by group or others")
	}
	if info.Size() <= 0 || info.Size() > maxAuditKeyFileBytes {
		return nil, errors.New("audit key file size is invalid")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open audit key file: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect opened audit key file: %w", err)
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return nil, errors.New("audit key file changed while opening")
	}
	if private && openedInfo.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("audit signing key file must not be accessible by group or others")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxAuditKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read audit key file: %w", err)
	}
	if len(data) > maxAuditKeyFileBytes {
		return nil, errors.New("audit key file size is invalid")
	}
	return data, nil
}

func validateKeyOutputPaths(privatePath, publicPath string) error {
	if privatePath == "" || publicPath == "" || privatePath != filepath.Clean(privatePath) ||
		publicPath != filepath.Clean(publicPath) || privatePath == "." || publicPath == "." {
		return errors.New("audit private and public key paths must be non-empty clean paths")
	}
	privateAbs, err := filepath.Abs(privatePath)
	if err != nil {
		return err
	}
	publicAbs, err := filepath.Abs(publicPath)
	if err != nil {
		return err
	}
	if privateAbs == publicAbs {
		return errors.New("audit private and public key paths must be different")
	}
	return nil
}

func writeExclusiveKeyPair(privatePath string, privateJSON []byte, publicPath string, publicJSON []byte) error {
	privateFile, err := os.OpenFile(privatePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create audit signing key: %w", err)
	}
	privateCreated := true
	publicCreated := false
	var publicFile *os.File
	defer func() {
		_ = privateFile.Close()
		if publicFile != nil {
			_ = publicFile.Close()
		}
		if privateCreated {
			_ = os.Remove(privatePath)
		}
		if publicCreated {
			_ = os.Remove(publicPath)
		}
	}()
	publicFile, err = os.OpenFile(publicPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("create audit trust key: %w", err)
	}
	publicCreated = true
	if _, err := privateFile.Write(privateJSON); err != nil {
		return fmt.Errorf("write audit signing key: %w", err)
	}
	if _, err := publicFile.Write(publicJSON); err != nil {
		return fmt.Errorf("write audit trust key: %w", err)
	}
	if err := privateFile.Sync(); err != nil {
		return fmt.Errorf("sync audit signing key: %w", err)
	}
	if err := publicFile.Sync(); err != nil {
		return fmt.Errorf("sync audit trust key: %w", err)
	}
	if err := privateFile.Close(); err != nil {
		return fmt.Errorf("close audit signing key: %w", err)
	}
	if err := publicFile.Close(); err != nil {
		return fmt.Errorf("close audit trust key: %w", err)
	}
	if err := syncParentDirectory(privatePath); err != nil {
		return err
	}
	if filepath.Dir(privatePath) != filepath.Dir(publicPath) {
		if err := syncParentDirectory(publicPath); err != nil {
			return err
		}
	}
	privateCreated = false
	publicCreated = false
	return nil
}

func syncParentDirectory(path string) error {
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open audit key directory: %w", err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync audit key directory: %w", err)
	}
	return nil
}

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
