package teampolicyplan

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
	"runtime"
	"time"
)

const (
	SignatureFormat                 = "openfield-team-host-policy-plan-signature"
	SignatureVersion                = 1
	SignatureStatementFormat        = "openfield-team-host-policy-plan-signature-statement"
	SignatureStatementVersion       = 1
	SignatureAlgorithm              = "Ed25519"
	SignaturePayloadContract        = "exact compact JSON bytes of team Host policy plan signature statement"
	SignatureSigningKeyFormat       = "openfield-team-host-policy-plan-signing-key"
	SignatureTrustKeyFormat         = "openfield-team-host-policy-plan-trust-key"
	SignatureKeyVersion             = 1
	DefaultSignatureTTL             = time.Hour
	MinSignatureTTL                 = 5 * time.Minute
	MaxSignatureTTL                 = 24 * time.Hour
	SignatureMaxFutureSkew          = 5 * time.Minute
	MaxSignatureBytes         int64 = 16 << 10
	MaxSignatureTrustKeys           = 8

	maxSignatureKeyBytes int64 = 4096
	signatureDomain            = "openfield-team-host-policy-plan-signature-v1\x00"
	signatureKeyIDDomain       = "openfield-team-host-policy-plan-ed25519-key-v1\x00"
)

var (
	ErrInvalidSignature      = errors.New("team Host policy plan signature is invalid")
	ErrSignatureExpired      = errors.New("team Host policy plan signature is expired")
	ErrUntrustedSignatureKey = errors.New("team Host policy plan signature key is not trusted")
)

type signatureSigningKeyFile struct {
	Format      string    `json:"format"`
	Version     int       `json:"version"`
	Algorithm   string    `json:"algorithm"`
	KeyID       string    `json:"keyId"`
	CreatedAt   time.Time `json:"createdAt"`
	PrivateSeed string    `json:"privateSeed"`
}

// SignatureTrustKey is an independently distributed public authorization
// key. It is deliberately incompatible with runtime-policy, audit, release,
// Agent and Viewer key files.
type SignatureTrustKey struct {
	Format    string    `json:"format"`
	Version   int       `json:"version"`
	Algorithm string    `json:"algorithm"`
	KeyID     string    `json:"keyId"`
	CreatedAt time.Time `json:"createdAt"`
	PublicKey string    `json:"publicKey"`

	decoded ed25519.PublicKey
}

// SignatureSigner owns one offline plan-authorization private key.
type SignatureSigner struct {
	keyID      string
	createdAt  time.Time
	privateKey ed25519.PrivateKey
}

type signatureStatement struct {
	Format         string    `json:"format"`
	Version        int       `json:"version"`
	FileSHA256     string    `json:"fileSha256"`
	PoliciesSHA256 string    `json:"policiesSha256"`
	InstanceDigest string    `json:"instanceDigest"`
	TargetCount    int       `json:"targetCount"`
	SignedAt       time.Time `json:"signedAt"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

type signatureEnvelope struct {
	Format    string                     `json:"format"`
	Version   int                        `json:"version"`
	Payload   json.RawMessage            `json:"payload"`
	Signature signatureEnvelopeSignature `json:"signature"`
}

type signatureEnvelopeSignature struct {
	Algorithm     string `json:"algorithm"`
	KeyID         string `json:"keyId"`
	Payload       string `json:"payload"`
	PayloadSHA256 string `json:"payloadSha256"`
	Value         string `json:"value"`
}

// SignatureAuthentication is non-secret verification evidence. It proves
// only that one independently trusted private key signed the exact canonical
// plan during the stated validity interval.
type SignatureAuthentication struct {
	Format          string    `json:"format"`
	Version         int       `json:"version"`
	FileSHA256      string    `json:"fileSha256"`
	PoliciesSHA256  string    `json:"policiesSha256"`
	InstanceDigest  string    `json:"instanceDigest"`
	TargetCount     int       `json:"targetCount"`
	SignedAt        time.Time `json:"signedAt"`
	ExpiresAt       time.Time `json:"expiresAt"`
	SignatureSHA256 string    `json:"signatureSha256"`
	SigningKeyID    string    `json:"signingKeyId"`
}

func (signer *SignatureSigner) KeyID() string {
	if signer == nil {
		return ""
	}
	return signer.keyID
}

func (signer *SignatureSigner) CreatedAt() time.Time {
	if signer == nil {
		return time.Time{}
	}
	return signer.createdAt
}

func (signer *SignatureSigner) TrustKey() SignatureTrustKey {
	if signer == nil || len(signer.privateKey) != ed25519.PrivateKeySize {
		return SignatureTrustKey{}
	}
	publicKey := append(ed25519.PublicKey(nil), signer.privateKey.Public().(ed25519.PublicKey)...)
	return SignatureTrustKey{
		Format: SignatureTrustKeyFormat, Version: SignatureKeyVersion, Algorithm: SignatureAlgorithm,
		KeyID: signer.keyID, CreatedAt: signer.createdAt,
		PublicKey: base64.RawURLEncoding.EncodeToString(publicKey), decoded: publicKey,
	}
}

func (key SignatureTrustKey) Valid() bool {
	if key.Format != SignatureTrustKeyFormat || key.Version != SignatureKeyVersion || key.Algorithm != SignatureAlgorithm ||
		!canonicalSignatureTime(key.CreatedAt) || len(key.decoded) != ed25519.PublicKeySize {
		return false
	}
	decoded, err := decodeSignatureBase64URL(key.PublicKey, ed25519.PublicKeySize)
	return err == nil && subtle.ConstantTimeCompare(decoded, key.decoded) == 1 && key.KeyID == signatureKeyID(key.decoded)
}

func (key SignatureTrustKey) PublicJSON() ([]byte, error) {
	if !key.Valid() {
		return nil, errors.New("team Host policy plan trust key is invalid")
	}
	copyKey := key
	copyKey.decoded = nil
	return marshalSignatureFile(copyKey)
}

// GenerateSignatureKeyPair exclusively creates one owner-only private seed
// and one public trust anchor. Existing or partially named targets are never
// overwritten.
func GenerateSignatureKeyPair(privatePath, publicPath string, now time.Time) (SignatureTrustKey, error) {
	if err := validateSignatureKeyOutputPaths(privatePath, publicPath); err != nil {
		return SignatureTrustKey{}, err
	}
	createdAt := now.UTC().Truncate(time.Second)
	if !canonicalSignatureTime(createdAt) {
		return SignatureTrustKey{}, errors.New("team Host policy plan signing key creation time is invalid")
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SignatureTrustKey{}, fmt.Errorf("generate team Host policy plan signing key: %w", err)
	}
	defer zeroSignatureBytes(privateKey)
	keyID := signatureKeyID(publicKey)
	privateDocument := signatureSigningKeyFile{
		Format: SignatureSigningKeyFormat, Version: SignatureKeyVersion, Algorithm: SignatureAlgorithm,
		KeyID: keyID, CreatedAt: createdAt, PrivateSeed: base64.RawURLEncoding.EncodeToString(privateKey.Seed()),
	}
	publicDocument := SignatureTrustKey{
		Format: SignatureTrustKeyFormat, Version: SignatureKeyVersion, Algorithm: SignatureAlgorithm,
		KeyID: keyID, CreatedAt: createdAt, PublicKey: base64.RawURLEncoding.EncodeToString(publicKey),
	}
	privateJSON, err := marshalSignatureFile(privateDocument)
	if err != nil {
		return SignatureTrustKey{}, err
	}
	publicJSON, err := marshalSignatureFile(publicDocument)
	if err != nil {
		return SignatureTrustKey{}, err
	}
	if err := writeExclusiveSignaturePair(privatePath, privateJSON, publicPath, publicJSON); err != nil {
		return SignatureTrustKey{}, err
	}
	publicDocument.decoded = append(ed25519.PublicKey(nil), publicKey...)
	return publicDocument, nil
}

func LoadSignatureSigner(path string) (*SignatureSigner, error) {
	payload, err := readStrictSignatureKeyFile(path, true)
	if err != nil {
		return nil, err
	}
	var document signatureSigningKeyFile
	if err := decodeCanonicalSignatureFile(payload, &document); err != nil {
		return nil, fmt.Errorf("decode team Host policy plan signing key: %w", err)
	}
	if document.Format != SignatureSigningKeyFormat || document.Version != SignatureKeyVersion ||
		document.Algorithm != SignatureAlgorithm || !canonicalSignatureTime(document.CreatedAt) {
		return nil, errors.New("team Host policy plan signing key metadata is invalid")
	}
	seed, err := decodeSignatureBase64URL(document.PrivateSeed, ed25519.SeedSize)
	if err != nil {
		return nil, errors.New("team Host policy plan private seed is invalid")
	}
	defer zeroSignatureBytes(seed)
	privateKey := ed25519.NewKeyFromSeed(seed)
	if document.KeyID != signatureKeyID(privateKey.Public().(ed25519.PublicKey)) {
		zeroSignatureBytes(privateKey)
		return nil, errors.New("team Host policy plan signing key ID does not match its public key")
	}
	return &SignatureSigner{keyID: document.KeyID, createdAt: document.CreatedAt, privateKey: privateKey}, nil
}

func ReadSignatureTrustKey(path string) (SignatureTrustKey, error) {
	payload, err := readStrictSignatureKeyFile(path, false)
	if err != nil {
		return SignatureTrustKey{}, err
	}
	var document SignatureTrustKey
	if err := decodeCanonicalSignatureFile(payload, &document); err != nil {
		return SignatureTrustKey{}, fmt.Errorf("decode team Host policy plan trust key: %w", err)
	}
	publicKey, err := decodeSignatureBase64URL(document.PublicKey, ed25519.PublicKeySize)
	if err != nil || document.Format != SignatureTrustKeyFormat || document.Version != SignatureKeyVersion ||
		document.Algorithm != SignatureAlgorithm || !canonicalSignatureTime(document.CreatedAt) || document.KeyID != signatureKeyID(publicKey) {
		return SignatureTrustKey{}, errors.New("team Host policy plan trust key is invalid")
	}
	document.decoded = ed25519.PublicKey(publicKey)
	return document, nil
}

// Sign creates a separate canonical signature file without changing the plan
// bytes. The validity interval is intentionally short and bounded.
func (signer *SignatureSigner) Sign(plan []byte, now time.Time, ttl time.Duration) ([]byte, SignatureAuthentication, error) {
	if signer == nil || len(signer.privateKey) != ed25519.PrivateKeySize || signer.keyID == "" ||
		ttl < MinSignatureTTL || ttl > MaxSignatureTTL || ttl%time.Second != 0 {
		return nil, SignatureAuthentication{}, ErrInvalidSignature
	}
	verification, err := Verify(plan)
	if err != nil {
		return nil, SignatureAuthentication{}, fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	signedAt := now.UTC().Truncate(time.Second)
	if !canonicalSignatureTime(signedAt) {
		return nil, SignatureAuthentication{}, ErrInvalidSignature
	}
	statement := signatureStatement{
		Format: SignatureStatementFormat, Version: SignatureStatementVersion,
		FileSHA256: verification.FileSHA256, PoliciesSHA256: verification.PoliciesSHA256,
		InstanceDigest: verification.InstanceDigest, TargetCount: verification.TargetCount,
		SignedAt: signedAt, ExpiresAt: signedAt.Add(ttl),
	}
	payload, err := json.Marshal(statement)
	if err != nil {
		return nil, SignatureAuthentication{}, err
	}
	payloadDigest := sha256.Sum256(payload)
	signature := ed25519.Sign(signer.privateKey, signatureMessage(payload))
	envelope := signatureEnvelope{
		Format: SignatureFormat, Version: SignatureVersion, Payload: payload,
		Signature: signatureEnvelopeSignature{
			Algorithm: SignatureAlgorithm, KeyID: signer.keyID, Payload: SignaturePayloadContract,
			PayloadSHA256: hex.EncodeToString(payloadDigest[:]), Value: base64.RawURLEncoding.EncodeToString(signature),
		},
	}
	envelopePayload, err := marshalSignatureFile(envelope)
	if err != nil {
		return nil, SignatureAuthentication{}, err
	}
	authentication, err := VerifySignature(plan, envelopePayload, []SignatureTrustKey{signer.TrustKey()}, signedAt)
	if err != nil {
		return nil, SignatureAuthentication{}, fmt.Errorf("verify newly signed team Host policy plan: %w", err)
	}
	return envelopePayload, authentication, nil
}

// VerifySignature verifies the canonical plan first, then authenticates the
// separate envelope with independently supplied trust anchors and local time.
func VerifySignature(plan, signatureFile []byte, trusted []SignatureTrustKey, now time.Time) (SignatureAuthentication, error) {
	verification, err := Verify(plan)
	if err != nil {
		return SignatureAuthentication{}, fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	var envelope signatureEnvelope
	if err := decodeCanonicalSignatureFile(signatureFile, &envelope); err != nil {
		return SignatureAuthentication{}, fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	if envelope.Format != SignatureFormat || envelope.Version != SignatureVersion || len(envelope.Payload) == 0 ||
		envelope.Signature.Algorithm != SignatureAlgorithm || envelope.Signature.Payload != SignaturePayloadContract || envelope.Signature.KeyID == "" {
		return SignatureAuthentication{}, ErrInvalidSignature
	}
	var statement signatureStatement
	if err := decodeCanonicalSignatureValue(envelope.Payload, &statement); err != nil {
		return SignatureAuthentication{}, fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	if statement.Format != SignatureStatementFormat || statement.Version != SignatureStatementVersion ||
		statement.FileSHA256 != verification.FileSHA256 || statement.PoliciesSHA256 != verification.PoliciesSHA256 ||
		statement.InstanceDigest != verification.InstanceDigest || statement.TargetCount != verification.TargetCount ||
		!canonicalSignatureTime(statement.SignedAt) || !canonicalSignatureTime(statement.ExpiresAt) ||
		statement.ExpiresAt.Sub(statement.SignedAt) < MinSignatureTTL || statement.ExpiresAt.Sub(statement.SignedAt) > MaxSignatureTTL {
		return SignatureAuthentication{}, ErrInvalidSignature
	}
	current := now.UTC()
	if now.IsZero() || statement.SignedAt.After(current.Add(SignatureMaxFutureSkew)) {
		return SignatureAuthentication{}, ErrInvalidSignature
	}
	if !statement.ExpiresAt.After(current) {
		return SignatureAuthentication{}, ErrSignatureExpired
	}
	payloadDigest := sha256.Sum256(envelope.Payload)
	if envelope.Signature.PayloadSHA256 != hex.EncodeToString(payloadDigest[:]) {
		return SignatureAuthentication{}, ErrInvalidSignature
	}
	signature, err := decodeSignatureBase64URL(envelope.Signature.Value, ed25519.SignatureSize)
	if err != nil {
		return SignatureAuthentication{}, ErrInvalidSignature
	}
	publicKey, err := trustedSignaturePublicKey(envelope.Signature.KeyID, trusted)
	if err != nil {
		return SignatureAuthentication{}, err
	}
	if !ed25519.Verify(publicKey, signatureMessage(envelope.Payload), signature) {
		return SignatureAuthentication{}, ErrInvalidSignature
	}
	return SignatureAuthentication{
		Format: envelope.Format, Version: envelope.Version, FileSHA256: statement.FileSHA256,
		PoliciesSHA256: statement.PoliciesSHA256, InstanceDigest: statement.InstanceDigest,
		TargetCount: statement.TargetCount, SignedAt: statement.SignedAt, ExpiresAt: statement.ExpiresAt,
		SignatureSHA256: signatureSHA256(signatureFile), SigningKeyID: envelope.Signature.KeyID,
	}, nil
}

// WriteSignatureFile exclusively writes already generated canonical signature
// bytes. It never replaces an existing review artifact.
func WriteSignatureFile(path string, payload []byte) error {
	var envelope signatureEnvelope
	if path == "" || path != filepath.Clean(path) || path == "." {
		return errors.New("team Host policy plan signature output path must be a non-empty clean path")
	}
	if err := decodeCanonicalSignatureFile(payload, &envelope); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("create team Host policy plan signature: %w", err)
	}
	created := true
	defer func() {
		_ = file.Close()
		if created {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(payload); err != nil {
		return fmt.Errorf("write team Host policy plan signature: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync team Host policy plan signature: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close team Host policy plan signature: %w", err)
	}
	if err := syncSignatureDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	created = false
	return nil
}

func trustedSignaturePublicKey(keyID string, trusted []SignatureTrustKey) (ed25519.PublicKey, error) {
	if len(trusted) == 0 {
		return nil, ErrUntrustedSignatureKey
	}
	if len(trusted) > MaxSignatureTrustKeys {
		return nil, fmt.Errorf("%w: at most %d keys are accepted", ErrUntrustedSignatureKey, MaxSignatureTrustKeys)
	}
	seen := make(map[string]struct{}, len(trusted))
	var match ed25519.PublicKey
	for _, key := range trusted {
		if !key.Valid() {
			return nil, ErrUntrustedSignatureKey
		}
		if _, duplicate := seen[key.KeyID]; duplicate {
			return nil, ErrUntrustedSignatureKey
		}
		seen[key.KeyID] = struct{}{}
		if key.KeyID == keyID {
			match = key.decoded
		}
	}
	if len(match) != ed25519.PublicKeySize {
		return nil, ErrUntrustedSignatureKey
	}
	return match, nil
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

func signatureKeyID(publicKey []byte) string {
	digest := sha256.New()
	_, _ = digest.Write([]byte(signatureKeyIDDomain))
	_, _ = digest.Write(publicKey)
	return "ed25519-" + base64.RawURLEncoding.EncodeToString(digest.Sum(nil))
}

func signatureSHA256(payload []byte) string {
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:])
}

func decodeSignatureBase64URL(value string, size int) ([]byte, error) {
	if value == "" || bytes.ContainsRune([]byte(value), '=') {
		return nil, errors.New("invalid base64url value")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != size || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("invalid base64url value")
	}
	return decoded, nil
}

func marshalSignatureFile(value any) ([]byte, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return append(payload, '\n'), nil
}

func decodeCanonicalSignatureValue(payload []byte, target any) error {
	if len(payload) == 0 || int64(len(payload)) > MaxSignatureBytes {
		return errors.New("team Host policy plan signature JSON size is invalid")
	}
	if err := decodeStrict(payload, target); err != nil {
		return err
	}
	canonical, err := json.Marshal(target)
	if err != nil || !bytes.Equal(payload, canonical) {
		return errors.New("team Host policy plan signature JSON is not canonical")
	}
	return nil
}

func decodeCanonicalSignatureFile(payload []byte, target any) error {
	if len(payload) == 0 || int64(len(payload)) > MaxSignatureBytes {
		return errors.New("team Host policy plan signature file size is invalid")
	}
	if err := decodeStrict(payload, target); err != nil {
		return err
	}
	canonical, err := marshalSignatureFile(target)
	if err != nil || !bytes.Equal(payload, canonical) {
		return errors.New("team Host policy plan signature file is not canonical")
	}
	return nil
}

func canonicalSignatureTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond() == 0 && value.Year() >= 2000
}

func readStrictSignatureKeyFile(path string, private bool) ([]byte, error) {
	if path == "" || path != filepath.Clean(path) || path == "." {
		return nil, errors.New("team Host policy plan key path must be a non-empty clean path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect team Host policy plan key file: %w", err)
	}
	if !info.Mode().IsRegular() || (private && runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) ||
		info.Size() < 1 || info.Size() > maxSignatureKeyBytes {
		return nil, errors.New("team Host policy plan key file type, permissions, or size is invalid")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open team Host policy plan key file: %w", err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) ||
		(private && runtime.GOOS != "windows" && opened.Mode().Perm()&0o077 != 0) {
		return nil, errors.New("team Host policy plan key file changed while opening")
	}
	payload, err := io.ReadAll(io.LimitReader(file, maxSignatureKeyBytes+1))
	if err != nil || int64(len(payload)) > maxSignatureKeyBytes {
		return nil, errors.New("read team Host policy plan key file failed or exceeded its limit")
	}
	return payload, nil
}

func validateSignatureKeyOutputPaths(privatePath, publicPath string) error {
	if privatePath == "" || publicPath == "" || privatePath != filepath.Clean(privatePath) || publicPath != filepath.Clean(publicPath) ||
		privatePath == "." || publicPath == "." {
		return errors.New("team Host policy plan private and public key paths must be non-empty clean paths")
	}
	privateAbsolute, err := filepath.Abs(privatePath)
	if err != nil {
		return err
	}
	publicAbsolute, err := filepath.Abs(publicPath)
	if err != nil {
		return err
	}
	if privateAbsolute == publicAbsolute {
		return errors.New("team Host policy plan private and public key paths must differ")
	}
	return nil
}

func writeExclusiveSignaturePair(privatePath string, privatePayload []byte, publicPath string, publicPayload []byte) error {
	privateFile, err := os.OpenFile(privatePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create team Host policy plan signing key: %w", err)
	}
	privateCreated, publicCreated := true, false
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
		return fmt.Errorf("create team Host policy plan trust key: %w", err)
	}
	publicCreated = true
	if _, err := privateFile.Write(privatePayload); err != nil {
		return err
	}
	if _, err := publicFile.Write(publicPayload); err != nil {
		return err
	}
	if err := privateFile.Sync(); err != nil {
		return err
	}
	if err := publicFile.Sync(); err != nil {
		return err
	}
	if err := privateFile.Close(); err != nil {
		return err
	}
	if err := publicFile.Close(); err != nil {
		return err
	}
	if err := syncSignatureDirectory(filepath.Dir(privatePath)); err != nil {
		return err
	}
	if filepath.Dir(privatePath) != filepath.Dir(publicPath) {
		if err := syncSignatureDirectory(filepath.Dir(publicPath)); err != nil {
			return err
		}
	}
	privateCreated, publicCreated = false, false
	return nil
}

func syncSignatureDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

func zeroSignatureBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
