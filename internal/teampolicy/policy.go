// Package teampolicy signs and verifies the optional team upper bound applied
// to an Agent's host-local trusted Viewer leases. Its key material and
// signature domain are deliberately independent from audit-export signing.
package teampolicy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

const (
	PolicyVersion           = 2
	OfflineAccessVersion    = 1
	SignatureAlgorithm      = "Ed25519"
	SigningKeyFormat        = "openfield-team-policy-signing-key"
	TrustBundleFormat       = "openfield-team-policy-trust-bundle"
	KeyFileVersion          = 1
	DefaultPolicyTTL        = time.Hour
	MinPolicyTTL            = 5 * time.Minute
	MaxPolicyTTL            = 48 * time.Hour
	DefaultOfflineAccessTTL = time.Hour
	MinOfflineAccessTTL     = 5 * time.Minute
	MaxOfflineAccessTTL     = 8 * time.Hour
	MaxFutureSkew           = 5 * time.Minute

	maxKeyFileBytes              = 16 << 10
	maxTrustedKeys               = 4
	signatureDomain              = "openfield-team-host-policy-v2\x00"
	offlineAccessSignatureDomain = "openfield-offline-account-access-v1\x00"
	keyIDDomain                  = "openfield-team-policy-ed25519-key-v1\x00"
)

var (
	ErrInvalidPolicy        = errors.New("team trust policy is invalid")
	ErrPolicyExpired        = errors.New("team trust policy is expired")
	ErrUntrustedKey         = errors.New("team trust policy signing key is not trusted")
	ErrInvalidOfflineAccess = errors.New("offline account access lease is invalid")
	ErrOfflineAccessExpired = errors.New("offline account access lease is expired")
)

type signingKeyFile struct {
	Format      string    `json:"format"`
	Version     int       `json:"version"`
	Algorithm   string    `json:"algorithm"`
	KeyID       string    `json:"keyId"`
	CreatedAt   time.Time `json:"createdAt"`
	PrivateSeed string    `json:"privateSeed"`
}

// TrustKey is one independently distributed public policy-signing key.
type TrustKey struct {
	KeyID     string    `json:"keyId"`
	CreatedAt time.Time `json:"createdAt"`
	PublicKey string    `json:"publicKey"`

	decoded ed25519.PublicKey
}

// TrustBundle permits staged key rotation: Agents may pin the current and next
// public key before the server switches signers. A bundle never contains
// private material.
type TrustBundle struct {
	Format    string     `json:"format"`
	Version   int        `json:"version"`
	Algorithm string     `json:"algorithm"`
	Keys      []TrustKey `json:"keys"`
}

type Signer struct {
	keyID      string
	privateKey ed25519.PrivateKey
}

// HostCeilings is the complete v2 policy-as-code overlay. It is never a
// remote settings write: the Agent intersects it with host-local settings.
type HostCeilings struct {
	MaxSessionDuration  string
	AllowedCapabilities []string
}

func (s *Signer) KeyID() string {
	if s == nil {
		return ""
	}
	return s.keyID
}

// GenerateKeyPair creates one exclusive owner-only signing key and a public
// one-key trust bundle. Existing files are never overwritten.
func GenerateKeyPair(privatePath, bundlePath string, now time.Time) (TrustBundle, error) {
	if err := validateOutputPaths(privatePath, bundlePath); err != nil {
		return TrustBundle{}, err
	}
	if now.IsZero() {
		return TrustBundle{}, errors.New("team policy key creation time is required")
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return TrustBundle{}, fmt.Errorf("generate team policy signing key: %w", err)
	}
	defer zeroBytes(privateKey)
	createdAt := now.UTC()
	keyID := keyIDForPublicKey(publicKey)
	privateDocument := signingKeyFile{
		Format: SigningKeyFormat, Version: KeyFileVersion, Algorithm: SignatureAlgorithm,
		KeyID: keyID, CreatedAt: createdAt,
		PrivateSeed: base64.RawURLEncoding.EncodeToString(privateKey.Seed()),
	}
	bundle := TrustBundle{
		Format: TrustBundleFormat, Version: KeyFileVersion, Algorithm: SignatureAlgorithm,
		Keys: []TrustKey{{
			KeyID: keyID, CreatedAt: createdAt,
			PublicKey: base64.RawURLEncoding.EncodeToString(publicKey),
			decoded:   append(ed25519.PublicKey(nil), publicKey...),
		}},
	}
	privateJSON, err := json.Marshal(privateDocument)
	if err != nil {
		return TrustBundle{}, err
	}
	publicJSON, err := bundle.PublicJSON()
	if err != nil {
		return TrustBundle{}, err
	}
	if err := writeExclusivePair(privatePath, append(privateJSON, '\n'), bundlePath, publicJSON); err != nil {
		return TrustBundle{}, err
	}
	return bundle, nil
}

// EnsureKeyPair creates a pair only when both paths are absent. Existing
// deployments are strictly validated and may use a multi-key rotation bundle
// as long as it still contains the private signer's public key.
func EnsureKeyPair(privatePath, bundlePath string, now time.Time) (TrustBundle, bool, error) {
	if err := validateOutputPaths(privatePath, bundlePath); err != nil {
		return TrustBundle{}, false, err
	}
	_, privateErr := os.Lstat(privatePath)
	_, bundleErr := os.Lstat(bundlePath)
	privateMissing := errors.Is(privateErr, os.ErrNotExist)
	bundleMissing := errors.Is(bundleErr, os.ErrNotExist)
	if privateMissing && bundleMissing {
		bundle, err := GenerateKeyPair(privatePath, bundlePath, now)
		return bundle, err == nil, err
	}
	if privateErr != nil {
		return TrustBundle{}, false, fmt.Errorf("inspect team policy signing key: %w", privateErr)
	}
	if bundleErr != nil {
		return TrustBundle{}, false, fmt.Errorf("inspect team policy trust bundle: %w", bundleErr)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		return TrustBundle{}, false, err
	}
	bundle, err := ReadTrustBundle(bundlePath)
	if err != nil {
		return TrustBundle{}, false, err
	}
	if !bundle.HasKeyID(signer.KeyID()) {
		return TrustBundle{}, false, errors.New("team policy trust bundle does not contain the signing key")
	}
	return bundle, false, nil
}

// StageRotation validates the active signer and trust bundle, then creates a
// new owner-only private key together with a new, non-overwriting trust bundle
// containing all currently trusted keys plus the candidate. Existing files
// are never modified, so an interrupted staging operation cannot remove the
// active trust path.
func StageRotation(activePrivatePath, activeBundlePath, nextPrivatePath, stagedBundlePath string, now time.Time) (TrustBundle, string, error) {
	if err := validateDistinctPaths(activePrivatePath, activeBundlePath, nextPrivatePath, stagedBundlePath); err != nil {
		return TrustBundle{}, "", err
	}
	if now.IsZero() {
		return TrustBundle{}, "", errors.New("team policy key creation time is required")
	}
	activeSigner, err := LoadSigner(activePrivatePath)
	if err != nil {
		return TrustBundle{}, "", err
	}
	activeBundle, err := ReadTrustBundle(activeBundlePath)
	if err != nil {
		return TrustBundle{}, "", err
	}
	if !activeBundle.HasKeyID(activeSigner.KeyID()) {
		return TrustBundle{}, "", errors.New("team policy trust bundle does not contain the active signing key")
	}
	if len(activeBundle.Keys) >= maxTrustedKeys {
		return TrustBundle{}, "", errors.New("team policy trust bundle is full; retire an inactive key before staging another")
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return TrustBundle{}, "", fmt.Errorf("generate next team policy signing key: %w", err)
	}
	defer zeroBytes(privateKey)
	createdAt := now.UTC()
	nextKeyID := keyIDForPublicKey(publicKey)
	if activeBundle.HasKeyID(nextKeyID) {
		return TrustBundle{}, "", errors.New("generated team policy key already exists in trust bundle")
	}
	privateDocument := signingKeyFile{
		Format: SigningKeyFormat, Version: KeyFileVersion, Algorithm: SignatureAlgorithm,
		KeyID: nextKeyID, CreatedAt: createdAt,
		PrivateSeed: base64.RawURLEncoding.EncodeToString(privateKey.Seed()),
	}
	staged := activeBundle
	staged.Keys = append(append([]TrustKey(nil), activeBundle.Keys...), TrustKey{
		KeyID: nextKeyID, CreatedAt: createdAt,
		PublicKey: base64.RawURLEncoding.EncodeToString(publicKey),
		decoded:   append(ed25519.PublicKey(nil), publicKey...),
	})
	sort.Slice(staged.Keys, func(i, j int) bool { return staged.Keys[i].KeyID < staged.Keys[j].KeyID })
	privateJSON, err := json.Marshal(privateDocument)
	if err != nil {
		return TrustBundle{}, "", err
	}
	publicJSON, err := staged.PublicJSON()
	if err != nil {
		return TrustBundle{}, "", err
	}
	if err := writeExclusivePair(nextPrivatePath, append(privateJSON, '\n'), stagedBundlePath, publicJSON); err != nil {
		return TrustBundle{}, "", err
	}
	return staged, nextKeyID, nil
}

// RetireTrustKey creates a new public bundle without one inactive key. The
// private signer passed here must be present and cannot itself be retired.
// The input bundle remains untouched and the output must not already exist.
func RetireTrustKey(activePrivatePath, bundlePath, retiredKeyID, outputBundlePath string) (TrustBundle, error) {
	if err := validateDistinctPaths(activePrivatePath, bundlePath, outputBundlePath); err != nil {
		return TrustBundle{}, err
	}
	if retiredKeyID == "" {
		return TrustBundle{}, errors.New("retired team policy key ID is required")
	}
	activeSigner, err := LoadSigner(activePrivatePath)
	if err != nil {
		return TrustBundle{}, err
	}
	bundle, err := ReadTrustBundle(bundlePath)
	if err != nil {
		return TrustBundle{}, err
	}
	if !bundle.HasKeyID(activeSigner.KeyID()) {
		return TrustBundle{}, errors.New("team policy trust bundle does not contain the active signing key")
	}
	if retiredKeyID == activeSigner.KeyID() {
		return TrustBundle{}, errors.New("active team policy signing key cannot be retired")
	}
	filtered := bundle
	filtered.Keys = make([]TrustKey, 0, len(bundle.Keys)-1)
	found := false
	for _, key := range bundle.Keys {
		if key.KeyID == retiredKeyID {
			found = true
			continue
		}
		filtered.Keys = append(filtered.Keys, key)
	}
	if !found {
		return TrustBundle{}, errors.New("retired team policy key is not present in trust bundle")
	}
	if len(filtered.Keys) == 0 {
		return TrustBundle{}, errors.New("team policy trust bundle cannot be empty")
	}
	publicJSON, err := filtered.PublicJSON()
	if err != nil {
		return TrustBundle{}, err
	}
	if err := writeExclusivePublicFile(outputBundlePath, publicJSON); err != nil {
		return TrustBundle{}, err
	}
	return filtered, nil
}

func LoadSigner(path string) (*Signer, error) {
	data, err := readStrictFile(path, true)
	if err != nil {
		return nil, err
	}
	var document signingKeyFile
	if err := decodeStrictJSON(data, &document); err != nil {
		return nil, fmt.Errorf("decode team policy signing key: %w", err)
	}
	if document.Format != SigningKeyFormat || document.Version != KeyFileVersion ||
		document.Algorithm != SignatureAlgorithm || document.CreatedAt.IsZero() {
		return nil, errors.New("team policy signing key metadata is invalid")
	}
	seed, err := decodeCanonicalBase64URL(document.PrivateSeed, ed25519.SeedSize)
	if err != nil {
		return nil, errors.New("team policy private seed is invalid")
	}
	defer zeroBytes(seed)
	privateKey := ed25519.NewKeyFromSeed(seed)
	if expected := keyIDForPublicKey(privateKey.Public().(ed25519.PublicKey)); document.KeyID != expected {
		zeroBytes(privateKey)
		return nil, errors.New("team policy signing key ID does not match its public key")
	}
	return &Signer{keyID: document.KeyID, privateKey: privateKey}, nil
}

func ReadTrustBundle(path string) (TrustBundle, error) {
	data, err := readStrictFile(path, false)
	if err != nil {
		return TrustBundle{}, err
	}
	var bundle TrustBundle
	if err := decodeStrictJSON(data, &bundle); err != nil {
		return TrustBundle{}, fmt.Errorf("decode team policy trust bundle: %w", err)
	}
	if bundle.Format != TrustBundleFormat || bundle.Version != KeyFileVersion ||
		bundle.Algorithm != SignatureAlgorithm || len(bundle.Keys) == 0 || len(bundle.Keys) > maxTrustedKeys {
		return TrustBundle{}, errors.New("team policy trust bundle metadata is invalid")
	}
	seen := make(map[string]struct{}, len(bundle.Keys))
	for index := range bundle.Keys {
		key := &bundle.Keys[index]
		publicKey, err := decodeCanonicalBase64URL(key.PublicKey, ed25519.PublicKeySize)
		if err != nil || key.CreatedAt.IsZero() || key.KeyID != keyIDForPublicKey(publicKey) {
			return TrustBundle{}, errors.New("team policy trust key is invalid")
		}
		if _, exists := seen[key.KeyID]; exists {
			return TrustBundle{}, errors.New("team policy trust bundle contains a duplicate key")
		}
		seen[key.KeyID] = struct{}{}
		key.CreatedAt = key.CreatedAt.UTC()
		key.decoded = ed25519.PublicKey(publicKey)
	}
	sort.Slice(bundle.Keys, func(i, j int) bool { return bundle.Keys[i].KeyID < bundle.Keys[j].KeyID })
	return bundle, nil
}

func (b TrustBundle) PublicJSON() ([]byte, error) {
	copyBundle := b
	copyBundle.Keys = append([]TrustKey(nil), b.Keys...)
	for index := range copyBundle.Keys {
		copyBundle.Keys[index].decoded = nil
	}
	data, err := json.Marshal(copyBundle)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func (b TrustBundle) HasKeyID(keyID string) bool {
	_, ok := b.publicKey(keyID)
	return ok
}

// Sign creates a short-lived snapshot for one durable policy revision.
// A disabled snapshot is signed as well, so an unsigned omission cannot lift a
// previously accepted team restriction.
func (s *Signer) Sign(deviceID string, revision int64, enforced bool, maxTrustLease string, now time.Time, ttl time.Duration, ceilings ...HostCeilings) (protocol.TeamTrustPolicy, error) {
	ceiling := HostCeilings{MaxSessionDuration: "manual", AllowedCapabilities: protocol.SessionCapabilities(true, true, true, true, true, true, true, true)}
	if len(ceilings) == 1 {
		ceiling = ceilings[0]
	} else if len(ceilings) > 1 {
		return protocol.TeamTrustPolicy{}, ErrInvalidPolicy
	}
	if !enforced {
		ceiling = HostCeilings{}
	}
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize || s.keyID == "" ||
		!validDeviceID(deviceID) || revision < 1 || now.IsZero() || ttl < MinPolicyTTL || ttl > MaxPolicyTTL ||
		!validPolicyLease(enforced, maxTrustLease) || !validHostCeilings(enforced, ceiling) {
		return protocol.TeamTrustPolicy{}, ErrInvalidPolicy
	}
	policy := protocol.TeamTrustPolicy{
		Version: PolicyVersion, DeviceID: deviceID, Revision: revision, Enforced: enforced,
		MaxTrustLease: maxTrustLease, MaxSessionDuration: ceiling.MaxSessionDuration,
		AllowedCapabilities: append([]string(nil), ceiling.AllowedCapabilities...),
		IssuedAt:            now.UTC().Unix(), ExpiresAt: now.UTC().Add(ttl).Unix(), KeyID: s.keyID,
	}
	policy.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.privateKey, signaturePayload(policy)))
	return policy, nil
}

// Verify authenticates a policy against an independently pinned trust bundle,
// the expected Agent identity, strict time bounds and the signature domain.
func Verify(policy protocol.TeamTrustPolicy, bundle TrustBundle, expectedDeviceID string, now time.Time) error {
	if policy.Version != PolicyVersion || policy.DeviceID != expectedDeviceID || !validDeviceID(policy.DeviceID) ||
		policy.Revision < 1 || policy.KeyID == "" || !validPolicyLease(policy.Enforced, policy.MaxTrustLease) ||
		policy.IssuedAt <= 0 || policy.ExpiresAt <= policy.IssuedAt || now.IsZero() {
		return ErrInvalidPolicy
	}
	if !validHostCeilings(policy.Enforced, HostCeilings{
		MaxSessionDuration: policy.MaxSessionDuration, AllowedCapabilities: policy.AllowedCapabilities,
	}) {
		return ErrInvalidPolicy
	}
	issuedAt, expiresAt, current := time.Unix(policy.IssuedAt, 0), time.Unix(policy.ExpiresAt, 0), now.UTC()
	if expiresAt.Sub(issuedAt) < MinPolicyTTL || expiresAt.Sub(issuedAt) > MaxPolicyTTL || issuedAt.After(current.Add(MaxFutureSkew)) {
		return ErrInvalidPolicy
	}
	if !expiresAt.After(current) {
		return ErrPolicyExpired
	}
	signature, err := decodeCanonicalBase64URL(policy.Signature, ed25519.SignatureSize)
	if err != nil {
		return ErrInvalidPolicy
	}
	publicKey, ok := bundle.publicKey(policy.KeyID)
	if !ok {
		return ErrUntrustedKey
	}
	if !ed25519.Verify(publicKey, signaturePayload(policy), signature) {
		return ErrInvalidPolicy
	}
	return nil
}

// SignOfflineAccess creates a bounded account authorization snapshot for one
// exact Viewer key and device. The independent signature domain prevents a
// valid team trust policy from being reinterpreted as account authorization.
func (s *Signer) SignOfflineAccess(deviceID, viewerID, viewerKey string, capabilities []string, now time.Time, ttl time.Duration) (protocol.OfflineAccessLease, error) {
	normalized, valid := protocol.NormalizeCapabilities(capabilities)
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize || s.keyID == "" ||
		!validDeviceID(deviceID) || !validDeviceID(viewerID) || !validCanonicalPublicKey(viewerKey) ||
		!valid || !sameStrings(normalized, capabilities) || len(normalized) == 0 || now.IsZero() ||
		ttl < MinOfflineAccessTTL || ttl > MaxOfflineAccessTTL {
		return protocol.OfflineAccessLease{}, ErrInvalidOfflineAccess
	}
	lease := protocol.OfflineAccessLease{
		Version: OfflineAccessVersion, DeviceID: deviceID, ViewerID: viewerID, ViewerKey: viewerKey,
		Capabilities: append([]string(nil), normalized...), IssuedAt: now.UTC().Unix(),
		ExpiresAt: now.UTC().Add(ttl).Unix(), KeyID: s.keyID,
	}
	lease.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.privateKey, offlineAccessPayload(lease)))
	return lease, nil
}

// VerifyOfflineAccess authenticates a carried lease against the locally
// pinned policy trust bundle and exact session identity. Expiry is checked at
// authorization time; the Relay separately closes the session at ExpiresAt.
func VerifyOfflineAccess(lease protocol.OfflineAccessLease, bundle TrustBundle, expectedDeviceID, expectedViewerID, expectedViewerKey string, now time.Time) error {
	normalized, valid := protocol.NormalizeCapabilities(lease.Capabilities)
	if lease.Version != OfflineAccessVersion || lease.DeviceID != expectedDeviceID || lease.ViewerID != expectedViewerID ||
		lease.ViewerKey != expectedViewerKey || !validDeviceID(lease.DeviceID) || !validDeviceID(lease.ViewerID) ||
		!validCanonicalPublicKey(lease.ViewerKey) || !valid || !sameStrings(normalized, lease.Capabilities) ||
		len(normalized) == 0 || lease.KeyID == "" || lease.IssuedAt <= 0 || lease.ExpiresAt <= lease.IssuedAt || now.IsZero() {
		return ErrInvalidOfflineAccess
	}
	issuedAt, expiresAt, current := time.Unix(lease.IssuedAt, 0), time.Unix(lease.ExpiresAt, 0), now.UTC()
	if expiresAt.Sub(issuedAt) < MinOfflineAccessTTL || expiresAt.Sub(issuedAt) > MaxOfflineAccessTTL || issuedAt.After(current.Add(MaxFutureSkew)) {
		return ErrInvalidOfflineAccess
	}
	if !expiresAt.After(current) {
		return ErrOfflineAccessExpired
	}
	signature, err := decodeCanonicalBase64URL(lease.Signature, ed25519.SignatureSize)
	if err != nil {
		return ErrInvalidOfflineAccess
	}
	publicKey, ok := bundle.publicKey(lease.KeyID)
	if !ok {
		return ErrUntrustedKey
	}
	if !ed25519.Verify(publicKey, offlineAccessPayload(lease), signature) {
		return ErrInvalidOfflineAccess
	}
	return nil
}

func (b TrustBundle) publicKey(keyID string) (ed25519.PublicKey, bool) {
	for _, key := range b.Keys {
		if key.KeyID == keyID && len(key.decoded) == ed25519.PublicKeySize && keyIDForPublicKey(key.decoded) == key.KeyID {
			return key.decoded, true
		}
	}
	return nil, false
}

func signaturePayload(policy protocol.TeamTrustPolicy) []byte {
	fields := []string{
		fmt.Sprintf("%d", policy.Version), policy.DeviceID, fmt.Sprintf("%d", policy.Revision),
		fmt.Sprintf("%t", policy.Enforced), policy.MaxTrustLease,
		policy.MaxSessionDuration, strings.Join(policy.AllowedCapabilities, "\n"),
		fmt.Sprintf("%d", policy.IssuedAt),
		fmt.Sprintf("%d", policy.ExpiresAt), policy.KeyID,
	}
	message := []byte(signatureDomain)
	for _, field := range fields {
		length := make([]byte, 8)
		binary.BigEndian.PutUint64(length, uint64(len(field)))
		message = append(message, length...)
		message = append(message, field...)
	}
	return message
}

func offlineAccessPayload(lease protocol.OfflineAccessLease) []byte {
	fields := []string{
		fmt.Sprintf("%d", lease.Version), lease.DeviceID, lease.ViewerID, lease.ViewerKey,
		strings.Join(lease.Capabilities, "\n"), fmt.Sprintf("%d", lease.IssuedAt),
		fmt.Sprintf("%d", lease.ExpiresAt), lease.KeyID,
	}
	message := []byte(offlineAccessSignatureDomain)
	for _, field := range fields {
		length := make([]byte, 8)
		binary.BigEndian.PutUint64(length, uint64(len(field)))
		message = append(message, length...)
		message = append(message, field...)
	}
	return message
}

func validCanonicalPublicKey(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == ed25519.PublicKeySize && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func sameStrings(left, right []string) bool {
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

func validPolicyLease(enforced bool, lease string) bool {
	if !enforced {
		return lease == ""
	}
	switch lease {
	case "8h", "7d", "30d", "manual":
		return true
	default:
		return false
	}
}

func validHostCeilings(enforced bool, ceilings HostCeilings) bool {
	if !enforced {
		return ceilings.MaxSessionDuration == "" && len(ceilings.AllowedCapabilities) == 0
	}
	switch ceilings.MaxSessionDuration {
	case "30m", "1h", "4h", "manual":
	default:
		return false
	}
	normalized, valid := protocol.NormalizeCapabilities(ceilings.AllowedCapabilities)
	return valid && sameStrings(normalized, ceilings.AllowedCapabilities)
}

func validDeviceID(value string) bool {
	if len(value) < 3 || len(value) > 64 {
		return false
	}
	for index, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' || index > 0 && (character == '.' || character == '_' || character == '-') {
			continue
		}
		return false
	}
	return true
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

func decodeStrictJSON(data []byte, target any) error {
	if len(data) == 0 || len(data) > maxKeyFileBytes {
		return errors.New("team policy key file size is invalid")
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
		return errors.New("team policy key file must contain exactly one JSON document")
	}
	return nil
}

func rejectAmbiguousJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := consumeJSONValue(decoder, 0); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("team policy key file must contain exactly one JSON document")
	}
	return nil
}

func consumeJSONValue(decoder *json.Decoder, depth int) error {
	if depth > 32 {
		return errors.New("team policy key JSON nesting exceeds 32 levels")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("team policy key JSON object key is invalid")
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate JSON field %q", key)
			}
			seen[key] = struct{}{}
			if err := consumeJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return errors.New("team policy key JSON object is not closed")
		}
	case '[':
		for decoder.More() {
			if err := consumeJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim(']') {
			return errors.New("team policy key JSON array is not closed")
		}
	default:
		return errors.New("unexpected team policy key JSON delimiter")
	}
	return nil
}

func readStrictFile(path string, private bool) ([]byte, error) {
	if path == "" || path != filepath.Clean(path) || path == "." {
		return nil, errors.New("team policy key path must be a non-empty clean path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect team policy key file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("team policy key path must be a regular file, not a symlink")
	}
	if private && info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("team policy signing key must not be accessible by group or others")
	}
	if info.Size() <= 0 || info.Size() > maxKeyFileBytes {
		return nil, errors.New("team policy key file size is invalid")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open team policy key file: %w", err)
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) || private && openedInfo.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("team policy key file changed or is insecure")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxKeyFileBytes+1))
	if err != nil || len(data) > maxKeyFileBytes {
		return nil, errors.New("read team policy key file")
	}
	return data, nil
}

func validateOutputPaths(privatePath, publicPath string) error {
	if privatePath == "" || publicPath == "" || privatePath != filepath.Clean(privatePath) ||
		publicPath != filepath.Clean(publicPath) || privatePath == "." || publicPath == "." {
		return errors.New("team policy private and public paths must be non-empty clean paths")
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
		return errors.New("team policy private and public paths must differ")
	}
	return nil
}

func validateDistinctPaths(paths ...string) error {
	if len(paths) < 2 {
		return errors.New("at least two team policy paths are required")
	}
	seen := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		if path == "" || path != filepath.Clean(path) || path == "." {
			return errors.New("team policy paths must be non-empty clean paths")
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		if _, exists := seen[absolute]; exists {
			return errors.New("team policy paths must be distinct")
		}
		seen[absolute] = struct{}{}
	}
	return nil
}

func writeExclusivePair(privatePath string, privateJSON []byte, publicPath string, publicJSON []byte) error {
	privateFile, err := os.OpenFile(privatePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create team policy signing key: %w", err)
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
		return fmt.Errorf("create team policy trust bundle: %w", err)
	}
	publicCreated = true
	if _, err := privateFile.Write(privateJSON); err != nil {
		return err
	}
	if _, err := publicFile.Write(publicJSON); err != nil {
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
	for _, directory := range []string{filepath.Dir(privatePath), filepath.Dir(publicPath)} {
		handle, err := os.Open(directory)
		if err != nil {
			return err
		}
		err = handle.Sync()
		_ = handle.Close()
		if err != nil {
			return err
		}
		if filepath.Dir(privatePath) == filepath.Dir(publicPath) {
			break
		}
	}
	privateCreated, publicCreated = false, false
	return nil
}

func writeExclusivePublicFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("create team policy trust bundle: %w", err)
	}
	keep := false
	defer func() {
		_ = file.Close()
		if !keep {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	err = directory.Sync()
	_ = directory.Close()
	if err != nil {
		return err
	}
	keep = true
	return nil
}

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
