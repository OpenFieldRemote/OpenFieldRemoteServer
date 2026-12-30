// Package providersidecar verifies and runs explicitly configured external
// Provider processes without loading third-party code into the Server.
package providersidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

const (
	ManifestFormat             = "openfield-provider-sidecar-manifest"
	ManifestVersion            = 2
	SigningKeyFormat           = "openfield-provider-sidecar-signing-key"
	TrustKeyFormat             = "openfield-provider-sidecar-trust-key"
	KeyVersion                 = 1
	SignatureAlgorithm         = "Ed25519"
	SignaturePayload           = "exact compact JSON bytes of OpenField Provider sidecar manifest payload"
	MinTimeout                 = time.Second
	MaxTimeout                 = 30 * time.Second
	DefaultTimeout             = 15 * time.Second
	maxManifestBytes           = 32 << 10
	maxKeyBytes                = 4096
	MaxManifestResources       = 4
	MaxManifestResourceBytes   = 1 << 20
	ResourceBindingEnvironment = "OPENFIELD_PROVIDER_RESOURCE_BINDING"
	signatureDomain            = "openfield-provider-sidecar-manifest-signature-v2\x00"
	keyIDDomain                = "openfield-provider-sidecar-ed25519-key-v1\x00"
	resourceBindingDomain      = "openfield-provider-sidecar-resource-binding-v1\x00"
)

type signingKeyFile struct {
	Format      string    `json:"format"`
	Version     int       `json:"version"`
	Algorithm   string    `json:"algorithm"`
	KeyID       string    `json:"keyId"`
	CreatedAt   time.Time `json:"createdAt"`
	PrivateSeed string    `json:"privateSeed"`
}

// TrustKey is the independently distributed public authorization root for
// Provider manifests. It is deliberately incompatible with every other
// OpenField signing-key domain.
type TrustKey struct {
	Format    string    `json:"format"`
	Version   int       `json:"version"`
	Algorithm string    `json:"algorithm"`
	KeyID     string    `json:"keyId"`
	CreatedAt time.Time `json:"createdAt"`
	PublicKey string    `json:"publicKey"`

	decoded ed25519.PublicKey
}

type Signer struct {
	keyID      string
	privateKey ed25519.PrivateKey
}

// ManifestPayload is the signed, authority-bearing configuration. Executable
// is absolute and ExecutableSHA256 pins its exact bytes.
type ManifestPayload struct {
	Format           string              `json:"format"`
	Version          int                 `json:"version"`
	Descriptor       provider.Descriptor `json:"descriptor"`
	Protocol         string              `json:"protocol"`
	Executable       string              `json:"executable"`
	ExecutableSHA256 string              `json:"executableSha256"`
	Resources        []ManifestResource  `json:"resources,omitempty"`
	TimeoutMillis    int64               `json:"timeoutMillis"`
}

// ManifestResource binds a non-secret deployment file to the same authority
// as the executable. Its bytes are not passed through the Provider wire.
type ManifestResource struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type ManifestEnvelope struct {
	Format    string            `json:"format"`
	Version   int               `json:"version"`
	Payload   json.RawMessage   `json:"payload"`
	Signature ManifestSignature `json:"signature"`
}

type ManifestSignature struct {
	Algorithm     string `json:"algorithm"`
	KeyID         string `json:"keyId"`
	Payload       string `json:"payload"`
	PayloadSHA256 string `json:"payloadSha256"`
	Value         string `json:"value"`
}

func (s *Signer) KeyID() string {
	if s == nil {
		return ""
	}
	return s.keyID
}

func GenerateSigningKeyPair(privatePath, publicPath string, now time.Time) (TrustKey, error) {
	if privatePath == "" || publicPath == "" || filepath.Clean(privatePath) != privatePath || filepath.Clean(publicPath) != publicPath || privatePath == publicPath {
		return TrustKey{}, errors.New("Provider sidecar key output paths are invalid")
	}
	for _, parent := range []string{filepath.Dir(privatePath), filepath.Dir(publicPath)} {
		info, err := os.Lstat(parent)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !protectedDirectoryInfo(info) {
			return TrustKey{}, errors.New("Provider sidecar key output directory is not protected")
		}
	}
	createdAt := now.UTC().Truncate(time.Second)
	if createdAt.IsZero() || createdAt.Year() < 2020 {
		return TrustKey{}, errors.New("Provider sidecar key creation time is invalid")
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return TrustKey{}, fmt.Errorf("generate Provider sidecar signing key: %w", err)
	}
	defer zero(privateKey)
	keyID := makeKeyID(publicKey)
	privateDocument := signingKeyFile{
		Format: SigningKeyFormat, Version: KeyVersion, Algorithm: SignatureAlgorithm, KeyID: keyID,
		CreatedAt: createdAt, PrivateSeed: base64.RawURLEncoding.EncodeToString(privateKey.Seed()),
	}
	publicDocument := TrustKey{
		Format: TrustKeyFormat, Version: KeyVersion, Algorithm: SignatureAlgorithm, KeyID: keyID,
		CreatedAt: createdAt, PublicKey: base64.RawURLEncoding.EncodeToString(publicKey),
	}
	privateJSON, err := marshalFile(privateDocument)
	if err != nil {
		return TrustKey{}, err
	}
	publicJSON, err := marshalFile(publicDocument)
	if err != nil {
		return TrustKey{}, err
	}
	if err := writeExclusive(privatePath, privateJSON, 0o600); err != nil {
		return TrustKey{}, err
	}
	if err := writeExclusive(publicPath, publicJSON, 0o644); err != nil {
		_ = os.Remove(privatePath)
		return TrustKey{}, err
	}
	publicDocument.decoded = append(ed25519.PublicKey(nil), publicKey...)
	return publicDocument, nil
}

func LoadSigner(path string) (*Signer, error) {
	data, err := readBoundedFile(path, maxKeyBytes, true)
	if err != nil {
		return nil, err
	}
	var document signingKeyFile
	if err := decodeCanonical(data, &document); err != nil {
		return nil, errors.New("Provider sidecar signing key is invalid")
	}
	seed, err := base64.RawURLEncoding.DecodeString(document.PrivateSeed)
	if err != nil || len(seed) != ed25519.SeedSize || document.Format != SigningKeyFormat || document.Version != KeyVersion || document.Algorithm != SignatureAlgorithm {
		return nil, errors.New("Provider sidecar signing key is invalid")
	}
	defer zero(seed)
	privateKey := ed25519.NewKeyFromSeed(seed)
	if document.KeyID != makeKeyID(privateKey.Public().(ed25519.PublicKey)) || !canonicalTime(document.CreatedAt) {
		zero(privateKey)
		return nil, errors.New("Provider sidecar signing key is invalid")
	}
	return &Signer{keyID: document.KeyID, privateKey: privateKey}, nil
}

func ReadTrustKey(path string) (TrustKey, error) {
	data, err := readBoundedFile(path, maxKeyBytes, false)
	if err != nil {
		return TrustKey{}, err
	}
	var document TrustKey
	if err := decodeCanonical(data, &document); err != nil {
		return TrustKey{}, errors.New("Provider sidecar trust key is invalid")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(document.PublicKey)
	if err != nil || len(decoded) != ed25519.PublicKeySize || document.Format != TrustKeyFormat || document.Version != KeyVersion || document.Algorithm != SignatureAlgorithm || !canonicalTime(document.CreatedAt) || document.KeyID != makeKeyID(decoded) {
		return TrustKey{}, errors.New("Provider sidecar trust key is invalid")
	}
	document.decoded = ed25519.PublicKey(decoded)
	return document, nil
}

func (key TrustKey) PublicJSON() ([]byte, error) {
	if !key.valid() {
		return nil, errors.New("Provider sidecar trust key is invalid")
	}
	key.decoded = nil
	return marshalFile(key)
}

// SignNotificationManifest hashes the executable after validating its path and
// ownership, then signs the exact compact payload. The returned endpoint ID is
// stable for the exact signed payload and changes on executable/config updates.
func (s *Signer) SignNotificationManifest(descriptor provider.Descriptor, executable string, timeout time.Duration) ([]byte, string, error) {
	return s.signManifest(descriptor, provider.NotificationSidecarProtocol, executable, nil, timeout)
}

// SignNotificationManifestWithResources also pins up to four non-secret
// deployment resources. Secret or hot-rotation files must not be included.
func (s *Signer) SignNotificationManifestWithResources(descriptor provider.Descriptor, executable string, resources []string, timeout time.Duration) ([]byte, string, error) {
	return s.signManifest(descriptor, provider.NotificationSidecarProtocol, executable, resources, timeout)
}

func (s *Signer) SignOperationsNotificationManifest(descriptor provider.Descriptor, executable string, timeout time.Duration) ([]byte, string, error) {
	return s.signManifest(descriptor, provider.OperationsNotificationSidecarProtocol, executable, nil, timeout)
}

func (s *Signer) SignOperationsNotificationManifestWithResources(descriptor provider.Descriptor, executable string, resources []string, timeout time.Duration) ([]byte, string, error) {
	return s.signManifest(descriptor, provider.OperationsNotificationSidecarProtocol, executable, resources, timeout)
}

// SignRelayManifest authorizes only the relay stdio contract. It shares the
// same trust root format but cannot be loaded as a notification Provider.
func (s *Signer) SignRelayManifest(descriptor provider.Descriptor, executable string, timeout time.Duration) ([]byte, string, error) {
	return s.signManifest(descriptor, provider.RelaySidecarProtocol, executable, nil, timeout)
}

// SignRelayManifestWithResources pins non-secret Relay configuration while
// leaving referenced secret bundle contents independently rotatable.
func (s *Signer) SignRelayManifestWithResources(descriptor provider.Descriptor, executable string, resources []string, timeout time.Duration) ([]byte, string, error) {
	return s.signManifest(descriptor, provider.RelaySidecarProtocol, executable, resources, timeout)
}

func (s *Signer) signManifest(descriptor provider.Descriptor, protocol, executable string, resourcePaths []string, timeout time.Duration) ([]byte, string, error) {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize || s.keyID == "" {
		return nil, "", errors.New("Provider sidecar signer is invalid")
	}
	if err := validateDescriptorForProtocol(descriptor, protocol); err != nil {
		return nil, "", err
	}
	if timeout < MinTimeout || timeout > MaxTimeout || timeout%time.Millisecond != 0 {
		return nil, "", errors.New("Provider sidecar timeout is invalid")
	}
	digest, err := executableDigest(executable)
	if err != nil {
		return nil, "", err
	}
	resources, err := inspectManifestResources(resourcePaths, executable)
	if err != nil {
		return nil, "", err
	}
	payload := ManifestPayload{
		Format: ManifestFormat, Version: ManifestVersion, Descriptor: descriptor,
		Protocol: protocol, Executable: executable,
		ExecutableSHA256: digest, Resources: resources, TimeoutMillis: timeout.Milliseconds(),
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, "", err
	}
	payloadDigest := sha256.Sum256(payloadJSON)
	signature := ed25519.Sign(s.privateKey, append([]byte(signatureDomain), payloadJSON...))
	envelope := ManifestEnvelope{
		Format: ManifestFormat, Version: ManifestVersion, Payload: payloadJSON,
		Signature: ManifestSignature{
			Algorithm: SignatureAlgorithm, KeyID: s.keyID, Payload: SignaturePayload,
			PayloadSHA256: hex.EncodeToString(payloadDigest[:]), Value: base64.RawURLEncoding.EncodeToString(signature),
		},
	}
	result, err := marshalFile(envelope)
	if err != nil {
		return nil, "", err
	}
	return result, hex.EncodeToString(payloadDigest[:]), nil
}

func VerifyManifest(data []byte, trust TrustKey) (ManifestPayload, string, error) {
	if !trust.valid() || len(data) < 1 || len(data) > maxManifestBytes {
		return ManifestPayload{}, "", errors.New("Provider sidecar manifest is invalid")
	}
	var envelope ManifestEnvelope
	if err := decodeCanonical(data, &envelope); err != nil || envelope.Format != ManifestFormat || envelope.Version != ManifestVersion {
		return ManifestPayload{}, "", errors.New("Provider sidecar manifest is invalid")
	}
	if envelope.Signature.Algorithm != SignatureAlgorithm || envelope.Signature.KeyID != trust.KeyID || envelope.Signature.Payload != SignaturePayload {
		return ManifestPayload{}, "", errors.New("Provider sidecar manifest signature is invalid")
	}
	digest := sha256.Sum256(envelope.Payload)
	if envelope.Signature.PayloadSHA256 != hex.EncodeToString(digest[:]) {
		return ManifestPayload{}, "", errors.New("Provider sidecar manifest digest is invalid")
	}
	signature, err := base64.RawURLEncoding.DecodeString(envelope.Signature.Value)
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(trust.decoded, append([]byte(signatureDomain), envelope.Payload...), signature) {
		return ManifestPayload{}, "", errors.New("Provider sidecar manifest signature is invalid")
	}
	var payload ManifestPayload
	if err := decodeCanonicalRaw(envelope.Payload, &payload); err != nil || payload.Version != envelope.Version || validatePayload(payload) != nil {
		return ManifestPayload{}, "", errors.New("Provider sidecar manifest payload is invalid")
	}
	actual, err := executableDigest(payload.Executable)
	if err != nil || subtle.ConstantTimeCompare([]byte(actual), []byte(payload.ExecutableSHA256)) != 1 {
		return ManifestPayload{}, "", errors.New("Provider sidecar executable digest is invalid")
	}
	if verifyManifestResources(payload.Resources) != nil {
		return ManifestPayload{}, "", errors.New("Provider sidecar resource digest is invalid")
	}
	payload.Resources = cloneManifestResources(payload.Resources)
	return payload, hex.EncodeToString(digest[:]), nil
}

func ReadAndVerifyManifest(manifestPath, trustKeyPath string) (ManifestPayload, string, error) {
	trust, err := ReadTrustKey(trustKeyPath)
	if err != nil {
		return ManifestPayload{}, "", err
	}
	data, err := readBoundedFile(manifestPath, maxManifestBytes, false)
	if err != nil {
		return ManifestPayload{}, "", err
	}
	return VerifyManifest(data, trust)
}

// WriteManifestFile creates a public signed manifest without replacement.
func WriteManifestFile(path string, data []byte) error {
	if path == "" || path != filepath.Clean(path) || len(data) < 1 || len(data) > maxManifestBytes {
		return errors.New("Provider sidecar manifest output is invalid")
	}
	info, err := os.Lstat(filepath.Dir(path))
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !protectedDirectoryInfo(info) {
		return errors.New("Provider sidecar manifest output directory is not protected")
	}
	return writeExclusive(path, data, 0o644)
}

func validatePayload(payload ManifestPayload) error {
	if payload.Format != ManifestFormat || payload.Version != ManifestVersion || !sidecarProtocolAllowed(payload.Protocol) ||
		payload.Executable == "" || payload.Executable != filepath.Clean(payload.Executable) || !filepath.IsAbs(payload.Executable) ||
		len(payload.ExecutableSHA256) != 64 || payload.TimeoutMillis < MinTimeout.Milliseconds() || payload.TimeoutMillis > MaxTimeout.Milliseconds() {
		return errors.New("Provider sidecar manifest payload is invalid")
	}
	if _, err := hex.DecodeString(payload.ExecutableSHA256); err != nil {
		return errors.New("Provider sidecar executable digest is invalid")
	}
	if err := validateManifestResources(payload.Resources, payload.Executable); err != nil {
		return err
	}
	return validateDescriptorForProtocol(payload.Descriptor, payload.Protocol)
}

func inspectManifestResources(paths []string, executable string) ([]ManifestResource, error) {
	if len(paths) > MaxManifestResources {
		return nil, errors.New("Provider sidecar manifest has too many resources")
	}
	ordered := append([]string(nil), paths...)
	sort.Strings(ordered)
	resources := make([]ManifestResource, 0, len(ordered))
	previous := ""
	for _, path := range ordered {
		if path == previous || path == executable {
			return nil, errors.New("Provider sidecar manifest resource paths are duplicate or executable")
		}
		digest, size, err := manifestResourceDigest(path)
		if err != nil {
			return nil, err
		}
		resources = append(resources, ManifestResource{Path: path, SHA256: digest, Size: size})
		previous = path
	}
	return resources, nil
}

func validateManifestResources(resources []ManifestResource, executable string) error {
	if len(resources) > MaxManifestResources {
		return errors.New("Provider sidecar manifest resources are invalid")
	}
	previous := ""
	for _, resource := range resources {
		if resource.Path == "" || resource.Path != filepath.Clean(resource.Path) || !filepath.IsAbs(resource.Path) ||
			resource.Path == executable || resource.Path <= previous || len(resource.SHA256) != 64 ||
			resource.Size < 1 || resource.Size > MaxManifestResourceBytes {
			return errors.New("Provider sidecar manifest resource is invalid")
		}
		if _, err := hex.DecodeString(resource.SHA256); err != nil {
			return errors.New("Provider sidecar manifest resource digest is invalid")
		}
		previous = resource.Path
	}
	return nil
}

func verifyManifestResources(resources []ManifestResource) error {
	for _, resource := range resources {
		digest, size, err := manifestResourceDigest(resource.Path)
		if err != nil || size != resource.Size || subtle.ConstantTimeCompare([]byte(digest), []byte(resource.SHA256)) != 1 {
			return errors.New("Provider sidecar manifest resource changed")
		}
	}
	return nil
}

func cloneManifestResources(resources []ManifestResource) []ManifestResource {
	if len(resources) == 0 {
		return nil
	}
	return append([]ManifestResource(nil), resources...)
}

func manifestResourceBinding(resources []ManifestResource) (string, error) {
	if err := validateManifestResources(resources, ""); err != nil {
		return "", err
	}
	if len(resources) == 0 {
		return "none", nil
	}
	payload, err := json.Marshal(resources)
	if err != nil {
		return "", errors.New("Provider sidecar resource binding cannot be encoded")
	}
	digest := sha256.Sum256(append([]byte(resourceBindingDomain), payload...))
	return "sha256-" + base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

// ResourceBindingForFile returns the opaque environment binding for exactly
// one protected non-secret resource. Reference sidecars use it to prove that
// their fixed local configuration is the resource authorized by manifest v2.
func ResourceBindingForFile(path string) (string, error) {
	resources, err := inspectManifestResources([]string{path}, "")
	if err != nil {
		return "", err
	}
	return manifestResourceBinding(resources)
}

func validManifestResourceBinding(binding string) bool {
	if binding == "none" {
		return true
	}
	const prefix = "sha256-"
	if len(binding) != len(prefix)+base64.RawURLEncoding.EncodedLen(sha256.Size) || binding[:len(prefix)] != prefix {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(binding[len(prefix):])
	return err == nil && len(decoded) == sha256.Size
}

func validateDescriptorForProtocol(descriptor provider.Descriptor, protocol string) error {
	switch protocol {
	case provider.NotificationSidecarProtocol:
		return validateNotificationDescriptor(descriptor)
	case provider.OperationsNotificationSidecarProtocol:
		return validateOperationsNotificationDescriptor(descriptor)
	case provider.RelaySidecarProtocol:
		return validateRelayDescriptor(descriptor)
	default:
		return errors.New("Provider sidecar protocol is unsupported")
	}
}

func validateOperationsNotificationDescriptor(descriptor provider.Descriptor) error {
	if err := provider.ValidateDescriptor(descriptor); err != nil || len(descriptor.Classes) != 1 || descriptor.Classes[0] != provider.ClassOperationsNotification {
		return errors.New("Provider sidecar descriptor must declare only operations_notification")
	}
	return nil
}

func validateNotificationDescriptor(descriptor provider.Descriptor) error {
	if err := provider.ValidateDescriptor(descriptor); err != nil || len(descriptor.Classes) != 1 || descriptor.Classes[0] != provider.ClassNotification {
		return errors.New("Provider sidecar descriptor must declare only notification")
	}
	return nil
}

func validateRelayDescriptor(descriptor provider.Descriptor) error {
	if err := provider.ValidateDescriptor(descriptor); err != nil || len(descriptor.Classes) != 1 || descriptor.Classes[0] != provider.ClassRelay {
		return errors.New("Provider sidecar descriptor must declare only relay")
	}
	return nil
}

func (key TrustKey) valid() bool {
	decoded, err := base64.RawURLEncoding.DecodeString(key.PublicKey)
	return err == nil && len(decoded) == ed25519.PublicKeySize && len(key.decoded) == ed25519.PublicKeySize &&
		key.Format == TrustKeyFormat && key.Version == KeyVersion && key.Algorithm == SignatureAlgorithm && canonicalTime(key.CreatedAt) &&
		key.KeyID == makeKeyID(decoded) && subtle.ConstantTimeCompare(decoded, key.decoded) == 1
}

func executableDigest(path string) (string, error) {
	if path == "" || path != filepath.Clean(path) || !filepath.IsAbs(path) {
		return "", errors.New("Provider sidecar executable path must be absolute and clean")
	}
	linkInfo, err := os.Lstat(path)
	if err != nil || linkInfo.Mode()&os.ModeSymlink != 0 || linkInfo.Size() < 1 || linkInfo.Size() > 256<<20 || !executableFileInfo(linkInfo) {
		return "", errors.New("Provider sidecar executable is not a protected regular executable")
	}
	parentInfo, parentErr := os.Lstat(filepath.Dir(path))
	if parentErr != nil || parentInfo.Mode()&os.ModeSymlink != 0 || !protectedDirectoryInfo(parentInfo) {
		return "", errors.New("Provider sidecar executable directory is not protected")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", errors.New("Provider sidecar executable cannot be opened")
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil || !os.SameFile(linkInfo, openedInfo) || !executableFileInfo(openedInfo) {
		return "", errors.New("Provider sidecar executable changed while being inspected")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", errors.New("Provider sidecar executable cannot be hashed")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func manifestResourceDigest(path string) (string, int64, error) {
	if path == "" || path != filepath.Clean(path) || !filepath.IsAbs(path) {
		return "", 0, errors.New("Provider sidecar resource path must be absolute and clean")
	}
	linkInfo, err := os.Lstat(path)
	if err != nil || linkInfo.Mode()&os.ModeSymlink != 0 || linkInfo.Size() < 1 ||
		linkInfo.Size() > MaxManifestResourceBytes || !protectedFileInfo(linkInfo) {
		return "", 0, errors.New("Provider sidecar resource is not a bounded protected regular file")
	}
	parentInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil || parentInfo.Mode()&os.ModeSymlink != 0 || !protectedDirectoryInfo(parentInfo) {
		return "", 0, errors.New("Provider sidecar resource directory is not protected")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", 0, errors.New("Provider sidecar resource cannot be opened")
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil || !os.SameFile(linkInfo, openedInfo) || openedInfo.Size() != linkInfo.Size() || !protectedFileInfo(openedInfo) {
		return "", 0, errors.New("Provider sidecar resource changed while being inspected")
	}
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(file, MaxManifestResourceBytes+1))
	if err != nil || written != linkInfo.Size() {
		return "", 0, errors.New("Provider sidecar resource cannot be hashed")
	}
	return hex.EncodeToString(hash.Sum(nil)), written, nil
}

func readBoundedFile(path string, limit int64, private bool) ([]byte, error) {
	if path == "" || path != filepath.Clean(path) {
		return nil, errors.New("Provider sidecar file path is invalid")
	}
	linkInfo, err := os.Lstat(path)
	if err != nil || linkInfo.Mode()&os.ModeSymlink != 0 || !protectedFileInfo(linkInfo) || linkInfo.Size() < 1 || linkInfo.Size() > limit || private && !privateFileInfo(linkInfo) {
		return nil, errors.New("Provider sidecar file is not a bounded protected regular file")
	}
	parentInfo, parentErr := os.Lstat(filepath.Dir(path))
	if parentErr != nil || parentInfo.Mode()&os.ModeSymlink != 0 || !protectedDirectoryInfo(parentInfo) {
		return nil, errors.New("Provider sidecar file directory is not protected")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("Provider sidecar file cannot be opened")
	}
	defer file.Close()
	openedInfo, err := file.Stat()
	if err != nil || !os.SameFile(linkInfo, openedInfo) {
		return nil, errors.New("Provider sidecar file changed while being read")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) < 1 || int64(len(data)) > limit {
		return nil, errors.New("Provider sidecar file size is invalid")
	}
	return data, nil
}

func decodeCanonical(data []byte, target any) error {
	if err := decodeOne(data, target); err != nil {
		return err
	}
	canonical, err := json.Marshal(target)
	if err != nil {
		return err
	}
	canonical = append(canonical, '\n')
	if !bytes.Equal(data, canonical) {
		return errors.New("JSON is not canonical")
	}
	return nil
}

func decodeCanonicalRaw(data []byte, target any) error {
	if err := decodeOne(data, target); err != nil {
		return err
	}
	canonical, err := json.Marshal(target)
	if err != nil || !bytes.Equal(data, canonical) {
		return errors.New("JSON payload is not canonical")
	}
	return nil
}

func decodeOne(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("file must contain exactly one JSON document")
	}
	return nil
}

func marshalFile(value any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func writeExclusive(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create Provider sidecar key: %w", err)
	}
	written := false
	defer func() {
		_ = file.Close()
		if !written {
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
	written = true
	return nil
}

func makeKeyID(publicKey []byte) string {
	digest := sha256.Sum256(append([]byte(keyIDDomain), publicKey...))
	return hex.EncodeToString(digest[:])
}

func canonicalTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond() == 0 && value.Year() >= 2020
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
