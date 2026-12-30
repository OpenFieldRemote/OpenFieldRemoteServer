package turnauth

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	SecretBundleVersion  = 1
	MaxSecretBundleBytes = 4096
	DefaultRetireGrace   = 2 * time.Minute
	maxDatabaseSecretLen = 256
)

// SecretBundle is the single source of truth for online TURN REST secret
// rotation. Active is the only key Relay may use to issue credentials;
// coturn accepts both Active and Overlap. The timestamps make unsafe phase
// jumps rejectable without exposing either key in logs or command arguments.
type SecretBundle struct {
	Version              int        `json:"version"`
	CredentialTTLSeconds int64      `json:"credentialTTLSeconds"`
	Active               string     `json:"active"`
	Overlap              string     `json:"overlap,omitempty"`
	StagedAt             *time.Time `json:"stagedAt,omitempty"`
	OverlapVerifiedAt    *time.Time `json:"overlapVerifiedAt,omitempty"`
	VerifiedKeyProof     string     `json:"verifiedKeyProof,omitempty"`
	ActivatedAt          *time.Time `json:"activatedAt,omitempty"`
	RetireNotBefore      *time.Time `json:"retireNotBefore,omitempty"`
}

type SecretBundleStatus struct {
	Phase                string     `json:"phase"`
	AcceptedSecrets      int        `json:"acceptedSecrets"`
	CredentialTTLSeconds int64      `json:"credentialTTLSeconds"`
	StagedAt             *time.Time `json:"stagedAt,omitempty"`
	OverlapVerifiedAt    *time.Time `json:"overlapVerifiedAt,omitempty"`
	ActivatedAt          *time.Time `json:"activatedAt,omitempty"`
	RetireNotBefore      *time.Time `json:"retireNotBefore,omitempty"`
}

func NewSecretBundle(ttl time.Duration) (SecretBundle, error) {
	if ttl < MinTTL || ttl > MaxTTL || ttl%time.Second != 0 {
		return SecretBundle{}, fmt.Errorf("TURN credential TTL must be a whole number of seconds between %s and %s", MinTTL, MaxTTL)
	}
	secret, err := generateBundleSecret()
	if err != nil {
		return SecretBundle{}, err
	}
	bundle := SecretBundle{Version: SecretBundleVersion, CredentialTTLSeconds: int64(ttl / time.Second), Active: secret}
	if err := bundle.Validate(); err != nil {
		return SecretBundle{}, err
	}
	return bundle, nil
}

func NewSecretBundleFromSecret(secret string, ttl time.Duration) (SecretBundle, error) {
	bundle := SecretBundle{Version: SecretBundleVersion, CredentialTTLSeconds: int64(ttl / time.Second), Active: secret}
	if ttl%time.Second != 0 {
		return SecretBundle{}, errors.New("TURN credential TTL must be a whole number of seconds")
	}
	if err := bundle.Validate(); err != nil {
		return SecretBundle{}, err
	}
	return bundle, nil
}

func (b SecretBundle) CredentialTTL() time.Duration {
	return time.Duration(b.CredentialTTLSeconds) * time.Second
}

func (b SecretBundle) Status() SecretBundleStatus {
	phase := "stable"
	if b.Overlap != "" {
		switch {
		case b.ActivatedAt != nil:
			phase = "retiring"
		case b.OverlapVerifiedAt != nil:
			phase = "verified"
		default:
			phase = "staged"
		}
	}
	accepted := 1
	if b.Overlap != "" {
		accepted = 2
	}
	return SecretBundleStatus{
		Phase: phase, AcceptedSecrets: accepted, CredentialTTLSeconds: b.CredentialTTLSeconds,
		StagedAt: cloneTime(b.StagedAt), OverlapVerifiedAt: cloneTime(b.OverlapVerifiedAt),
		ActivatedAt: cloneTime(b.ActivatedAt), RetireNotBefore: cloneTime(b.RetireNotBefore),
	}
}

func (b SecretBundle) Validate() error {
	if b.Version != SecretBundleVersion {
		return fmt.Errorf("TURN secret bundle version must be %d", SecretBundleVersion)
	}
	ttl := b.CredentialTTL()
	if ttl < MinTTL || ttl > MaxTTL {
		return fmt.Errorf("TURN credential TTL must be between %s and %s", MinTTL, MaxTTL)
	}
	if err := validateBundleSecret(b.Active); err != nil {
		return fmt.Errorf("invalid active TURN secret: %w", err)
	}
	if b.Overlap == "" {
		if b.StagedAt != nil || b.OverlapVerifiedAt != nil || b.VerifiedKeyProof != "" || b.ActivatedAt != nil || b.RetireNotBefore != nil {
			return errors.New("stable TURN secret bundle must not contain rotation timestamps")
		}
		return nil
	}
	if err := validateBundleSecret(b.Overlap); err != nil {
		return fmt.Errorf("invalid overlap TURN secret: %w", err)
	}
	if b.Active == b.Overlap {
		return errors.New("active and overlap TURN secrets must differ")
	}
	if b.StagedAt == nil {
		return errors.New("overlap TURN secret requires stagedAt")
	}
	if b.StagedAt.IsZero() || (b.OverlapVerifiedAt != nil && b.OverlapVerifiedAt.IsZero()) ||
		(b.ActivatedAt != nil && b.ActivatedAt.IsZero()) || (b.RetireNotBefore != nil && b.RetireNotBefore.IsZero()) {
		return errors.New("TURN secret rotation timestamps must not be zero")
	}
	if b.OverlapVerifiedAt == nil {
		if b.VerifiedKeyProof != "" {
			return errors.New("verifiedKeyProof requires overlapVerifiedAt")
		}
	} else if b.OverlapVerifiedAt.Before(*b.StagedAt) {
		return errors.New("overlapVerifiedAt cannot precede stagedAt")
	}
	if b.ActivatedAt == nil {
		if b.OverlapVerifiedAt != nil && b.VerifiedKeyProof != verifiedKeyProof(b.Overlap) {
			return errors.New("TURN overlap verification proof does not match the staged key")
		}
		if b.RetireNotBefore != nil {
			return errors.New("retireNotBefore requires activatedAt")
		}
		return nil
	}
	if b.OverlapVerifiedAt == nil {
		return errors.New("activation requires a verified overlap TURN path")
	}
	if b.VerifiedKeyProof != verifiedKeyProof(b.Active) {
		return errors.New("TURN overlap verification proof does not match the activated key")
	}
	if b.ActivatedAt.Before(*b.OverlapVerifiedAt) {
		return errors.New("activatedAt cannot precede overlapVerifiedAt")
	}
	if b.RetireNotBefore == nil {
		return errors.New("activated TURN secret requires retireNotBefore")
	}
	minimum := b.ActivatedAt.Add(ttl + DefaultRetireGrace)
	if b.RetireNotBefore.Before(minimum) {
		return errors.New("retireNotBefore must preserve the credential TTL and rotation grace")
	}
	return nil
}

func (b SecretBundle) Secret(role string) (string, error) {
	switch role {
	case "active":
		return b.Active, nil
	case "overlap":
		if b.Overlap == "" {
			return "", errors.New("TURN secret bundle has no overlap secret")
		}
		return b.Overlap, nil
	default:
		return "", errors.New("TURN secret role must be active or overlap")
	}
}

func (b SecretBundle) AcceptedSecrets() []string {
	result := []string{b.Active}
	if b.Overlap != "" {
		result = append(result, b.Overlap)
	}
	return result
}

func (b SecretBundle) Stage(now time.Time) (SecretBundle, error) {
	if err := b.Validate(); err != nil {
		return SecretBundle{}, err
	}
	if b.Overlap != "" {
		return SecretBundle{}, errors.New("TURN secret rotation is already in progress")
	}
	secret, err := generateBundleSecret()
	if err != nil {
		return SecretBundle{}, err
	}
	stamp := now.UTC()
	b.Overlap = secret
	b.StagedAt = &stamp
	if err := b.Validate(); err != nil {
		return SecretBundle{}, err
	}
	return b, nil
}

func (b SecretBundle) MarkOverlapVerified(expectedOverlap string, now time.Time) (SecretBundle, error) {
	if err := b.Validate(); err != nil {
		return SecretBundle{}, err
	}
	if b.Overlap == "" || b.ActivatedAt != nil {
		return SecretBundle{}, errors.New("only a staged TURN overlap secret can be verified")
	}
	if expectedOverlap == "" || b.Overlap != expectedOverlap {
		return SecretBundle{}, errors.New("TURN overlap secret changed during verification")
	}
	stamp := now.UTC()
	if stamp.Before(*b.StagedAt) {
		return SecretBundle{}, errors.New("verification time cannot precede staging")
	}
	b.OverlapVerifiedAt = &stamp
	b.VerifiedKeyProof = verifiedKeyProof(b.Overlap)
	if err := b.Validate(); err != nil {
		return SecretBundle{}, err
	}
	return b, nil
}

func (b SecretBundle) Activate(now time.Time) (SecretBundle, error) {
	if err := b.Validate(); err != nil {
		return SecretBundle{}, err
	}
	if b.Overlap == "" || b.ActivatedAt != nil {
		return SecretBundle{}, errors.New("TURN secret bundle is not ready for activation")
	}
	if b.OverlapVerifiedAt == nil {
		return SecretBundle{}, errors.New("activate requires a successful overlap turn-check")
	}
	stamp := now.UTC()
	if stamp.Before(*b.OverlapVerifiedAt) {
		return SecretBundle{}, errors.New("activation time cannot precede verification")
	}
	b.Active, b.Overlap = b.Overlap, b.Active
	b.ActivatedAt = &stamp
	retireAt := stamp.Add(b.CredentialTTL() + DefaultRetireGrace)
	b.RetireNotBefore = &retireAt
	if err := b.Validate(); err != nil {
		return SecretBundle{}, err
	}
	return b, nil
}

func (b SecretBundle) Retire(now time.Time) (SecretBundle, error) {
	if err := b.Validate(); err != nil {
		return SecretBundle{}, err
	}
	if b.Overlap == "" || b.ActivatedAt == nil || b.RetireNotBefore == nil {
		return SecretBundle{}, errors.New("TURN secret bundle has no retiring secret")
	}
	if now.UTC().Before(*b.RetireNotBefore) {
		return SecretBundle{}, fmt.Errorf("retiring TURN secret cannot be removed before %s", b.RetireNotBefore.UTC().Format(time.RFC3339))
	}
	b.Overlap = ""
	b.StagedAt = nil
	b.OverlapVerifiedAt = nil
	b.VerifiedKeyProof = ""
	b.ActivatedAt = nil
	b.RetireNotBefore = nil
	if err := b.Validate(); err != nil {
		return SecretBundle{}, err
	}
	return b, nil
}

func ParseSecretBundle(payload []byte) (SecretBundle, error) {
	if len(payload) == 0 || len(payload) > MaxSecretBundleBytes {
		return SecretBundle{}, fmt.Errorf("TURN secret bundle must contain 1..%d bytes", MaxSecretBundleBytes)
	}
	if err := rejectDuplicateBundleFields(payload); err != nil {
		return SecretBundle{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var bundle SecretBundle
	if err := decoder.Decode(&bundle); err != nil {
		return SecretBundle{}, fmt.Errorf("decode TURN secret bundle: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return SecretBundle{}, errors.New("TURN secret bundle must contain exactly one JSON value")
	}
	if err := bundle.Validate(); err != nil {
		return SecretBundle{}, err
	}
	return bundle, nil
}

func rejectDuplicateBundleFields(payload []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	first, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("decode TURN secret bundle: %w", err)
	}
	if delimiter, ok := first.(json.Delim); !ok || delimiter != '{' {
		return errors.New("TURN secret bundle must be a JSON object")
	}
	seen := make(map[string]struct{}, 9)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("decode TURN secret bundle field: %w", err)
		}
		name, ok := token.(string)
		if !ok {
			return errors.New("TURN secret bundle field name must be a string")
		}
		if _, duplicate := seen[name]; duplicate {
			return fmt.Errorf("TURN secret bundle contains duplicate field %q", name)
		}
		seen[name] = struct{}{}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return fmt.Errorf("decode TURN secret bundle field %q: %w", name, err)
		}
	}
	if _, err := decoder.Token(); err != nil {
		return fmt.Errorf("decode TURN secret bundle: %w", err)
	}
	return nil
}

func ReadSecretBundleFile(path string) (SecretBundle, error) {
	if path == "" || path != strings.TrimSpace(path) {
		return SecretBundle{}, errors.New("TURN secret bundle file path is empty or untrimmed")
	}
	file, err := os.Open(path)
	if err != nil {
		return SecretBundle{}, fmt.Errorf("open TURN secret bundle: %w", err)
	}
	defer file.Close()
	payload, err := io.ReadAll(io.LimitReader(file, MaxSecretBundleBytes+1))
	if err != nil {
		return SecretBundle{}, fmt.Errorf("read TURN secret bundle: %w", err)
	}
	return ParseSecretBundle(payload)
}

func WriteSecretBundleExclusive(path string, bundle SecretBundle) error {
	if err := validateBundlePath(path); err != nil {
		return err
	}
	payload, err := encodeSecretBundle(bundle)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create TURN secret bundle: %w", err)
	}
	keep := false
	defer func() {
		_ = file.Close()
		if !keep {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(payload); err != nil {
		return fmt.Errorf("write TURN secret bundle: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync TURN secret bundle: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close TURN secret bundle: %w", err)
	}
	keep = true
	return syncParentDirectory(path)
}

func ReplaceSecretBundle(path string, bundle SecretBundle) error {
	if err := validateBundlePath(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect TURN secret bundle: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("TURN secret bundle must be a regular file")
	}
	payload, err := encodeSecretBundle(bundle)
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".openfield-turn-bundle-*")
	if err != nil {
		return fmt.Errorf("create temporary TURN secret bundle: %w", err)
	}
	temporaryPath := temporary.Name()
	installed := false
	defer func() {
		_ = temporary.Close()
		if !installed {
			_ = os.Remove(temporaryPath)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("protect temporary TURN secret bundle: %w", err)
	}
	if _, err := temporary.Write(payload); err != nil {
		return fmt.Errorf("write temporary TURN secret bundle: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync temporary TURN secret bundle: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary TURN secret bundle: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("install TURN secret bundle: %w", err)
	}
	installed = true
	return syncParentDirectory(path)
}

func encodeSecretBundle(bundle SecretBundle) ([]byte, error) {
	if err := bundle.Validate(); err != nil {
		return nil, err
	}
	payload, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode TURN secret bundle: %w", err)
	}
	payload = append(payload, '\n')
	if len(payload) > MaxSecretBundleBytes {
		return nil, errors.New("encoded TURN secret bundle is too large")
	}
	return payload, nil
}

func validateBundleSecret(secret string) error {
	if len(secret) < 32 || len(secret) > maxDatabaseSecretLen {
		return fmt.Errorf("TURN rotation secret must contain 32..%d base64url bytes", maxDatabaseSecretLen)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(decoded) < 32 || len(decoded) > 192 || base64.RawURLEncoding.EncodeToString(decoded) != secret {
		return errors.New("TURN rotation secret must be canonical unpadded base64url encoding of 32..192 random bytes")
	}
	return validateSecret(secret)
}

func generateBundleSecret() (string, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("generate TURN rotation secret: %w", err)
	}
	defer func() {
		for index := range secret {
			secret[index] = 0
		}
	}()
	return base64.RawURLEncoding.EncodeToString(secret), nil
}

func verifiedKeyProof(secret string) string {
	digest := sha256.Sum256([]byte("openfield-turn-overlap-verification-v1\x00" + secret))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func validateBundlePath(path string) error {
	if path == "" || path != filepath.Clean(path) || path == "." {
		return errors.New("TURN secret bundle path must be non-empty and clean")
	}
	return nil
}

func syncParentDirectory(path string) error {
	directory, err := os.Open(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("open TURN secret bundle directory: %w", err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync TURN secret bundle directory: %w", err)
	}
	return nil
}

func cloneTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}
