// Package teampolicyplan defines a stable, non-secret declarative file for a
// selected set of team Host runtime ceilings. The file is integrity-only: an
// authenticated, recently confirmed Server principal remains the authority
// that previews or applies it.
package teampolicyplan

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

const (
	Format            = "openfield-team-host-policy-plan"
	Version           = 1
	CanonicalEncoding = "go-encoding-json-v1"
	Scope             = "selected-devices"
	DigestAlgorithm   = "SHA-256"
	MaxPolicies       = 1000
	MaxBytes          = 512 << 10
)

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Document intentionally has no timestamp, actor, device revision or display
// metadata. Identical desired state therefore has identical bytes and digest.
type Document struct {
	Format         string   `json:"format"`
	Version        int      `json:"version"`
	Canonical      string   `json:"canonical"`
	Scope          string   `json:"scope"`
	InstanceID     string   `json:"instanceId"`
	Policies       []Policy `json:"policies"`
	PoliciesSHA256 string   `json:"policiesSha256"`
}

// Policy is one desired upper bound. Enforced=false is an explicit desired
// removal and therefore carries empty strings and an empty capability array.
type Policy struct {
	DeviceID            string   `json:"deviceId"`
	Enforced            bool     `json:"enforced"`
	MaxTrustLease       string   `json:"maxTrustLease"`
	MaxSessionDuration  string   `json:"maxSessionDuration"`
	AllowedCapabilities []string `json:"allowedCapabilities"`
}

type Verification struct {
	Format         string   `json:"format"`
	Version        int      `json:"version"`
	Scope          string   `json:"scope"`
	InstanceID     string   `json:"-"`
	InstanceDigest string   `json:"instanceDigest"`
	TargetCount    int      `json:"targetCount"`
	EnforcedCount  int      `json:"enforcedCount"`
	RemovedCount   int      `json:"removedCount"`
	PoliciesSHA256 string   `json:"policiesSha256"`
	FileSHA256     string   `json:"fileSha256"`
	Policies       []Policy `json:"-"`
}

func Build(instanceID string, policies []Policy) ([]byte, Verification, error) {
	policies = clonePolicies(policies)
	for index := range policies {
		if policies[index].AllowedCapabilities == nil {
			policies[index].AllowedCapabilities = []string{}
		}
	}
	sort.Slice(policies, func(left, right int) bool { return policies[left].DeviceID < policies[right].DeviceID })
	if err := validatePolicies(policies); err != nil {
		return nil, Verification{}, err
	}
	if !validIdentifier(instanceID) {
		return nil, Verification{}, errors.New("team Host policy plan instance ID is invalid")
	}
	policyBytes, err := json.Marshal(policies)
	if err != nil {
		return nil, Verification{}, fmt.Errorf("encode team Host policies: %w", err)
	}
	policyDigest := sha256.Sum256(policyBytes)
	document := Document{
		Format: Format, Version: Version, Canonical: CanonicalEncoding, Scope: Scope, InstanceID: instanceID,
		Policies: policies, PoliciesSHA256: hex.EncodeToString(policyDigest[:]),
	}
	body, err := json.Marshal(document)
	if err != nil {
		return nil, Verification{}, fmt.Errorf("encode team Host policy plan: %w", err)
	}
	if len(body) > MaxBytes {
		return nil, Verification{}, errors.New("team Host policy plan exceeds the size limit")
	}
	verification := verificationFor(document, body)
	return body, verification, nil
}

func Verify(data []byte) (Verification, error) {
	if len(data) == 0 || len(data) > MaxBytes || !json.Valid(data) {
		return Verification{}, errors.New("team Host policy plan is empty, oversized, or invalid JSON")
	}
	var document Document
	if err := decodeStrict(data, &document); err != nil {
		return Verification{}, fmt.Errorf("decode team Host policy plan: %w", err)
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonical, data) {
		return Verification{}, errors.New("team Host policy plan is not canonical")
	}
	if document.Format != Format || document.Version != Version || document.Canonical != CanonicalEncoding ||
		document.Scope != Scope || !validIdentifier(document.InstanceID) || !digestPattern.MatchString(document.PoliciesSHA256) {
		return Verification{}, errors.New("team Host policy plan metadata is invalid")
	}
	if err := validatePolicies(document.Policies); err != nil {
		return Verification{}, err
	}
	policyBytes, err := json.Marshal(document.Policies)
	if err != nil {
		return Verification{}, err
	}
	actual := sha256.Sum256(policyBytes)
	want, _ := hex.DecodeString(document.PoliciesSHA256)
	if subtle.ConstantTimeCompare(actual[:], want) != 1 {
		return Verification{}, errors.New("team Host policy collection digest does not match")
	}
	return verificationFor(document, data), nil
}

func FileDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func VerifyFileDigest(data []byte, expected string) error {
	if expected != strings.TrimSpace(expected) || expected != strings.ToLower(expected) || !digestPattern.MatchString(expected) {
		return errors.New("team Host policy file digest must be 64 lowercase SHA-256 hex characters")
	}
	want, _ := hex.DecodeString(expected)
	actual := sha256.Sum256(data)
	if subtle.ConstantTimeCompare(actual[:], want) != 1 {
		return errors.New("team Host policy file digest does not match")
	}
	return nil
}

func verificationFor(document Document, body []byte) Verification {
	enforced := 0
	for _, policy := range document.Policies {
		if policy.Enforced {
			enforced++
		}
	}
	instanceDigest := sha256.Sum256(append([]byte("openfield-team-host-policy-plan-instance-v1\x00"), []byte(document.InstanceID)...))
	return Verification{
		Format: document.Format, Version: document.Version, Scope: document.Scope,
		InstanceID: document.InstanceID, InstanceDigest: hex.EncodeToString(instanceDigest[:]),
		TargetCount: len(document.Policies), EnforcedCount: enforced, RemovedCount: len(document.Policies) - enforced,
		PoliciesSHA256: document.PoliciesSHA256, FileSHA256: FileDigest(body), Policies: clonePolicies(document.Policies),
	}
}

func validatePolicies(policies []Policy) error {
	if len(policies) == 0 || len(policies) > MaxPolicies {
		return fmt.Errorf("team Host policy plan must contain 1 to %d policies", MaxPolicies)
	}
	previous := ""
	for _, policy := range policies {
		if !validIdentifier(policy.DeviceID) || (previous != "" && policy.DeviceID <= previous) || policy.AllowedCapabilities == nil {
			return errors.New("team Host policy device IDs and capability arrays must be unique, non-empty, and canonical")
		}
		if !policy.Enforced {
			if policy.MaxTrustLease != "" || policy.MaxSessionDuration != "" || len(policy.AllowedCapabilities) != 0 {
				return errors.New("a removed team Host policy must carry empty ceilings")
			}
			previous = policy.DeviceID
			continue
		}
		if !oneOf(policy.MaxTrustLease, "8h", "7d", "30d", "manual") ||
			!oneOf(policy.MaxSessionDuration, "30m", "1h", "4h", "manual") || len(policy.AllowedCapabilities) == 0 {
			return errors.New("an enforced team Host policy has an invalid ceiling")
		}
		normalized, valid := protocol.NormalizeCapabilities(policy.AllowedCapabilities)
		if !valid || len(normalized) != len(policy.AllowedCapabilities) {
			return errors.New("team Host policy capabilities are invalid or duplicated")
		}
		for index := range normalized {
			if normalized[index] != policy.AllowedCapabilities[index] {
				return errors.New("team Host policy capabilities are not in canonical order")
			}
		}
		previous = policy.DeviceID
	}
	return nil
}

func validIdentifier(value string) bool {
	if value == "" || !utf8.ValidString(value) || utf8.RuneCountInString(value) > 128 || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) || character == '\u202a' || character == '\u202b' || character == '\u202d' ||
			character == '\u202e' || character == '\u2066' || character == '\u2067' || character == '\u2068' || character == '\u2069' {
			return false
		}
	}
	return true
}

func clonePolicies(values []Policy) []Policy {
	result := make([]Policy, len(values))
	for index, value := range values {
		result[index] = value
		if value.AllowedCapabilities == nil {
			result[index].AllowedCapabilities = nil
		} else {
			result[index].AllowedCapabilities = append([]string{}, value.AllowedCapabilities...)
		}
	}
	return result
}

func oneOf(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func decodeStrict(data []byte, destination any) error {
	if !utf8.Valid(data) {
		return errors.New("team Host policy plan JSON is not UTF-8")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing team Host policy plan JSON value")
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
		return errors.New("team Host policy plan JSON must contain exactly one value")
	}
	return nil
}

func consumeJSONValue(decoder *json.Decoder, depth int) error {
	if depth > 32 {
		return errors.New("team Host policy plan JSON nesting is too deep")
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
		seen := map[string]struct{}{}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok {
				return errors.New("team Host policy plan object key is invalid")
			}
			if _, duplicate := seen[name]; duplicate {
				return fmt.Errorf("duplicate team Host policy plan field %q", name)
			}
			seen[name] = struct{}{}
			if err := consumeJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err := consumeJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("team Host policy plan JSON delimiter is invalid")
	}
	_, err = decoder.Token()
	return err
}
