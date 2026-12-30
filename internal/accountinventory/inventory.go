// Package accountinventory defines the private, read-only account security
// inventory that an authenticated OpenField user can take away and verify
// without granting the file any import or identity-cloning semantics.
package accountinventory

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	Format          = "openfield-account-security-inventory"
	PayloadFormat   = "openfield-account-security-inventory-payload"
	Version         = 2
	Profile         = "personal-security-inventory-v2"
	ProductName     = "OpenField Remote"
	PayloadEncoding = "base64url-no-padding"
	Algorithm       = "SHA-256"
	Canonical       = "go-encoding-json-v1"
	MaxBytes        = 1 << 20
	MaxSignedBytes  = MaxBytes + (2 << 10)
	MaxPayloadBytes = 768 << 10
	MaxSessions     = 64
	MaxPasskeys     = 16
	MaxOIDCSubjects = 8
	MaxViewers      = 4096
	MaxGrants       = 4096
)

var exactExclusions = []string{
	"password-verifier",
	"recovery-code-values",
	"totp-secret",
	"webauthn-credential-and-public-key",
	"oidc-subject-and-digest",
	"session-cookie",
	"viewer-public-and-private-key",
	"agent-identity-and-host-trust",
	"other-users",
	"device-directory-and-host-settings",
	"audit-events-and-remote-content",
	"native-session-token-hash-source-intent-device-object-and-handoff",
}

type Product struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Instance struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Account struct {
	ID          string    `json:"id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"displayName"`
	Role        string    `json:"role"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

type RecoveryCodes struct {
	Configured  bool       `json:"configured"`
	Remaining   int        `json:"remaining"`
	GeneratedAt *time.Time `json:"generatedAt,omitempty"`
}

type TOTP struct {
	Configured    bool       `json:"configured"`
	Algorithm     string     `json:"algorithm,omitempty"`
	Digits        int        `json:"digits,omitempty"`
	PeriodSeconds int        `json:"periodSeconds,omitempty"`
	EnabledAt     *time.Time `json:"enabledAt,omitempty"`
	LastUsedAt    *time.Time `json:"lastUsedAt,omitempty"`
}

type Passkey struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	RPID           string     `json:"rpId"`
	Algorithm      int        `json:"algorithm"`
	SignCount      uint32     `json:"signCount"`
	Transports     []string   `json:"transports"`
	BackupEligible bool       `json:"backupEligible"`
	BackupState    bool       `json:"backupState"`
	CreatedAt      time.Time  `json:"createdAt"`
	LastUsedAt     *time.Time `json:"lastUsedAt,omitempty"`
}

type OIDCSubject struct {
	ID                 string    `json:"id"`
	SubjectFingerprint string    `json:"subjectFingerprint"`
	CreatedAt          time.Time `json:"createdAt"`
}

type Credentials struct {
	PasswordConfigured bool          `json:"passwordConfigured"`
	RecoveryCodes      RecoveryCodes `json:"recoveryCodes"`
	TOTP               TOTP          `json:"totp"`
	Passkeys           []Passkey     `json:"passkeys"`
	OIDCSubjects       []OIDCSubject `json:"oidcSubjects"`
}

type LoginSession struct {
	ID                string       `json:"id"`
	Name              string       `json:"name"`
	RemoteIP          string       `json:"remoteIp"`
	CreatedAt         time.Time    `json:"createdAt"`
	LastSeenAt        time.Time    `json:"lastSeenAt"`
	ExpiresAt         time.Time    `json:"expiresAt"`
	Current           bool         `json:"current"`
	RemoteConnections int          `json:"remoteConnections"`
	NativeScope       *NativeScope `json:"nativeScope,omitempty"`
}

// NativeScope is the only native-session authorization summary included in
// the private v2 inventory. It excludes the token/hash, source, intent,
// device/object, handoff identifiers, and every endpoint grant.
type NativeScope struct {
	Version   int    `json:"version"`
	Operation string `json:"operation"`
}

type ViewerIdentity struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	KeyFingerprint string     `json:"keyFingerprint"`
	Status         string     `json:"status"`
	CreatedAt      time.Time  `json:"createdAt"`
	LastSeenAt     time.Time  `json:"lastSeenAt"`
	RevokedAt      *time.Time `json:"revokedAt,omitempty"`
}

type Grant struct {
	ResourceID string `json:"resourceId"`
	Access     string `json:"access"`
}

type Authorization struct {
	ScopeMode    string  `json:"scopeMode"`
	DirectDevice []Grant `json:"directDevice"`
	DeviceGroup  []Grant `json:"deviceGroup"`
}

type Payload struct {
	Format        string           `json:"format"`
	Version       int              `json:"version"`
	Profile       string           `json:"profile"`
	GeneratedAt   time.Time        `json:"generatedAt"`
	Instance      Instance         `json:"instance"`
	Account       Account          `json:"account"`
	Credentials   Credentials      `json:"credentials"`
	LoginSessions []LoginSession   `json:"loginSessions"`
	Viewers       []ViewerIdentity `json:"viewerIdentities"`
	Authorization Authorization    `json:"authorization"`
	Excluded      []string         `json:"excluded"`
}

type Envelope struct {
	Format          string    `json:"format"`
	Version         int       `json:"version"`
	Profile         string    `json:"profile"`
	GeneratedAt     time.Time `json:"generatedAt"`
	Product         Product   `json:"product"`
	PayloadEncoding string    `json:"payloadEncoding"`
	Algorithm       string    `json:"algorithm"`
	Canonical       string    `json:"canonical"`
	PayloadSHA256   string    `json:"payloadSha256"`
	Payload         string    `json:"payload"`
}

type Input struct {
	GeneratedAt    time.Time
	ProductVersion string
	Instance       Instance
	Account        Account
	Credentials    Credentials
	LoginSessions  []LoginSession
	Viewers        []ViewerIdentity
	Authorization  Authorization
}

type Verification struct {
	Format             string    `json:"format"`
	Version            int       `json:"version"`
	Profile            string    `json:"profile"`
	GeneratedAt        time.Time `json:"generatedAt"`
	ProductVersion     string    `json:"productVersion"`
	InstanceDigest     string    `json:"instanceDigest"`
	AccountDigest      string    `json:"accountDigest"`
	AccountRole        string    `json:"accountRole"`
	ScopeMode          string    `json:"scopeMode"`
	SessionCount       int       `json:"sessionCount"`
	NativeSessionCount int       `json:"nativeSessionCount"`
	PasskeyCount       int       `json:"passkeyCount"`
	OIDCSubjectCount   int       `json:"oidcSubjectCount"`
	ViewerCount        int       `json:"viewerCount"`
	DirectGrantCount   int       `json:"directGrantCount"`
	GroupGrantCount    int       `json:"groupGrantCount"`
	PayloadSHA256      string    `json:"payloadSha256"`
	FileSHA256         string    `json:"fileSha256"`
	Signed             bool      `json:"signed,omitempty"`
	SignatureVerified  bool      `json:"signatureVerified,omitempty"`
	SignatureTrusted   bool      `json:"signatureTrusted,omitempty"`
	SignatureAlgorithm string    `json:"signatureAlgorithm,omitempty"`
	SignatureKeyID     string    `json:"signatureKeyId,omitempty"`
	InventorySHA256    string    `json:"inventorySha256,omitempty"`
}

func Exclusions() []string { return append([]string(nil), exactExclusions...) }

func Build(input Input) ([]byte, Verification, error) {
	payload := Payload{
		Format: PayloadFormat, Version: Version, Profile: Profile,
		GeneratedAt: input.GeneratedAt.UTC(), Instance: input.Instance, Account: input.Account,
		Credentials:   input.Credentials,
		LoginSessions: append([]LoginSession(nil), input.LoginSessions...),
		Viewers:       append([]ViewerIdentity(nil), input.Viewers...),
		Authorization: Authorization{
			ScopeMode:    input.Authorization.ScopeMode,
			DirectDevice: append([]Grant(nil), input.Authorization.DirectDevice...),
			DeviceGroup:  append([]Grant(nil), input.Authorization.DeviceGroup...),
		},
		Excluded: Exclusions(),
	}
	normalizePayload(&payload)
	if err := validatePayload(payload); err != nil {
		return nil, Verification{}, err
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, Verification{}, fmt.Errorf("encode account inventory payload: %w", err)
	}
	if len(payloadBytes) > MaxPayloadBytes {
		return nil, Verification{}, fmt.Errorf("account inventory payload exceeds %d bytes", MaxPayloadBytes)
	}
	digest := sha256.Sum256(payloadBytes)
	envelope := Envelope{
		Format: Format, Version: Version, Profile: Profile, GeneratedAt: payload.GeneratedAt,
		Product:         Product{Name: ProductName, Version: strings.TrimSpace(input.ProductVersion)},
		PayloadEncoding: PayloadEncoding, Algorithm: Algorithm, Canonical: Canonical,
		PayloadSHA256: hex.EncodeToString(digest[:]), Payload: base64.RawURLEncoding.EncodeToString(payloadBytes),
	}
	if err := validateEnvelope(envelope); err != nil {
		return nil, Verification{}, err
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return nil, Verification{}, fmt.Errorf("encode account inventory envelope: %w", err)
	}
	if len(encoded) > MaxBytes {
		return nil, Verification{}, fmt.Errorf("account inventory exceeds %d bytes", MaxBytes)
	}
	verified := verificationFor(envelope, payload, sha256.Sum256(encoded))
	return encoded, verified, nil
}

func Verify(data []byte) (Verification, error) {
	if len(data) == 0 || len(data) > MaxBytes || !utf8.Valid(data) {
		return Verification{}, errors.New("account inventory size or UTF-8 encoding is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return Verification{}, err
	}
	var envelope Envelope
	if err := decodeExact(data, &envelope, "account inventory"); err != nil {
		return Verification{}, err
	}
	if err := validateEnvelope(envelope); err != nil {
		return Verification{}, err
	}
	canonicalEnvelope, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonicalEnvelope, data) {
		return Verification{}, errors.New("account inventory envelope is not canonical JSON")
	}
	payloadBytes, err := decodeCanonicalBase64URL(envelope.Payload, MaxPayloadBytes)
	if err != nil {
		return Verification{}, err
	}
	declared, err := hex.DecodeString(envelope.PayloadSHA256)
	actual := sha256.Sum256(payloadBytes)
	if err != nil || len(declared) != sha256.Size || subtle.ConstantTimeCompare(declared, actual[:]) != 1 {
		return Verification{}, errors.New("account inventory payload digest does not match")
	}
	if !utf8.Valid(payloadBytes) {
		return Verification{}, errors.New("account inventory payload is not UTF-8")
	}
	if err := rejectAmbiguousJSON(payloadBytes); err != nil {
		return Verification{}, err
	}
	var payload Payload
	if err := decodeExact(payloadBytes, &payload, "account inventory payload"); err != nil {
		return Verification{}, err
	}
	if err := validatePayload(payload); err != nil {
		return Verification{}, err
	}
	if payload.Version != envelope.Version || payload.Profile != envelope.Profile {
		return Verification{}, errors.New("account inventory envelope and payload versions do not match")
	}
	canonicalPayload, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(canonicalPayload, payloadBytes) {
		return Verification{}, errors.New("account inventory payload is not canonical JSON")
	}
	if !payload.GeneratedAt.Equal(envelope.GeneratedAt) {
		return Verification{}, errors.New("account inventory generation times do not match")
	}
	return verificationFor(envelope, payload, sha256.Sum256(data)), nil
}

func VerifyFileDigest(data []byte, expected string) error {
	expected = strings.TrimSpace(expected)
	if len(expected) != sha256.Size*2 || expected != strings.ToLower(expected) {
		return errors.New("expected account inventory digest must be 64 lowercase hexadecimal characters")
	}
	decoded, err := hex.DecodeString(expected)
	actual := sha256.Sum256(data)
	if err != nil || subtle.ConstantTimeCompare(decoded, actual[:]) != 1 {
		return errors.New("account inventory file digest does not match")
	}
	return nil
}

func normalizePayload(payload *Payload) {
	if payload.Credentials.Passkeys == nil {
		payload.Credentials.Passkeys = []Passkey{}
	}
	if payload.Credentials.OIDCSubjects == nil {
		payload.Credentials.OIDCSubjects = []OIDCSubject{}
	}
	if payload.LoginSessions == nil {
		payload.LoginSessions = []LoginSession{}
	}
	if payload.Viewers == nil {
		payload.Viewers = []ViewerIdentity{}
	}
	if payload.Authorization.DirectDevice == nil {
		payload.Authorization.DirectDevice = []Grant{}
	}
	if payload.Authorization.DeviceGroup == nil {
		payload.Authorization.DeviceGroup = []Grant{}
	}
	payload.GeneratedAt = payload.GeneratedAt.UTC()
	payload.Account.CreatedAt = payload.Account.CreatedAt.UTC()
	payload.Account.UpdatedAt = payload.Account.UpdatedAt.UTC()
	normalizeOptionalTime(&payload.Credentials.RecoveryCodes.GeneratedAt)
	normalizeOptionalTime(&payload.Credentials.TOTP.EnabledAt)
	normalizeOptionalTime(&payload.Credentials.TOTP.LastUsedAt)
	for i := range payload.Credentials.Passkeys {
		item := &payload.Credentials.Passkeys[i]
		if item.Transports == nil {
			item.Transports = []string{}
		}
		item.CreatedAt = item.CreatedAt.UTC()
		normalizeOptionalTime(&item.LastUsedAt)
		item.Transports = append([]string(nil), item.Transports...)
		sort.Strings(item.Transports)
	}
	for i := range payload.Credentials.OIDCSubjects {
		payload.Credentials.OIDCSubjects[i].CreatedAt = payload.Credentials.OIDCSubjects[i].CreatedAt.UTC()
	}
	for i := range payload.LoginSessions {
		item := &payload.LoginSessions[i]
		item.CreatedAt, item.LastSeenAt, item.ExpiresAt = item.CreatedAt.UTC(), item.LastSeenAt.UTC(), item.ExpiresAt.UTC()
	}
	for i := range payload.Viewers {
		item := &payload.Viewers[i]
		item.CreatedAt, item.LastSeenAt = item.CreatedAt.UTC(), item.LastSeenAt.UTC()
		normalizeOptionalTime(&item.RevokedAt)
	}
	sort.Slice(payload.Credentials.Passkeys, func(i, j int) bool { return payload.Credentials.Passkeys[i].ID < payload.Credentials.Passkeys[j].ID })
	sort.Slice(payload.Credentials.OIDCSubjects, func(i, j int) bool {
		return payload.Credentials.OIDCSubjects[i].ID < payload.Credentials.OIDCSubjects[j].ID
	})
	sort.Slice(payload.LoginSessions, func(i, j int) bool { return payload.LoginSessions[i].ID < payload.LoginSessions[j].ID })
	sort.Slice(payload.Viewers, func(i, j int) bool { return payload.Viewers[i].ID < payload.Viewers[j].ID })
	sort.Slice(payload.Authorization.DirectDevice, func(i, j int) bool {
		return payload.Authorization.DirectDevice[i].ResourceID < payload.Authorization.DirectDevice[j].ResourceID
	})
	sort.Slice(payload.Authorization.DeviceGroup, func(i, j int) bool {
		return payload.Authorization.DeviceGroup[i].ResourceID < payload.Authorization.DeviceGroup[j].ResourceID
	})
}

func normalizeOptionalTime(value **time.Time) {
	if *value != nil {
		normalized := (*value).UTC()
		*value = &normalized
	}
}

func validInventoryIdentity(version int, profile string) bool {
	return version == Version && profile == Profile
}

func validateEnvelope(envelope Envelope) error {
	if envelope.Format != Format || !validInventoryIdentity(envelope.Version, envelope.Profile) ||
		envelope.Product.Name != ProductName || !validText(envelope.Product.Version, 1, 64) ||
		envelope.PayloadEncoding != PayloadEncoding || envelope.Algorithm != Algorithm || envelope.Canonical != Canonical ||
		!validTime(envelope.GeneratedAt) || len(envelope.PayloadSHA256) != sha256.Size*2 || envelope.Payload == "" {
		return errors.New("account inventory envelope identity or algorithms are invalid")
	}
	if envelope.PayloadSHA256 != strings.ToLower(envelope.PayloadSHA256) {
		return errors.New("account inventory payload digest is not lowercase hexadecimal")
	}
	return nil
}

func validatePayload(payload Payload) error {
	if payload.Format != PayloadFormat || !validInventoryIdentity(payload.Version, payload.Profile) || !validTime(payload.GeneratedAt) {
		return errors.New("account inventory payload identity is invalid")
	}
	if !validID(payload.Instance.ID, 128) || !validText(payload.Instance.Name, 1, 160) ||
		!validID(payload.Account.ID, 128) || !validText(payload.Account.Username, 1, 80) || !validText(payload.Account.DisplayName, 1, 160) ||
		!validRole(payload.Account.Role) || !validTime(payload.Account.CreatedAt) || !validTime(payload.Account.UpdatedAt) || payload.Account.UpdatedAt.Before(payload.Account.CreatedAt) {
		return errors.New("account inventory account or instance is invalid")
	}
	if !payload.Credentials.PasswordConfigured {
		return errors.New("account inventory requires a configured local password")
	}
	if err := validateRecovery(payload.Credentials.RecoveryCodes); err != nil {
		return err
	}
	if err := validateTOTP(payload.Credentials.TOTP); err != nil {
		return err
	}
	if len(payload.Credentials.Passkeys) > MaxPasskeys || len(payload.Credentials.OIDCSubjects) > MaxOIDCSubjects ||
		len(payload.LoginSessions) < 1 || len(payload.LoginSessions) > MaxSessions || len(payload.Viewers) > MaxViewers ||
		len(payload.Authorization.DirectDevice) > MaxGrants || len(payload.Authorization.DeviceGroup) > MaxGrants {
		return errors.New("account inventory collection limit is invalid")
	}
	if err := validatePasskeys(payload.Credentials.Passkeys); err != nil {
		return err
	}
	if err := validateOIDCSubjects(payload.Credentials.OIDCSubjects); err != nil {
		return err
	}
	if err := validateSessions(payload.LoginSessions); err != nil {
		return err
	}
	if err := validateViewers(payload.Viewers); err != nil {
		return err
	}
	if err := validateAuthorization(payload.Account.Role, payload.Authorization); err != nil {
		return err
	}
	expectedExclusions := exactExclusions
	if len(payload.Excluded) != len(expectedExclusions) {
		return errors.New("account inventory exclusion contract is invalid")
	}
	for i := range expectedExclusions {
		if payload.Excluded[i] != expectedExclusions[i] {
			return errors.New("account inventory exclusion contract is invalid")
		}
	}
	return nil
}

func validateRecovery(item RecoveryCodes) error {
	if item.Remaining < 0 || item.Remaining > 10 || item.Configured != (item.Remaining > 0) ||
		(item.GeneratedAt != nil && !validTime(*item.GeneratedAt)) || (item.Configured && item.GeneratedAt == nil) {
		return errors.New("account inventory recovery-code status is invalid")
	}
	return nil
}

func validateTOTP(item TOTP) error {
	if !item.Configured {
		if item.Algorithm != "" || item.Digits != 0 || item.PeriodSeconds != 0 || item.EnabledAt != nil || item.LastUsedAt != nil {
			return errors.New("account inventory unconfigured TOTP has metadata")
		}
		return nil
	}
	if item.Algorithm != "SHA1" || item.Digits != 6 || item.PeriodSeconds != 30 || item.EnabledAt == nil || !validTime(*item.EnabledAt) ||
		(item.LastUsedAt != nil && (!validTime(*item.LastUsedAt) || item.LastUsedAt.Before(*item.EnabledAt))) {
		return errors.New("account inventory TOTP status is invalid")
	}
	return nil
}

func validatePasskeys(items []Passkey) error {
	seen := map[string]bool{}
	for index, item := range items {
		if seen[item.ID] || index > 0 && items[index-1].ID >= item.ID || !validID(item.ID, 128) || !validText(item.Name, 1, 160) || !validRPID(item.RPID) ||
			(item.Algorithm != -7 && item.Algorithm != -8 && item.Algorithm != -257) || (item.BackupState && !item.BackupEligible) ||
			!validTime(item.CreatedAt) || (item.LastUsedAt != nil && (!validTime(*item.LastUsedAt) || item.LastUsedAt.Before(item.CreatedAt))) ||
			!sortedUniqueStrings(item.Transports, validTransport) {
			return errors.New("account inventory passkey metadata is invalid")
		}
		seen[item.ID] = true
	}
	return nil
}

func validateOIDCSubjects(items []OIDCSubject) error {
	seen := map[string]bool{}
	for index, item := range items {
		if seen[item.ID] || index > 0 && items[index-1].ID >= item.ID || !validID(item.ID, 128) || !validText(item.SubjectFingerprint, 1, 128) || !validTime(item.CreatedAt) {
			return errors.New("account inventory OIDC subject metadata is invalid")
		}
		seen[item.ID] = true
	}
	return nil
}

func validateSessions(items []LoginSession) error {
	seen, current := map[string]bool{}, 0
	for index, item := range items {
		if seen[item.ID] || index > 0 && items[index-1].ID >= item.ID || !validID(item.ID, 128) || !validText(item.Name, 1, 160) || net.ParseIP(item.RemoteIP) == nil ||
			!validTime(item.CreatedAt) || !validTime(item.LastSeenAt) || !validTime(item.ExpiresAt) ||
			item.LastSeenAt.Before(item.CreatedAt) || !item.ExpiresAt.After(item.CreatedAt) ||
			item.RemoteConnections < 0 || item.RemoteConnections > 4096 {
			return errors.New("account inventory login session is invalid")
		}
		if item.NativeScope != nil && (item.NativeScope.Version != 1 || !validNativeOperationV2(item.NativeScope.Operation)) {
			return errors.New("account inventory native session scope is invalid")
		}
		seen[item.ID] = true
		if item.Current {
			current++
		}
	}
	if current != 1 {
		return errors.New("account inventory must contain exactly one current login session")
	}
	return nil
}

func validNativeOperationV2(value string) bool {
	switch value {
	case "account-status", "devices", "port-forward", "terminal", "wake-targets", "wake",
		"power-shutdown", "power-restart", "files-list", "file-get", "file-put",
		"directories-list", "directory-get", "directory-put":
		return true
	default:
		return false
	}
}

func validateViewers(items []ViewerIdentity) error {
	seen := map[string]bool{}
	for index, item := range items {
		if seen[item.ID] || index > 0 && items[index-1].ID >= item.ID || !validID(item.ID, 128) || !validText(item.Name, 1, 160) || !validText(item.KeyFingerprint, 1, 160) ||
			(item.Status != "active" && item.Status != "revoked") || !validTime(item.CreatedAt) || !validTime(item.LastSeenAt) || item.LastSeenAt.Before(item.CreatedAt) ||
			(item.Status == "active" && item.RevokedAt != nil) || (item.Status == "revoked" && (item.RevokedAt == nil || !validTime(*item.RevokedAt) || item.RevokedAt.Before(item.CreatedAt))) {
			return errors.New("account inventory Viewer identity is invalid")
		}
		seen[item.ID] = true
	}
	return nil
}

func validateAuthorization(role string, item Authorization) error {
	switch role {
	case "owner", "admin":
		if item.ScopeMode != "all-active-devices" || len(item.DirectDevice) != 0 || len(item.DeviceGroup) != 0 {
			return errors.New("account inventory role scope is invalid")
		}
	case "member", "auditor":
		if item.ScopeMode != "explicit-grants" {
			return errors.New("account inventory explicit scope is invalid")
		}
		if err := validateGrants(item.DirectDevice, role); err != nil {
			return err
		}
		if err := validateGrants(item.DeviceGroup, role); err != nil {
			return err
		}
	default:
		return errors.New("account inventory role is invalid")
	}
	return nil
}

func validateGrants(items []Grant, role string) error {
	seen := map[string]bool{}
	for index, item := range items {
		if seen[item.ResourceID] || index > 0 && items[index-1].ResourceID >= item.ResourceID || !validID(item.ResourceID, 128) || (item.Access != "view" && item.Access != "control") || (role == "auditor" && item.Access != "view") {
			return errors.New("account inventory authorization grant is invalid")
		}
		seen[item.ResourceID] = true
	}
	return nil
}

func validRole(value string) bool {
	return value == "owner" || value == "admin" || value == "member" || value == "auditor"
}

func validID(value string, max int) bool {
	if value == "" || value != strings.TrimSpace(value) || len(value) > max {
		return false
	}
	for _, r := range value {
		if !(r == '-' || r == '_' || r == '.' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z') {
			return false
		}
	}
	return true
}

func validText(value string, minRunes, maxRunes int) bool {
	if !utf8.ValidString(value) || value != strings.TrimSpace(value) {
		return false
	}
	count := utf8.RuneCountInString(value)
	if count < minRunes || count > maxRunes {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func validRPID(value string) bool {
	return value == strings.ToLower(value) && validText(value, 1, 253) && !strings.ContainsAny(value, " /:@?#")
}

func validTransport(value string) bool {
	switch value {
	case "ble", "hybrid", "internal", "nfc", "smart-card", "usb":
		return true
	}
	return false
}

func sortedUniqueStrings(values []string, valid func(string) bool) bool {
	for i, value := range values {
		if !valid(value) || i > 0 && values[i-1] >= value {
			return false
		}
	}
	return true
}

func validTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Year() >= 2000 && value.Year() <= 3000
}

func decodeCanonicalBase64URL(value string, max int) ([]byte, error) {
	if value == "" || strings.Contains(value, "=") || len(value) > base64.RawURLEncoding.EncodedLen(max) {
		return nil, errors.New("account inventory payload encoding is invalid")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) == 0 || len(decoded) > max || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("account inventory payload encoding is invalid")
	}
	return decoded, nil
}

func decodeExact(data []byte, target any, label string) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("decode %s: %w", label, err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s must contain exactly one JSON document", label)
	}
	return nil
}

func rejectAmbiguousJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	depth := 0
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("decode account inventory JSON tokens: %w", err)
		}
		switch value := token.(type) {
		case json.Delim:
			switch value {
			case '{':
				depth++
				if depth > 32 {
					return errors.New("account inventory JSON nesting is too deep")
				}
				fields := map[string]bool{}
				for decoder.More() {
					keyToken, err := decoder.Token()
					if err != nil {
						return err
					}
					key, ok := keyToken.(string)
					if !ok {
						return errors.New("account inventory JSON object key is invalid")
					}
					if fields[key] {
						return fmt.Errorf("duplicate account inventory JSON field %q", key)
					}
					fields[key] = true
					if err := rejectJSONValue(decoder, depth); err != nil {
						return err
					}
				}
				if _, err := decoder.Token(); err != nil {
					return err
				}
				depth--
			case '[':
				depth++
				if depth > 32 {
					return errors.New("account inventory JSON nesting is too deep")
				}
				for decoder.More() {
					if err := rejectJSONValue(decoder, depth); err != nil {
						return err
					}
				}
				if _, err := decoder.Token(); err != nil {
					return err
				}
				depth--
			default:
				return errors.New("account inventory JSON delimiter is invalid")
			}
		default:
			return nil
		}
	}
}

func rejectJSONValue(decoder *json.Decoder, depth int) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	if depth+1 > 32 {
		return errors.New("account inventory JSON nesting is too deep")
	}
	switch delim {
	case '{':
		fields := map[string]bool{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("account inventory JSON object key is invalid")
			}
			if fields[key] {
				return fmt.Errorf("duplicate account inventory JSON field %q", key)
			}
			fields[key] = true
			if err := rejectJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := rejectJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	default:
		return errors.New("account inventory JSON delimiter is invalid")
	}
}

func verificationFor(envelope Envelope, payload Payload, fileDigest [sha256.Size]byte) Verification {
	instanceDigest := sha256.Sum256([]byte("openfield-account-inventory-instance-v1\x00" + payload.Instance.ID))
	accountDigest := sha256.Sum256([]byte("openfield-account-inventory-account-v1\x00" + payload.Account.ID))
	nativeSessionCount := 0
	for _, session := range payload.LoginSessions {
		if session.NativeScope != nil {
			nativeSessionCount++
		}
	}
	return Verification{
		Format: envelope.Format, Version: envelope.Version, Profile: envelope.Profile, GeneratedAt: envelope.GeneratedAt,
		ProductVersion: envelope.Product.Version, InstanceDigest: hex.EncodeToString(instanceDigest[:]), AccountDigest: hex.EncodeToString(accountDigest[:]),
		AccountRole: payload.Account.Role, ScopeMode: payload.Authorization.ScopeMode,
		SessionCount: len(payload.LoginSessions), NativeSessionCount: nativeSessionCount,
		PasskeyCount: len(payload.Credentials.Passkeys), OIDCSubjectCount: len(payload.Credentials.OIDCSubjects),
		ViewerCount: len(payload.Viewers), DirectGrantCount: len(payload.Authorization.DirectDevice), GroupGrantCount: len(payload.Authorization.DeviceGroup),
		PayloadSHA256: envelope.PayloadSHA256, FileSHA256: hex.EncodeToString(fileDigest[:]),
	}
}
