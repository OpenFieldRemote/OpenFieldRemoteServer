// Package accountdata defines a private, read-only export of the current
// account holder's data from OpenField's authoritative Server sources. It is
// intentionally separate from the narrower account security inventory and
// has no import, restore, or identity-cloning semantics.
package accountdata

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

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountinventory"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

const (
	Format               = "openfield-account-data-export"
	Version              = 1
	Profile              = "server-data-subject-export-v1"
	ProductName          = "OpenField Remote"
	InventoryEncoding    = "base64url-no-padding"
	Algorithm            = "SHA-256"
	Canonical            = "go-encoding-json-v1"
	SignedContentVersion = 2
	MaxBytes             = 15 << 20
	MaxSignedBytes       = auditexport.MaxBytes
	MaxAuthentication    = 100000
	MaxLifecycle         = 100000
	MaxAuditActivities   = 100000
	MaxGovernance        = 100000
)

var includedSources = []string{
	"server-sqlite-account-profile-and-security-metadata",
	"server-sqlite-authentication-record-history",
	"server-sqlite-account-lifecycle",
	"server-sqlite-subject-audit-activity",
	"server-sqlite-governance-relationships",
	"server-memory-login-sessions-and-native-scope",
}

var excludedSources = []string{
	"secret-and-verifier-material",
	"audit-metadata-and-other-account-identifiers",
	"remote-desktop-clipboard-file-terminal-and-audio-content",
	"agent-viewer-browser-and-operating-system-local-files",
	"database-backups-logs-proxies-receivers-and-external-idp-copies",
	"deleted-or-expired-data-no-longer-present-in-current-sources",
}

type Product struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type AuthenticationRecord struct {
	Kind         string     `json:"kind"`
	RecordDigest string     `json:"recordDigest"`
	GroupDigest  string     `json:"groupDigest,omitempty"`
	CreatedAt    time.Time  `json:"createdAt"`
	UsedAt       *time.Time `json:"usedAt,omitempty"`
}

type LifecycleRecord struct {
	Kind               string     `json:"kind"`
	RecordDigest       string     `json:"recordDigest"`
	State              string     `json:"state"`
	CreatedAt          time.Time  `json:"createdAt"`
	ExpiresAt          time.Time  `json:"expiresAt"`
	CompletedAt        *time.Time `json:"completedAt,omitempty"`
	ActorRelationships []string   `json:"actorRelationships"`
}

type AuditActivity struct {
	Sequence       int64     `json:"sequence"`
	RecordDigest   string    `json:"recordDigest"`
	OccurredAt     time.Time `json:"occurredAt"`
	Action         string    `json:"action"`
	Outcome        string    `json:"outcome"`
	ActorRelation  string    `json:"actorRelation"`
	TargetType     string    `json:"targetType"`
	TargetRelation string    `json:"targetRelation"`
	TargetDigest   string    `json:"targetDigest,omitempty"`
	RemoteIP       string    `json:"remoteIp,omitempty"`
}

type GovernanceRelationship struct {
	Source       string    `json:"source"`
	RecordDigest string    `json:"recordDigest"`
	Relation     string    `json:"relation"`
	OccurredAt   time.Time `json:"occurredAt"`
	State        string    `json:"state,omitempty"`
}

type Archive struct {
	Format                  string                   `json:"format"`
	Version                 int                      `json:"version"`
	Profile                 string                   `json:"profile"`
	GeneratedAt             time.Time                `json:"generatedAt"`
	Product                 Product                  `json:"product"`
	SchemaVersion           int                      `json:"schemaVersion"`
	AuditHighWaterSequence  int64                    `json:"auditHighWaterSequence"`
	InventoryEncoding       string                   `json:"inventoryEncoding"`
	InventorySHA256         string                   `json:"inventorySha256"`
	Inventory               string                   `json:"inventory"`
	AuthenticationHistory   []AuthenticationRecord   `json:"authenticationHistory"`
	Lifecycle               []LifecycleRecord        `json:"lifecycle"`
	AuditActivities         []AuditActivity          `json:"auditActivities"`
	GovernanceRelationships []GovernanceRelationship `json:"governanceRelationships"`
	IncludedSources         []string                 `json:"includedSources"`
	ExcludedSources         []string                 `json:"excludedSources"`
}

type Input struct {
	GeneratedAt             time.Time
	ProductVersion          string
	SchemaVersion           int
	AuditHighWaterSequence  int64
	SecurityInventory       []byte
	AuthenticationHistory   []AuthenticationRecord
	Lifecycle               []LifecycleRecord
	AuditActivities         []AuditActivity
	GovernanceRelationships []GovernanceRelationship
}

type Verification struct {
	Format                 string    `json:"format"`
	Version                int       `json:"version"`
	Profile                string    `json:"profile"`
	GeneratedAt            time.Time `json:"generatedAt"`
	ProductVersion         string    `json:"productVersion"`
	SchemaVersion          int       `json:"schemaVersion"`
	AuditHighWaterSequence int64     `json:"auditHighWaterSequence"`
	AccountDigest          string    `json:"accountDigest"`
	SessionCount           int       `json:"sessionCount"`
	AuthenticationCount    int       `json:"authenticationCount"`
	LifecycleCount         int       `json:"lifecycleCount"`
	AuditActivityCount     int       `json:"auditActivityCount"`
	GovernanceCount        int       `json:"governanceCount"`
	InventorySHA256        string    `json:"inventorySha256"`
	FileSHA256             string    `json:"fileSha256"`
	Signed                 bool      `json:"signed"`
	SignatureVerified      bool      `json:"signatureVerified"`
	SignatureTrusted       bool      `json:"signatureTrusted"`
	SignatureAlgorithm     string    `json:"signatureAlgorithm,omitempty"`
	SignatureKeyID         string    `json:"signatureKeyId,omitempty"`
	ArchiveSHA256          string    `json:"archiveSha256,omitempty"`
}

func IncludedSources() []string { return append([]string(nil), includedSources...) }
func ExcludedSources() []string { return append([]string(nil), excludedSources...) }

func Build(input Input) ([]byte, Verification, error) {
	inventory, err := accountinventory.Verify(input.SecurityInventory)
	if err != nil {
		return nil, Verification{}, fmt.Errorf("verify nested account security inventory: %w", err)
	}
	if inventory.Version != accountinventory.Version || inventory.Profile != accountinventory.Profile {
		return nil, Verification{}, errors.New("account data export requires the current unsigned security inventory payload")
	}
	archive := Archive{
		Format: Format, Version: Version, Profile: Profile, GeneratedAt: input.GeneratedAt.UTC(),
		Product: Product{Name: ProductName, Version: input.ProductVersion}, SchemaVersion: input.SchemaVersion,
		AuditHighWaterSequence: input.AuditHighWaterSequence, InventoryEncoding: InventoryEncoding,
		InventorySHA256: inventory.FileSHA256, Inventory: base64.RawURLEncoding.EncodeToString(input.SecurityInventory),
		AuthenticationHistory: append([]AuthenticationRecord(nil), input.AuthenticationHistory...),
		Lifecycle:             append([]LifecycleRecord(nil), input.Lifecycle...), AuditActivities: append([]AuditActivity(nil), input.AuditActivities...),
		GovernanceRelationships: append([]GovernanceRelationship(nil), input.GovernanceRelationships...),
		IncludedSources:         IncludedSources(), ExcludedSources: ExcludedSources(),
	}
	normalize(&archive)
	if !archive.GeneratedAt.Equal(inventory.GeneratedAt) {
		return nil, Verification{}, errors.New("account data and security inventory generation times do not match")
	}
	if err := validate(archive, inventory); err != nil {
		return nil, Verification{}, err
	}
	encoded, err := json.Marshal(archive)
	if err != nil {
		return nil, Verification{}, fmt.Errorf("encode account data export: %w", err)
	}
	if len(encoded) > MaxBytes {
		return nil, Verification{}, fmt.Errorf("account data export exceeds %d bytes", MaxBytes)
	}
	return encoded, verificationFor(archive, inventory, sha256.Sum256(encoded)), nil
}

func Verify(data []byte) (Verification, error) {
	archive, inventory, err := read(data)
	if err != nil {
		return Verification{}, err
	}
	return verificationFor(archive, inventory, sha256.Sum256(data)), nil
}

func Sign(data []byte, signer *auditexport.Signer) ([]byte, Verification, error) {
	if _, err := Verify(data); err != nil {
		return nil, Verification{}, fmt.Errorf("verify account data export before signing: %w", err)
	}
	if signer == nil {
		return nil, Verification{}, errors.New("account data export signer is not configured")
	}
	signed, err := signer.Wrap(data)
	if err != nil {
		return nil, Verification{}, fmt.Errorf("sign account data export: %w", err)
	}
	verified, err := VerifySigned(signed, []auditexport.TrustKey{signer.TrustKey()})
	if err != nil {
		return nil, Verification{}, fmt.Errorf("self-verify signed account data export: %w", err)
	}
	return signed, verified, nil
}

func VerifySigned(data []byte, trusted []auditexport.TrustKey) (Verification, error) {
	if len(data) == 0 || len(data) > MaxSignedBytes {
		return Verification{}, fmt.Errorf("signed account data export exceeds %d bytes or is empty", MaxSignedBytes)
	}
	signed, err := auditexport.VerifySignedPayload(data, trusted)
	if err != nil {
		return Verification{}, fmt.Errorf("verify account data export signature: %w", err)
	}
	verified, err := Verify(signed.Payload)
	if err != nil {
		return Verification{}, fmt.Errorf("verify signed account data export payload: %w", err)
	}
	if verified.FileSHA256 != signed.PayloadSHA256 {
		return Verification{}, errors.New("signed account data export payload digest does not match strict verification")
	}
	verified.ArchiveSHA256 = verified.FileSHA256
	verified.FileSHA256 = signed.FileSHA256
	verified.Signed, verified.SignatureVerified, verified.SignatureTrusted = true, true, true
	verified.SignatureAlgorithm, verified.SignatureKeyID = signed.SignatureAlgorithm, signed.SignatureKeyID
	return verified, nil
}

func VerifyFileDigest(data []byte, expected string) error {
	expected = strings.TrimSpace(expected)
	if len(expected) != sha256.Size*2 || expected != strings.ToLower(expected) {
		return errors.New("expected account data digest must be 64 lowercase hexadecimal characters")
	}
	decoded, err := hex.DecodeString(expected)
	actual := sha256.Sum256(data)
	if err != nil || subtle.ConstantTimeCompare(decoded, actual[:]) != 1 {
		return errors.New("account data export file digest does not match")
	}
	return nil
}

func read(data []byte) (Archive, accountinventory.Verification, error) {
	if len(data) == 0 || len(data) > MaxBytes || !utf8.Valid(data) {
		return Archive{}, accountinventory.Verification{}, errors.New("account data export size or UTF-8 encoding is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return Archive{}, accountinventory.Verification{}, err
	}
	var archive Archive
	if err := decodeExact(data, &archive); err != nil {
		return Archive{}, accountinventory.Verification{}, err
	}
	inventoryBytes, err := decodeCanonicalBase64URL(archive.Inventory, accountinventory.MaxBytes)
	if err != nil {
		return Archive{}, accountinventory.Verification{}, err
	}
	inventory, err := accountinventory.Verify(inventoryBytes)
	if err != nil {
		return Archive{}, accountinventory.Verification{}, fmt.Errorf("verify nested account security inventory: %w", err)
	}
	if err := validate(archive, inventory); err != nil {
		return Archive{}, accountinventory.Verification{}, err
	}
	canonical, err := json.Marshal(archive)
	if err != nil || !bytes.Equal(canonical, data) {
		return Archive{}, accountinventory.Verification{}, errors.New("account data export is not canonical JSON")
	}
	return archive, inventory, nil
}

func normalize(archive *Archive) {
	archive.GeneratedAt = archive.GeneratedAt.UTC()
	for index := range archive.AuthenticationHistory {
		archive.AuthenticationHistory[index].CreatedAt = archive.AuthenticationHistory[index].CreatedAt.UTC()
		if archive.AuthenticationHistory[index].UsedAt != nil {
			value := archive.AuthenticationHistory[index].UsedAt.UTC()
			archive.AuthenticationHistory[index].UsedAt = &value
		}
	}
	sort.Slice(archive.AuthenticationHistory, func(i, j int) bool {
		if archive.AuthenticationHistory[i].Kind != archive.AuthenticationHistory[j].Kind {
			return archive.AuthenticationHistory[i].Kind < archive.AuthenticationHistory[j].Kind
		}
		return archive.AuthenticationHistory[i].RecordDigest < archive.AuthenticationHistory[j].RecordDigest
	})
	for index := range archive.Lifecycle {
		item := &archive.Lifecycle[index]
		item.CreatedAt, item.ExpiresAt = item.CreatedAt.UTC(), item.ExpiresAt.UTC()
		if item.CompletedAt != nil {
			value := item.CompletedAt.UTC()
			item.CompletedAt = &value
		}
		sort.Strings(item.ActorRelationships)
	}
	sort.Slice(archive.Lifecycle, func(i, j int) bool {
		if archive.Lifecycle[i].Kind != archive.Lifecycle[j].Kind {
			return archive.Lifecycle[i].Kind < archive.Lifecycle[j].Kind
		}
		return archive.Lifecycle[i].RecordDigest < archive.Lifecycle[j].RecordDigest
	})
	for index := range archive.AuditActivities {
		archive.AuditActivities[index].OccurredAt = archive.AuditActivities[index].OccurredAt.UTC()
	}
	sort.Slice(archive.AuditActivities, func(i, j int) bool { return archive.AuditActivities[i].Sequence < archive.AuditActivities[j].Sequence })
	for index := range archive.GovernanceRelationships {
		archive.GovernanceRelationships[index].OccurredAt = archive.GovernanceRelationships[index].OccurredAt.UTC()
	}
	sort.Slice(archive.GovernanceRelationships, func(i, j int) bool {
		left, right := archive.GovernanceRelationships[i], archive.GovernanceRelationships[j]
		if left.Source != right.Source {
			return left.Source < right.Source
		}
		if left.RecordDigest != right.RecordDigest {
			return left.RecordDigest < right.RecordDigest
		}
		return left.Relation < right.Relation
	})
}

func validate(archive Archive, inventory accountinventory.Verification) error {
	if archive.Format != Format || archive.Version != Version || archive.Profile != Profile || !validTime(archive.GeneratedAt) ||
		archive.Product.Name != ProductName || !validText(archive.Product.Version, 1, 64) || archive.SchemaVersion < 1 ||
		archive.AuditHighWaterSequence < 0 || archive.InventoryEncoding != InventoryEncoding || !validHexDigest(archive.InventorySHA256) ||
		archive.InventorySHA256 != inventory.FileSHA256 || inventory.Version != accountinventory.Version || inventory.Profile != accountinventory.Profile ||
		archive.Product.Version != inventory.ProductVersion || !archive.GeneratedAt.Equal(inventory.GeneratedAt) ||
		!equalStrings(archive.IncludedSources, includedSources) || !equalStrings(archive.ExcludedSources, excludedSources) {
		return errors.New("account data export header or coverage contract is invalid")
	}
	if len(archive.AuthenticationHistory) > MaxAuthentication || len(archive.Lifecycle) > MaxLifecycle ||
		len(archive.AuditActivities) > MaxAuditActivities || len(archive.GovernanceRelationships) > MaxGovernance {
		return errors.New("account data export collection exceeds its contract limit")
	}
	seen := map[string]bool{}
	for index, item := range archive.AuthenticationHistory {
		key := item.Kind + "\x00" + item.RecordDigest
		if seen[key] || index > 0 && authenticationLess(item, archive.AuthenticationHistory[index-1]) ||
			(item.Kind != "recovery-code" && item.Kind != "webauthn-user") || !validDigest(item.RecordDigest) ||
			(item.Kind == "recovery-code") != validDigest(item.GroupDigest) || !validTime(item.CreatedAt) ||
			item.UsedAt != nil && (!validTime(*item.UsedAt) || item.UsedAt.Before(item.CreatedAt)) {
			return errors.New("account data authentication history is invalid")
		}
		seen[key] = true
	}
	seen = map[string]bool{}
	for index, item := range archive.Lifecycle {
		key := item.Kind + "\x00" + item.RecordDigest
		if seen[key] || index > 0 && lifecycleLess(item, archive.Lifecycle[index-1]) || !validDigest(item.RecordDigest) ||
			!validLifecycleKindState(item.Kind, item.State) || !validTime(item.CreatedAt) || !validTime(item.ExpiresAt) || !item.ExpiresAt.After(item.CreatedAt) ||
			item.CompletedAt != nil && (!validTime(*item.CompletedAt) || item.CompletedAt.Before(item.CreatedAt)) ||
			!validActorRelationships(item.ActorRelationships) {
			return errors.New("account data lifecycle history is invalid")
		}
		seen[key] = true
	}
	previousSequence := int64(0)
	for _, item := range archive.AuditActivities {
		if item.Sequence <= previousSequence || item.Sequence > archive.AuditHighWaterSequence || !validDigest(item.RecordDigest) || !validTime(item.OccurredAt) ||
			!validText(item.Action, 1, 160) || !validText(item.Outcome, 1, 64) ||
			(item.ActorRelation != "self" && item.ActorRelation != "other-account" && item.ActorRelation != "service") ||
			!validText(item.TargetType, 1, 80) || (item.TargetRelation != "self" && item.TargetRelation != "other-resource") ||
			(item.TargetRelation == "other-resource") != validDigest(item.TargetDigest) ||
			(item.ActorRelation == "self" && net.ParseIP(item.RemoteIP) == nil) || (item.ActorRelation != "self" && item.RemoteIP != "") {
			return errors.New("account data audit activity is invalid")
		}
		previousSequence = item.Sequence
	}
	seen = map[string]bool{}
	for index, item := range archive.GovernanceRelationships {
		key := item.Source + "\x00" + item.RecordDigest + "\x00" + item.Relation
		if seen[key] || index > 0 && governanceLess(item, archive.GovernanceRelationships[index-1]) ||
			!validGovernanceSource(item.Source) || !validDigest(item.RecordDigest) || !validGovernanceRelation(item.Relation) ||
			!validTime(item.OccurredAt) || item.State != "" && !validText(item.State, 1, 64) {
			return errors.New("account data governance relationship is invalid")
		}
		seen[key] = true
	}
	return nil
}

func authenticationLess(current, previous AuthenticationRecord) bool {
	return current.Kind < previous.Kind || current.Kind == previous.Kind && current.RecordDigest <= previous.RecordDigest
}

func lifecycleLess(current, previous LifecycleRecord) bool {
	return current.Kind < previous.Kind || current.Kind == previous.Kind && current.RecordDigest <= previous.RecordDigest
}

func governanceLess(current, previous GovernanceRelationship) bool {
	return current.Source < previous.Source || current.Source == previous.Source &&
		(current.RecordDigest < previous.RecordDigest || current.RecordDigest == previous.RecordDigest && current.Relation <= previous.Relation)
}

func validLifecycleKindState(kind, state string) bool {
	if kind == "security-reset" {
		return state == "active" || state == "consumed" || state == "revoked" || state == "expired"
	}
	if kind == "security-reset-approval" {
		return state == "pending" || state == "issued" || state == "cancelled" || state == "expired"
	}
	return false
}

func validActorRelationships(values []string) bool {
	if len(values) < 1 || len(values) > 3 {
		return false
	}
	allowed := map[string]bool{}
	for _, actor := range []string{"self", "other-account"} {
		for _, role := range []string{"creator", "preparer", "approver", "canceller"} {
			allowed[actor+":"+role] = true
		}
	}
	for index, value := range values {
		if !allowed[value] || index > 0 && values[index-1] >= value {
			return false
		}
	}
	return true
}

func validGovernanceSource(value string) bool {
	switch value {
	case "relay-provider-selection", "enrollment-token", "device-trust-policy", "team-invitation", "device-group",
		"device-group-membership", "direct-access-grant", "group-access-grant", "security-reset", "security-reset-approval",
		"oidc-subject-mapping", "team-policy-approval", "team-policy-template", "team-policy-rollout":
		return true
	}
	return false
}

func validGovernanceRelation(value string) bool {
	switch value {
	case "updater", "creator", "accepted-account", "preparer", "approver", "canceller", "applier", "scheduler":
		return true
	}
	return false
}

func verificationFor(archive Archive, inventory accountinventory.Verification, digest [sha256.Size]byte) Verification {
	return Verification{
		Format: archive.Format, Version: archive.Version, Profile: archive.Profile, GeneratedAt: archive.GeneratedAt,
		ProductVersion: archive.Product.Version, SchemaVersion: archive.SchemaVersion, AuditHighWaterSequence: archive.AuditHighWaterSequence,
		AccountDigest: inventory.AccountDigest, SessionCount: inventory.SessionCount,
		AuthenticationCount: len(archive.AuthenticationHistory), LifecycleCount: len(archive.Lifecycle),
		AuditActivityCount: len(archive.AuditActivities), GovernanceCount: len(archive.GovernanceRelationships),
		InventorySHA256: archive.InventorySHA256, FileSHA256: hex.EncodeToString(digest[:]),
	}
}

func validDigest(value string) bool {
	if !strings.HasPrefix(value, "sha256-") || len(value) != 50 {
		return false
	}
	encoded := strings.TrimPrefix(value, "sha256-")
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	return err == nil && len(decoded) == sha256.Size && base64.RawURLEncoding.EncodeToString(decoded) == encoded
}

func validHexDigest(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}

func validTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Year() >= 2000 && value.Year() <= 3000
}

func validText(value string, minimum, maximum int) bool {
	if !utf8.ValidString(value) || value != strings.TrimSpace(value) {
		return false
	}
	count := utf8.RuneCountInString(value)
	if count < minimum || count > maximum {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func equalStrings(left, right []string) bool {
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

func decodeCanonicalBase64URL(value string, maximum int) ([]byte, error) {
	if value == "" || strings.Contains(value, "=") || len(value) > base64.RawURLEncoding.EncodedLen(maximum) {
		return nil, errors.New("account data nested inventory encoding is invalid")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) == 0 || len(decoded) > maximum || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("account data nested inventory encoding is invalid")
	}
	return decoded, nil
}

func decodeExact(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("decode account data export: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("account data export must contain exactly one JSON document")
	}
	return nil
}

func rejectAmbiguousJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := rejectJSONValue(decoder, 0); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("account data export must contain exactly one JSON value")
	}
	return nil
}

func rejectJSONValue(decoder *json.Decoder, depth int) error {
	if depth > 32 {
		return errors.New("account data export JSON nesting is too deep")
	}
	token, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("decode account data export JSON tokens: %w", err)
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		fields := map[string]bool{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok || fields[key] {
				return errors.New("account data export contains an invalid or duplicate JSON field")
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
		return errors.New("account data export JSON delimiter is invalid")
	}
}
