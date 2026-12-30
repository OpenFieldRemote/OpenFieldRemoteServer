// Package accountretention defines the public, machine-readable disclosure of
// OpenField's current data-retention behavior. It describes implemented facts
// and authority boundaries; it is not an erasure job, legal policy, or proof
// that deployment-managed and external copies have been deleted.
package accountretention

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
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	Format      = "openfield-account-retention-disclosure"
	Version     = 3
	Profile     = "current-retention-behavior-v3"
	ProductName = "OpenField Remote"
	Canonical   = "go-encoding-json-v1"
	MaxBytes    = 64 << 10
	SessionTTL  = 12 * time.Hour

	MinimumRecoveryWorkflowRetentionDays = 30
	MaximumRecoveryWorkflowRetentionDays = 3650
	EnforcementInterval                  = time.Hour
)

type Policy struct {
	RecoveryWorkflowRetentionDays int
}

func ParsePolicy(recoveryWorkflowDays string) (Policy, error) {
	if recoveryWorkflowDays == "" {
		return Policy{}, nil
	}
	raw := strings.TrimSpace(recoveryWorkflowDays)
	days, err := strconv.Atoi(raw)
	policy := Policy{RecoveryWorkflowRetentionDays: days}
	if err != nil || days == 0 || raw != recoveryWorkflowDays || strconv.Itoa(days) != raw || ValidatePolicy(policy) != nil {
		return Policy{}, fmt.Errorf("recovery workflow retention days must be a canonical integer from %d to %d", MinimumRecoveryWorkflowRetentionDays, MaximumRecoveryWorkflowRetentionDays)
	}
	return policy, nil
}

func ValidatePolicy(policy Policy) error {
	if policy.RecoveryWorkflowRetentionDays == 0 {
		return nil
	}
	if policy.RecoveryWorkflowRetentionDays < MinimumRecoveryWorkflowRetentionDays || policy.RecoveryWorkflowRetentionDays > MaximumRecoveryWorkflowRetentionDays {
		return fmt.Errorf("recovery workflow retention days must be from %d to %d", MinimumRecoveryWorkflowRetentionDays, MaximumRecoveryWorkflowRetentionDays)
	}
	return nil
}

func (policy Policy) RecoveryWorkflowEnabled() bool {
	return policy.RecoveryWorkflowRetentionDays != 0
}

func (policy Policy) RecoveryWorkflowRetention() time.Duration {
	return time.Duration(policy.RecoveryWorkflowRetentionDays) * 24 * time.Hour
}

func InitialEnforcementStatus(policy Policy) EnforcementStatus {
	if !policy.RecoveryWorkflowEnabled() {
		return EnforcementStatus{State: "disabled"}
	}
	return EnforcementStatus{
		RecoveryWorkflowConfigured: true,
		WorkerActive:               true,
		IntervalSeconds:            int64(EnforcementInterval / time.Second),
		State:                      "waiting",
	}
}

type Product struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Entry struct {
	Key                string `json:"key"`
	Authority          string `json:"authority"`
	RetentionRule      string `json:"retentionRule"`
	CurrentEnforcement string `json:"currentEnforcement"`
	ErasureDisposition string `json:"erasureDisposition"`
	ErasureEnforcement string `json:"erasureEnforcement"`
	MaximumSeconds     int64  `json:"maximumSeconds,omitempty"`
}

type Disclosure struct {
	Format      string            `json:"format"`
	Version     int               `json:"version"`
	Profile     string            `json:"profile"`
	GeneratedAt time.Time         `json:"generatedAt"`
	Product     Product           `json:"product"`
	Canonical   string            `json:"canonical"`
	PolicyID    string            `json:"policyId"`
	Entries     []Entry           `json:"entries"`
	Limitations []string          `json:"limitations"`
	Enforcement EnforcementStatus `json:"enforcement"`
}

type EnforcementStatus struct {
	RecoveryWorkflowConfigured bool       `json:"recoveryWorkflowConfigured"`
	WorkerActive               bool       `json:"workerActive"`
	IntervalSeconds            int64      `json:"intervalSeconds"`
	State                      string     `json:"state"`
	LastAttemptAt              *time.Time `json:"lastAttemptAt"`
	LastSuccessAt              *time.Time `json:"lastSuccessAt"`
	LastDeletedApprovals       int64      `json:"lastDeletedApprovals"`
	LastDeletedResets          int64      `json:"lastDeletedResets"`
	LastErrorCode              string     `json:"lastErrorCode"`
}

type Verification struct {
	Format                   string    `json:"format"`
	Version                  int       `json:"version"`
	Profile                  string    `json:"profile"`
	GeneratedAt              time.Time `json:"generatedAt"`
	ProductVersion           string    `json:"productVersion"`
	PolicyID                 string    `json:"policyId"`
	EntryCount               int       `json:"entryCount"`
	FileSHA256               string    `json:"fileSha256"`
	RecoveryWorkflowEnforced bool      `json:"recoveryWorkflowEnforced"`
	EnforcementState         string    `json:"enforcementState"`
	ErasureReady             bool      `json:"erasureReady"`
}

var baseEntries = []Entry{
	{Key: "server-memory-login-sessions", Authority: "server-runtime", RetentionRule: "maximum-or-process-restart", CurrentEnforcement: "runtime-enforced", ErasureDisposition: "erase", ErasureEnforcement: "runtime-revocation-enforced", MaximumSeconds: int64(SessionTTL / time.Second)},
	{Key: "server-sqlite-account-profile", Authority: "server-sqlite", RetentionRule: "account-lifecycle", CurrentEnforcement: "no-automatic-expiry", ErasureDisposition: "pseudonymize", ErasureEnforcement: "transactional-tombstone-enforced"},
	{Key: "server-sqlite-authentication-material", Authority: "server-sqlite", RetentionRule: "credential-lifecycle", CurrentEnforcement: "partial-lifecycle-enforced", ErasureDisposition: "erase", ErasureEnforcement: "transactional-delete-enforced"},
	{Key: "server-sqlite-recovery-workflows", Authority: "server-sqlite", RetentionRule: "workflow-record-retained", CurrentEnforcement: "no-automatic-expiry", ErasureDisposition: "erase", ErasureEnforcement: "transactional-delete-enforced"},
	{Key: "server-sqlite-audit-history", Authority: "server-sqlite", RetentionRule: "append-only-indefinite", CurrentEnforcement: "append-only-enforced", ErasureDisposition: "retain-pseudonymized", ErasureEnforcement: "stable-pseudonymous-reference-retained"},
	{Key: "server-sqlite-governance-relationships", Authority: "server-sqlite", RetentionRule: "indefinite-current-policy", CurrentEnforcement: "no-automatic-expiry", ErasureDisposition: "retain-pseudonymized", ErasureEnforcement: "stable-pseudonymous-reference-retained"},
	{Key: "browser-created-personal-exports", Authority: "user", RetentionRule: "user-defined", CurrentEnforcement: "outside-server-authority", ErasureDisposition: "not-applicable", ErasureEnforcement: "not-applicable"},
	{Key: "database-backups-logs-proxies-and-receivers", Authority: "deployment", RetentionRule: "deployment-defined", CurrentEnforcement: "outside-server-authority", ErasureDisposition: "deployment-defined", ErasureEnforcement: "outside-server-authority"},
	{Key: "agent-viewer-browser-os-and-external-idp", Authority: "external-system", RetentionRule: "external-system-defined", CurrentEnforcement: "outside-server-authority", ErasureDisposition: "external-system-defined", ErasureEnforcement: "outside-server-authority"},
}

var limitations = []string{
	"disclosure-is-current-server-behavior-not-legal-advice",
	"policy-id-is-integrity-binding-not-an-independent-signature",
	"account-erasure-is-limited-to-current-server-sqlite",
	"recovery-workflow-retention-is-opt-in-and-limited-to-current-server-sqlite",
	"deployment-and-external-copies-are-not-discovered-or-enforced",
}

func Entries(policy Policy) []Entry {
	values := append([]Entry(nil), baseEntries...)
	if policy.RecoveryWorkflowEnabled() {
		values[3] = Entry{Key: "server-sqlite-recovery-workflows", Authority: "server-sqlite", RetentionRule: "maximum-after-terminal-state", CurrentEnforcement: "scheduled-delete-enforced", ErasureDisposition: "erase", ErasureEnforcement: "scheduled-and-erasure-delete-enforced", MaximumSeconds: int64(policy.RecoveryWorkflowRetention() / time.Second)}
	}
	return values
}
func Limitations() []string         { return append([]string(nil), limitations...) }
func PolicyID(policy Policy) string { return policyID(Entries(policy)) }

func Build(generatedAt time.Time, productVersion string, policy Policy, enforcement EnforcementStatus) ([]byte, Verification, error) {
	if err := ValidatePolicy(policy); err != nil {
		return nil, Verification{}, err
	}
	disclosure := Disclosure{
		Format: Format, Version: Version, Profile: Profile, GeneratedAt: generatedAt.UTC(),
		Product: Product{Name: ProductName, Version: strings.TrimSpace(productVersion)}, Canonical: Canonical,
		Entries: Entries(policy), Limitations: Limitations(), Enforcement: enforcement,
	}
	disclosure.PolicyID = policyID(disclosure.Entries)
	if err := validate(disclosure, policy); err != nil {
		return nil, Verification{}, err
	}
	encoded, err := json.Marshal(disclosure)
	if err != nil {
		return nil, Verification{}, fmt.Errorf("encode account retention disclosure: %w", err)
	}
	if len(encoded) > MaxBytes {
		return nil, Verification{}, fmt.Errorf("account retention disclosure exceeds %d bytes", MaxBytes)
	}
	return encoded, verificationFor(disclosure, encoded), nil
}

func Verify(data []byte) (Verification, error) {
	if len(data) == 0 || len(data) > MaxBytes || !utf8.Valid(data) {
		return Verification{}, errors.New("account retention disclosure size or UTF-8 encoding is invalid")
	}
	var disclosure Disclosure
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&disclosure); err != nil {
		return Verification{}, fmt.Errorf("decode account retention disclosure: %w", err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return Verification{}, errors.New("account retention disclosure must contain exactly one JSON value")
	}
	policy, err := policyFromEntries(disclosure.Entries)
	if err != nil {
		return Verification{}, err
	}
	if err := validate(disclosure, policy); err != nil {
		return Verification{}, err
	}
	canonical, err := json.Marshal(disclosure)
	if err != nil || !bytes.Equal(canonical, data) {
		return Verification{}, errors.New("account retention disclosure is not canonical JSON")
	}
	return verificationFor(disclosure, data), nil
}

func VerifyFileDigest(data []byte, expected string) error {
	expected = strings.TrimSpace(expected)
	if len(expected) != sha256.Size*2 || expected != strings.ToLower(expected) {
		return errors.New("expected retention disclosure digest must be 64 lowercase hexadecimal characters")
	}
	decoded, err := hex.DecodeString(expected)
	actual := sha256.Sum256(data)
	if err != nil || subtle.ConstantTimeCompare(decoded, actual[:]) != 1 {
		return errors.New("account retention disclosure file digest does not match")
	}
	return nil
}

func validate(disclosure Disclosure, policy Policy) error {
	expectedEntries := Entries(policy)
	if disclosure.Format != Format || disclosure.Version != Version || disclosure.Profile != Profile ||
		disclosure.GeneratedAt.IsZero() || disclosure.GeneratedAt.Location() != time.UTC || disclosure.GeneratedAt.Year() < 2000 || disclosure.GeneratedAt.Year() > 3000 ||
		disclosure.Product.Name != ProductName || disclosure.Product.Version == "" || disclosure.Product.Version != strings.TrimSpace(disclosure.Product.Version) || len(disclosure.Product.Version) > 64 ||
		disclosure.Canonical != Canonical || disclosure.PolicyID != policyID(expectedEntries) || !sameEntries(disclosure.Entries, expectedEntries) || !sameStrings(disclosure.Limitations, limitations) ||
		!validEnforcement(disclosure.Enforcement, policy, disclosure.GeneratedAt) {
		return errors.New("account retention disclosure contract is invalid")
	}
	return nil
}

func policyFromEntries(values []Entry) (Policy, error) {
	if len(values) != len(baseEntries) {
		return Policy{}, errors.New("account retention disclosure entry count is invalid")
	}
	recovery := values[3]
	if recovery == baseEntries[3] {
		return Policy{}, nil
	}
	if recovery.Key != "server-sqlite-recovery-workflows" || recovery.Authority != "server-sqlite" ||
		recovery.RetentionRule != "maximum-after-terminal-state" || recovery.CurrentEnforcement != "scheduled-delete-enforced" ||
		recovery.ErasureDisposition != "erase" || recovery.ErasureEnforcement != "scheduled-and-erasure-delete-enforced" ||
		recovery.MaximumSeconds%(24*60*60) != 0 {
		return Policy{}, errors.New("account retention recovery workflow policy is invalid")
	}
	days := recovery.MaximumSeconds / (24 * 60 * 60)
	if days > int64(^uint(0)>>1) {
		return Policy{}, errors.New("account retention recovery workflow policy exceeds platform limits")
	}
	policy := Policy{RecoveryWorkflowRetentionDays: int(days)}
	if err := ValidatePolicy(policy); err != nil {
		return Policy{}, err
	}
	return policy, nil
}

func validEnforcement(status EnforcementStatus, policy Policy, generatedAt time.Time) bool {
	if status.LastDeletedApprovals < 0 || status.LastDeletedResets < 0 ||
		!validEnforcementTime(status.LastAttemptAt, generatedAt) || !validEnforcementTime(status.LastSuccessAt, generatedAt) {
		return false
	}
	if !policy.RecoveryWorkflowEnabled() {
		return !status.RecoveryWorkflowConfigured && !status.WorkerActive && status.IntervalSeconds == 0 && status.State == "disabled" &&
			status.LastAttemptAt == nil && status.LastSuccessAt == nil && status.LastDeletedApprovals == 0 && status.LastDeletedResets == 0 && status.LastErrorCode == ""
	}
	if !status.RecoveryWorkflowConfigured || !status.WorkerActive || status.IntervalSeconds != int64(EnforcementInterval/time.Second) ||
		(status.State != "waiting" && status.State != "ready" && status.State != "degraded") {
		return false
	}
	switch status.State {
	case "waiting":
		return status.LastAttemptAt == nil && status.LastSuccessAt == nil && status.LastDeletedApprovals == 0 && status.LastDeletedResets == 0 && status.LastErrorCode == ""
	case "ready":
		return status.LastAttemptAt != nil && status.LastSuccessAt != nil && status.LastAttemptAt.Equal(*status.LastSuccessAt) && status.LastErrorCode == ""
	case "degraded":
		return status.LastAttemptAt != nil && status.LastErrorCode == "recovery-workflow-retention-failed" &&
			(status.LastSuccessAt == nil || !status.LastSuccessAt.After(*status.LastAttemptAt))
	}
	return false
}

func validEnforcementTime(value *time.Time, generatedAt time.Time) bool {
	return value == nil || (value.Location() == time.UTC && value.Year() >= 2000 && value.Year() <= 3000 && !value.After(generatedAt))
}

func policyID(values []Entry) string {
	binding := struct {
		Domain  string  `json:"domain"`
		Version int     `json:"version"`
		Entries []Entry `json:"entries"`
	}{Domain: "openfield-account-retention-policy-v3", Version: Version, Entries: values}
	encoded, _ := json.Marshal(binding)
	digest := sha256.Sum256(encoded)
	return "sha256-" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func sameEntries(left, right []Entry) bool {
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

func verificationFor(disclosure Disclosure, data []byte) Verification {
	digest := sha256.Sum256(data)
	return Verification{
		Format: disclosure.Format, Version: disclosure.Version, Profile: disclosure.Profile, GeneratedAt: disclosure.GeneratedAt,
		ProductVersion: disclosure.Product.Version, PolicyID: disclosure.PolicyID, EntryCount: len(disclosure.Entries),
		FileSHA256: hex.EncodeToString(digest[:]), RecoveryWorkflowEnforced: disclosure.Enforcement.State == "ready",
		EnforcementState: disclosure.Enforcement.State, ErasureReady: false,
	}
}
