// Package nativeauthscope binds a browser-approved native account session to
// the one native operation named by the handoff. It deliberately stores only a
// SHA-256 digest of the account session token.
package nativeauthscope

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

const (
	Header                = "X-OpenField-Native-Operation"
	SchemaVersion         = 2
	IntentVersion         = 1
	SessionSummaryVersion = 1
	MaxScopes             = 1024
)

var (
	ErrInvalid  = errors.New("invalid native authentication scope")
	ErrCapacity = errors.New("native authentication scope capacity reached")
	ErrExpired  = errors.New("native authentication scope expired")
)

var allowedOperations = map[string]string{
	"account-status":   "",
	"devices":          "",
	"port-forward":     protocol.CapabilityPorts,
	"terminal":         protocol.CapabilityTerminal,
	"wake-targets":     protocol.CapabilityWake,
	"wake":             protocol.CapabilityWake,
	"power-shutdown":   protocol.CapabilityPower,
	"power-restart":    protocol.CapabilityPower,
	"files-list":       protocol.CapabilityFiles,
	"file-get":         protocol.CapabilityFiles,
	"file-put":         protocol.CapabilityFiles,
	"directories-list": protocol.CapabilityFiles,
	"directory-get":    protocol.CapabilityFiles,
	"directory-put":    protocol.CapabilityFiles,
}

var deviceIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$`)

// Intent is the canonical, privacy-bounded operand approved in the browser.
// It never contains a local path, address, account secret, or transport ID.
// The Server keeps it only for the short-lived native scope; Relay and signed
// Agent grants receive only Digest(Intent).
type Intent struct {
	Version  int    `json:"version"`
	DeviceID string `json:"deviceId"`
	Port     int    `json:"port"`
	Name     string `json:"name"`
	TargetID string `json:"targetId"`
}

type Scope struct {
	SessionID string
	Operation string
	Intent    Intent
	Digest    string
	Source    string
	ExpiresAt time.Time
}

// SessionSummary is the complete public projection of an active native
// scope. It deliberately excludes the token digest, source, device, operand,
// intent digest, and timestamps already supplied by the login session.
type SessionSummary struct {
	Version   int    `json:"version"`
	Operation string `json:"operation"`
}

type Store struct {
	mu       sync.Mutex
	entries  map[[sha256.Size]byte]Scope
	sessions map[string][sha256.Size]byte
	now      func() time.Time
}

func NewStore() *Store {
	return &Store{
		entries: make(map[[sha256.Size]byte]Scope), sessions: make(map[string][sha256.Size]byte), now: time.Now,
	}
}

func ValidOperation(operation string) bool {
	_, ok := allowedOperations[operation]
	return ok
}

func Capability(operation string) (string, bool) {
	capability, ok := allowedOperations[operation]
	return capability, ok && capability != ""
}

func ValidateIntent(operation string, intent Intent) error {
	if intent.Version != IntentVersion || !ValidOperation(operation) {
		return ErrInvalid
	}
	requiresDevice := operation != "account-status" && operation != "devices"
	if requiresDevice != (intent.DeviceID != "") || intent.DeviceID != "" && !deviceIDPattern.MatchString(intent.DeviceID) {
		return ErrInvalid
	}
	switch operation {
	case "port-forward":
		if intent.Port < 1 || intent.Port > 65535 || intent.Name != "" || intent.TargetID != "" {
			return ErrInvalid
		}
	case "file-get", "file-put", "directory-get", "directory-put":
		if !validRemoteName(intent.Name) || intent.Port != 0 || intent.TargetID != "" {
			return ErrInvalid
		}
	case "wake":
		if !validTargetID(intent.TargetID) || intent.Port != 0 || intent.Name != "" {
			return ErrInvalid
		}
	default:
		if intent.Port != 0 || intent.Name != "" || intent.TargetID != "" {
			return ErrInvalid
		}
	}
	return nil
}

func DigestIntent(operation string, intent Intent) (string, error) {
	if err := ValidateIntent(operation, intent); err != nil {
		return "", err
	}
	payload, err := json.Marshal(intent)
	if err != nil {
		return "", ErrInvalid
	}
	digest := sha256.Sum256(append([]byte("openfield-native-intent-v1\n"+operation+"\n"), payload...))
	return base64.RawURLEncoding.EncodeToString(digest[:]), nil
}

func ValidDigest(value string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(raw) == sha256.Size && base64.RawURLEncoding.EncodeToString(raw) == value
}

func MatchesIntent(operation, digest string, intent Intent) bool {
	actual, err := DigestIntent(operation, intent)
	return err == nil && actual == digest
}

func RequiresEncryptedOperand(operation string) bool {
	switch operation {
	case "port-forward", "wake", "file-get", "file-put", "directory-get", "directory-put":
		return true
	default:
		return false
	}
}

func validRemoteName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 255 || !utf8.ValidString(name) ||
		strings.ContainsAny(name, "/\\") || strings.HasPrefix(name, ".openfield-upload-") {
		return false
	}
	for _, character := range name {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func validTargetID(value string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(raw) == 16 && base64.RawURLEncoding.EncodeToString(raw) == value
}

// Register preserves the v1 operation-only test/integration surface. New
// browser handoffs must use RegisterIntent so the exact device/object is not
// silently omitted.
func (s *Store) Register(token, operation, source string, expiresAt time.Time) error {
	return s.RegisterIntent(token, operation, legacyIntent(operation), source, expiresAt)
}

func (s *Store) RegisterIntent(token, operation string, intent Intent, source string, expiresAt time.Time) error {
	return s.registerIntent(token, "", operation, intent, source, expiresAt)
}

// RegisterSessionIntent adds the non-secret login session ID needed to project
// an authoritative scope into account settings. The ID is never used to
// authorize a request; Lookup remains bound to the cookie digest and source.
func (s *Store) RegisterSessionIntent(token, sessionID, operation string, intent Intent, source string, expiresAt time.Time) error {
	if !validSessionID(sessionID) {
		return ErrInvalid
	}
	return s.registerIntent(token, sessionID, operation, intent, source, expiresAt)
}

func (s *Store) registerIntent(token, sessionID, operation string, intent Intent, source string, expiresAt time.Time) error {
	source = strings.TrimSpace(source)
	digest, digestErr := DigestIntent(operation, intent)
	if s == nil || token == "" || len(token) > 256 || digestErr != nil || source == "" || len(source) > 128 || expiresAt.IsZero() {
		return ErrInvalid
	}
	now := s.now().UTC()
	expiresAt = expiresAt.UTC()
	if !expiresAt.After(now) {
		return ErrExpired
	}
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	if _, exists := s.entries[hash]; !exists && len(s.entries) >= MaxScopes {
		return ErrCapacity
	}
	if sessionID != "" {
		if existingHash, exists := s.sessions[sessionID]; exists && existingHash != hash {
			return ErrInvalid
		}
	}
	if existing, exists := s.entries[hash]; exists && existing.SessionID != "" && existing.SessionID != sessionID {
		delete(s.sessions, existing.SessionID)
	}
	if sessionID != "" {
		s.sessions[sessionID] = hash
	}
	s.entries[hash] = Scope{SessionID: sessionID, Operation: operation, Intent: intent, Digest: digest, Source: source, ExpiresAt: expiresAt}
	return nil
}

func validSessionID(value string) bool {
	if len(value) < 8 || len(value) > 96 {
		return false
	}
	for _, character := range value {
		if character != '-' && character != '_' && (character < '0' || character > '9') &&
			(character < 'A' || character > 'Z') && (character < 'a' || character > 'z') {
			return false
		}
	}
	return true
}

func legacyIntent(operation string) Intent {
	intent := Intent{Version: IntentVersion}
	if operation != "account-status" && operation != "devices" {
		intent.DeviceID = "legacy-device"
	}
	switch operation {
	case "port-forward":
		intent.Port = 1
	case "file-get", "file-put", "directory-get", "directory-put":
		intent.Name = "legacy"
	case "wake":
		intent.TargetID = "AAAAAAAAAAAAAAAAAAAAAA"
	}
	return intent
}

// Lookup returns expired scopes once so the caller can revoke the underlying
// account session before the digest is removed. This prevents an expired
// scoped token from ever being treated as an ordinary unscoped token.
func (s *Store) Lookup(token string) (Scope, bool, error) {
	if s == nil || token == "" || len(token) > 256 {
		return Scope{}, false, nil
	}
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	scope, ok := s.entries[hash]
	if !ok {
		return Scope{}, false, nil
	}
	if !s.now().UTC().Before(scope.ExpiresAt) {
		s.deleteLocked(hash)
		return scope, true, ErrExpired
	}
	return scope, true, nil
}

func (s *Store) Revoke(token string) {
	if s == nil || token == "" {
		return
	}
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	s.deleteLocked(hash)
	s.mu.Unlock()
}

// RevokeHash is used only by the identity lifecycle observer. It lets account
// session removal clean the scope without retaining or recovering a raw token.
func (s *Store) RevokeHash(hash [sha256.Size]byte) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.deleteLocked(hash)
	s.mu.Unlock()
}

// RevokeSession is the non-secret cleanup path used by account session
// management. Production also observes the identity token digest so password,
// role, expiry, capacity, and OIDC revocations converge on the same removal.
func (s *Store) RevokeSession(sessionID string) {
	if s == nil || !validSessionID(sessionID) {
		return
	}
	s.mu.Lock()
	if hash, ok := s.sessions[sessionID]; ok {
		s.deleteLocked(hash)
	}
	s.mu.Unlock()
}

// SummaryForSession returns only the closed operation marker used by account
// settings. It is not an authorization lookup and never returns an expired
// scope or any exact intent data.
func (s *Store) SummaryForSession(sessionID string) (SessionSummary, bool) {
	if s == nil || !validSessionID(sessionID) {
		return SessionSummary{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(s.now().UTC())
	hash, ok := s.sessions[sessionID]
	if !ok {
		return SessionSummary{}, false
	}
	scope, ok := s.entries[hash]
	if !ok || scope.SessionID != sessionID || !ValidOperation(scope.Operation) {
		return SessionSummary{}, false
	}
	return SessionSummary{Version: SessionSummaryVersion, Operation: scope.Operation}, true
}

func (s *Store) deleteLocked(hash [sha256.Size]byte) {
	scope, exists := s.entries[hash]
	if !exists {
		return
	}
	delete(s.entries, hash)
	if scope.SessionID != "" {
		if indexed, ok := s.sessions[scope.SessionID]; ok && indexed == hash {
			delete(s.sessions, scope.SessionID)
		}
	}
}

func (s *Store) pruneLocked(now time.Time) {
	for hash, scope := range s.entries {
		if !now.Before(scope.ExpiresAt) {
			s.deleteLocked(hash)
		}
	}
}

func AllowsHTTPRequest(operation, method, path string) bool {
	if !ValidOperation(operation) {
		return false
	}
	if method == http.MethodGet && path == "/api/v1/auth/session" {
		return true
	}
	if operation == "account-status" {
		return false
	}
	if method == http.MethodGet && path == "/api/v1/devices" {
		return true
	}
	if operation == "devices" {
		return false
	}
	return method == http.MethodPost && (path == "/api/v1/viewer-identities" || path == "/api/v1/offline-access-leases") ||
		method == http.MethodGet && path == "/ws/viewer"
}

// AllowsViewerRequest enforces the part of the approved operation that the
// Server can verify without decrypting end-to-end encrypted tool messages.
// Sibling actions intentionally share a Relay capability; AllowsAction is the
// later Agent-side boundary after E2EE decryption.
func AllowsViewerRequest(operation, mode string, capabilities []string) bool {
	required, ok := Capability(operation)
	return ok && mode == "watch" && len(capabilities) == 1 && capabilities[0] == required
}

// AllowsAction is the endpoint-side closed map for decrypted native tool
// messages. An empty operation is an ordinary non-browser session and keeps
// the existing capability behavior. A scoped session may execute only the
// supporting actions of the exact browser-approved operation.
func AllowsAction(operation, action string) bool {
	if operation == "" {
		return true
	}
	switch operation {
	case "port-forward":
		return action == "ports"
	case "terminal":
		return action == "terminal"
	case "wake-targets":
		return action == "wake.targets"
	case "wake":
		return action == "wake.targets" || action == "wake.execute"
	case "power-shutdown":
		return action == "power.shutdown"
	case "power-restart":
		return action == "power.restart"
	case "files-list":
		return action == "files.list"
	case "directories-list":
		return action == "directories.list"
	case "file-get":
		return action == "file.download" || action == "file.cancel"
	case "file-put":
		return action == "file.upload" || action == "file.cancel"
	case "directory-get":
		return action == "directory.download" || action == "directory.cancel"
	case "directory-put":
		return action == "directory.upload" || action == "directory.cancel"
	default:
		return false
	}
}
