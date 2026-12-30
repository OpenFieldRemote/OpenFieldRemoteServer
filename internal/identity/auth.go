// Package identity implements the first local-instance authentication layer.
// It deliberately has no dependency on Agent enrollment or device grants:
// proving a console user identity and authorizing a device session are separate
// decisions.
package identity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	defaultIterations            = 600_000
	defaultSessionTTL            = 12 * time.Hour
	RecentAuthenticationLifetime = 5 * time.Minute
	AdditionalFactorLifetime     = 5 * time.Minute
	maxSessions                  = 64
	maxFailures                  = 5
	failureWindow                = 5 * time.Minute
	minPasswordBytes             = 12
	maxPasswordBytes             = 1024
)

var (
	ErrDisabled                     = errors.New("local authentication is disabled")
	ErrInvalidCredentials           = errors.New("invalid credentials")
	ErrRateLimited                  = errors.New("too many login attempts")
	ErrWeakPassword                 = errors.New("admin password must contain 12 to 1024 bytes")
	ErrPasswordUnchanged            = errors.New("new password must differ from current password")
	ErrCredentialChanged            = errors.New("credential changed concurrently")
	ErrRecentAuthenticationRequired = errors.New("recent authentication required")
	ErrInvalidAuthenticationMethod  = errors.New("invalid authentication method")
	ErrInvalidSessionName           = errors.New("login session name must contain 1 to 80 characters")
)

const (
	AuthenticationMethodPassword = "password"
	AuthenticationMethodPasskey  = "passkey"
	AuthenticationMethodTOTP     = "totp"
	AuthenticationMethodOIDC     = "oidc"
	AuthenticationMethodEmail    = "email"
	// AuthenticationMethodResume marks a login restored from a native app's
	// resume token. It satisfies only checks that opt into it (native
	// viewer-key enrollment), never general step-up.
	AuthenticationMethodResume = "resume"
)

// PendingAuthentication is an opaque, short-lived proof that the primary
// credential was verified. Only Manager can inspect or complete it; the HTTP
// layer stores it behind a separate random, HttpOnly transaction cookie.
type PendingAuthentication struct {
	userID            string
	credentialVersion uint64
	remoteIP          string
	sessionName       string
	expiresAt         time.Time
	oidcSessionHash   [sha256.Size]byte
	hasOIDCSession    bool
}

func (p PendingAuthentication) ExpiresAt() time.Time { return p.expiresAt }
func (p PendingAuthentication) UserID() string       { return p.userID }

// WithOIDCSession binds an already verified, issuer-scoped OIDC sid digest to
// the eventual local login session. The raw sid never enters this package.
// Keeping the binding on the opaque primary proof also preserves it across a
// required TOTP step without exposing it to the browser transaction.
func (p PendingAuthentication) WithOIDCSession(sessionHash [sha256.Size]byte) PendingAuthentication {
	p.oidcSessionHash = sessionHash
	p.hasOIDCSession = true
	return p
}

type Manager struct {
	mu                 sync.Mutex
	enabled            bool
	userID             string
	username           string
	displayName        string
	role               string
	salt               []byte
	digest             []byte
	iterations         int
	sessionTTL         time.Duration
	now                func() time.Time
	sessions           map[[sha256.Size]byte]session
	failures           map[string]failureState
	additionalFailures map[string]failureState
	credentialVersion  uint64
	nextBindingID      uint64
	onSessionRemoved   func([sha256.Size]byte)
}

// Credential is the durable, non-secret representation of a local account.
// Digest cannot be used as the original password and must still be protected
// as authentication data at rest.
type Credential struct {
	UserID      string
	Username    string
	DisplayName string
	Role        string
	Salt        []byte
	Digest      []byte
	Iterations  int
}

type session struct {
	verifiedMailbox      string
	mailboxUntil         time.Time
	loginDevice          string
	signedOut            bool
	id                   string
	name                 string
	remoteIP             string
	expiresAt            time.Time
	createdAt            time.Time
	lastSeenAt           time.Time
	recentAuthentication recentAuthentication
	oidcSessionHash      [sha256.Size]byte
	hasOIDCSession       bool
	bindings             map[uint64]func()
	expiry               *time.Timer
}

// Principal is the authenticated subject bound to one login session. Role is
// an authorization input, not a client assertion; callers must still re-read
// durable user state before high-risk or long-lived authorization decisions.
type Principal struct {
	UserID      string `json:"userId"`
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	Role        string `json:"role"`
	SessionID   string `json:"sessionId"`
}

type recentAuthentication struct {
	method            string
	remoteIP          string
	verifiedAt        time.Time
	expiresAt         time.Time
	credentialVersion uint64
}

// RecentAuthenticationInfo is the non-secret status of a short-lived
// step-up bound to one login session and one effective client IP. It is not a
// second login session and is never persisted across a server restart.
type RecentAuthenticationInfo struct {
	Recent     bool       `json:"recent"`
	Method     string     `json:"method,omitempty"`
	VerifiedAt *time.Time `json:"verifiedAt,omitempty"`
	ExpiresAt  *time.Time `json:"expiresAt,omitempty"`
}

// SessionInfo is a non-secret view of an in-memory console login. It never
// exposes the cookie token or its SHA-256 lookup key.
type SessionInfo struct {
	LoginDevice       string    `json:"-"`
	ID                string    `json:"id"`
	UserID            string    `json:"userId"`
	Username          string    `json:"username"`
	DisplayName       string    `json:"displayName"`
	Role              string    `json:"role"`
	Name              string    `json:"name"`
	RemoteIP          string    `json:"remoteIp"`
	CreatedAt         time.Time `json:"createdAt"`
	LastSeenAt        time.Time `json:"lastSeenAt"`
	ExpiresAt         time.Time `json:"expiresAt"`
	Current           bool      `json:"current"`
	RemoteConnections int       `json:"remoteConnections"`
}

type failureState struct {
	count int
	until time.Time
}

func New(adminPassword string) (*Manager, error) {
	return newManager(adminPassword, defaultIterations, time.Now)
}

// DeriveOwnerCredential creates the credential persisted during first-run
// instance initialization.
func DeriveOwnerCredential(adminPassword string) (Credential, error) {
	return DeriveCredential("owner", "local-admin", "本地所有者", "owner", adminPassword)
}

// DeriveCredential creates a durable verifier for a local account. Username,
// role, uniqueness and invitation policy remain Store responsibilities; this
// package only enforces password strength and derives authentication data.
func DeriveCredential(userID, username, displayName, role, password string) (Credential, error) {
	if len(password) < minPasswordBytes || len(password) > maxPasswordBytes {
		return Credential{}, ErrWeakPassword
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return Credential{}, err
	}
	return Credential{
		UserID: userID, Username: username, DisplayName: displayName, Role: role,
		Salt: salt, Digest: pbkdf2SHA256([]byte(password), salt, defaultIterations, sha256.Size),
		Iterations: defaultIterations,
	}, nil
}

// NewFromCredential restores authentication from a durable credential while
// deliberately starting with an empty in-memory session set.
func NewFromCredential(credential Credential) (*Manager, error) {
	if !validCredentialIdentity(credential) || credential.Iterations < 1 || len(credential.Salt) < 16 || len(credential.Digest) != sha256.Size {
		return nil, errors.New("invalid persisted credential")
	}
	return &Manager{
		enabled: true, userID: credential.UserID, username: credential.Username, displayName: credential.DisplayName, role: credential.Role,
		salt:   append([]byte(nil), credential.Salt...),
		digest: append([]byte(nil), credential.Digest...), iterations: credential.Iterations,
		sessionTTL: defaultSessionTTL, now: time.Now,
		sessions: make(map[[sha256.Size]byte]session), failures: make(map[string]failureState), additionalFailures: make(map[string]failureState),
	}, nil
}

func newManager(adminPassword string, iterations int, now func() time.Time) (*Manager, error) {
	manager := &Manager{
		iterations:         iterations,
		sessionTTL:         defaultSessionTTL,
		now:                now,
		sessions:           make(map[[sha256.Size]byte]session),
		failures:           make(map[string]failureState),
		additionalFailures: make(map[string]failureState),
	}
	if adminPassword == "" {
		return manager, nil
	}
	if len(adminPassword) < minPasswordBytes || len(adminPassword) > maxPasswordBytes {
		return nil, ErrWeakPassword
	}
	manager.salt = make([]byte, 16)
	if _, err := rand.Read(manager.salt); err != nil {
		return nil, err
	}
	manager.digest = pbkdf2SHA256([]byte(adminPassword), manager.salt, manager.iterations, sha256.Size)
	manager.userID, manager.username, manager.displayName, manager.role = "owner", "local-admin", "本地所有者", "owner"
	manager.enabled = true
	return manager, nil
}

func (m *Manager) Enabled() bool {
	return m.enabled
}

func (m *Manager) Authenticate(password, remoteAddr, sessionName string) (string, time.Time, error) {
	sessionName, err := normalizeSessionName(sessionName)
	if err != nil {
		return "", time.Time{}, err
	}
	version, err := m.verifyPassword(password, remoteAddr)
	if err != nil {
		return "", time.Time{}, err
	}
	return m.issueSession(version, remoteAddr, sessionName)
}

// BeginPasswordAuthentication verifies the primary password without creating
// a login session. A second factor must complete the returned proof before its
// fixed expiry; no bearer session Cookie exists in the intermediate state.
func (m *Manager) BeginPasswordAuthentication(password, remoteAddr, sessionName string) (PendingAuthentication, error) {
	sessionName, err := normalizeSessionName(sessionName)
	if err != nil {
		return PendingAuthentication{}, err
	}
	version, err := m.verifyPassword(password, remoteAddr)
	if err != nil {
		return PendingAuthentication{}, err
	}
	return PendingAuthentication{
		userID: m.userID, credentialVersion: version, remoteIP: remoteKey(remoteAddr), sessionName: sessionName,
		expiresAt: m.now().UTC().Add(AdditionalFactorLifetime),
	}, nil
}

// AuthenticateExternal turns a separately verified credential such as a
// single-use recovery code, Passkey assertion, or OIDC result into the same
// bounded console session used by password login. The verifier runs only after
// the shared per-IP limiter permits an attempt. A password change racing the
// verifier prevents session issuance through credentialVersion.
//
// The verifier must perform an atomic consume/update when the credential is
// single-use. An infrastructure error is not counted as a credential failure.
func (m *Manager) AuthenticateExternal(remoteAddr, sessionName string, verifier func() (bool, error)) (string, time.Time, error) {
	sessionName, err := normalizeSessionName(sessionName)
	if err != nil {
		return "", time.Time{}, err
	}
	version, err := m.verifyExternal(remoteAddr, verifier)
	if err != nil {
		return "", time.Time{}, err
	}
	return m.issueSession(version, remoteAddr, sessionName)
}

// BeginExternalAuthentication verifies an OIDC (or other separately checked)
// primary credential without issuing a session, for deployments where TOTP is
// required after that primary method.
func (m *Manager) BeginExternalAuthentication(remoteAddr, sessionName string, verifier func() (bool, error)) (PendingAuthentication, error) {
	sessionName, err := normalizeSessionName(sessionName)
	if err != nil {
		return PendingAuthentication{}, err
	}
	version, err := m.verifyExternal(remoteAddr, verifier)
	if err != nil {
		return PendingAuthentication{}, err
	}
	return PendingAuthentication{
		userID: m.userID, credentialVersion: version, remoteIP: remoteKey(remoteAddr), sessionName: sessionName,
		expiresAt: m.now().UTC().Add(AdditionalFactorLifetime),
	}, nil
}

// CompletePendingAuthentication atomically combines a still-valid primary
// proof with a separately verified factor. Source change, timeout, password
// change, invalid OTP, and rate limiting all prevent session issuance.
func (m *Manager) CompletePendingAuthentication(pending PendingAuthentication, remoteAddr string, verifier func() (bool, error)) (string, time.Time, error) {
	now := m.now().UTC()
	if pending.userID != m.userID || pending.sessionName == "" || pending.remoteIP != remoteKey(remoteAddr) || !now.Before(pending.expiresAt) {
		return "", time.Time{}, ErrInvalidCredentials
	}
	m.mu.Lock()
	versionMatches := pending.credentialVersion == m.credentialVersion
	m.mu.Unlock()
	if !versionMatches {
		return "", time.Time{}, ErrCredentialChanged
	}
	version, err := m.verifyAdditionalFactor(remoteAddr, verifier)
	if err != nil {
		return "", time.Time{}, err
	}
	if version != pending.credentialVersion {
		return "", time.Time{}, ErrCredentialChanged
	}
	return m.issueSessionWithOIDCBinding(pending.credentialVersion, remoteAddr, pending.sessionName, pending.oidcSessionHash, pending.hasOIDCSession)
}

// CompletePrimaryAuthentication turns an already verified primary proof into
// a login session without treating it as an additional factor. The server uses
// this only after re-reading the current TOTP policy under its credential
// mutation lock, so enabling TOTP cannot race a stale direct-session decision.
func (m *Manager) CompletePrimaryAuthentication(pending PendingAuthentication, remoteAddr string) (string, time.Time, error) {
	now := m.now().UTC()
	if pending.userID != m.userID || pending.sessionName == "" || pending.remoteIP != remoteKey(remoteAddr) || !now.Before(pending.expiresAt) {
		return "", time.Time{}, ErrInvalidCredentials
	}
	return m.issueSessionWithOIDCBinding(pending.credentialVersion, remoteAddr, pending.sessionName, pending.oidcSessionHash, pending.hasOIDCSession)
}

// ReauthenticateAdditionalFactor verifies TOTP with a limiter that is not
// cleared by successful password or OIDC verification. Repeating the primary
// stage therefore cannot expand the online OTP guessing budget.
func (m *Manager) ReauthenticateAdditionalFactor(remoteAddr string, verifier func() (bool, error)) error {
	_, err := m.verifyAdditionalFactor(remoteAddr, verifier)
	return err
}

func (m *Manager) verifyAdditionalFactor(remoteAddr string, verifier func() (bool, error)) (uint64, error) {
	if !m.enabled {
		return 0, ErrDisabled
	}
	key := remoteKey(remoteAddr)
	if m.additionalRateLimited(key) {
		return 0, ErrRateLimited
	}
	m.mu.Lock()
	version := m.credentialVersion
	m.mu.Unlock()
	if verifier == nil {
		return 0, errors.New("additional factor verifier is missing")
	}
	valid, err := verifier()
	if err != nil {
		return 0, err
	}
	if !valid {
		m.recordAdditionalFailure(key)
		return 0, ErrInvalidCredentials
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if version != m.credentialVersion {
		return 0, ErrCredentialChanged
	}
	delete(m.additionalFailures, key)
	return version, nil
}

func (m *Manager) verifyExternal(remoteAddr string, verifier func() (bool, error)) (uint64, error) {
	if !m.enabled {
		return 0, ErrDisabled
	}
	key := remoteKey(remoteAddr)
	if m.rateLimited(key) {
		return 0, ErrRateLimited
	}
	m.mu.Lock()
	version := m.credentialVersion
	m.mu.Unlock()
	if verifier == nil {
		return 0, errors.New("external credential verifier is missing")
	}
	valid, err := verifier()
	if err != nil {
		return 0, err
	}
	if !valid {
		m.recordFailure(key)
		return 0, ErrInvalidCredentials
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if version != m.credentialVersion {
		return 0, ErrCredentialChanged
	}
	delete(m.failures, key)
	return version, nil
}

// ReauthenticateExternal verifies an already authenticated user with a
// separately checked credential without creating another login session. It
// shares the password/login source limiter and detects a concurrent password
// change. The caller must explicitly mark the current session after success.
func (m *Manager) ReauthenticateExternal(remoteAddr string, verifier func() (bool, error)) error {
	if !m.enabled {
		return ErrDisabled
	}
	key := remoteKey(remoteAddr)
	if m.rateLimited(key) {
		return ErrRateLimited
	}
	m.mu.Lock()
	version := m.credentialVersion
	m.mu.Unlock()
	if verifier == nil {
		return errors.New("external credential verifier is missing")
	}
	valid, err := verifier()
	if err != nil {
		return err
	}
	if !valid {
		m.recordFailure(key)
		return ErrInvalidCredentials
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if version != m.credentialVersion {
		return ErrCredentialChanged
	}
	delete(m.failures, key)
	return nil
}

func (m *Manager) issueSession(version uint64, remoteAddr, sessionName string) (string, time.Time, error) {
	return m.issueSessionWithOIDCBinding(version, remoteAddr, sessionName, [sha256.Size]byte{}, false)
}

func (m *Manager) issueSessionWithOIDCBinding(version uint64, remoteAddr, sessionName string, oidcSessionHash [sha256.Size]byte, hasOIDCSession bool) (string, time.Time, error) {

	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", time.Time{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	tokenHash := sha256.Sum256([]byte(token))
	now := m.now().UTC()
	expiresAt := now.Add(m.sessionTTL)

	m.mu.Lock()
	if version != m.credentialVersion {
		m.mu.Unlock()
		return "", time.Time{}, ErrCredentialChanged
	}
	callbacks := m.removeExpiredLocked(now)
	if len(m.sessions) >= maxSessions {
		callbacks = append(callbacks, m.removeOldestLocked()...)
	}
	entry := session{
		id: sessionPublicID(tokenHash), name: sessionName, remoteIP: remoteKey(remoteAddr),
		createdAt: now, lastSeenAt: now, expiresAt: expiresAt,
		oidcSessionHash: oidcSessionHash, hasOIDCSession: hasOIDCSession, bindings: make(map[uint64]func()),
	}
	entry.expiry = time.AfterFunc(m.sessionTTL, func() { m.expireSession(tokenHash) })
	m.sessions[tokenHash] = entry
	m.mu.Unlock()
	runSessionCallbacks(callbacks)
	return token, expiresAt, nil
}

// PreparePasswordChange verifies the current password and derives a new
// durable owner credential. ApplyCredential must only be called after the new
// credential has been committed to durable storage.
func (m *Manager) PreparePasswordChange(currentPassword, newPassword, remoteAddr string) (Credential, uint64, error) {
	version, err := m.verifyPassword(currentPassword, remoteAddr)
	if err != nil {
		return Credential{}, 0, err
	}
	if currentPassword == newPassword {
		return Credential{}, 0, ErrPasswordUnchanged
	}
	credential, err := DeriveCredential(m.userID, m.username, m.displayName, m.role, newPassword)
	if err != nil {
		return Credential{}, 0, err
	}
	return credential, version, nil
}

// Reauthenticate verifies the current password without creating a login
// session. Sensitive settings such as replacing recovery codes use it to
// require fresh knowledge of the primary credential while preserving the
// current authenticated session.
func (m *Manager) Reauthenticate(password, remoteAddr string) error {
	_, err := m.verifyPassword(password, remoteAddr)
	return err
}

// MarkRecentAuthentication records a completed password, Passkey, TOTP, or
// OIDC step-up on
// the current login session. The marker is bound to the effective source IP
// seen at verification time, so a copied Cookie used from another source
// cannot inherit it.
func (m *Manager) MarkRecentAuthentication(token, remoteAddr, method string) (RecentAuthenticationInfo, error) {
	if method != AuthenticationMethodPassword && method != AuthenticationMethodPasskey && method != AuthenticationMethodTOTP &&
		method != AuthenticationMethodOIDC && method != AuthenticationMethodEmail && method != AuthenticationMethodResume {
		return RecentAuthenticationInfo{}, ErrInvalidAuthenticationMethod
	}
	if token == "" {
		return RecentAuthenticationInfo{}, ErrRecentAuthenticationRequired
	}
	tokenHash := sha256.Sum256([]byte(token))
	now := m.now().UTC()
	m.mu.Lock()
	entry, ok := m.sessions[tokenHash]
	if !ok || !now.Before(entry.expiresAt) {
		callbacks := m.deleteSessionLocked(tokenHash)
		m.mu.Unlock()
		runSessionCallbacks(callbacks)
		return RecentAuthenticationInfo{}, ErrRecentAuthenticationRequired
	}
	entry.recentAuthentication = recentAuthentication{
		method: method, remoteIP: remoteKey(remoteAddr), verifiedAt: now,
		expiresAt: now.Add(RecentAuthenticationLifetime), credentialVersion: m.credentialVersion,
	}
	m.sessions[tokenHash] = entry
	info := recentAuthenticationInfo(entry.recentAuthentication)
	m.mu.Unlock()
	return info, nil
}

// RecentAuthentication returns a valid step-up only to the login Cookie and
// effective client IP that created it. Expired, credential-version-mismatched,
// and cross-source markers are reported identically.
func (m *Manager) RecentAuthentication(token, remoteAddr string) RecentAuthenticationInfo {
	if token == "" {
		return RecentAuthenticationInfo{}
	}
	tokenHash := sha256.Sum256([]byte(token))
	now := m.now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.sessions[tokenHash]
	if !ok || !now.Before(entry.expiresAt) {
		return RecentAuthenticationInfo{}
	}
	recent := entry.recentAuthentication
	if recent.method == "" || !now.Before(recent.expiresAt) || recent.credentialVersion != m.credentialVersion ||
		recent.remoteIP != remoteKey(remoteAddr) {
		return RecentAuthenticationInfo{}
	}
	return recentAuthenticationInfo(recent)
}

// ConsumeStrongRecentAuthentication atomically spends one TOTP or UV Passkey
// step-up for a single destructive operation. Password and OIDC markers remain
// valid for ordinary recent-authentication operations but cannot satisfy or be
// consumed by this stronger boundary.
func (m *Manager) ConsumeStrongRecentAuthentication(token, remoteAddr string) (RecentAuthenticationInfo, error) {
	if token == "" {
		return RecentAuthenticationInfo{}, ErrRecentAuthenticationRequired
	}
	tokenHash := sha256.Sum256([]byte(token))
	now := m.now().UTC()
	m.mu.Lock()
	entry, ok := m.sessions[tokenHash]
	if !ok || !now.Before(entry.expiresAt) {
		callbacks := m.deleteSessionLocked(tokenHash)
		m.mu.Unlock()
		runSessionCallbacks(callbacks)
		return RecentAuthenticationInfo{}, ErrRecentAuthenticationRequired
	}
	recent := entry.recentAuthentication
	if (recent.method != AuthenticationMethodTOTP && recent.method != AuthenticationMethodPasskey) ||
		!now.Before(recent.expiresAt) || recent.credentialVersion != m.credentialVersion || recent.remoteIP != remoteKey(remoteAddr) {
		m.mu.Unlock()
		return RecentAuthenticationInfo{}, ErrRecentAuthenticationRequired
	}
	entry.recentAuthentication = recentAuthentication{}
	m.sessions[tokenHash] = entry
	info := recentAuthenticationInfo(recent)
	m.mu.Unlock()
	return info, nil
}

// PreparePasswordChangeAfterReauthentication derives a new durable password
// only when the current session has a valid recent step-up. ApplyCredential
// still performs the version check and revokes all sessions after persistence.
func (m *Manager) PreparePasswordChangeAfterReauthentication(token, newPassword, remoteAddr string) (Credential, uint64, error) {
	if !m.RecentAuthentication(token, remoteAddr).Recent {
		return Credential{}, 0, ErrRecentAuthenticationRequired
	}
	if len(newPassword) < minPasswordBytes || len(newPassword) > maxPasswordBytes {
		return Credential{}, 0, ErrWeakPassword
	}
	m.mu.Lock()
	salt := append([]byte(nil), m.salt...)
	digest := append([]byte(nil), m.digest...)
	iterations := m.iterations
	version := m.credentialVersion
	m.mu.Unlock()
	if subtle.ConstantTimeCompare(pbkdf2SHA256([]byte(newPassword), salt, iterations, len(digest)), digest) == 1 {
		return Credential{}, 0, ErrPasswordUnchanged
	}
	credential, err := DeriveCredential(m.userID, m.username, m.displayName, m.role, newPassword)
	if err != nil {
		return Credential{}, 0, err
	}
	return credential, version, nil
}

func recentAuthenticationInfo(recent recentAuthentication) RecentAuthenticationInfo {
	verifiedAt, expiresAt := recent.verifiedAt, recent.expiresAt
	return RecentAuthenticationInfo{Recent: true, Method: recent.method, VerifiedAt: &verifiedAt, ExpiresAt: &expiresAt}
}

// ApplyCredential atomically replaces the password verifier and revokes every
// current console session. The expected version prevents an in-flight login
// from installing a session for an older password.
func (m *Manager) ApplyCredential(credential Credential, expectedVersion uint64) error {
	if !validCredentialIdentity(credential) || credential.UserID != m.userID || credential.Iterations < 1 || len(credential.Salt) < 16 || len(credential.Digest) != sha256.Size {
		return errors.New("invalid persisted credential")
	}
	m.mu.Lock()
	if m.credentialVersion != expectedVersion {
		m.mu.Unlock()
		return ErrCredentialChanged
	}
	callbacks := make([]func(), 0)
	for tokenHash := range m.sessions {
		callbacks = append(callbacks, m.deleteSessionLocked(tokenHash)...)
	}
	m.salt = append(m.salt[:0], credential.Salt...)
	m.digest = append(m.digest[:0], credential.Digest...)
	m.iterations = credential.Iterations
	m.credentialVersion++
	m.sessions = make(map[[sha256.Size]byte]session)
	m.failures = make(map[string]failureState)
	m.additionalFailures = make(map[string]failureState)
	m.mu.Unlock()
	runSessionCallbacks(callbacks)
	return nil
}

func (m *Manager) setPrincipal(username, displayName, role string) error {
	credential := Credential{UserID: m.userID, Username: username, DisplayName: displayName, Role: role}
	if !validCredentialIdentity(credential) {
		return errors.New("invalid principal")
	}
	m.mu.Lock()
	m.username, m.displayName, m.role = username, displayName, role
	m.mu.Unlock()
	return nil
}

// RevokeAll removes every account session and runs its connection callbacks.
// It is used when credentials, strong factors, account state, or role change.
func (m *Manager) RevokeAll() int {
	m.mu.Lock()
	callbacks := make([]func(), 0)
	count := len(m.sessions)
	for tokenHash := range m.sessions {
		callbacks = append(callbacks, m.deleteSessionLocked(tokenHash)...)
	}
	m.mu.Unlock()
	runSessionCallbacks(callbacks)
	return count
}

func (m *Manager) verifyPassword(password, remoteAddr string) (uint64, error) {
	if !m.enabled {
		return 0, ErrDisabled
	}
	key := remoteKey(remoteAddr)
	if m.rateLimited(key) {
		return 0, ErrRateLimited
	}
	if len(password) > maxPasswordBytes {
		m.recordFailure(key)
		return 0, ErrInvalidCredentials
	}
	m.mu.Lock()
	salt := append([]byte(nil), m.salt...)
	digest := append([]byte(nil), m.digest...)
	iterations := m.iterations
	version := m.credentialVersion
	m.mu.Unlock()
	candidate := pbkdf2SHA256([]byte(password), salt, iterations, len(digest))
	if subtle.ConstantTimeCompare(candidate, digest) != 1 {
		m.recordFailure(key)
		return 0, ErrInvalidCredentials
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if version != m.credentialVersion {
		return 0, ErrInvalidCredentials
	}
	delete(m.failures, key)
	return version, nil
}

func (m *Manager) Valid(token string) bool {
	_, ok := m.Principal(token)
	return ok
}

func (m *Manager) Principal(token string) (Principal, bool) {
	if !m.enabled || token == "" {
		return Principal{}, false
	}
	tokenHash := sha256.Sum256([]byte(token))
	now := m.now().UTC()
	m.mu.Lock()
	entry, ok := m.sessions[tokenHash]
	if !ok || entry.signedOut {
		m.mu.Unlock()
		return Principal{}, false
	}
	if !now.Before(entry.expiresAt) {
		callbacks := m.deleteSessionLocked(tokenHash)
		m.mu.Unlock()
		runSessionCallbacks(callbacks)
		return Principal{}, false
	}
	entry.lastSeenAt = now
	m.sessions[tokenHash] = entry
	principal := Principal{UserID: m.userID, Username: m.username, DisplayName: m.displayName, Role: m.role, SessionID: entry.id}
	m.mu.Unlock()
	return principal, true
}

func (m *Manager) Revoke(token string) {
	if token == "" {
		return
	}
	tokenHash := sha256.Sum256([]byte(token))
	m.mu.Lock()
	callbacks := m.deleteSessionLocked(tokenHash)
	m.mu.Unlock()
	runSessionCallbacks(callbacks)
}

// BindSession attaches a long-lived authenticated connection to a login
// session. Revocation, password change, expiry, or capacity eviction invokes
// onRevoke after the manager lock is released. The returned function removes
// only this binding and is safe to call more than once.
func (m *Manager) BindSession(token string, onRevoke func()) (func(), bool) {
	if !m.enabled || token == "" || onRevoke == nil {
		return func() {}, false
	}
	tokenHash := sha256.Sum256([]byte(token))
	now := m.now().UTC()
	m.mu.Lock()
	entry, ok := m.sessions[tokenHash]
	if !ok || entry.signedOut {
		m.mu.Unlock()
		return func() {}, false
	}
	if !now.Before(entry.expiresAt) {
		callbacks := m.deleteSessionLocked(tokenHash)
		m.mu.Unlock()
		runSessionCallbacks(callbacks)
		return func() {}, false
	}
	m.nextBindingID++
	bindingID := m.nextBindingID
	if entry.bindings == nil {
		entry.bindings = make(map[uint64]func())
	}
	entry.bindings[bindingID] = onRevoke
	entry.lastSeenAt = now
	m.sessions[tokenHash] = entry
	m.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			if current, exists := m.sessions[tokenHash]; exists {
				delete(current.bindings, bindingID)
				if current.signedOut && len(current.bindings) == 0 {
					m.deleteSessionLocked(tokenHash)
				} else {
					m.sessions[tokenHash] = current
				}
			}
			m.mu.Unlock()
		})
	}, true
}

func (m *Manager) Sessions(currentToken string) []SessionInfo {
	if currentToken == "" {
		return nil
	}
	currentHash := sha256.Sum256([]byte(currentToken))
	now := m.now().UTC()
	m.mu.Lock()
	callbacks := m.removeExpiredLocked(now)
	if current, ok := m.sessions[currentHash]; !ok || current.signedOut {
		m.mu.Unlock()
		runSessionCallbacks(callbacks)
		return nil
	}
	result := make([]SessionInfo, 0, len(m.sessions))
	for tokenHash, entry := range m.sessions {
		if entry.signedOut {
			continue
		}
		result = append(result, SessionInfo{LoginDevice: entry.loginDevice,
			ID: entry.id, UserID: m.userID, Username: m.username, DisplayName: m.displayName, Role: m.role,
			Name: entry.name, RemoteIP: entry.remoteIP,
			CreatedAt: entry.createdAt, LastSeenAt: entry.lastSeenAt, ExpiresAt: entry.expiresAt,
			Current: subtle.ConstantTimeCompare(tokenHash[:], currentHash[:]) == 1, RemoteConnections: len(entry.bindings),
		})
	}
	m.mu.Unlock()
	runSessionCallbacks(callbacks)
	sort.Slice(result, func(i, j int) bool {
		if result[i].Current != result[j].Current {
			return result[i].Current
		}
		if result[i].LastSeenAt.Equal(result[j].LastSeenAt) {
			return result[i].ID < result[j].ID
		}
		return result[i].LastSeenAt.After(result[j].LastSeenAt)
	})
	return result
}

func (m *Manager) RenameSessionForToken(currentToken, sessionID, name string) (bool, error) {
	if currentToken == "" {
		return false, nil
	}
	if strings.TrimSpace(name) == "" {
		return false, ErrInvalidSessionName
	}
	name, err := normalizeSessionName(name)
	if err != nil {
		return false, err
	}
	currentHash := sha256.Sum256([]byte(currentToken))
	now := m.now().UTC()
	m.mu.Lock()
	callbacks := m.removeExpiredLocked(now)
	if current, ok := m.sessions[currentHash]; !ok || current.signedOut {
		m.mu.Unlock()
		runSessionCallbacks(callbacks)
		return false, nil
	}
	for tokenHash, entry := range m.sessions {
		if entry.id == sessionID {
			entry.name = name
			m.sessions[tokenHash] = entry
			m.mu.Unlock()
			runSessionCallbacks(callbacks)
			return true, nil
		}
	}
	m.mu.Unlock()
	runSessionCallbacks(callbacks)
	return false, nil
}

func (m *Manager) RenameSession(sessionID, name string) (bool, error) {
	if strings.TrimSpace(name) == "" {
		return false, ErrInvalidSessionName
	}
	name, err := normalizeSessionName(name)
	if err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for tokenHash, entry := range m.sessions {
		if entry.id == sessionID {
			entry.name = name
			m.sessions[tokenHash] = entry
			return true, nil
		}
	}
	return false, nil
}

func (m *Manager) RevokeSession(sessionID string) bool {
	m.mu.Lock()
	for tokenHash, entry := range m.sessions {
		if entry.id == sessionID {
			callbacks := m.deleteSessionLocked(tokenHash)
			m.mu.Unlock()
			runSessionCallbacks(callbacks)
			return true
		}
	}
	m.mu.Unlock()
	return false
}

// RevokeOIDCSessionsByHash invalidates only login sessions carrying the exact
// issuer-scoped OIDC sid digest and closes their bound remote connections.
// Password, Passkey, recovery-code, and OIDC sessions without sid remain.
func (m *Manager) RevokeOIDCSessionsByHash(sessionHash [sha256.Size]byte) int {
	m.mu.Lock()
	callbacks := make([]func(), 0)
	revoked := 0
	for tokenHash, entry := range m.sessions {
		if !entry.hasOIDCSession || subtle.ConstantTimeCompare(entry.oidcSessionHash[:], sessionHash[:]) != 1 {
			continue
		}
		callbacks = append(callbacks, m.deleteSessionLocked(tokenHash)...)
		revoked++
	}
	m.mu.Unlock()
	runSessionCallbacks(callbacks)
	return revoked
}

// BindOIDCSession replaces or clears the current local login's issuer-scoped sid
// digest after a successful OIDC reauthentication. It never creates or
// extends a session and does not expose the digest through SessionInfo.
func (m *Manager) BindOIDCSession(token string, sessionHash [sha256.Size]byte, present bool) bool {
	if token == "" {
		return false
	}
	tokenHash := sha256.Sum256([]byte(token))
	now := m.now().UTC()
	m.mu.Lock()
	entry, ok := m.sessions[tokenHash]
	if !ok || !now.Before(entry.expiresAt) {
		callbacks := m.deleteSessionLocked(tokenHash)
		m.mu.Unlock()
		runSessionCallbacks(callbacks)
		return false
	}
	entry.oidcSessionHash = sessionHash
	entry.hasOIDCSession = present
	if !present {
		entry.oidcSessionHash = [sha256.Size]byte{}
	}
	m.sessions[tokenHash] = entry
	m.mu.Unlock()
	return true
}

func (m *Manager) RevokeSessionForToken(currentToken, sessionID string) bool {
	if currentToken == "" {
		return false
	}
	currentHash := sha256.Sum256([]byte(currentToken))
	now := m.now().UTC()
	m.mu.Lock()
	callbacks := m.removeExpiredLocked(now)
	if current, ok := m.sessions[currentHash]; !ok || current.signedOut {
		m.mu.Unlock()
		runSessionCallbacks(callbacks)
		return false
	}
	for tokenHash, entry := range m.sessions {
		if entry.id == sessionID {
			callbacks = append(callbacks, m.deleteSessionLocked(tokenHash)...)
			m.mu.Unlock()
			runSessionCallbacks(callbacks)
			return true
		}
	}
	m.mu.Unlock()
	runSessionCallbacks(callbacks)
	return false
}

func (m *Manager) RevokeOthers(currentToken string) int {
	if currentToken == "" {
		return 0
	}
	currentHash := sha256.Sum256([]byte(currentToken))
	now := m.now().UTC()
	m.mu.Lock()
	callbacks := m.removeExpiredLocked(now)
	if current, ok := m.sessions[currentHash]; !ok || current.signedOut {
		m.mu.Unlock()
		runSessionCallbacks(callbacks)
		return 0
	}
	revoked := 0
	for tokenHash := range m.sessions {
		if subtle.ConstantTimeCompare(tokenHash[:], currentHash[:]) == 1 {
			continue
		}
		callbacks = append(callbacks, m.deleteSessionLocked(tokenHash)...)
		revoked++
	}
	m.mu.Unlock()
	runSessionCallbacks(callbacks)
	return revoked
}

func (m *Manager) rateLimited(key string) bool {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.failures[key]
	if !ok {
		return false
	}
	if !now.Before(state.until) {
		delete(m.failures, key)
		return false
	}
	return state.count >= maxFailures
}

func (m *Manager) recordFailure(key string) {
	now := m.now()
	m.mu.Lock()
	state := m.failures[key]
	if !now.Before(state.until) {
		state = failureState{until: now.Add(failureWindow)}
	}
	state.count++
	m.failures[key] = state
	m.mu.Unlock()
}

func (m *Manager) additionalRateLimited(key string) bool {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.additionalFailures[key]
	if !ok {
		return false
	}
	if !now.Before(state.until) {
		delete(m.additionalFailures, key)
		return false
	}
	return state.count >= maxFailures
}

func (m *Manager) recordAdditionalFailure(key string) {
	now := m.now()
	m.mu.Lock()
	state := m.additionalFailures[key]
	if !now.Before(state.until) {
		state = failureState{until: now.Add(failureWindow)}
	}
	state.count++
	m.additionalFailures[key] = state
	m.mu.Unlock()
}

func (m *Manager) removeExpiredLocked(now time.Time) []func() {
	callbacks := make([]func(), 0)
	for token, entry := range m.sessions {
		if !now.Before(entry.expiresAt) {
			callbacks = append(callbacks, m.deleteSessionLocked(token)...)
		}
	}
	return callbacks
}

func (m *Manager) removeOldestLocked() []func() {
	if len(m.sessions) == 0 {
		return nil
	}
	type item struct {
		token     [sha256.Size]byte
		createdAt time.Time
	}
	items := make([]item, 0, len(m.sessions))
	for token, entry := range m.sessions {
		items = append(items, item{token: token, createdAt: entry.createdAt})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].createdAt.Before(items[j].createdAt) })
	return m.deleteSessionLocked(items[0].token)
}

func (m *Manager) expireSession(tokenHash [sha256.Size]byte) {
	m.mu.Lock()
	callbacks := m.deleteSessionLocked(tokenHash)
	m.mu.Unlock()
	runSessionCallbacks(callbacks)
}

func (m *Manager) deleteSessionLocked(tokenHash [sha256.Size]byte) []func() {
	entry, ok := m.sessions[tokenHash]
	if !ok {
		return nil
	}
	delete(m.sessions, tokenHash)
	if entry.expiry != nil {
		entry.expiry.Stop()
	}
	callbacks := make([]func(), 0, len(entry.bindings))
	for _, callback := range entry.bindings {
		if callback != nil {
			callbacks = append(callbacks, callback)
		}
	}
	if m.onSessionRemoved != nil && !entry.signedOut {
		hook := m.onSessionRemoved
		removed := tokenHash
		callbacks = append(callbacks, func() { hook(removed) })
	}
	return callbacks
}

func validCredentialIdentity(credential Credential) bool {
	return strings.TrimSpace(credential.UserID) != "" && strings.TrimSpace(credential.Username) != "" &&
		strings.TrimSpace(credential.DisplayName) != "" &&
		(credential.Role == "owner" || credential.Role == "admin" || credential.Role == "member" || credential.Role == "auditor")
}

func runSessionCallbacks(callbacks []func()) {
	for _, callback := range callbacks {
		callback()
	}
}

func remoteKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		return host
	}
	return remoteAddr
}

func normalizeSessionName(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		value = "Web 控制台"
	}
	if utf8.RuneCountInString(value) > 80 {
		return "", ErrInvalidSessionName
	}
	return value, nil
}

func sessionPublicID(tokenHash [sha256.Size]byte) string {
	return "login-" + base64.RawURLEncoding.EncodeToString(tokenHash[:18])
}

// pbkdf2SHA256 implements RFC 8018 PBKDF2 using HMAC-SHA-256. The caller
// selects the work factor; production uses 600,000 iterations.
func pbkdf2SHA256(password, salt []byte, iterations, keyLength int) []byte {
	if iterations < 1 || keyLength < 1 {
		return nil
	}
	key := password
	if len(key) > sha256.BlockSize {
		digest := sha256.Sum256(key)
		key = digest[:]
	}
	result := make([]byte, 0, keyLength)
	var blockIndex uint32 = 1
	for len(result) < keyLength {
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write(salt)
		var index [4]byte
		binary.BigEndian.PutUint32(index[:], blockIndex)
		_, _ = mac.Write(index[:])
		u := mac.Sum(nil)
		block := append([]byte(nil), u...)
		for i := 1; i < iterations; i++ {
			mac = hmac.New(sha256.New, key)
			_, _ = mac.Write(u)
			u = mac.Sum(nil)
			for j := range block {
				block[j] ^= u[j]
			}
		}
		result = append(result, block...)
		blockIndex++
	}
	return result[:keyLength]
}
