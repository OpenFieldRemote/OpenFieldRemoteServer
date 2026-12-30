package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

// Directory coordinates independent per-user credential/session managers
// behind one instance login surface. Session tokens are indexed to exactly one
// account; credential changes and user disablement therefore revoke only that
// user's sessions and bound remote connections.
type Directory struct {
	mu                      sync.RWMutex
	accounts                map[string]*Manager
	usernames               map[string]string
	sessionOwners           map[[sha256.Size]byte]string
	sessionRemovalObservers []func([sha256.Size]byte)
	required                bool
	failureMu               sync.Mutex
	failures                map[string]failureState
	dummySalt               []byte
	dummyDigest             []byte
	now                     func() time.Time
}

func NewDirectory(credentials []Credential) (*Directory, error) {
	directory := &Directory{
		accounts: make(map[string]*Manager), usernames: make(map[string]string),
		sessionOwners: make(map[[sha256.Size]byte]string), failures: make(map[string]failureState), now: time.Now,
	}
	directory.dummySalt = make([]byte, 16)
	directory.dummyDigest = make([]byte, sha256.Size)
	if _, err := rand.Read(directory.dummySalt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(directory.dummyDigest); err != nil {
		return nil, err
	}
	for _, credential := range credentials {
		if err := directory.AddCredential(credential); err != nil {
			return nil, err
		}
	}
	return directory, nil
}

func (d *Directory) Enabled() bool {
	if d == nil {
		return false
	}
	d.mu.RLock()
	enabled := d.required || len(d.accounts) > 0
	d.mu.RUnlock()
	return enabled
}

// RequireAuthentication keeps authentication enforced even while the
// directory has no accounts, for example before the first email login on a
// fresh server creates the owner.
func (d *Directory) RequireAuthentication() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.required = true
	d.mu.Unlock()
}

// HasAccount reports whether userID is currently loaded.
func (d *Directory) HasAccount(userID string) bool {
	_, ok := d.accountByID(userID)
	return ok
}

func (d *Directory) AddCredential(credential Credential) error {
	if d == nil {
		return errors.New("identity directory is nil")
	}
	manager, err := NewFromCredential(credential)
	if err != nil {
		return err
	}
	usernameKey := normalizedUsername(credential.Username)
	manager.onSessionRemoved = d.forgetSession
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, exists := d.accounts[credential.UserID]; exists {
		return errors.New("user identity already exists")
	}
	if _, exists := d.usernames[usernameKey]; exists {
		return errors.New("username already exists")
	}
	d.accounts[credential.UserID] = manager
	d.usernames[usernameKey] = credential.UserID
	return nil
}

func (d *Directory) UpdatePrincipal(userID, username, displayName, role string) error {
	_, err := d.UpdatePrincipalWithRevocation(userID, username, displayName, role)
	return err
}

// UpdatePrincipalWithRevocation updates the runtime principal and reports the
// number of sessions and bound connections invalidated by a role change.
func (d *Directory) UpdatePrincipalWithRevocation(userID, username, displayName, role string) (int, error) {
	manager, ok := d.accountByID(userID)
	if !ok {
		return 0, ErrInvalidCredentials
	}
	newKey := normalizedUsername(username)
	if newKey == "" {
		return 0, errors.New("invalid username")
	}
	manager.mu.Lock()
	oldRole := manager.role
	manager.mu.Unlock()
	d.mu.Lock()
	for key, id := range d.usernames {
		if id != userID && key == newKey {
			d.mu.Unlock()
			return 0, errors.New("username already exists")
		}
	}
	oldKey := ""
	for key, id := range d.usernames {
		if id == userID {
			oldKey = key
			break
		}
	}
	if err := manager.setPrincipal(username, displayName, role); err != nil {
		d.mu.Unlock()
		return 0, err
	}
	if oldKey != newKey {
		delete(d.usernames, oldKey)
		d.usernames[newKey] = userID
	}
	d.mu.Unlock()
	if oldRole == role {
		return 0, nil
	}
	return manager.RevokeAll(), nil
}

// DisableUser immediately closes every login-bound remote connection, then
// removes the account from future authentication lookup. Durable state remains
// the Store's responsibility.
func (d *Directory) DisableUser(userID string) int {
	manager, ok := d.accountByID(userID)
	if !ok {
		return 0
	}
	revoked := manager.RevokeAll()
	d.mu.Lock()
	delete(d.accounts, userID)
	for key, id := range d.usernames {
		if id == userID {
			delete(d.usernames, key)
		}
	}
	d.mu.Unlock()
	return revoked
}

// RevokeUserSessions invalidates one user's login sessions and bound remote
// connections without disabling future authentication.
func (d *Directory) RevokeUserSessions(userID string) int {
	manager, ok := d.accountByID(userID)
	if !ok {
		return 0
	}
	return manager.RevokeAll()
}

// RevokeOIDCSessions invalidates only sessions with an exact issuer-scoped
// OIDC sid digest. When userID is empty, a signed sid-only logout is matched
// across the directory; returned user IDs are local-only audit inputs.
func (d *Directory) RevokeOIDCSessions(userID string, sessionHash [sha256.Size]byte) []string {
	if userID != "" {
		manager, ok := d.accountByID(userID)
		if !ok || manager.RevokeOIDCSessionsByHash(sessionHash) == 0 {
			return nil
		}
		return []string{userID}
	}
	accounts := d.accountSnapshot()
	revokedUsers := make([]string, 0)
	for _, manager := range accounts {
		if manager.RevokeOIDCSessionsByHash(sessionHash) > 0 {
			revokedUsers = append(revokedUsers, manager.userID)
		}
	}
	sort.Strings(revokedUsers)
	return revokedUsers
}

func (d *Directory) BindOIDCSession(token string, sessionHash [sha256.Size]byte, present bool) bool {
	manager, ok := d.accountByToken(token)
	return ok && manager.BindOIDCSession(token, sessionHash, present)
}

func (d *Directory) AuthenticateUser(username, password, remoteAddr, sessionName string) (string, time.Time, error) {
	key := remoteKey(remoteAddr)
	if d.loginRateLimited(key) {
		return "", time.Time{}, ErrRateLimited
	}
	manager, ok := d.accountByUsername(username)
	if !ok {
		d.performDummyPasswordCheck(password)
		d.recordLoginFailure(key)
		return "", time.Time{}, ErrInvalidCredentials
	}
	token, expiresAt, err := manager.Authenticate(password, remoteAddr, sessionName)
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			d.recordLoginFailure(key)
		}
		return "", time.Time{}, err
	}
	d.clearLoginFailures(key)
	d.registerSession(manager.userID, token)
	return token, expiresAt, nil
}

func (d *Directory) BeginPasswordAuthenticationForUser(username, password, remoteAddr, sessionName string) (PendingAuthentication, error) {
	key := remoteKey(remoteAddr)
	if d.loginRateLimited(key) {
		return PendingAuthentication{}, ErrRateLimited
	}
	manager, ok := d.accountByUsername(username)
	if !ok {
		d.performDummyPasswordCheck(password)
		d.recordLoginFailure(key)
		return PendingAuthentication{}, ErrInvalidCredentials
	}
	pending, err := manager.BeginPasswordAuthentication(password, remoteAddr, sessionName)
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			d.recordLoginFailure(key)
		}
		return PendingAuthentication{}, err
	}
	d.clearLoginFailures(key)
	return pending, nil
}

func (d *Directory) AuthenticateExternalForUser(userID, remoteAddr, sessionName string, verifier func() (bool, error)) (string, time.Time, error) {
	key := remoteKey(remoteAddr)
	if d.loginRateLimited(key) {
		return "", time.Time{}, ErrRateLimited
	}
	manager, ok := d.accountByID(userID)
	if !ok {
		d.recordLoginFailure(key)
		return "", time.Time{}, ErrInvalidCredentials
	}
	token, expiresAt, err := manager.AuthenticateExternal(remoteAddr, sessionName, verifier)
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			d.recordLoginFailure(key)
		}
		return "", time.Time{}, err
	}
	d.clearLoginFailures(key)
	d.registerSession(userID, token)
	return token, expiresAt, nil
}

// AuthenticateExternalForUsername applies the directory-wide source limiter
// before dispatching a separately verified credential (for example a recovery
// code) to exactly one account. The verifier receives the durable user ID only
// after username lookup; unknown usernames are checked against a non-existent
// subject so a valid code belonging to another account can never be consumed.
func (d *Directory) AuthenticateExternalForUsername(username, remoteAddr, sessionName string, verifier func(userID string) (bool, error)) (string, time.Time, string, error) {
	key := remoteKey(remoteAddr)
	if d.loginRateLimited(key) {
		return "", time.Time{}, "", ErrRateLimited
	}
	manager, ok := d.accountByUsername(username)
	if !ok {
		if verifier != nil {
			if _, err := verifier("unknown-recovery-user"); err != nil {
				return "", time.Time{}, "", err
			}
		}
		d.recordLoginFailure(key)
		return "", time.Time{}, "", ErrInvalidCredentials
	}
	token, expiresAt, err := manager.AuthenticateExternal(remoteAddr, sessionName, func() (bool, error) {
		if verifier == nil {
			return false, errors.New("external credential verifier is missing")
		}
		return verifier(manager.userID)
	})
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			d.recordLoginFailure(key)
		}
		return "", time.Time{}, "", err
	}
	d.clearLoginFailures(key)
	d.registerSession(manager.userID, token)
	return token, expiresAt, manager.userID, nil
}

func (d *Directory) BeginExternalAuthenticationForUser(userID, remoteAddr, sessionName string, verifier func() (bool, error)) (PendingAuthentication, error) {
	manager, ok := d.accountByID(userID)
	if !ok {
		return PendingAuthentication{}, ErrInvalidCredentials
	}
	return manager.BeginExternalAuthentication(remoteAddr, sessionName, verifier)
}

// BeginExternalAuthenticationResolved applies the directory-wide source
// limiter before an external verifier resolves a stable credential to one
// local user. The callback must return valid=false for an unknown mapping and
// must not infer authorization from external claims; the selected Manager then
// applies its own per-account limiter and credential-version boundary.
func (d *Directory) BeginExternalAuthenticationResolved(remoteAddr, sessionName string, verifier func() (string, bool, error)) (PendingAuthentication, error) {
	key := remoteKey(remoteAddr)
	if d.loginRateLimited(key) {
		return PendingAuthentication{}, ErrRateLimited
	}
	if verifier == nil {
		return PendingAuthentication{}, errors.New("external identity resolver is missing")
	}
	userID, valid, err := verifier()
	if err != nil {
		return PendingAuthentication{}, err
	}
	if !valid || userID == "" {
		d.recordLoginFailure(key)
		return PendingAuthentication{}, ErrInvalidCredentials
	}
	manager, ok := d.accountByID(userID)
	if !ok {
		d.recordLoginFailure(key)
		return PendingAuthentication{}, ErrInvalidCredentials
	}
	pending, err := manager.BeginExternalAuthentication(remoteAddr, sessionName, func() (bool, error) { return true, nil })
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			d.recordLoginFailure(key)
		}
		return PendingAuthentication{}, err
	}
	d.clearLoginFailures(key)
	return pending, nil
}

// Legacy methods deliberately route external credentials and username-less
// password login to the owner while old clients and tests migrate to the
// username-aware API.
func (d *Directory) Authenticate(password, remoteAddr, sessionName string) (string, time.Time, error) {
	return d.authenticateByID("owner", password, remoteAddr, sessionName)
}

func (d *Directory) BeginPasswordAuthentication(password, remoteAddr, sessionName string) (PendingAuthentication, error) {
	return d.beginPasswordAuthenticationByID("owner", password, remoteAddr, sessionName)
}

func (d *Directory) AuthenticateExternal(remoteAddr, sessionName string, verifier func() (bool, error)) (string, time.Time, error) {
	return d.AuthenticateExternalForUser("owner", remoteAddr, sessionName, verifier)
}

func (d *Directory) BeginExternalAuthentication(remoteAddr, sessionName string, verifier func() (bool, error)) (PendingAuthentication, error) {
	return d.BeginExternalAuthenticationForUser("owner", remoteAddr, sessionName, verifier)
}

func (d *Directory) CompletePrimaryAuthentication(pending PendingAuthentication, remoteAddr string) (string, time.Time, error) {
	manager, ok := d.accountByID(pending.UserID())
	if !ok {
		return "", time.Time{}, ErrInvalidCredentials
	}
	token, expiresAt, err := manager.CompletePrimaryAuthentication(pending, remoteAddr)
	if err != nil {
		return "", time.Time{}, err
	}
	d.registerSession(pending.UserID(), token)
	return token, expiresAt, nil
}

func (d *Directory) CompletePendingAuthentication(pending PendingAuthentication, remoteAddr string, verifier func() (bool, error)) (string, time.Time, error) {
	manager, ok := d.accountByID(pending.UserID())
	if !ok {
		return "", time.Time{}, ErrInvalidCredentials
	}
	token, expiresAt, err := manager.CompletePendingAuthentication(pending, remoteAddr, verifier)
	if err != nil {
		return "", time.Time{}, err
	}
	d.registerSession(pending.UserID(), token)
	return token, expiresAt, nil
}

func (d *Directory) Reauthenticate(password, remoteAddr string) error {
	manager, ok := d.accountByID("owner")
	if !ok {
		return ErrDisabled
	}
	return manager.Reauthenticate(password, remoteAddr)
}

func (d *Directory) ReauthenticateForToken(token, password, remoteAddr string) error {
	manager, ok := d.accountByToken(token)
	if !ok {
		return ErrInvalidCredentials
	}
	return manager.Reauthenticate(password, remoteAddr)
}

func (d *Directory) ReauthenticateExternal(remoteAddr string, verifier func() (bool, error)) error {
	manager, ok := d.accountByID("owner")
	if !ok {
		return ErrDisabled
	}
	return manager.ReauthenticateExternal(remoteAddr, verifier)
}

func (d *Directory) ReauthenticateExternalForToken(token, remoteAddr string, verifier func() (bool, error)) error {
	manager, ok := d.accountByToken(token)
	if !ok {
		return ErrInvalidCredentials
	}
	return manager.ReauthenticateExternal(remoteAddr, verifier)
}

func (d *Directory) ReauthenticateAdditionalFactor(remoteAddr string, verifier func() (bool, error)) error {
	manager, ok := d.accountByID("owner")
	if !ok {
		return ErrDisabled
	}
	return manager.ReauthenticateAdditionalFactor(remoteAddr, verifier)
}

func (d *Directory) ReauthenticateAdditionalFactorForToken(token, remoteAddr string, verifier func() (bool, error)) error {
	manager, ok := d.accountByToken(token)
	if !ok {
		return ErrInvalidCredentials
	}
	return manager.ReauthenticateAdditionalFactor(remoteAddr, verifier)
}

func (d *Directory) MarkRecentAuthentication(token, remoteAddr, method string) (RecentAuthenticationInfo, error) {
	manager, ok := d.accountByToken(token)
	if !ok {
		return RecentAuthenticationInfo{}, ErrRecentAuthenticationRequired
	}
	return manager.MarkRecentAuthentication(token, remoteAddr, method)
}

func (d *Directory) RecentAuthentication(token, remoteAddr string) RecentAuthenticationInfo {
	manager, ok := d.accountByToken(token)
	if !ok {
		return RecentAuthenticationInfo{}
	}
	return manager.RecentAuthentication(token, remoteAddr)
}

func (d *Directory) ConsumeStrongRecentAuthentication(token, remoteAddr string) (RecentAuthenticationInfo, error) {
	manager, ok := d.accountByToken(token)
	if !ok {
		return RecentAuthenticationInfo{}, ErrRecentAuthenticationRequired
	}
	return manager.ConsumeStrongRecentAuthentication(token, remoteAddr)
}

func (d *Directory) PreparePasswordChangeAfterReauthentication(token, newPassword, remoteAddr string) (Credential, uint64, error) {
	manager, ok := d.accountByToken(token)
	if !ok {
		return Credential{}, 0, ErrRecentAuthenticationRequired
	}
	return manager.PreparePasswordChangeAfterReauthentication(token, newPassword, remoteAddr)
}

func (d *Directory) ApplyCredential(credential Credential, expectedVersion uint64) error {
	manager, ok := d.accountByID(credential.UserID)
	if !ok {
		return ErrCredentialChanged
	}
	return manager.ApplyCredential(credential, expectedVersion)
}

func (d *Directory) Principal(token string) (Principal, bool) {
	manager, ok := d.accountByToken(token)
	if !ok {
		return Principal{}, false
	}
	return manager.Principal(token)
}

func (d *Directory) Valid(token string) bool {
	_, ok := d.Principal(token)
	return ok
}

func (d *Directory) BindSession(token string, onRevoke func()) (func(), bool) {
	manager, ok := d.accountByToken(token)
	if !ok {
		return func() {}, false
	}
	return manager.BindSession(token, onRevoke)
}

// ObserveSessionRemovals registers a process-local cleanup observer. The
// observer receives only the existing token digest after the account index has
// forgotten it; it must not expose or persist that digest. Registration is
// intended for stores whose lifetime is the same as the Directory.
func (d *Directory) ObserveSessionRemovals(observer func([sha256.Size]byte)) bool {
	if d == nil || observer == nil {
		return false
	}
	d.mu.Lock()
	d.sessionRemovalObservers = append(d.sessionRemovalObservers, observer)
	d.mu.Unlock()
	return true
}

func (d *Directory) Revoke(token string) {
	manager, ok := d.accountByToken(token)
	if ok {
		manager.Revoke(token)
	}
}

func (d *Directory) Sessions(currentToken string) []SessionInfo {
	manager, ok := d.accountByToken(currentToken)
	if !ok {
		return nil
	}
	return manager.Sessions(currentToken)
}

func (d *Directory) RenameSessionForToken(currentToken, sessionID, name string) (bool, error) {
	manager, ok := d.accountByToken(currentToken)
	if !ok {
		return false, nil
	}
	return manager.RenameSessionForToken(currentToken, sessionID, name)
}

func (d *Directory) RenameSession(sessionID, name string) (bool, error) {
	for _, manager := range d.accountSnapshot() {
		if renamed, err := manager.RenameSession(sessionID, name); err != nil || renamed {
			return renamed, err
		}
	}
	return false, nil
}

func (d *Directory) RevokeSessionForToken(currentToken, sessionID string) bool {
	manager, ok := d.accountByToken(currentToken)
	return ok && manager.RevokeSessionForToken(currentToken, sessionID)
}

func (d *Directory) RevokeSession(sessionID string) bool {
	for _, manager := range d.accountSnapshot() {
		if manager.RevokeSession(sessionID) {
			return true
		}
	}
	return false
}

func (d *Directory) RevokeOthers(currentToken string) int {
	manager, ok := d.accountByToken(currentToken)
	if !ok {
		return 0
	}
	return manager.RevokeOthers(currentToken)
}

func (d *Directory) RevokeAll() int {
	manager, ok := d.accountByID("owner")
	if !ok {
		return 0
	}
	return manager.RevokeAll()
}

func (d *Directory) authenticateByID(userID, password, remoteAddr, sessionName string) (string, time.Time, error) {
	key := remoteKey(remoteAddr)
	if d.loginRateLimited(key) {
		return "", time.Time{}, ErrRateLimited
	}
	manager, ok := d.accountByID(userID)
	if !ok {
		return "", time.Time{}, ErrDisabled
	}
	token, expiresAt, err := manager.Authenticate(password, remoteAddr, sessionName)
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			d.recordLoginFailure(key)
		}
		return "", time.Time{}, err
	}
	d.clearLoginFailures(key)
	d.registerSession(userID, token)
	return token, expiresAt, nil
}

func (d *Directory) beginPasswordAuthenticationByID(userID, password, remoteAddr, sessionName string) (PendingAuthentication, error) {
	key := remoteKey(remoteAddr)
	if d.loginRateLimited(key) {
		return PendingAuthentication{}, ErrRateLimited
	}
	manager, ok := d.accountByID(userID)
	if !ok {
		return PendingAuthentication{}, ErrDisabled
	}
	pending, err := manager.BeginPasswordAuthentication(password, remoteAddr, sessionName)
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			d.recordLoginFailure(key)
		}
		return PendingAuthentication{}, err
	}
	d.clearLoginFailures(key)
	return pending, nil
}

func (d *Directory) performDummyPasswordCheck(password string) {
	if len(password) > maxPasswordBytes {
		password = password[:maxPasswordBytes]
	}
	_ = pbkdf2SHA256([]byte(password), d.dummySalt, defaultIterations, len(d.dummyDigest))
}

func (d *Directory) loginRateLimited(key string) bool {
	now := d.now().UTC()
	d.failureMu.Lock()
	defer d.failureMu.Unlock()
	state, ok := d.failures[key]
	if !ok {
		return false
	}
	if !now.Before(state.until) {
		delete(d.failures, key)
		return false
	}
	return state.count >= maxFailures
}

func (d *Directory) recordLoginFailure(key string) {
	now := d.now().UTC()
	d.failureMu.Lock()
	state := d.failures[key]
	if !now.Before(state.until) {
		state = failureState{until: now.Add(failureWindow)}
	}
	state.count++
	d.failures[key] = state
	d.failureMu.Unlock()
}

func (d *Directory) clearLoginFailures(key string) {
	d.failureMu.Lock()
	delete(d.failures, key)
	d.failureMu.Unlock()
}

func (d *Directory) registerSession(userID, token string) {
	hash := sha256.Sum256([]byte(token))
	d.mu.Lock()
	d.sessionOwners[hash] = userID
	d.mu.Unlock()
}

func (d *Directory) forgetSession(hash [sha256.Size]byte) {
	d.mu.Lock()
	delete(d.sessionOwners, hash)
	observers := append([]func([sha256.Size]byte){}, d.sessionRemovalObservers...)
	d.mu.Unlock()
	for _, observer := range observers {
		observer(hash)
	}
}

func (d *Directory) accountByID(userID string) (*Manager, bool) {
	if d == nil {
		return nil, false
	}
	d.mu.RLock()
	manager, ok := d.accounts[userID]
	d.mu.RUnlock()
	return manager, ok
}

func (d *Directory) accountByUsername(username string) (*Manager, bool) {
	if d == nil {
		return nil, false
	}
	d.mu.RLock()
	userID, ok := d.usernames[normalizedUsername(username)]
	manager := d.accounts[userID]
	d.mu.RUnlock()
	return manager, ok && manager != nil
}

func (d *Directory) accountByToken(token string) (*Manager, bool) {
	if d == nil || token == "" {
		return nil, false
	}
	hash := sha256.Sum256([]byte(token))
	d.mu.RLock()
	userID, ok := d.sessionOwners[hash]
	manager := d.accounts[userID]
	d.mu.RUnlock()
	return manager, ok && manager != nil
}

func (d *Directory) accountSnapshot() []*Manager {
	d.mu.RLock()
	items := make([]*Manager, 0, len(d.accounts))
	for _, manager := range d.accounts {
		items = append(items, manager)
	}
	d.mu.RUnlock()
	return items
}

func normalizedUsername(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}
