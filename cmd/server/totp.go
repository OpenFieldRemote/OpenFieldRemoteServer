package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	openfieldtotp "github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/totp"
)

const mfaCookieName = "openfield_mfa"

const maxPendingAuthentications = 128

type totpRuntime struct {
	key       []byte
	available bool
	reason    string
	now       func() time.Time
}

func newTOTPRuntime(rawKey string, database *store.Store) (*totpRuntime, error) {
	runtime := &totpRuntime{now: time.Now}
	configuredUsers, usersErr := database.UserIDsWithTOTP(context.Background())
	if usersErr != nil {
		return nil, usersErr
	}
	key, err := openfieldtotp.ParseEncryptionKey(rawKey)
	if err != nil {
		if len(configuredUsers) > 0 {
			return nil, errors.New("OPENFIELD_TOTP_KEY is required and must match the configured TOTP seed")
		}
		if errors.Is(err, openfieldtotp.ErrEncryptionKeyUnavailable) {
			runtime.reason = "encryption_key_missing"
			return runtime, nil
		}
		return nil, err
	}
	runtime.key = key
	runtime.available = true
	for _, userID := range configuredUsers {
		configured, err := database.UserTOTP(context.Background(), userID)
		if err != nil {
			return nil, err
		}
		secret, unsealErr := openfieldtotp.UnsealForUser(runtime.key, userID, configured.SecretCiphertext)
		openfieldtotp.Zero(secret)
		if unsealErr != nil {
			return nil, errors.New("OPENFIELD_TOTP_KEY cannot decrypt every configured TOTP seed")
		}
	}
	return runtime, nil
}

func (runtime *totpRuntime) close() {
	if runtime != nil {
		openfieldtotp.Zero(runtime.key)
	}
}

func (runtime *totpRuntime) publicConfig(ctx context.Context, database *store.Store, userID string) map[string]any {
	configured := false
	if userID != "" {
		status, err := database.UserTOTPStatus(ctx, userID)
		if err == nil {
			configured = status.Configured
		}
	}
	return map[string]any{
		"available": runtime != nil && runtime.available, "configured": configured,
		"reason": runtimeReason(runtime), "algorithm": openfieldtotp.Algorithm,
		"digits": openfieldtotp.Digits, "periodSeconds": openfieldtotp.PeriodSeconds,
	}
}

func runtimeReason(runtime *totpRuntime) string {
	if runtime == nil {
		return "unavailable"
	}
	return runtime.reason
}

func (runtime *totpRuntime) verifyAndConsume(ctx context.Context, database *store.Store, code string) (bool, error) {
	return runtime.verifyAndConsumeForUser(ctx, database, "owner", code)
}

func (runtime *totpRuntime) verifyAndConsumeForUser(ctx context.Context, database *store.Store, userID, code string) (bool, error) {
	if runtime == nil || !runtime.available {
		return false, nil
	}
	configured, err := database.UserTOTP(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	secret, err := openfieldtotp.UnsealForUser(runtime.key, userID, configured.SecretCiphertext)
	if err != nil {
		return false, err
	}
	defer openfieldtotp.Zero(secret)
	step, valid := openfieldtotp.Validate(secret, code, runtime.now(), configured.LastUsedStep)
	if !valid {
		return false, nil
	}
	if err := database.AdvanceUserTOTPStep(ctx, userID, step); err != nil {
		if errors.Is(err, store.ErrTOTPStepReplay) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

type pendingAuthentication struct {
	proof         identity.PendingAuthentication
	primaryMethod string
	claimed       bool
}

type pendingAuthenticationStore struct {
	mu      sync.Mutex
	entries map[[sha256.Size]byte]pendingAuthentication
	now     func() time.Time
}

func newPendingAuthenticationStore() *pendingAuthenticationStore {
	return &pendingAuthenticationStore{entries: make(map[[sha256.Size]byte]pendingAuthentication), now: time.Now}
}

func (s *pendingAuthenticationStore) begin(proof identity.PendingAuthentication, primaryMethod string) (string, time.Time, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", time.Time{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	s.removeExpiredLocked()
	if len(s.entries) >= maxPendingAuthentications {
		type candidate struct {
			hash      [sha256.Size]byte
			expiresAt time.Time
		}
		items := make([]candidate, 0, len(s.entries))
		for entryHash, entry := range s.entries {
			items = append(items, candidate{entryHash, entry.proof.ExpiresAt()})
		}
		sort.Slice(items, func(i, j int) bool { return items[i].expiresAt.Before(items[j].expiresAt) })
		delete(s.entries, items[0].hash)
	}
	s.entries[hash] = pendingAuthentication{proof: proof, primaryMethod: primaryMethod}
	s.mu.Unlock()
	return token, proof.ExpiresAt(), nil
}

func (s *pendingAuthenticationStore) claim(token string) (pendingAuthentication, bool) {
	if token == "" {
		return pendingAuthentication{}, false
	}
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeExpiredLocked()
	entry, ok := s.entries[hash]
	if !ok || entry.claimed {
		return pendingAuthentication{}, false
	}
	entry.claimed = true
	s.entries[hash] = entry
	return entry, true
}

func (s *pendingAuthenticationStore) release(token string) {
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	if entry, ok := s.entries[hash]; ok {
		entry.claimed = false
		s.entries[hash] = entry
	}
	s.mu.Unlock()
}

func (s *pendingAuthenticationStore) finish(token string) {
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	delete(s.entries, hash)
	s.mu.Unlock()
}

func (s *pendingAuthenticationStore) clear() {
	s.mu.Lock()
	s.entries = make(map[[sha256.Size]byte]pendingAuthentication)
	s.mu.Unlock()
}

func (s *pendingAuthenticationStore) clearForUser(userID string) {
	s.mu.Lock()
	for hash, entry := range s.entries {
		if entry.proof.UserID() == userID {
			delete(s.entries, hash)
		}
	}
	s.mu.Unlock()
}

func (s *pendingAuthenticationStore) removeExpiredLocked() {
	now := s.now().UTC()
	for hash, entry := range s.entries {
		if !now.Before(entry.proof.ExpiresAt()) {
			delete(s.entries, hash)
		}
	}
}

type totpEnrollment struct {
	secret    []byte
	sealed    []byte
	userID    string
	remoteIP  string
	expiresAt time.Time
}

type totpEnrollmentStore struct {
	mu      sync.Mutex
	entries map[[sha256.Size]byte]totpEnrollment
	now     func() time.Time
}

func newTOTPEnrollmentStore() *totpEnrollmentStore {
	return &totpEnrollmentStore{entries: make(map[[sha256.Size]byte]totpEnrollment), now: time.Now}
}

func (s *totpEnrollmentStore) put(sessionToken, userID, remoteIP string, secret, sealed []byte) time.Time {
	hash := sha256.Sum256([]byte(sessionToken))
	expiresAt := s.now().UTC().Add(identity.RecentAuthenticationLifetime)
	s.mu.Lock()
	if previous, ok := s.entries[hash]; ok {
		openfieldtotp.Zero(previous.secret)
	}
	s.entries[hash] = totpEnrollment{
		secret: append([]byte(nil), secret...), sealed: append([]byte(nil), sealed...),
		userID: userID, remoteIP: remoteIP, expiresAt: expiresAt,
	}
	s.removeExpiredLocked()
	s.mu.Unlock()
	return expiresAt
}

func (s *totpEnrollmentStore) verifyAndConsume(sessionToken, userID, remoteIP, code string) ([]byte, int64, bool) {
	hash := sha256.Sum256([]byte(sessionToken))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeExpiredLocked()
	entry, ok := s.entries[hash]
	if !ok || entry.userID != userID || entry.remoteIP != remoteIP || !s.now().UTC().Before(entry.expiresAt) {
		return nil, 0, false
	}
	step, valid := openfieldtotp.Validate(entry.secret, code, s.now(), -1)
	if !valid {
		return nil, 0, false
	}
	delete(s.entries, hash)
	openfieldtotp.Zero(entry.secret)
	return append([]byte(nil), entry.sealed...), step, true
}

func (s *totpEnrollmentStore) removeExpiredLocked() {
	now := s.now().UTC()
	for hash, entry := range s.entries {
		if !now.Before(entry.expiresAt) {
			openfieldtotp.Zero(entry.secret)
			delete(s.entries, hash)
		}
	}
}

func (s *totpEnrollmentStore) clear() {
	s.mu.Lock()
	for hash, entry := range s.entries {
		openfieldtotp.Zero(entry.secret)
		delete(s.entries, hash)
	}
	s.mu.Unlock()
}

func (s *totpEnrollmentStore) clearForUser(userID string) {
	s.mu.Lock()
	for hash, entry := range s.entries {
		if entry.userID == userID {
			openfieldtotp.Zero(entry.secret)
			delete(s.entries, hash)
		}
	}
	s.mu.Unlock()
}

type totpAuditFunc func(r *http.Request, action, outcome string, metadata map[string]any)

// totpPolicyResolver returns the current owner policy while holding the
// credential-mutation lock until the caller either creates an MFA pending
// transaction or commits a direct primary-authentication session.
type totpPolicyResolver func(context.Context, string) (required bool, release func(), err error)

func staticTOTPPolicy(required bool) totpPolicyResolver {
	return func(context.Context, string) (bool, func(), error) { return required, func() {}, nil }
}

func storedTOTPPolicy(database *store.Store, credentialMutationMu *sync.Mutex) totpPolicyResolver {
	return func(ctx context.Context, userID string) (bool, func(), error) {
		if database == nil || credentialMutationMu == nil {
			return false, nil, errors.New("TOTP policy storage is unavailable")
		}
		credentialMutationMu.Lock()
		status, err := database.UserTOTPStatus(ctx, userID)
		if err != nil {
			credentialMutationMu.Unlock()
			return false, nil, err
		}
		return status.Configured, credentialMutationMu.Unlock, nil
	}
}

func registerTOTPRoutes(mux *http.ServeMux, logger *slog.Logger, manager consoleIdentity, database *store.Store,
	runtime *totpRuntime, pending *pendingAuthenticationStore, enrollments *totpEnrollmentStore,
	credentialMutationMu *sync.Mutex, instanceName func() string, audit totpAuditFunc) {
	mux.HandleFunc("/api/v1/auth/mfa/totp", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			completeTOTPLogin(w, r, manager, database, runtime, pending, credentialMutationMu, audit)
		case http.MethodDelete:
			cancelPendingAuthentication(w, r, pending)
		default:
			w.Header().Set("Allow", "POST, DELETE")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}
	})
	mux.HandleFunc("/api/v1/auth/totp", func(w http.ResponseWriter, r *http.Request) {
		manageTOTP(w, r, logger, manager, database, runtime, pending, enrollments, credentialMutationMu, instanceName, audit)
	})
	mux.HandleFunc("/api/v1/auth/totp/begin", postOnly(func(w http.ResponseWriter, r *http.Request) {
		beginTOTPEnrollment(w, r, manager, database, runtime, enrollments, instanceName, audit)
	}))
	mux.HandleFunc("/api/v1/auth/totp/finish", postOnly(func(w http.ResponseWriter, r *http.Request) {
		finishTOTPEnrollment(w, r, manager, database, enrollments, credentialMutationMu, audit)
	}))
	mux.HandleFunc("/api/v1/auth/reauth/totp", postOnly(func(w http.ResponseWriter, r *http.Request) {
		reauthenticateWithTOTP(w, r, manager, database, runtime, audit)
	}))
}

func cancelPendingAuthentication(w http.ResponseWriter, r *http.Request, pending *pendingAuthenticationStore) {
	w.Header().Set("Cache-Control", "no-store")
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for remote login"})
		return
	}
	if cookie, err := r.Cookie(mfaCookieName); err == nil && pending != nil {
		pending.finish(cookie.Value)
	}
	clearMFACookie(w, r)
	w.WriteHeader(http.StatusNoContent)
}

func completeTOTPLogin(w http.ResponseWriter, r *http.Request, manager consoleIdentity, database *store.Store,
	runtime *totpRuntime, pending *pendingAuthenticationStore, credentialMutationMu *sync.Mutex, audit totpAuditFunc) {
	w.Header().Set("Cache-Control", "no-store")
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for remote login"})
		return
	}
	cookie, err := r.Cookie(mfaCookieName)
	if err != nil || pending == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "additional authentication transaction is invalid", "code": "mfa_transaction_invalid"})
		return
	}
	entry, ok := pending.claim(cookie.Value)
	if !ok {
		clearMFACookie(w, r)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "additional authentication transaction is invalid", "code": "mfa_transaction_invalid"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var input struct {
		Code string `json:"code"`
	}
	if err := decodeJSONBody(r, &input); err != nil {
		pending.release(cookie.Value)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid TOTP request"})
		return
	}
	if credentialMutationMu == nil {
		pending.release(cookie.Value)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "authentication policy lock is unavailable"})
		return
	}
	credentialMutationMu.Lock()
	defer credentialMutationMu.Unlock()
	token, expiresAt, err := manager.CompletePendingAuthentication(entry.proof, requestRemoteIP(r), func() (bool, error) {
		return runtime.verifyAndConsumeForUser(r.Context(), database, entry.proof.UserID(), input.Code)
	})
	if err != nil {
		pending.release(cookie.Value)
		outcome := "denied"
		status := http.StatusUnauthorized
		message := "invalid credentials"
		code := "invalid_credentials"
		if errors.Is(err, identity.ErrRateLimited) {
			outcome, status, message, code = "rate_limited", http.StatusTooManyRequests, "too many login attempts", "rate_limited"
			w.Header().Set("Retry-After", "300")
		} else if errors.Is(err, identity.ErrCredentialChanged) {
			pending.finish(cookie.Value)
			clearMFACookie(w, r)
			status, message, code = http.StatusConflict, "account credential changed; sign in again", "credential_changed"
		} else if !errors.Is(err, identity.ErrInvalidCredentials) {
			outcome, status, message, code = "error", http.StatusInternalServerError, "unable to verify TOTP", "verification_unavailable"
		}
		if audit != nil {
			audit(r, "auth.mfa_totp", outcome, map[string]any{"primaryMethod": entry.primaryMethod, "actorUserId": entry.proof.UserID()})
		}
		writeJSON(w, status, map[string]string{"error": message, "code": code})
		return
	}
	pending.finish(cookie.Value)
	clearMFACookie(w, r)
	if _, err := manager.MarkRecentAuthentication(token, requestRemoteIP(r), identity.AuthenticationMethodTOTP); err != nil {
		manager.Revoke(token)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to activate authenticated session"})
		return
	}
	if audit != nil {
		audit(r, "auth.mfa_totp", "success", map[string]any{"primaryMethod": entry.primaryMethod, "actorUserId": entry.proof.UserID()})
	}
	username := "local-admin"
	if provider, ok := manager.(consolePrincipalProvider); ok {
		if principal, valid := provider.Principal(token); valid {
			username = principal.Username
		}
	}
	setSessionCookie(w, r, token, expiresAt)
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true, "user": username, "expiresAt": expiresAt,
		"method": entry.primaryMethod + "+totp", "recentAuthentication": true,
	})
}

func manageTOTP(w http.ResponseWriter, r *http.Request, logger *slog.Logger, manager consoleIdentity,
	database *store.Store, runtime *totpRuntime, pending *pendingAuthenticationStore,
	enrollments *totpEnrollmentStore, credentialMutationMu *sync.Mutex, instanceName func() string, audit totpAuditFunc) {
	principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor")
	if !allowed {
		return
	}
	userID := principal.UserID
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Cache-Control", "no-store")
		status, err := database.UserTOTPStatus(r.Context(), userID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to read TOTP status"})
			return
		}
		recovery, err := database.UserRecoveryCodeStatus(r.Context(), userID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to read recovery code status"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"totp": status, "available": runtime != nil && runtime.available, "reason": runtimeReason(runtime),
			"recoveryCodesRemaining": recovery.Remaining,
		})
	case http.MethodDelete:
		if _, ok := requireSecureAccountMutation(manager, w, r); !ok {
			return
		}
		if principal.Role != "owner" {
			if audit != nil {
				audit(r, "auth.totp_disable", "denied", map[string]any{"reason": "mfa_required_by_account_policy"})
			}
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": "TOTP is required for invited accounts; rotate the authenticator instead",
				"code":  "mfa_required_by_account_policy",
			})
			return
		}
		credentialMutationMu.Lock()
		defer credentialMutationMu.Unlock()
		recent := manager.RecentAuthentication(consoleSessionToken(r), requestRemoteIP(r))
		if !recent.Recent || (recent.Method != identity.AuthenticationMethodTOTP && recent.Method != identity.AuthenticationMethodPasskey) {
			if audit != nil {
				audit(r, "auth.totp_disable", "denied", map[string]any{"reason": "strong_recent_authentication_required"})
			}
			writeJSON(w, http.StatusPreconditionRequired, map[string]string{
				"error": "recent TOTP or Passkey authentication required", "code": "strong_recent_authentication_required",
			})
			return
		}
		deleted, err := database.DeleteUserTOTP(r.Context(), userID)
		if err != nil {
			logger.Error("disable user TOTP", "user", userID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to disable TOTP"})
			return
		}
		if pending != nil {
			pending.clearForUser(userID)
		}
		if enrollments != nil {
			enrollments.clearForUser(userID)
		}
		token := consoleSessionToken(r)
		revoked := manager.RevokeOthers(token)
		if manager.Valid(token) {
			manager.Revoke(token)
			revoked++
		}
		clearSessionCookie(w, r)
		if audit != nil {
			audit(r, "auth.totp_disable", "success", map[string]any{"configured": deleted, "sessionsRevoked": revoked})
		}
		writeJSON(w, http.StatusOK, map[string]any{"disabled": deleted, "reauthenticate": true})
	default:
		w.Header().Set("Allow", "GET, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func beginTOTPEnrollment(w http.ResponseWriter, r *http.Request, manager consoleIdentity, database *store.Store,
	runtime *totpRuntime, enrollments *totpEnrollmentStore, instanceName func() string, audit totpAuditFunc) {
	w.Header().Set("Cache-Control", "no-store")
	principal, ok := requireSecureAccountMutation(manager, w, r)
	if !ok {
		return
	}
	userID := principal.UserID
	if runtime == nil || !runtime.available {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "TOTP encryption key is not configured", "code": "totp_unavailable"})
		return
	}
	recent := manager.RecentAuthentication(consoleSessionToken(r), requestRemoteIP(r))
	if !recent.Recent {
		requireRecentAuthentication(manager, w, r)
		return
	}
	current, err := database.UserTOTPStatus(r.Context(), userID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to read TOTP status"})
		return
	}
	if current.Configured && recent.Method != identity.AuthenticationMethodTOTP && recent.Method != identity.AuthenticationMethodPasskey {
		writeJSON(w, http.StatusPreconditionRequired, map[string]string{
			"error": "recent TOTP or Passkey authentication required", "code": "strong_recent_authentication_required",
		})
		return
	}
	recovery, err := database.UserRecoveryCodeStatus(r.Context(), userID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to read recovery code status"})
		return
	}
	if recovery.Remaining < 1 {
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": "generate recovery codes before enabling TOTP", "code": "recovery_codes_required",
		})
		return
	}
	secret, encoded, err := openfieldtotp.GenerateSecret()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to initialize TOTP enrollment"})
		return
	}
	defer openfieldtotp.Zero(secret)
	sealed, err := openfieldtotp.SealForUser(runtime.key, userID, secret)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to protect TOTP seed"})
		return
	}
	name := "OpenFieldRemote"
	if instanceName != nil && instanceName() != "" {
		name = instanceName()
	}
	uri, err := openfieldtotp.ProvisioningURI(encoded, name, principal.Username)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to create TOTP provisioning data"})
		return
	}
	expiresAt := enrollments.put(consoleSessionToken(r), userID, requestRemoteIP(r), secret, sealed)
	if audit != nil {
		audit(r, "auth.totp_enrollment_begin", "success", map[string]any{"rotation": current.Configured})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"secret": encoded, "provisioningUri": uri, "expiresAt": expiresAt,
		"algorithm": openfieldtotp.Algorithm, "digits": openfieldtotp.Digits, "periodSeconds": openfieldtotp.PeriodSeconds,
	})
}

func finishTOTPEnrollment(w http.ResponseWriter, r *http.Request, manager consoleIdentity, database *store.Store,
	enrollments *totpEnrollmentStore, credentialMutationMu *sync.Mutex, audit totpAuditFunc) {
	w.Header().Set("Cache-Control", "no-store")
	principal, ok := requireSecureAccountMutation(manager, w, r)
	if !ok {
		return
	}
	userID := principal.UserID
	if !manager.RecentAuthentication(consoleSessionToken(r), requestRemoteIP(r)).Recent {
		requireRecentAuthentication(manager, w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var input struct {
		Code string `json:"code"`
	}
	if err := decodeJSONBody(r, &input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid TOTP enrollment request"})
		return
	}
	var sealed []byte
	var step int64
	err := reauthenticateAdditionalFactorForRequest(manager, r, func() (bool, error) {
		var valid bool
		sealed, step, valid = enrollments.verifyAndConsume(consoleSessionToken(r), userID, requestRemoteIP(r), input.Code)
		return valid, nil
	})
	if err != nil {
		writeAuthenticationAttemptError(w, err, "invalid TOTP code")
		if audit != nil {
			audit(r, "auth.totp_enrollment_finish", authenticationOutcome(err), nil)
		}
		return
	}
	credentialMutationMu.Lock()
	defer credentialMutationMu.Unlock()
	if !manager.RecentAuthentication(consoleSessionToken(r), requestRemoteIP(r)).Recent {
		openfieldtotp.Zero(sealed)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "login session changed during TOTP enrollment"})
		return
	}
	status, err := database.ConfigureUserTOTP(r.Context(), userID, sealed, step)
	openfieldtotp.Zero(sealed)
	if err != nil {
		if errors.Is(err, store.ErrRecoveryCodesRequired) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "generate recovery codes before enabling TOTP", "code": "recovery_codes_required"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to save TOTP configuration"})
		return
	}
	info, err := manager.MarkRecentAuthentication(consoleSessionToken(r), requestRemoteIP(r), identity.AuthenticationMethodTOTP)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "login session changed during TOTP enrollment"})
		return
	}
	revokedOthers := manager.RevokeOthers(consoleSessionToken(r))
	if audit != nil {
		audit(r, "auth.totp_enrollment_finish", "success", map[string]any{"sessionsRevoked": revokedOthers})
	}
	writeJSON(w, http.StatusOK, map[string]any{"totp": status, "recentAuthentication": info, "sessionsRevoked": revokedOthers})
}

func reauthenticateWithTOTP(w http.ResponseWriter, r *http.Request, manager consoleIdentity, database *store.Store,
	runtime *totpRuntime, audit totpAuditFunc) {
	w.Header().Set("Cache-Control", "no-store")
	principal, ok := requireSecureAccountMutation(manager, w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var input struct {
		Code string `json:"code"`
	}
	if err := decodeJSONBody(r, &input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid TOTP reauthentication request"})
		return
	}
	err := reauthenticateAdditionalFactorForRequest(manager, r, func() (bool, error) {
		return runtime.verifyAndConsumeForUser(r.Context(), database, principal.UserID, input.Code)
	})
	if err != nil {
		writeAuthenticationAttemptError(w, err, "invalid TOTP code")
		if audit != nil {
			audit(r, "auth.reauthenticate_totp", authenticationOutcome(err), nil)
		}
		return
	}
	info, err := manager.MarkRecentAuthentication(consoleSessionToken(r), requestRemoteIP(r), identity.AuthenticationMethodTOTP)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "login session changed during reauthentication"})
		return
	}
	if audit != nil {
		audit(r, "auth.reauthenticate_totp", "success", map[string]any{"method": identity.AuthenticationMethodTOTP})
	}
	writeJSON(w, http.StatusOK, map[string]any{"reauthentication": info})
}

func reauthenticateAdditionalFactorForRequest(manager consoleIdentity, r *http.Request, verifier func() (bool, error)) error {
	if scoped, ok := manager.(interface {
		ReauthenticateAdditionalFactorForToken(string, string, func() (bool, error)) error
	}); ok {
		return scoped.ReauthenticateAdditionalFactorForToken(consoleSessionToken(r), requestRemoteIP(r), verifier)
	}
	return manager.ReauthenticateAdditionalFactor(requestRemoteIP(r), verifier)
}

func writeAuthenticationAttemptError(w http.ResponseWriter, err error, invalidMessage string) {
	switch {
	case errors.Is(err, identity.ErrRateLimited):
		w.Header().Set("Retry-After", "300")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many authentication attempts"})
	case errors.Is(err, identity.ErrInvalidCredentials):
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": invalidMessage})
	case errors.Is(err, identity.ErrCredentialChanged):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "account credential changed; sign in again"})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "authentication verification unavailable"})
	}
}

func authenticationOutcome(err error) string {
	if errors.Is(err, identity.ErrRateLimited) {
		return "rate_limited"
	}
	if errors.Is(err, identity.ErrInvalidCredentials) || errors.Is(err, identity.ErrCredentialChanged) {
		return "denied"
	}
	return "error"
}

func setMFACookie(w http.ResponseWriter, r *http.Request, token string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: mfaCookieName, Value: token, Path: "/api/v1/auth/mfa",
		Expires: expiresAt, MaxAge: int(time.Until(expiresAt).Seconds()),
		HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode,
	})
}

func clearMFACookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: mfaCookieName, Value: "", Path: "/api/v1/auth/mfa",
		Expires: time.Unix(1, 0), MaxAge: -1,
		HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode,
	})
}
