package main

import (
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/oidcauth"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

const oidcTransactionCookieName = "openfield_oidc_transaction"

const maximumOIDCBackchannelLogoutBody = 32 * 1024

const (
	maximumOIDCBackchannelFailures = 20
	maximumOIDCBackchannelRemotes  = 1024
	oidcBackchannelFailureWindow   = 5 * time.Minute
)

type oidcAuditFunc func(r *http.Request, action, userID, outcome string)

type resolvedExternalIdentity interface {
	BeginExternalAuthenticationResolved(remoteAddr, sessionName string, verifier func() (string, bool, error)) (identity.PendingAuthentication, error)
}

type oidcUserSessionRevoker interface {
	RevokeUserSessions(userID string) int
}

type oidcSessionRevoker interface {
	RevokeOIDCSessions(userID string, sessionHash [sha256.Size]byte) []string
}

type oidcSessionBinder interface {
	BindOIDCSession(token string, sessionHash [sha256.Size]byte, present bool) bool
}

type oidcBackchannelFailureState struct {
	count     int
	expiresAt time.Time
}

type oidcBackchannelLimiter struct {
	mu       sync.Mutex
	failures map[string]oidcBackchannelFailureState
}

func newOIDCBackchannelLimiter() *oidcBackchannelLimiter {
	return &oidcBackchannelLimiter{failures: make(map[string]oidcBackchannelFailureState)}
}

func (l *oidcBackchannelLimiter) allowed(remote string, now time.Time) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.purgeLocked(now)
	return l.failures[remote].count < maximumOIDCBackchannelFailures
}

func (l *oidcBackchannelLimiter) failed(remote string, now time.Time) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.purgeLocked(now)
	state := l.failures[remote]
	if state.count == 0 {
		if len(l.failures) >= maximumOIDCBackchannelRemotes {
			l.removeEarliestLocked()
		}
		state.expiresAt = now.Add(oidcBackchannelFailureWindow)
	}
	if state.count < maximumOIDCBackchannelFailures {
		state.count++
	}
	l.failures[remote] = state
}

func (l *oidcBackchannelLimiter) succeeded(remote string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	delete(l.failures, remote)
	l.mu.Unlock()
}

func (l *oidcBackchannelLimiter) purgeLocked(now time.Time) {
	for remote, state := range l.failures {
		if !now.Before(state.expiresAt) {
			delete(l.failures, remote)
		}
	}
}

func (l *oidcBackchannelLimiter) removeEarliestLocked() {
	earliestRemote := ""
	var earliest time.Time
	for remote, state := range l.failures {
		if earliestRemote == "" || state.expiresAt.Before(earliest) {
			earliestRemote, earliest = remote, state.expiresAt
		}
	}
	if earliestRemote != "" {
		delete(l.failures, earliestRemote)
	}
}

type oidcPublicConfiguration struct {
	Available                         bool   `json:"available"`
	Name                              string `json:"name,omitempty"`
	AssurancePolicyConfigured         bool   `json:"assurancePolicyConfigured"`
	BackchannelLogoutAvailable        bool   `json:"backchannelLogoutAvailable"`
	BackchannelSessionLogoutAvailable bool   `json:"backchannelSessionLogoutAvailable"`
}

func oidcConfig(client *oidcauth.Client) oidcPublicConfiguration {
	if client == nil {
		return oidcPublicConfiguration{}
	}
	return oidcPublicConfiguration{
		Available: true, Name: client.Name(), AssurancePolicyConfigured: client.AssurancePolicyConfigured(),
		BackchannelLogoutAvailable: true, BackchannelSessionLogoutAvailable: true,
	}
}

func registerOIDCRoutes(mux *http.ServeMux, logger *slog.Logger, manager consoleIdentity, client *oidcauth.Client,
	database *store.Store, pending *pendingAuthenticationStore, credentialMutationMu *sync.Mutex, audit oidcAuditFunc) {
	backchannelLimiter := newOIDCBackchannelLimiter()
	mux.HandleFunc("/api/v1/auth/oidc/begin", postOnly(func(w http.ResponseWriter, r *http.Request) {
		beginOIDCLogin(w, r, manager, client)
	}))
	mux.HandleFunc("/api/v1/auth/oidc/reauth/begin", postOnly(func(w http.ResponseWriter, r *http.Request) {
		beginOIDCReauthentication(w, r, manager, client)
	}))
	mux.HandleFunc("/api/v1/auth/oidc/callback", getOnly(func(w http.ResponseWriter, r *http.Request) {
		finishOIDCLoginWithPolicyResolver(w, r, logger, manager, client, database,
			storedTOTPPolicy(database, credentialMutationMu), pending, audit)
	}))
	mux.HandleFunc("/api/v1/auth/oidc/backchannel-logout", postOnly(func(w http.ResponseWriter, r *http.Request) {
		finishOIDCBackchannelLogout(w, r, logger, manager, client, database, backchannelLimiter, audit)
	}))
}

func finishOIDCBackchannelLogout(w http.ResponseWriter, r *http.Request, logger *slog.Logger, manager consoleIdentity,
	client *oidcauth.Client, database *store.Store, limiter *oidcBackchannelLimiter, audit oidcAuditFunc) {
	w.Header().Set("Cache-Control", "no-store")
	if client == nil {
		http.NotFound(w, r)
		return
	}
	record := func(userID, outcome string) {
		if audit != nil {
			audit(r, "auth.oidc_backchannel_logout", userID, outcome)
		}
	}
	remote := requestRemoteIP(r)
	now := time.Now().UTC()
	if !limiter.allowed(remote, now) {
		w.Header().Set("Retry-After", "300")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	fail := func() {
		limiter.failed(remote, now)
		w.WriteHeader(http.StatusBadRequest)
	}
	if (!secureRequest(r) && !localRequest(r)) || r.URL.RawQuery != "" {
		fail()
		return
	}
	mediaType, parameters, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" || len(parameters) != 0 {
		fail()
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maximumOIDCBackchannelLogoutBody)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		fail()
		return
	}
	values, err := url.ParseQuery(string(body))
	tokens, present := values["logout_token"]
	if err != nil || !present || len(tokens) != 1 || tokens[0] == "" || len(values) != 1 || strings.TrimSpace(tokens[0]) != tokens[0] {
		fail()
		return
	}
	verified, err := client.VerifyBackchannelLogout(r.Context(), tokens[0])
	if err != nil {
		fail()
		return
	}
	limiter.succeeded(remote)
	userID := ""
	if verified.HasSubject {
		userID = "owner"
	}
	if verified.HasSubject && !verified.LegacyOwner {
		if database == nil {
			client.ReleaseBackchannelLogout(verified)
			record("unknown", "error")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		userID, err = database.UserIDByOIDCSubjectHash(r.Context(), verified.SubjectHash[:])
		if errors.Is(err, store.ErrNotFound) {
			// A valid logout for an already removed/unmapped subject is successful
			// and deliberately indistinguishable from an already logged-out user.
			w.WriteHeader(http.StatusOK)
			return
		}
		if err != nil {
			client.ReleaseBackchannelLogout(verified)
			record("unknown", "error")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	}
	if verified.HasSession {
		revoker, ok := manager.(oidcSessionRevoker)
		if !ok {
			client.ReleaseBackchannelLogout(verified)
			if verified.HasSubject {
				record(userID, "error")
			}
			if logger != nil {
				logger.Warn("OIDC back-channel logout failed", "reason", "sid_scope")
			}
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		revokedUsers := revoker.RevokeOIDCSessions(userID, verified.SessionHash)
		if verified.HasSubject {
			record(userID, "success")
		} else {
			for _, revokedUserID := range revokedUsers {
				record(revokedUserID, "success")
			}
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	revoker, ok := manager.(oidcUserSessionRevoker)
	if !ok {
		client.ReleaseBackchannelLogout(verified)
		record(userID, "error")
		if logger != nil {
			logger.Warn("OIDC back-channel logout failed", "reason", "session_scope")
		}
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_ = revoker.RevokeUserSessions(userID)
	record(userID, "success")
	w.WriteHeader(http.StatusOK)
}

func beginOIDCLogin(w http.ResponseWriter, r *http.Request, manager consoleIdentity, client *oidcauth.Client) {
	w.Header().Set("Cache-Control", "no-store")
	if client == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "OIDC login is not configured"})
		return
	}
	if !manager.Enabled() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "a local owner account is required for OIDC fallback"})
		return
	}
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for remote OIDC login"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var input struct {
		ClientName string `json:"clientName"`
	}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid OIDC login request"})
		return
	}
	clientName, err := normalizePasskeyClientName(input.ClientName)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid login session name"})
		return
	}
	result, err := client.Begin(requestRemoteIP(r), clientName)
	if err != nil {
		if errors.Is(err, oidcauth.ErrTooManyTransactions) {
			w.Header().Set("Retry-After", "300")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many active OIDC login attempts"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to initialize OIDC login"})
		return
	}
	setOIDCTransactionCookie(w, client, result)
	writeJSON(w, http.StatusOK, map[string]any{"authorizationUrl": result.AuthorizationURL, "expiresAt": result.ExpiresAt})
}

func beginOIDCReauthentication(w http.ResponseWriter, r *http.Request, manager consoleIdentity, client *oidcauth.Client) {
	w.Header().Set("Cache-Control", "no-store")
	if client == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "OIDC login is not configured"})
		return
	}
	principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor")
	if !allowed {
		return
	}
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for account security changes"})
		return
	}
	sessionToken := consoleSessionToken(r)
	if sessionToken == "" || !manager.Valid(sessionToken) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	result, err := client.BeginReauthentication(requestRemoteIP(r), sessionToken, principal.UserID)
	if err != nil {
		if errors.Is(err, oidcauth.ErrTooManyTransactions) {
			w.Header().Set("Retry-After", "300")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many active OIDC reauthentication attempts"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to initialize OIDC reauthentication"})
		return
	}
	setOIDCTransactionCookie(w, client, result)
	writeJSON(w, http.StatusOK, map[string]any{"authorizationUrl": result.AuthorizationURL, "expiresAt": result.ExpiresAt})
}

func setOIDCTransactionCookie(w http.ResponseWriter, client *oidcauth.Client, result oidcauth.BeginResult) {
	maxAge := int(time.Until(result.ExpiresAt).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	http.SetCookie(w, &http.Cookie{
		Name: oidcTransactionCookieName, Value: result.BrowserToken, Path: "/api/v1/auth/oidc/callback",
		Expires: result.ExpiresAt, MaxAge: maxAge, HttpOnly: true, Secure: client.SecureCookies(), SameSite: http.SameSiteLaxMode,
	})
}

func finishOIDCLogin(w http.ResponseWriter, r *http.Request, logger *slog.Logger, manager consoleIdentity, client *oidcauth.Client, audit oidcAuditFunc) {
	finishOIDCLoginWithPolicy(w, r, logger, manager, client, false, nil, audit)
}

func finishOIDCLoginWithPolicy(w http.ResponseWriter, r *http.Request, logger *slog.Logger, manager consoleIdentity,
	client *oidcauth.Client, requireTOTP bool, pending *pendingAuthenticationStore, audit oidcAuditFunc) {
	finishOIDCLoginWithPolicyResolver(w, r, logger, manager, client, nil, staticTOTPPolicy(requireTOTP), pending, audit)
}

func finishOIDCLoginWithPolicyResolver(w http.ResponseWriter, r *http.Request, logger *slog.Logger, manager consoleIdentity,
	client *oidcauth.Client, database *store.Store, resolvePolicy totpPolicyResolver, pending *pendingAuthenticationStore, audit oidcAuditFunc) {
	w.Header().Set("Cache-Control", "no-store")
	if client == nil {
		http.NotFound(w, r)
		return
	}
	clearOIDCTransactionCookie(w, client)
	auditUserID := "unknown"
	auditAction := "auth.oidc_login"
	deniedResult := "oidc-denied"
	record := func(outcome string) {
		if audit != nil {
			audit(r, auditAction, auditUserID, outcome)
		}
	}
	if !secureRequest(r) && !localRequest(r) {
		record("denied")
		redirectOIDCResult(w, r, "oidc-denied")
		return
	}
	state, stateOK := singleOIDCQueryValue(r.URL.Query(), "state", 128)
	browserCookie, cookieErr := r.Cookie(oidcTransactionCookieName)
	if !stateOK || cookieErr != nil || len(browserCookie.Value) > 128 {
		record("denied")
		redirectOIDCResult(w, r, "oidc-denied")
		return
	}
	attempt, err := client.Consume(state, browserCookie.Value, requestRemoteIP(r))
	if err != nil {
		record("denied")
		redirectOIDCResult(w, r, "oidc-denied")
		return
	}
	if _, expectedUserID, reauthentication := attempt.ReauthenticationBinding(); reauthentication {
		auditAction = "auth.oidc_reauthenticate"
		auditUserID = expectedUserID
		deniedResult = "oidc-reauth-denied"
	}
	if upstreamError, present := r.URL.Query()["error"]; present {
		_ = upstreamError // The IdP error text is deliberately neither logged nor reflected.
		record("denied")
		redirectOIDCResult(w, r, deniedResult)
		return
	}
	code, codeOK := singleOIDCQueryValue(r.URL.Query(), "code", 4096)
	if !codeOK {
		record("denied")
		redirectOIDCResult(w, r, deniedResult)
		return
	}
	if attempt.Purpose() == oidcauth.PurposeReauthentication {
		finishOIDCReauthentication(w, r, logger, manager, client, database, attempt, code, audit)
		return
	}
	var verificationErr error
	var oidcSessionHash [sha256.Size]byte
	var hasOIDCSession bool
	var proof identity.PendingAuthentication
	if resolver, ok := manager.(resolvedExternalIdentity); ok && database != nil {
		proof, err = resolver.BeginExternalAuthenticationResolved(requestRemoteIP(r), attempt.ClientName(), func() (string, bool, error) {
			verified, verifyErr := client.VerifyIdentity(r.Context(), attempt, code)
			verificationErr = verifyErr
			if verifyErr != nil {
				return "", false, nil
			}
			oidcSessionHash, hasOIDCSession = verified.SessionHash, verified.HasSession
			if verified.LegacyOwner {
				auditUserID = "owner"
				return "owner", true, nil
			}
			userID, resolveErr := database.UserIDByOIDCSubjectHash(r.Context(), verified.SubjectHash[:])
			if errors.Is(resolveErr, store.ErrNotFound) {
				verificationErr = oidcauth.ErrSubjectDenied
				return "", false, nil
			}
			if resolveErr != nil {
				return "", false, resolveErr
			}
			auditUserID = userID
			return userID, true, nil
		})
	} else {
		verify := func() (bool, error) {
			verified, verifyErr := client.VerifyIdentity(r.Context(), attempt, code)
			verificationErr = verifyErr
			if verificationErr == nil && verified.LegacyOwner {
				auditUserID = "owner"
				oidcSessionHash, hasOIDCSession = verified.SessionHash, verified.HasSession
				return true, nil
			}
			if verificationErr == nil {
				verificationErr = oidcauth.ErrSubjectDenied
			}
			return false, nil
		}
		proof, err = manager.BeginExternalAuthentication(requestRemoteIP(r), attempt.ClientName(), verify)
	}
	if err == nil && hasOIDCSession {
		proof = proof.WithOIDCSession(oidcSessionHash)
	}
	if err == nil && proof.UserID() != "" {
		auditUserID = proof.UserID()
	}
	if err == nil && resolvePolicy == nil {
		err = errors.New("authentication policy is unavailable")
	}
	var requireTOTP bool
	var releasePolicy func()
	if err == nil {
		requireTOTP, releasePolicy, err = resolvePolicy(r.Context(), proof.UserID())
		if err == nil && releasePolicy == nil {
			err = errors.New("authentication policy release is unavailable")
		}
	}
	if err == nil {
		defer releasePolicy()
	}
	if err == nil && requireTOTP {
		if pending == nil {
			err = errors.New("additional authentication is unavailable")
		} else {
			var transaction string
			var expiresAt time.Time
			transaction, expiresAt, err = pending.begin(proof, "oidc")
			if err == nil {
				setMFACookie(w, r, transaction, expiresAt)
				record("mfa_required")
				redirectOIDCResult(w, r, "oidc-mfa-required")
				return
			}
		}
	}
	if requireTOTP || err != nil {
		result, outcome := "oidc-denied", "denied"
		if errors.Is(err, identity.ErrRateLimited) {
			result, outcome = "oidc-rate-limited", "rate_limited"
			w.Header().Set("Retry-After", "300")
		} else if logger != nil {
			logger.Warn("OIDC additional authentication initialization failed", "reason", "local_session")
		}
		record(outcome)
		redirectOIDCResult(w, r, result)
		return
	}
	token, expiresAt, err := manager.CompletePrimaryAuthentication(proof, requestRemoteIP(r))
	if err != nil {
		result, outcome := "oidc-denied", "denied"
		if errors.Is(err, identity.ErrRateLimited) {
			result, outcome = "oidc-rate-limited", "rate_limited"
			w.Header().Set("Retry-After", "300")
		} else if !errors.Is(err, identity.ErrInvalidCredentials) && logger != nil {
			logger.Warn("OIDC login session issuance failed", "reason", "local_session")
		} else if verificationErr != nil && logger != nil {
			logger.Warn("OIDC credential verification denied", "reason", oidcFailureReason(verificationErr))
		}
		record(outcome)
		redirectOIDCResult(w, r, result)
		return
	}
	setSessionCookie(w, r, token, expiresAt)
	record("success")
	redirectOIDCResult(w, r, "oidc-success")
}

func finishOIDCReauthentication(w http.ResponseWriter, r *http.Request, logger *slog.Logger, manager consoleIdentity,
	client *oidcauth.Client, database *store.Store, attempt oidcauth.Attempt, code string, audit oidcAuditFunc) {
	sessionToken, expectedUserID, ok := attempt.ReauthenticationBinding()
	record := func(outcome string) {
		if audit != nil {
			audit(r, "auth.oidc_reauthenticate", expectedUserID, outcome)
		}
	}
	deny := func(outcome, result string) {
		record(outcome)
		redirectOIDCResult(w, r, result)
	}
	principalProvider, principalOK := manager.(interface {
		Principal(string) (identity.Principal, bool)
	})
	if !ok || !principalOK {
		deny("denied", "oidc-reauth-denied")
		return
	}
	principal, validSession := principalProvider.Principal(sessionToken)
	if !validSession || principal.UserID != expectedUserID {
		deny("denied", "oidc-reauth-denied")
		return
	}
	var verificationErr error
	var oidcSessionHash [sha256.Size]byte
	var hasOIDCSession bool
	verifier := func() (bool, error) {
		verified, err := client.VerifyIdentity(r.Context(), attempt, code)
		verificationErr = err
		if err != nil {
			return false, nil
		}
		resolvedUserID := "owner"
		if !verified.LegacyOwner {
			if database == nil {
				verificationErr = oidcauth.ErrSubjectDenied
				return false, nil
			}
			resolvedUserID, err = database.UserIDByOIDCSubjectHash(r.Context(), verified.SubjectHash[:])
			if errors.Is(err, store.ErrNotFound) {
				verificationErr = oidcauth.ErrSubjectDenied
				return false, nil
			}
			if err != nil {
				return false, err
			}
		}
		if resolvedUserID != expectedUserID {
			verificationErr = oidcauth.ErrSubjectDenied
			return false, nil
		}
		oidcSessionHash, hasOIDCSession = verified.SessionHash, verified.HasSession
		return true, nil
	}
	scoped, scopedOK := manager.(interface {
		ReauthenticateExternalForToken(string, string, func() (bool, error)) error
	})
	if !scopedOK {
		if logger != nil {
			logger.Warn("OIDC reauthentication is unavailable", "reason", "session_scope")
		}
		deny("error", "oidc-reauth-denied")
		return
	}
	err := scoped.ReauthenticateExternalForToken(sessionToken, requestRemoteIP(r), verifier)
	if err != nil {
		if errors.Is(err, identity.ErrRateLimited) {
			w.Header().Set("Retry-After", "300")
			deny("rate_limited", "oidc-reauth-rate-limited")
			return
		}
		if logger != nil && verificationErr != nil {
			logger.Warn("OIDC reauthentication denied", "reason", oidcFailureReason(verificationErr))
		}
		outcome := "denied"
		if !errors.Is(err, identity.ErrInvalidCredentials) && !errors.Is(err, identity.ErrCredentialChanged) {
			outcome = "error"
			if logger != nil {
				logger.Warn("OIDC reauthentication failed", "reason", "local_session")
			}
		}
		deny(outcome, "oidc-reauth-denied")
		return
	}
	binder, binderOK := manager.(oidcSessionBinder)
	if binderOK {
		if !binder.BindOIDCSession(sessionToken, oidcSessionHash, hasOIDCSession) {
			if logger != nil {
				logger.Warn("OIDC reauthentication sid binding failed", "reason", "session_scope")
			}
			deny("error", "oidc-reauth-denied")
			return
		}
	} else if hasOIDCSession {
		if logger != nil {
			logger.Warn("OIDC reauthentication sid binding failed", "reason", "session_scope")
		}
		deny("error", "oidc-reauth-denied")
		return
	}
	if _, err := manager.MarkRecentAuthentication(sessionToken, requestRemoteIP(r), identity.AuthenticationMethodOIDC); err != nil {
		deny("denied", "oidc-reauth-denied")
		return
	}
	record("success")
	redirectOIDCResult(w, r, "oidc-reauth-success")
}

func singleOIDCQueryValue(values url.Values, name string, maximumLength int) (string, bool) {
	items, ok := values[name]
	if !ok || len(items) != 1 || items[0] == "" || len(items[0]) > maximumLength {
		return "", false
	}
	return items[0], true
}

func clearOIDCTransactionCookie(w http.ResponseWriter, client *oidcauth.Client) {
	http.SetCookie(w, &http.Cookie{
		Name: oidcTransactionCookieName, Value: "", Path: "/api/v1/auth/oidc/callback",
		Expires: time.Unix(1, 0), MaxAge: -1, HttpOnly: true, Secure: client.SecureCookies(), SameSite: http.SameSiteLaxMode,
	})
}

func redirectOIDCResult(w http.ResponseWriter, r *http.Request, result string) {
	http.Redirect(w, r, "/?auth="+url.QueryEscape(result), http.StatusSeeOther)
}

func oidcFailureReason(err error) string {
	switch {
	case errors.Is(err, oidcauth.ErrTokenExchange):
		return "token_exchange"
	case errors.Is(err, oidcauth.ErrMissingIDToken):
		return "missing_id_token"
	case errors.Is(err, oidcauth.ErrIDTokenInvalid):
		return "id_token"
	case errors.Is(err, oidcauth.ErrNonceMismatch):
		return "nonce"
	case errors.Is(err, oidcauth.ErrIssuedAtInvalid):
		return "issued_at"
	case errors.Is(err, oidcauth.ErrAuthenticationTimeInvalid):
		return "auth_time"
	case errors.Is(err, oidcauth.ErrAssurancePolicyDenied):
		return "assurance_policy"
	case errors.Is(err, oidcauth.ErrSubjectDenied):
		return "subject"
	default:
		return "unknown"
	}
}
