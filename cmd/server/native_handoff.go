package main

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/nativeauthhandoff"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/nativeauthscope"
)

type nativeHandoffAuditFunc func(r *http.Request, userID, outcome string, metadata map[string]any)

func nativeAuthenticationHandoffHandler(directory *identity.Directory, handoffs *nativeauthhandoff.Store, scopes *nativeauthscope.Store, audit nativeHandoffAuditFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if directory == nil || handoffs == nil || !directory.Enabled() {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "account authentication is disabled", "code": "native_handoff_unavailable"})
			return
		}
		if !sameOrigin(r) || r.Method == http.MethodPost && strings.TrimSpace(r.Header.Get("Origin")) == "" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed", "code": "native_handoff_origin"})
			return
		}
		if !secureRequest(r) && !localRequest(r) {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for native authentication handoff", "code": "native_handoff_transport"})
			return
		}
		const collection = "/api/v1/auth/native-handoffs"
		if r.URL.Path == collection {
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
				return
			}
			createNativeAuthenticationHandoff(w, r, handoffs)
			return
		}
		prefix := collection + "/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, prefix), "/")
		if len(parts) == 1 && r.Method == http.MethodGet {
			readNativeAuthenticationHandoff(w, r, directory, handoffs, parts[0])
			return
		}
		if len(parts) != 2 || r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		switch parts[1] {
		case "approve":
			approveNativeAuthenticationHandoff(w, r, directory, handoffs, parts[0], audit)
		case "deny":
			denyNativeAuthenticationHandoff(w, r, directory, handoffs, parts[0], audit)
		case "poll":
			pollNativeAuthenticationHandoff(w, r, directory, handoffs, scopes, parts[0], audit)
		default:
			http.NotFound(w, r)
		}
	}
}

func createNativeAuthenticationHandoff(w http.ResponseWriter, r *http.Request, handoffs *nativeauthhandoff.Store) {
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	var input struct {
		Username      string                 `json:"username"`
		ClientName    string                 `json:"clientName"`
		Operation     string                 `json:"operation"`
		Intent        nativeauthscope.Intent `json:"intent"`
		RequireRecent bool                   `json:"requireRecent"`
	}
	if err := decodeJSONBody(r, &input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid native authentication handoff request", "code": "native_handoff_invalid"})
		return
	}
	created, err := handoffs.CreateIntent(input.Username, input.ClientName, input.Operation, input.Intent, requestRemoteIP(r), input.RequireRecent)
	if err != nil {
		if errors.Is(err, nativeauthhandoff.ErrCapacity) {
			w.Header().Set("Retry-After", "120")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many native authentication handoffs", "code": "native_handoff_capacity"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid native authentication handoff request", "code": "native_handoff_invalid"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"handoffId": created.ID, "pollToken": created.PollToken,
		"intentVersion": nativeauthscope.IntentVersion, "intentDigest": created.IntentDigest,
		"expiresAt": created.ExpiresAt.Unix(), "intervalSeconds": int64(nativeauthhandoff.PollInterval / time.Second),
	})
}

func readNativeAuthenticationHandoff(w http.ResponseWriter, r *http.Request, directory *identity.Directory, handoffs *nativeauthhandoff.Store, id string) {
	principal, authenticated := consolePrincipal(directory, r)
	if !authenticated {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required", "code": "authentication_required"})
		return
	}
	item, err := handoffs.Lookup(id)
	if err != nil {
		writeNativeHandoffLookupError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"handoffId": item.ID, "username": item.Username, "clientName": item.ClientName,
		"operation": item.Operation, "requireRecent": item.RequireRecent,
		"intent": item.Intent, "intentDigest": item.IntentDigest,
		"createdAt": item.CreatedAt.Unix(), "expiresAt": item.ExpiresAt.Unix(),
		"accountMatches": strings.EqualFold(principal.Username, item.Username),
	})
}

func approveNativeAuthenticationHandoff(w http.ResponseWriter, r *http.Request, directory *identity.Directory, handoffs *nativeauthhandoff.Store, id string, audit nativeHandoffAuditFunc) {
	if !emptyNativeHandoffRequestBody(w, r) {
		return
	}
	principal, token, ok := nativeHandoffBrowserSession(directory, r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required", "code": "authentication_required"})
		return
	}
	item, err := handoffs.Lookup(id)
	if err != nil {
		writeNativeHandoffLookupError(w, err)
		return
	}
	recentMethod := ""
	if recent := directory.RecentAuthentication(token, requestRemoteIP(r)); recent.Recent {
		recentMethod = recent.Method
	}
	if item.RequireRecent && recentMethod == "" {
		writeJSON(w, http.StatusPreconditionRequired, map[string]string{"error": "recent authentication required", "code": "recent_authentication_required"})
		return
	}
	if err := handoffs.Approve(id, principal.Username, principal.UserID, token, requestRemoteIP(r), recentMethod); err != nil {
		writeNativeHandoffMutationError(w, err)
		return
	}
	if audit != nil {
		audit(r, principal.UserID, "approved", map[string]any{"operation": item.Operation, "intentBound": true, "recentRequired": item.RequireRecent})
	}
	w.WriteHeader(http.StatusNoContent)
}

func denyNativeAuthenticationHandoff(w http.ResponseWriter, r *http.Request, directory *identity.Directory, handoffs *nativeauthhandoff.Store, id string, audit nativeHandoffAuditFunc) {
	if !emptyNativeHandoffRequestBody(w, r) {
		return
	}
	principal, _, ok := nativeHandoffBrowserSession(directory, r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required", "code": "authentication_required"})
		return
	}
	item, err := handoffs.Lookup(id)
	if err != nil {
		writeNativeHandoffLookupError(w, err)
		return
	}
	if err := handoffs.Deny(id, principal.Username); err != nil {
		writeNativeHandoffMutationError(w, err)
		return
	}
	if audit != nil {
		audit(r, principal.UserID, "denied", map[string]any{"operation": item.Operation, "intentBound": true, "recentRequired": item.RequireRecent})
	}
	w.WriteHeader(http.StatusNoContent)
}

func pollNativeAuthenticationHandoff(w http.ResponseWriter, r *http.Request, directory *identity.Directory, handoffs *nativeauthhandoff.Store, scopes *nativeauthscope.Store, id string, audit nativeHandoffAuditFunc) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var input struct {
		PollToken string `json:"pollToken"`
	}
	if err := decodeJSONBody(r, &input); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "native authentication handoff unavailable", "code": "native_handoff_missing"})
		return
	}
	consumed, err := handoffs.Consume(id, input.PollToken, requestRemoteIP(r))
	if errors.Is(err, nativeauthhandoff.ErrPending) {
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "pending", "retryAfterSeconds": int64(nativeauthhandoff.PollInterval / time.Second)})
		return
	}
	if errors.Is(err, nativeauthhandoff.ErrDenied) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "native authentication handoff denied", "code": "native_handoff_denied"})
		return
	}
	if errors.Is(err, nativeauthhandoff.ErrExpired) {
		writeJSON(w, http.StatusGone, map[string]string{"error": "native authentication handoff expired", "code": "native_handoff_expired"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "native authentication handoff unavailable", "code": "native_handoff_missing"})
		return
	}
	sessionName := nativeAuthenticationSessionName(consumed.ClientName, consumed.Operation)
	token, expiresAt, err := directory.AuthenticateExternalForUser(consumed.UserID, requestRemoteIP(r), sessionName, func() (bool, error) {
		principal, valid := directory.Principal(consumed.BrowserSessionToken)
		return valid && principal.UserID == consumed.UserID && strings.EqualFold(principal.Username, consumed.Username), nil
	})
	if err != nil {
		if audit != nil {
			audit(r, consumed.UserID, "failed", map[string]any{"operation": consumed.Operation, "recentRequired": consumed.RequireRecent})
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "approving browser session changed", "code": "native_handoff_session_changed"})
		return
	}
	if consumed.RequireRecent {
		recent := directory.RecentAuthentication(consumed.BrowserSessionToken, consumed.BrowserSource)
		if !recent.Recent || recent.Method != consumed.RecentMethod {
			directory.Revoke(token)
			if audit != nil {
				audit(r, consumed.UserID, "failed", map[string]any{"operation": consumed.Operation, "recentRequired": true})
			}
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "approving browser authentication changed", "code": "native_handoff_session_changed"})
			return
		}
	}
	if consumed.RequireRecent {
		if _, err := directory.MarkRecentAuthentication(token, requestRemoteIP(r), consumed.RecentMethod); err != nil {
			directory.Revoke(token)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "recent authentication could not be transferred", "code": "native_handoff_session_changed"})
			return
		}
	}
	nativePrincipal, nativePrincipalValid := directory.Principal(token)
	if scopes == nil || !nativePrincipalValid ||
		scopes.RegisterSessionIntent(token, nativePrincipal.SessionID, consumed.Operation, consumed.Intent, requestRemoteIP(r), expiresAt) != nil {
		directory.Revoke(token)
		if audit != nil {
			audit(r, consumed.UserID, "failed", map[string]any{"operation": consumed.Operation, "recentRequired": consumed.RequireRecent})
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "native operation scope unavailable", "code": "native_operation_scope_unavailable"})
		return
	}
	if _, stillValid := directory.Principal(token); !stillValid {
		scopes.Revoke(token)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "native login session changed", "code": "native_handoff_session_changed"})
		return
	}
	setSessionCookie(w, r, token, expiresAt)
	if audit != nil {
		audit(r, consumed.UserID, "completed", map[string]any{"operation": consumed.Operation, "recentRequired": consumed.RequireRecent})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "approved", "expiresAt": expiresAt.Unix(),
		"operation": consumed.Operation, "scopeVersion": nativeauthscope.SchemaVersion,
		"intentVersion": nativeauthscope.IntentVersion, "intentDigest": consumed.IntentDigest,
	})
}

func nativeAuthenticationSessionName(clientName, operation string) string {
	const maximumRunes = 80
	prefix := "原生任务 · " + operation
	separator := " · "
	remaining := maximumRunes - len([]rune(prefix+separator))
	clientRunes := []rune(clientName)
	if len(clientRunes) > remaining {
		clientRunes = append(clientRunes[:remaining-1], '…')
	}
	return prefix + separator + string(clientRunes)
}

func nativeHandoffBrowserSession(directory *identity.Directory, r *http.Request) (identity.Principal, string, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return identity.Principal{}, "", false
	}
	principal, ok := directory.Principal(cookie.Value)
	return principal, cookie.Value, ok
}

func emptyNativeHandoffRequestBody(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1)
	payload, err := io.ReadAll(r.Body)
	if err != nil || len(payload) != 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "request body must be empty", "code": "native_handoff_invalid"})
		return false
	}
	return true
}

func writeNativeHandoffLookupError(w http.ResponseWriter, err error) {
	if errors.Is(err, nativeauthhandoff.ErrExpired) || errors.Is(err, nativeauthhandoff.ErrDenied) {
		writeJSON(w, http.StatusGone, map[string]string{"error": "native authentication handoff is no longer available", "code": "native_handoff_expired"})
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "native authentication handoff not found", "code": "native_handoff_missing"})
}

func writeNativeHandoffMutationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, nativeauthhandoff.ErrAccountMismatch):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "signed-in account does not match the native request", "code": "native_handoff_account_mismatch"})
	case errors.Is(err, nativeauthhandoff.ErrRecentRequired):
		writeJSON(w, http.StatusPreconditionRequired, map[string]string{"error": "recent authentication required", "code": "recent_authentication_required"})
	case errors.Is(err, nativeauthhandoff.ErrExpired), errors.Is(err, nativeauthhandoff.ErrDenied):
		writeJSON(w, http.StatusGone, map[string]string{"error": "native authentication handoff is no longer available", "code": "native_handoff_expired"})
	case errors.Is(err, nativeauthhandoff.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "native authentication handoff not found", "code": "native_handoff_missing"})
	default:
		writeJSON(w, http.StatusConflict, map[string]string{"error": "native authentication handoff state changed", "code": "native_handoff_changed"})
	}
}
