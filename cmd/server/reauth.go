package main

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/passkey"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func registerReauthenticationRoutes(mux *http.ServeMux, logger *slog.Logger, manager consoleIdentity,
	database *store.Store, challenges *passkey.ChallengeStore, oidcAvailable bool, totpConfigured func(context.Context, string) bool) {
	audit := func(r *http.Request, action, targetID, outcome string, metadata map[string]any) {
		recordAudit(logger, database, r, store.AuditEvent{
			ActorType: "user", ActorID: consoleActorID(manager, r), Action: action,
			TargetType: "account", TargetID: targetID, Outcome: outcome, Metadata: metadata,
		})
	}
	mux.HandleFunc("/api/v1/auth/reauth", getOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor")
		if !allowed {
			return
		}
		configuration := passkeyConfig(r, database, principal.UserID)
		totpAvailable := totpConfigured != nil && totpConfigured(r.Context(), principal.UserID)
		writeJSON(w, http.StatusOK, map[string]any{
			"reauthentication": manager.RecentAuthentication(consoleSessionToken(r), requestRemoteIP(r)),
			"windowSeconds":    int(identity.RecentAuthenticationLifetime.Seconds()),
			"methods": map[string]bool{
				"password": manager.Enabled(),
				"passkey":  configuration.Available && configuration.Configured,
				"totp":     totpAvailable,
				"oidc":     oidcAvailable,
			},
		})
	}))
	mux.HandleFunc("/api/v1/auth/reauth/password", postOnly(func(w http.ResponseWriter, r *http.Request) {
		reauthenticateWithPassword(w, r, manager, audit)
	}))
	mux.HandleFunc("/api/v1/auth/reauth/passkey/begin", postOnly(func(w http.ResponseWriter, r *http.Request) {
		beginPasskeyReauthentication(w, r, manager, database, challenges)
	}))
	mux.HandleFunc("/api/v1/auth/reauth/passkey/finish", postOnly(func(w http.ResponseWriter, r *http.Request) {
		finishPasskeyReauthentication(w, r, manager, database, challenges, audit)
	}))
}

type reauthenticationAuditFunc func(r *http.Request, action, targetID, outcome string, metadata map[string]any)

func reauthenticateWithPassword(w http.ResponseWriter, r *http.Request, manager consoleIdentity, audit reauthenticationAuditFunc) {
	w.Header().Set("Cache-Control", "no-store")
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
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var input struct {
		Password string `json:"password"`
	}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid reauthentication request"})
		return
	}
	var err error
	if scoped, ok := manager.(interface {
		ReauthenticateForToken(string, string, string) error
	}); ok {
		err = scoped.ReauthenticateForToken(consoleSessionToken(r), input.Password, requestRemoteIP(r))
	} else {
		err = manager.Reauthenticate(input.Password, requestRemoteIP(r))
	}
	if err != nil {
		writeReauthenticationAttemptFailure(w, r, err, "auth.reauthenticate_password", audit)
		return
	}
	info, err := manager.MarkRecentAuthentication(consoleSessionToken(r), requestRemoteIP(r), identity.AuthenticationMethodPassword)
	if err != nil {
		if audit != nil {
			audit(r, "auth.reauthenticate_password", principal.UserID, "denied", map[string]any{"reason": "session_changed"})
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	if audit != nil {
		audit(r, "auth.reauthenticate_password", principal.UserID, "success", map[string]any{"method": identity.AuthenticationMethodPassword})
	}
	writeJSON(w, http.StatusOK, map[string]any{"reauthentication": info})
}

func beginPasskeyReauthentication(w http.ResponseWriter, r *http.Request, manager consoleIdentity, database *store.Store,
	challenges *passkey.ChallengeStore) {
	w.Header().Set("Cache-Control", "no-store")
	principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor")
	if !allowed {
		return
	}
	rp, reason := passkeyRequestContext(r, true)
	if reason != "" {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": reason})
		return
	}
	binding := currentLoginSessionID(manager, r)
	if binding == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	credentialIDs, err := database.UserPasskeyCredentialIDs(r.Context(), principal.UserID, rp.RPID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to read passkey credentials"})
		return
	}
	if len(credentialIDs) == 0 {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "no passkey is registered for this address"})
		return
	}
	userHandle, err := database.PasskeyUserHandle(r.Context(), principal.UserID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to initialize passkey reauthentication"})
		return
	}
	ceremony, err := challenges.Begin(passkey.Ceremony{
		Kind: passkey.Reauthentication, RPID: rp.RPID, Origin: rp.Origin, Binding: binding,
		UserID: principal.UserID, RemoteIP: requestRemoteIP(r), UserHandle: userHandle,
	})
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unable to initialize passkey reauthentication"})
		return
	}
	allowedCredentials := make([]map[string]any, 0, len(credentialIDs))
	for _, credentialID := range credentialIDs {
		allowedCredentials = append(allowedCredentials, map[string]any{
			"type": "public-key", "id": base64.RawURLEncoding.EncodeToString(credentialID),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": map[string]any{
		"challenge": ceremony.Challenge, "rpId": rp.RPID, "timeout": 300000,
		"userVerification": "required", "allowCredentials": allowedCredentials,
	}})
}

func finishPasskeyReauthentication(w http.ResponseWriter, r *http.Request, manager consoleIdentity, database *store.Store,
	challenges *passkey.ChallengeStore, audit reauthenticationAuditFunc) {
	w.Header().Set("Cache-Control", "no-store")
	principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor")
	if !allowed {
		return
	}
	rp, reason := passkeyRequestContext(r, true)
	if reason != "" {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": reason})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var input struct {
		Credential passkey.AssertionCredential `json:"credential"`
	}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid passkey reauthentication request"})
		return
	}
	binding := currentLoginSessionID(manager, r)
	challenge, challengeErr := passkey.ClientChallenge(input.Credential.Response.ClientDataJSON)
	credentialID, credentialErr := decodePasskeyCredentialID(input.Credential.ID, input.Credential.RawID, input.Credential.Type)
	targetID := "unknown"
	var used store.PasskeyCredential
	verifier := func() (bool, error) {
		if binding == "" || challengeErr != nil || credentialErr != nil {
			return false, nil
		}
		ceremony, err := challenges.Consume(challenge, passkey.CeremonyMatch{
			Kind: passkey.Reauthentication, RPID: rp.RPID, Origin: rp.Origin,
			Binding: binding, UserID: principal.UserID, RemoteIP: requestRemoteIP(r),
		})
		if err != nil {
			return false, nil
		}
		item, err := database.UserPasskeyByCredentialID(r.Context(), principal.UserID, credentialID)
		if errors.Is(err, store.ErrNotFound) || (err == nil && item.RPID != rp.RPID) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		targetID = item.ID
		userHandle, err := database.PasskeyUserHandle(r.Context(), principal.UserID)
		if err != nil {
			return false, err
		}
		verified, err := passkey.VerifyAuthentication(input.Credential, ceremony, passkey.StoredCredential{
			CredentialID: item.CredentialID, UserHandle: userHandle, RPID: item.RPID,
			PublicKeyDER: item.PublicKeyDER, Algorithm: item.Algorithm, SignCount: item.SignCount,
			BackupEligible: item.BackupEligible,
		})
		if err != nil {
			return false, nil
		}
		if err := database.CompleteUserPasskeyAssertion(r.Context(), principal.UserID, item.CredentialID, verified.SignCount,
			item.BackupEligible, verified.BackupState); err != nil {
			if errors.Is(err, store.ErrPasskeyCounter) || errors.Is(err, store.ErrNotFound) {
				return false, nil
			}
			return false, err
		}
		used = item
		return true, nil
	}
	var err error
	if scoped, ok := manager.(interface {
		ReauthenticateExternalForToken(string, string, func() (bool, error)) error
	}); ok {
		err = scoped.ReauthenticateExternalForToken(consoleSessionToken(r), requestRemoteIP(r), verifier)
	} else {
		err = manager.ReauthenticateExternal(requestRemoteIP(r), verifier)
	}
	if err != nil {
		writeReauthenticationAttemptFailure(w, r, err, "auth.reauthenticate_passkey", audit)
		return
	}
	info, err := manager.MarkRecentAuthentication(consoleSessionToken(r), requestRemoteIP(r), identity.AuthenticationMethodPasskey)
	if err != nil {
		if audit != nil {
			audit(r, "auth.reauthenticate_passkey", targetID, "denied", map[string]any{"reason": "session_changed"})
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	if audit != nil {
		audit(r, "auth.reauthenticate_passkey", used.ID, "success", map[string]any{
			"method": identity.AuthenticationMethodPasskey, "rpId": used.RPID,
			"algorithm": used.Algorithm, "backupEligible": used.BackupEligible,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"reauthentication": info})
}

func requireSecureAccountMutation(manager consoleIdentity, w http.ResponseWriter, r *http.Request) (identity.Principal, bool) {
	principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor")
	if !allowed {
		return identity.Principal{}, false
	}
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return identity.Principal{}, false
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for account security changes"})
		return identity.Principal{}, false
	}
	return principal, true
}

func requireRecentAuthentication(manager consoleIdentity, w http.ResponseWriter, r *http.Request) bool {
	return requireRecentAuthenticationMethod(manager, w, r, false)
}

// requireRecentAuthenticationMethod optionally also accepts a login restored
// from a resume token within the recent-authentication window.
func requireRecentAuthenticationMethod(manager consoleIdentity, w http.ResponseWriter, r *http.Request, allowResume bool) bool {
	recent := manager.RecentAuthentication(consoleSessionToken(r), requestRemoteIP(r))
	if recent.Recent && (allowResume || recent.Method != identity.AuthenticationMethodResume) {
		return true
	}
	writeJSON(w, http.StatusPreconditionRequired, map[string]string{
		"error": "recent authentication required", "code": "recent_authentication_required",
	})
	return false
}

func writeReauthenticationAttemptFailure(w http.ResponseWriter, r *http.Request, err error, action string, audit reauthenticationAuditFunc) {
	outcome, status, message := "denied", http.StatusUnauthorized, "recent authentication failed"
	if errors.Is(err, identity.ErrRateLimited) {
		outcome, status, message = "rate_limited", http.StatusTooManyRequests, "too many authentication attempts"
		w.Header().Set("Retry-After", "300")
	} else if !errors.Is(err, identity.ErrInvalidCredentials) && !errors.Is(err, identity.ErrCredentialChanged) {
		outcome, status, message = "error", http.StatusInternalServerError, "unable to verify recent authentication"
	}
	if audit != nil {
		audit(r, action, "unknown", outcome, nil)
	}
	writeJSON(w, status, map[string]string{"error": message})
}
