package main

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/passkey"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

type relyingPartyContext struct {
	RPID   string
	Origin string
}

type passkeyConfiguration struct {
	Available  bool   `json:"available"`
	Configured bool   `json:"configured"`
	Reason     string `json:"reason,omitempty"`
	RPID       string `json:"rpId,omitempty"`
}

func passkeyConfig(r *http.Request, database *store.Store, userID string) passkeyConfiguration {
	context, reason := passkeyRequestContext(r, false)
	configuration := passkeyConfiguration{Available: reason == "", Reason: reason, RPID: context.RPID}
	if reason == "" {
		if strings.TrimSpace(userID) == "" {
			configuration.Configured, _ = database.HasPasskeyForRP(r.Context(), context.RPID)
		} else if ids, err := database.UserPasskeyCredentialIDs(r.Context(), userID, context.RPID); err == nil {
			configuration.Configured = len(ids) > 0
		}
	}
	return configuration
}

func registerPasskeyRoutes(mux *http.ServeMux, logger *slog.Logger, manager consoleIdentity, database *store.Store,
	challenges *passkey.ChallengeStore, credentialMutationMu *sync.Mutex, instanceName func() string) {
	passkeyAudit := func(r *http.Request, action, targetID, outcome string, metadata map[string]any) {
		recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: consoleActorID(manager, r), Action: action,
			TargetType: "passkey", TargetID: targetID, Outcome: outcome, Metadata: metadata})
	}
	mux.HandleFunc("/api/v1/auth/passkey/login/begin", postOnly(func(w http.ResponseWriter, r *http.Request) {
		beginPasskeyLogin(w, r, manager, database, challenges)
	}))
	mux.HandleFunc("/api/v1/auth/passkey/login/finish", postOnly(func(w http.ResponseWriter, r *http.Request) {
		finishPasskeyLogin(w, r, manager, database, challenges, func(actorID, targetID, outcome string, metadata map[string]any) {
			recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: actorID, Action: "auth.passkey_login",
				TargetType: "passkey", TargetID: targetID, Outcome: outcome, Metadata: metadata})
		})
	}))
	management := passkeyManagementHandler(manager, database, challenges, credentialMutationMu, instanceName, passkeyAudit)
	mux.HandleFunc("/api/v1/auth/passkeys", management)
	mux.HandleFunc("/api/v1/auth/passkeys/", management)
}

func beginPasskeyLogin(w http.ResponseWriter, r *http.Request, manager consoleIdentity, database *store.Store, challenges *passkey.ChallengeStore) {
	w.Header().Set("Cache-Control", "no-store")
	if !manager.Enabled() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "local authentication is disabled"})
		return
	}
	rp, reason := passkeyRequestContext(r, true)
	if reason != "" {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": reason})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var input struct {
		ClientName string `json:"clientName"`
	}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid passkey login request"})
		return
	}
	clientName, err := normalizePasskeyClientName(input.ClientName)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	configured, err := database.HasPasskeyForRP(r.Context(), rp.RPID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to read passkey credentials"})
		return
	}
	if !configured {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "no passkey is registered for this address"})
		return
	}
	ceremony, err := challenges.Begin(passkey.Ceremony{Kind: passkey.Authentication, RPID: rp.RPID, Origin: rp.Origin,
		ClientName: clientName, RemoteIP: requestRemoteIP(r)})
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unable to initialize passkey login"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": map[string]any{
		"challenge": ceremony.Challenge, "rpId": rp.RPID, "timeout": 300000, "userVerification": "required",
	}})
}

func finishPasskeyLogin(w http.ResponseWriter, r *http.Request, manager consoleIdentity, database *store.Store, challenges *passkey.ChallengeStore,
	audit func(actorID, targetID, outcome string, metadata map[string]any)) {
	w.Header().Set("Cache-Control", "no-store")
	if !manager.Enabled() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "local authentication is disabled"})
		return
	}
	rp, reason := passkeyRequestContext(r, true)
	if reason != "" {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": reason})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var input struct {
		ClientName string                      `json:"clientName"`
		Credential passkey.AssertionCredential `json:"credential"`
	}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid passkey login request"})
		return
	}
	clientName, err := normalizePasskeyClientName(input.ClientName)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	challenge, challengeErr := passkey.ClientChallenge(input.Credential.Response.ClientDataJSON)
	credentialID, credentialErr := decodePasskeyCredentialID(input.Credential.ID, input.Credential.RawID, input.Credential.Type)
	targetID := "unknown"
	actorID := "unknown"
	var used store.PasskeyCredential
	var loadErr error
	if credentialErr == nil {
		used, loadErr = database.PasskeyByCredentialID(r.Context(), credentialID)
		if loadErr == nil && used.RPID == rp.RPID {
			targetID, actorID = used.ID, used.UserID
		} else if loadErr == nil {
			loadErr = store.ErrNotFound
		}
	}
	verifier := func() (bool, error) {
		if challengeErr != nil || credentialErr != nil {
			return false, nil
		}
		ceremony, err := challenges.Consume(challenge, passkey.CeremonyMatch{Kind: passkey.Authentication, RPID: rp.RPID,
			Origin: rp.Origin, ClientName: clientName, RemoteIP: requestRemoteIP(r)})
		if err != nil {
			return false, nil
		}
		if errors.Is(loadErr, store.ErrNotFound) {
			return false, nil
		}
		if loadErr != nil {
			return false, loadErr
		}
		userHandle, err := database.PasskeyUserHandle(r.Context(), used.UserID)
		if err != nil {
			return false, err
		}
		verified, err := passkey.VerifyAuthentication(input.Credential, ceremony, passkey.StoredCredential{CredentialID: used.CredentialID,
			UserHandle: userHandle, RPID: used.RPID, PublicKeyDER: used.PublicKeyDER, Algorithm: used.Algorithm,
			SignCount: used.SignCount, BackupEligible: used.BackupEligible})
		if err != nil {
			return false, nil
		}
		if err := database.CompleteUserPasskeyAssertion(r.Context(), used.UserID, used.CredentialID, verified.SignCount, used.BackupEligible, verified.BackupState); err != nil {
			if errors.Is(err, store.ErrPasskeyCounter) || errors.Is(err, store.ErrNotFound) {
				return false, nil
			}
			return false, err
		}
		return true, nil
	}
	var token string
	var expiresAt time.Time
	if scoped, ok := manager.(interface {
		AuthenticateExternalForUser(string, string, string, func() (bool, error)) (string, time.Time, error)
	}); ok && used.UserID != "" {
		token, expiresAt, err = scoped.AuthenticateExternalForUser(used.UserID, requestRemoteIP(r), clientName, verifier)
	} else if used.UserID == "" || used.UserID == "owner" {
		token, expiresAt, err = manager.AuthenticateExternal(requestRemoteIP(r), clientName, verifier)
	} else {
		err = identity.ErrInvalidCredentials
	}
	if err != nil {
		outcome := "denied"
		status := http.StatusUnauthorized
		message := "invalid credentials"
		switch {
		case errors.Is(err, identity.ErrInvalidSessionName):
			status, message = http.StatusBadRequest, "invalid login session name"
		case errors.Is(err, identity.ErrRateLimited):
			outcome, status, message = "rate_limited", http.StatusTooManyRequests, "too many login attempts"
			w.Header().Set("Retry-After", "300")
		case errors.Is(err, identity.ErrCredentialChanged):
			status, message = http.StatusConflict, "account credential changed; try again"
		case !errors.Is(err, identity.ErrInvalidCredentials):
			outcome, status, message = "error", http.StatusInternalServerError, "unable to verify passkey"
		}
		if audit != nil {
			audit(actorID, targetID, outcome, nil)
		}
		writeJSON(w, status, map[string]string{"error": message})
		return
	}
	if audit != nil {
		audit(used.UserID, used.ID, "success", map[string]any{"rpId": used.RPID, "algorithm": used.Algorithm, "backupEligible": used.BackupEligible})
	}
	setSessionCookie(w, r, token, expiresAt)
	principal := identity.Principal{UserID: used.UserID}
	if used.UserID == "owner" {
		principal.Username, principal.DisplayName, principal.Role = "local-admin", "本地所有者", "owner"
	}
	if provider, ok := manager.(consolePrincipalProvider); ok {
		if authenticated, valid := provider.Principal(token); valid {
			principal = authenticated
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "user": principal.Username, "principal": principal, "expiresAt": expiresAt, "method": "passkey"})
}

type passkeyAuditFunc func(r *http.Request, action, targetID, outcome string, metadata map[string]any)

func passkeyManagementHandler(manager consoleIdentity, database *store.Store, challenges *passkey.ChallengeStore,
	credentialMutationMu *sync.Mutex, instanceName func() string, audit passkeyAuditFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor")
		if !allowed {
			return
		}
		base := "/api/v1/auth/passkeys"
		path := strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/")
		if path == "" && r.Method == http.MethodGet {
			items, err := database.ListUserPasskeys(r.Context(), principal.UserID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list passkeys"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"passkeys": items, "configuration": passkeyConfig(r, database, principal.UserID)})
			return
		}
		rp, reason := passkeyRequestContext(r, true)
		if reason != "" {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": reason})
			return
		}
		if path == "register/begin" && r.Method == http.MethodPost {
			beginPasskeyRegistration(w, r, manager, database, challenges, credentialMutationMu, rp, principal, instanceName, audit)
			return
		}
		if path == "register/finish" && r.Method == http.MethodPost {
			finishPasskeyRegistration(w, r, manager, database, challenges, credentialMutationMu, rp, principal, audit)
			return
		}
		if path != "" && !strings.Contains(path, "/") && r.Method == http.MethodDelete {
			deletePasskey(w, r, manager, database, credentialMutationMu, path, rp, principal, audit)
			return
		}
		if path == "" {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		http.NotFound(w, r)
	}
}

func beginPasskeyRegistration(w http.ResponseWriter, r *http.Request, manager consoleIdentity, database *store.Store,
	challenges *passkey.ChallengeStore, mutationMu *sync.Mutex, rp relyingPartyContext, principal identity.Principal, instanceName func() string, audit passkeyAuditFunc) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var input struct {
		Name string `json:"name"`
	}
	if decodeJSONBody(r, &input) != nil || strings.TrimSpace(input.Name) == "" || utf8.RuneCountInString(strings.TrimSpace(input.Name)) > 80 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "passkey name must contain 1 to 80 characters"})
		return
	}
	mutationMu.Lock()
	defer mutationMu.Unlock()
	if !manager.RecentAuthentication(consoleSessionToken(r), requestRemoteIP(r)).Recent {
		if audit != nil {
			audit(r, "auth.passkey_register", "unknown", "denied", map[string]any{"reason": "recent_authentication_required"})
		}
		requireRecentAuthentication(manager, w, r)
		return
	}
	binding := currentLoginSessionID(manager, r)
	if binding == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	userHandle, err := database.PasskeyUserHandle(r.Context(), principal.UserID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to initialize passkey registration"})
		return
	}
	excluded, err := database.UserPasskeyCredentialIDs(r.Context(), principal.UserID, rp.RPID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to read passkey credentials"})
		return
	}
	ceremony, err := challenges.Begin(passkey.Ceremony{Kind: passkey.Registration, RPID: rp.RPID, Origin: rp.Origin, Binding: binding,
		UserID: principal.UserID, Name: strings.TrimSpace(input.Name), UserHandle: userHandle})
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unable to initialize passkey registration"})
		return
	}
	excludeCredentials := make([]map[string]any, 0, len(excluded))
	for _, credentialID := range excluded {
		excludeCredentials = append(excludeCredentials, map[string]any{"type": "public-key", "id": base64.RawURLEncoding.EncodeToString(credentialID)})
	}
	rpName := "OpenFieldRemote"
	if instanceName != nil && strings.TrimSpace(instanceName()) != "" {
		rpName = strings.TrimSpace(instanceName())
	}
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": map[string]any{
		"challenge": ceremony.Challenge, "rp": map[string]string{"id": rp.RPID, "name": rpName},
		"user":             map[string]string{"id": base64.RawURLEncoding.EncodeToString(userHandle), "name": principal.Username, "displayName": principal.DisplayName},
		"pubKeyCredParams": []map[string]any{{"type": "public-key", "alg": passkey.AlgorithmES256}, {"type": "public-key", "alg": passkey.AlgorithmEdDSA}, {"type": "public-key", "alg": passkey.AlgorithmRS256}},
		"timeout":          300000, "attestation": "none", "excludeCredentials": excludeCredentials,
		"authenticatorSelection": map[string]any{"residentKey": "required", "requireResidentKey": true, "userVerification": "required"},
	}})
}

func finishPasskeyRegistration(w http.ResponseWriter, r *http.Request, manager consoleIdentity, database *store.Store,
	challenges *passkey.ChallengeStore, mutationMu *sync.Mutex, rp relyingPartyContext, principal identity.Principal, audit passkeyAuditFunc) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var input struct {
		Credential passkey.RegistrationCredential `json:"credential"`
	}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid passkey registration response"})
		return
	}
	challenge, err := passkey.ClientChallenge(input.Credential.Response.ClientDataJSON)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "passkey registration could not be verified"})
		return
	}
	mutationMu.Lock()
	defer mutationMu.Unlock()
	token := consoleSessionToken(r)
	if !manager.Valid(token) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	if !manager.RecentAuthentication(token, requestRemoteIP(r)).Recent {
		if audit != nil {
			audit(r, "auth.passkey_register", "unknown", "denied", map[string]any{"reason": "recent_authentication_required"})
		}
		requireRecentAuthentication(manager, w, r)
		return
	}
	binding := currentLoginSessionID(manager, r)
	ceremony, err := challenges.Consume(challenge, passkey.CeremonyMatch{Kind: passkey.Registration, RPID: rp.RPID, Origin: rp.Origin, Binding: binding, UserID: principal.UserID})
	if err != nil {
		if audit != nil {
			audit(r, "auth.passkey_register", "unknown", "denied", nil)
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "passkey registration could not be verified"})
		return
	}
	verified, err := passkey.VerifyRegistration(input.Credential, ceremony)
	if err != nil {
		if audit != nil {
			audit(r, "auth.passkey_register", "unknown", "denied", nil)
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "passkey registration could not be verified"})
		return
	}
	item, err := database.CreateUserPasskey(r.Context(), principal.UserID, store.PasskeyCredential{Name: ceremony.Name, RPID: rp.RPID,
		CredentialID: verified.CredentialID, PublicKeyDER: verified.PublicKeyDER, Algorithm: verified.Algorithm,
		SignCount: verified.SignCount, Transports: verified.Transports, BackupEligible: verified.BackupEligible, BackupState: verified.BackupState})
	if err != nil {
		status, message := http.StatusInternalServerError, "unable to save passkey"
		if errors.Is(err, store.ErrPasskeyExists) {
			status, message = http.StatusConflict, "this passkey is already registered"
		} else if errors.Is(err, store.ErrPasskeyLimit) {
			status, message = http.StatusConflict, "the 16-passkey limit has been reached"
		}
		writeJSON(w, status, map[string]string{"error": message})
		return
	}
	if audit != nil {
		audit(r, "auth.passkey_register", item.ID, "success", map[string]any{"rpId": item.RPID, "algorithm": item.Algorithm, "backupEligible": item.BackupEligible})
	}
	writeJSON(w, http.StatusCreated, map[string]any{"passkey": item})
}

func deletePasskey(w http.ResponseWriter, r *http.Request, manager consoleIdentity, database *store.Store, mutationMu *sync.Mutex,
	id string, rp relyingPartyContext, principal identity.Principal, audit passkeyAuditFunc) {
	if !publicIdentityIDPattern.MatchString(id) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid passkey ID"})
		return
	}
	mutationMu.Lock()
	defer mutationMu.Unlock()
	if !manager.RecentAuthentication(consoleSessionToken(r), requestRemoteIP(r)).Recent {
		if audit != nil {
			audit(r, "auth.passkey_revoke", id, "denied", map[string]any{"reason": "recent_authentication_required"})
		}
		requireRecentAuthentication(manager, w, r)
		return
	}
	deleted, err := database.DeleteUserPasskey(r.Context(), principal.UserID, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to revoke passkey"})
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "passkey not found"})
		return
	}
	if audit != nil {
		audit(r, "auth.passkey_revoke", id, "success", map[string]any{"rpId": rp.RPID})
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true})
}

func currentLoginSessionID(manager consoleIdentity, r *http.Request) string {
	for _, session := range manager.Sessions(consoleSessionToken(r)) {
		if session.Current {
			return session.ID
		}
	}
	return ""
}

func passkeyRequestContext(r *http.Request, requireOrigin bool) (relyingPartyContext, string) {
	host := r.Host
	if host == "" {
		return relyingPartyContext{}, "request host is unavailable"
	}
	hostname := host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		hostname = parsedHost
	}
	hostname = strings.ToLower(strings.TrimSuffix(strings.Trim(hostname, "[]"), "."))
	if hostname == "" || net.ParseIP(hostname) != nil {
		return relyingPartyContext{}, "Passkey requires localhost or an HTTPS domain; IP addresses are not valid Passkey IDs"
	}
	if !validRelyingPartyHostname(hostname) {
		return relyingPartyContext{}, "request host is not a valid Passkey domain"
	}
	scheme := "http"
	if secureRequest(r) {
		scheme = "https"
	} else if hostname != "localhost" || !localRequest(r) {
		return relyingPartyContext{}, "Passkey requires HTTPS except on this computer at http://localhost"
	}
	origin := scheme + "://" + host
	if requireOrigin && r.Header.Get("Origin") != origin {
		return relyingPartyContext{}, "Passkey request origin does not exactly match this console"
	}
	return relyingPartyContext{RPID: hostname, Origin: origin}, ""
}

func validRelyingPartyHostname(host string) bool {
	if host == "localhost" {
		return true
	}
	if len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if !(character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-') {
				return false
			}
		}
	}
	return true
}

func normalizePasskeyClientName(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		value = "Web 控制台"
	}
	if utf8.RuneCountInString(value) > 80 {
		return "", identity.ErrInvalidSessionName
	}
	return value, nil
}

func decodePasskeyCredentialID(id, rawID, credentialType string) ([]byte, error) {
	if credentialType != "public-key" || strings.Contains(id, "=") || strings.Contains(rawID, "=") {
		return nil, errors.New("invalid passkey credential")
	}
	decodedID, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil || len(decodedID) < 1 || len(decodedID) > 1023 {
		return nil, errors.New("invalid passkey credential")
	}
	decodedRawID, err := base64.RawURLEncoding.DecodeString(rawID)
	if err != nil || subtle.ConstantTimeCompare(decodedID, decodedRawID) != 1 {
		return nil, errors.New("invalid passkey credential")
	}
	return decodedID, nil
}
