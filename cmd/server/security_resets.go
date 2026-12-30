package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	openfieldtotp "github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/totp"
)

const securityResetCookieName = "openfield_security_reset"

type securityResetEnrollment struct {
	resetID     string
	resetSecret string
	credential  identity.Credential
	secret      []byte
	sealed      []byte
	remoteIP    string
	expiresAt   time.Time
	claimed     bool
	attempts    int
}

type securityResetEnrollmentStore struct {
	mu      sync.Mutex
	entries map[[sha256.Size]byte]securityResetEnrollment
	now     func() time.Time
}

func newSecurityResetEnrollmentStore() *securityResetEnrollmentStore {
	return &securityResetEnrollmentStore{entries: make(map[[sha256.Size]byte]securityResetEnrollment), now: time.Now}
}

func (s *securityResetEnrollmentStore) begin(entry securityResetEnrollment) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	s.removeExpiredLocked()
	if len(s.entries) >= 64 {
		var oldestHash [sha256.Size]byte
		var oldestExpiry time.Time
		for candidateHash, candidate := range s.entries {
			if !oldestExpiry.IsZero() && !candidate.expiresAt.Before(oldestExpiry) {
				continue
			}
			oldestHash, oldestExpiry = candidateHash, candidate.expiresAt
		}
		s.deleteLocked(oldestHash)
	}
	s.entries[hash] = entry
	s.mu.Unlock()
	return token, nil
}

func (s *securityResetEnrollmentStore) claim(token, remoteIP string) (securityResetEnrollment, bool) {
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeExpiredLocked()
	entry, ok := s.entries[hash]
	if !ok || entry.claimed || entry.remoteIP != remoteIP || entry.attempts >= 5 {
		return securityResetEnrollment{}, false
	}
	entry.claimed = true
	s.entries[hash] = entry
	return entry, true
}

func (s *securityResetEnrollmentStore) fail(token string) {
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	entry, ok := s.entries[hash]
	if ok {
		entry.claimed = false
		entry.attempts++
		if entry.attempts >= 5 {
			s.deleteLocked(hash)
		} else {
			s.entries[hash] = entry
		}
	}
	s.mu.Unlock()
}

func (s *securityResetEnrollmentStore) finish(token string) {
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	s.deleteLocked(hash)
	s.mu.Unlock()
}

func (s *securityResetEnrollmentStore) removeExpiredLocked() {
	now := s.now().UTC()
	for hash, entry := range s.entries {
		if !now.Before(entry.expiresAt) {
			s.deleteLocked(hash)
		}
	}
}

func (s *securityResetEnrollmentStore) deleteLocked(hash [sha256.Size]byte) {
	if entry, ok := s.entries[hash]; ok {
		openfieldtotp.Zero(entry.secret)
		openfieldtotp.Zero(entry.sealed)
		openfieldtotp.Zero(entry.credential.Salt)
		openfieldtotp.Zero(entry.credential.Digest)
		delete(s.entries, hash)
	}
}

func prepareAccountSecurityReset(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store,
	directory *identity.Directory, runtime *totpRuntime, principal identity.Principal, userID string) {
	w.Header().Set("Cache-Control", "no-store")
	if !publicIdentityIDPattern.MatchString(userID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid team user"})
		return
	}
	if runtime == nil || !runtime.available {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "authenticator setup is unavailable; account was not locked"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	var input struct {
		ExpiresHours int `json:"expiresHours"`
	}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid security reset request"})
		return
	}
	if input.ExpiresHours < 0 || input.ExpiresHours > 24 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid security reset request", "code": "reset_approval_invalid"})
		return
	}
	if input.ExpiresHours == 0 {
		input.ExpiresHours = 1
	}
	strongAuthentication, err := directory.ConsumeStrongRecentAuthentication(consoleSessionToken(r), requestRemoteIP(r))
	if err != nil {
		recordAudit(logger, database, r, store.AuditEvent{
			ActorType: "user", ActorID: principal.UserID, Action: "team.user.security_reset_prepare", TargetType: "user", TargetID: userID, Outcome: "denied",
			Metadata: map[string]any{"reason": "strong_recent_authentication_required"},
		})
		writeJSON(w, http.StatusPreconditionRequired, map[string]string{
			"error": "recent TOTP or Passkey authentication required", "code": "strong_recent_authentication_required",
		})
		return
	}
	approval, err := database.PrepareAccountSecurityResetApproval(r.Context(), principal.UserID, strongAuthentication.Method, userID, time.Duration(input.ExpiresHours)*time.Hour)
	if err != nil {
		status := http.StatusBadRequest
		code := "reset_approval_invalid"
		if errors.Is(err, store.ErrSecurityResetApprovalConflict) {
			status, code = http.StatusConflict, "reset_approval_pending"
		} else if errors.Is(err, store.ErrSecurityResetApprovalLimit) {
			status, code = http.StatusTooManyRequests, "approval_limit_reached"
		} else if errors.Is(err, store.ErrAccessDenied) {
			status = http.StatusForbidden
			code = "reset_approval_denied"
		} else if !errors.Is(err, store.ErrSecurityResetApproval) {
			status = http.StatusInternalServerError
			code = "reset_approval_unavailable"
			logger.Error("prepare account security reset approval", "user", userID, "error", err)
		}
		writeJSON(w, status, map[string]string{"error": "account security reset approval cannot be prepared", "code": code})
		return
	}
	recordAudit(logger, database, r, store.AuditEvent{
		ActorType: "user", ActorID: principal.UserID, Action: "team.user.security_reset_prepare", TargetType: "user", TargetID: userID, Outcome: "success",
		Metadata: map[string]any{"approvalId": approval.ID, "authenticationMethod": strongAuthentication.Method, "expiresAt": approval.ExpiresAt, "resetLifetimeSeconds": approval.ResetLifetimeSeconds},
	})
	writeJSON(w, http.StatusAccepted, map[string]any{"approval": approval, "accountLocked": false, "secretCreated": false, "strongAuthenticationConsumed": true})
}

func registerAccountSecurityResetApprovalManagementRoutes(mux *http.ServeMux, logger *slog.Logger, database *store.Store,
	directory *identity.Directory, dependencies teamSecurityResetDependencies) {
	mux.HandleFunc("/api/v1/team/security-reset-approvals", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if _, allowed := requireConsoleRole(directory, w, r, "owner", "admin"); !allowed {
			return
		}
		items, err := database.ListOpenAccountSecurityResetApprovals(r.Context())
		if err != nil {
			logger.Error("list account security reset approvals", "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list account security reset approvals"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"approvals": items, "maxApprovals": store.MaxOpenAccountSecurityResetApprovals,
			"approvalLifetimeSeconds": int((15 * time.Minute) / time.Second),
		})
	})
	mux.HandleFunc("/api/v1/team/security-reset-approvals/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		principal, allowed := requireTeamMutation(directory, w, r)
		if !allowed {
			return
		}
		path := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/team/security-reset-approvals/"), "/")
		parts := strings.Split(path, "/")
		if len(parts) != 2 || !publicIdentityIDPattern.MatchString(parts[0]) {
			http.NotFound(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2048)
		var input struct{}
		if decodeJSONBody(r, &input) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid account security reset approval request", "code": "reset_approval_invalid"})
			return
		}
		switch parts[1] {
		case "approve":
			approveAccountSecurityReset(w, r, logger, database, directory, dependencies, principal, parts[0])
		case "cancel":
			cancelAccountSecurityResetApproval(w, r, logger, database, principal, parts[0])
		default:
			http.NotFound(w, r)
		}
	})
}

func approveAccountSecurityReset(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store,
	directory *identity.Directory, dependencies teamSecurityResetDependencies, principal identity.Principal, approvalID string) {
	if dependencies.runtime == nil || !dependencies.runtime.available {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "authenticator setup is unavailable; account was not locked", "code": "reset_approval_unavailable"})
		return
	}
	if dependencies.credentialMutationMu == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "security reset policy lock is unavailable", "code": "reset_approval_unavailable"})
		return
	}
	dependencies.credentialMutationMu.Lock()
	strongAuthentication, err := directory.ConsumeStrongRecentAuthentication(consoleSessionToken(r), requestRemoteIP(r))
	if err != nil {
		dependencies.credentialMutationMu.Unlock()
		recordAudit(logger, database, r, store.AuditEvent{
			ActorType: "user", ActorID: principal.UserID, Action: "team.user.security_reset_approve", TargetType: "security_reset_approval", TargetID: approvalID, Outcome: "denied",
			Metadata: map[string]any{"reason": "strong_recent_authentication_required"},
		})
		writeJSON(w, http.StatusPreconditionRequired, map[string]string{
			"error": "recent TOTP or Passkey authentication required", "code": "strong_recent_authentication_required",
		})
		return
	}
	secret, reset, approval, err := database.ApproveAccountSecurityResetApproval(r.Context(), approvalID, principal.UserID, strongAuthentication.Method)
	revokedSessions := 0
	if err == nil {
		revokedSessions = directory.DisableUser(reset.UserID)
		if dependencies.pendingAuthentications != nil {
			dependencies.pendingAuthentications.clearForUser(reset.UserID)
		}
		if dependencies.totpEnrollments != nil {
			dependencies.totpEnrollments.clearForUser(reset.UserID)
		}
	}
	dependencies.credentialMutationMu.Unlock()
	if err != nil {
		status, code := http.StatusConflict, "approval_state_changed"
		switch {
		case errors.Is(err, store.ErrSecurityResetDistinctApprover):
			code = "distinct_approver_required"
		case errors.Is(err, store.ErrSecurityResetApprovalExpired):
			status, code = http.StatusGone, "approval_expired"
		case errors.Is(err, store.ErrAccessDenied):
			status, code = http.StatusForbidden, "reset_approval_denied"
		case !errors.Is(err, store.ErrSecurityResetApproval):
			status, code = http.StatusInternalServerError, "reset_approval_unavailable"
			logger.Error("approve account security reset", "approval", approvalID, "error", err)
		}
		writeJSON(w, status, map[string]string{"error": "account security reset approval cannot be issued", "code": code})
		return
	}
	recordAudit(logger, database, r, store.AuditEvent{
		ActorType: "user", ActorID: principal.UserID, Action: "team.user.security_reset_approve", TargetType: "user", TargetID: reset.UserID, Outcome: "success",
		Metadata: map[string]any{"approvalId": approval.ID, "authenticationMethod": strongAuthentication.Method, "preparedBy": approval.PreparedBy, "expiresAt": reset.ExpiresAt, "sessionsRevoked": revokedSessions},
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"approval": approval, "reset": reset, "resetPath": "/#reset=" + url.QueryEscape(secret), "sessionsRevoked": revokedSessions, "strongAuthenticationConsumed": true,
	})
}

func cancelAccountSecurityResetApproval(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store,
	principal identity.Principal, approvalID string) {
	approval, err := database.CancelAccountSecurityResetApproval(r.Context(), approvalID, principal.UserID)
	if err != nil {
		status, code := http.StatusConflict, "approval_state_changed"
		if errors.Is(err, store.ErrSecurityResetApprovalExpired) {
			status, code = http.StatusGone, "approval_expired"
		} else if errors.Is(err, store.ErrAccessDenied) {
			status, code = http.StatusForbidden, "reset_approval_denied"
		} else if errors.Is(err, store.ErrNotFound) {
			status, code = http.StatusNotFound, "approval_state_changed"
		} else if !errors.Is(err, store.ErrSecurityResetApproval) {
			status, code = http.StatusInternalServerError, "reset_approval_unavailable"
			logger.Error("cancel account security reset approval", "approval", approvalID, "error", err)
		}
		writeJSON(w, status, map[string]string{"error": "account security reset approval cannot be cancelled", "code": code})
		return
	}
	recordAudit(logger, database, r, store.AuditEvent{
		ActorType: "user", ActorID: principal.UserID, Action: "team.user.security_reset_cancel", TargetType: "user", TargetID: approval.UserID, Outcome: "success",
		Metadata: map[string]any{"approvalId": approval.ID, "preparedBy": approval.PreparedBy},
	})
	writeJSON(w, http.StatusOK, map[string]any{"approval": approval})
}

func registerSecurityResetRoutes(mux *http.ServeMux, logger *slog.Logger, database *store.Store, directory *identity.Directory,
	runtime *totpRuntime, pending *securityResetEnrollmentStore, pendingAuthentications *pendingAuthenticationStore,
	totpEnrollments *totpEnrollmentStore, credentialMutationMu *sync.Mutex, instanceName func() string) {
	mux.HandleFunc("/api/v1/security-reset/begin", postOnly(func(w http.ResponseWriter, r *http.Request) {
		beginAccountSecurityReset(w, r, database, runtime, pending, instanceName)
	}))
	mux.HandleFunc("/api/v1/security-reset/finish", postOnly(func(w http.ResponseWriter, r *http.Request) {
		finishAccountSecurityReset(w, r, logger, database, directory, pending, pendingAuthentications, totpEnrollments, credentialMutationMu)
	}))
	mux.HandleFunc("/api/v1/security-reset", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", http.MethodDelete)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		if cookie, err := r.Cookie(securityResetCookieName); err == nil && pending != nil {
			pending.finish(cookie.Value)
		}
		clearSecurityResetCookie(w, r)
		w.WriteHeader(http.StatusNoContent)
	})
}

func beginAccountSecurityReset(w http.ResponseWriter, r *http.Request, database *store.Store, runtime *totpRuntime,
	pending *securityResetEnrollmentStore, instanceName func() string) {
	w.Header().Set("Cache-Control", "no-store")
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for account security reset"})
		return
	}
	if runtime == nil || !runtime.available || pending == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "account security reset is unavailable"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	var input struct {
		Secret   string `json:"secret"`
		Password string `json:"password"`
	}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "account security reset cannot be started"})
		return
	}
	reset, err := database.AccountSecurityResetBySecret(r.Context(), input.Secret)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "account security reset cannot be started"})
		return
	}
	credential, err := identity.DeriveCredential(reset.UserID, reset.Username, reset.DisplayName, reset.Role, input.Password)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password does not meet policy"})
		return
	}
	secret, encoded, err := openfieldtotp.GenerateSecret()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to initialize authenticator"})
		return
	}
	defer openfieldtotp.Zero(secret)
	sealed, err := openfieldtotp.SealForUser(runtime.key, reset.UserID, secret)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to protect authenticator"})
		return
	}
	name := "OpenFieldRemote"
	if instanceName != nil && instanceName() != "" {
		name = instanceName()
	}
	uri, err := openfieldtotp.ProvisioningURI(encoded, name, reset.Username)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to create authenticator setup"})
		return
	}
	expiresAt := time.Now().UTC().Add(10 * time.Minute)
	if reset.ExpiresAt.Before(expiresAt) {
		expiresAt = reset.ExpiresAt
	}
	token, err := pending.begin(securityResetEnrollment{
		resetID: reset.ID, resetSecret: input.Secret, credential: credential, secret: append([]byte(nil), secret...),
		sealed: sealed, remoteIP: requestRemoteIP(r), expiresAt: expiresAt,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to initialize account security reset"})
		return
	}
	setSecurityResetCookie(w, r, token, expiresAt)
	writeJSON(w, http.StatusOK, map[string]any{
		"reset": reset, "totpSecret": encoded, "provisioningUri": uri, "expiresAt": expiresAt,
		"algorithm": openfieldtotp.Algorithm, "digits": openfieldtotp.Digits, "periodSeconds": openfieldtotp.PeriodSeconds,
	})
}

func finishAccountSecurityReset(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store,
	directory *identity.Directory, pending *securityResetEnrollmentStore, pendingAuthentications *pendingAuthenticationStore,
	totpEnrollments *totpEnrollmentStore, credentialMutationMu *sync.Mutex) {
	w.Header().Set("Cache-Control", "no-store")
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for account security reset"})
		return
	}
	cookie, err := r.Cookie(securityResetCookieName)
	if err != nil || pending == nil || credentialMutationMu == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "account security reset setup is invalid"})
		return
	}
	entry, ok := pending.claim(cookie.Value, requestRemoteIP(r))
	if !ok {
		clearSecurityResetCookie(w, r)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "account security reset setup is invalid"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var input struct {
		Code string `json:"code"`
	}
	if decodeJSONBody(r, &input) != nil {
		pending.fail(cookie.Value)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid authenticator verification"})
		return
	}
	step, valid := openfieldtotp.Validate(entry.secret, input.Code, time.Now().UTC(), -1)
	if !valid {
		pending.fail(cookie.Value)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authenticator code is invalid"})
		return
	}
	credentialMutationMu.Lock()
	user, recoveryCodes, passkeysRevoked, err := database.CompleteAccountSecurityReset(r.Context(), entry.resetSecret, entry.credential, entry.sealed, step)
	if err == nil {
		if pendingAuthentications != nil {
			pendingAuthentications.clearForUser(entry.credential.UserID)
		}
		if totpEnrollments != nil {
			totpEnrollments.clearForUser(entry.credential.UserID)
		}
	}
	runtimeErr := error(nil)
	if err == nil {
		runtimeErr = directory.AddCredential(entry.credential)
	}
	credentialMutationMu.Unlock()
	if err != nil {
		pending.finish(cookie.Value)
		clearSecurityResetCookie(w, r)
		status := http.StatusUnauthorized
		if !errors.Is(err, store.ErrSecurityResetInvalid) {
			status = http.StatusInternalServerError
			logger.Error("complete account security reset", "reset", entry.resetID, "error", err)
		}
		writeJSON(w, status, map[string]string{"error": "account security reset cannot be completed"})
		return
	}
	pending.finish(cookie.Value)
	clearSecurityResetCookie(w, r)
	if runtimeErr != nil {
		logger.Error("activate account after security reset", "user", user.ID, "error", runtimeErr)
	}
	recordAudit(logger, database, r, store.AuditEvent{
		ActorType: "user", ActorID: user.ID, Action: "team.user.security_reset_complete", TargetType: "user", TargetID: user.ID, Outcome: "success",
		Metadata: map[string]any{"passkeysRevoked": passkeysRevoked, "runtimeRestartRequired": runtimeErr != nil},
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"user": user, "recoveryCodes": recoveryCodes, "passkeysRevoked": passkeysRevoked,
		"reauthenticate": true, "runtimeRestartRequired": runtimeErr != nil,
	})
}

func setSecurityResetCookie(w http.ResponseWriter, r *http.Request, token string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: securityResetCookieName, Value: token, Path: "/api/v1/security-reset",
		Expires: expiresAt, MaxAge: int(time.Until(expiresAt).Seconds()), HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode,
	})
}

func clearSecurityResetCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: securityResetCookieName, Value: "", Path: "/api/v1/security-reset",
		Expires: time.Unix(1, 0), MaxAge: -1, HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode,
	})
}
