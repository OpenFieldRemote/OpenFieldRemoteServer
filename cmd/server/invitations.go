package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	openfieldtotp "github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/totp"
)

const invitationCookieName = "openfield_invitation"

type invitationEnrollment struct {
	invitationID     string
	invitationSecret string
	credential       identity.Credential
	secret           []byte
	sealed           []byte
	remoteIP         string
	expiresAt        time.Time
	claimed          bool
	attempts         int
}

type invitationEnrollmentStore struct {
	mu      sync.Mutex
	entries map[[sha256.Size]byte]invitationEnrollment
	now     func() time.Time
}

func newInvitationEnrollmentStore() *invitationEnrollmentStore {
	return &invitationEnrollmentStore{entries: make(map[[sha256.Size]byte]invitationEnrollment), now: time.Now}
}

func (s *invitationEnrollmentStore) begin(entry invitationEnrollment) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	s.removeExpiredLocked()
	if len(s.entries) >= 64 {
		for key, current := range s.entries {
			if entry.expiresAt.Before(current.expiresAt) {
				continue
			}
			s.deleteLocked(key)
			break
		}
	}
	s.entries[hash] = entry
	s.mu.Unlock()
	return token, nil
}

func (s *invitationEnrollmentStore) claim(token, remoteIP string) (invitationEnrollment, bool) {
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeExpiredLocked()
	entry, ok := s.entries[hash]
	if !ok || entry.claimed || entry.remoteIP != remoteIP || entry.attempts >= 5 {
		return invitationEnrollment{}, false
	}
	entry.claimed = true
	s.entries[hash] = entry
	return entry, true
}

func (s *invitationEnrollmentStore) fail(token string) {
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

func (s *invitationEnrollmentStore) finish(token string) {
	hash := sha256.Sum256([]byte(token))
	s.mu.Lock()
	s.deleteLocked(hash)
	s.mu.Unlock()
}

func (s *invitationEnrollmentStore) removeExpiredLocked() {
	now := s.now().UTC()
	for hash, entry := range s.entries {
		if !now.Before(entry.expiresAt) {
			s.deleteLocked(hash)
		}
	}
}

func (s *invitationEnrollmentStore) deleteLocked(hash [sha256.Size]byte) {
	if entry, ok := s.entries[hash]; ok {
		openfieldtotp.Zero(entry.secret)
		openfieldtotp.Zero(entry.sealed)
		openfieldtotp.Zero(entry.credential.Salt)
		openfieldtotp.Zero(entry.credential.Digest)
		delete(s.entries, hash)
	}
}

func registerInvitationAcceptanceRoutes(mux *http.ServeMux, logger *slog.Logger, database *store.Store, directory *identity.Directory,
	runtime *totpRuntime, pending *invitationEnrollmentStore, instanceName func() string) {
	mux.HandleFunc("/api/v1/invitations/accept/begin", postOnly(func(w http.ResponseWriter, r *http.Request) {
		beginInvitationAcceptance(w, r, database, runtime, pending, instanceName)
	}))
	mux.HandleFunc("/api/v1/invitations/accept/finish", postOnly(func(w http.ResponseWriter, r *http.Request) {
		finishInvitationAcceptance(w, r, logger, database, directory, pending)
	}))
	mux.HandleFunc("/api/v1/invitations/accept", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			w.Header().Set("Allow", http.MethodDelete)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		if cookie, err := r.Cookie(invitationCookieName); err == nil {
			pending.finish(cookie.Value)
		}
		clearInvitationCookie(w, r)
		w.WriteHeader(http.StatusNoContent)
	})
}

func beginInvitationAcceptance(w http.ResponseWriter, r *http.Request, database *store.Store, runtime *totpRuntime,
	pending *invitationEnrollmentStore, instanceName func() string) {
	w.Header().Set("Cache-Control", "no-store")
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for invitation acceptance"})
		return
	}
	if runtime == nil || !runtime.available || pending == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "invitation setup is unavailable"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	var input struct {
		Secret   string `json:"secret"`
		Password string `json:"password"`
	}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invitation cannot be accepted"})
		return
	}
	invitation, err := database.TeamInvitationBySecret(r.Context(), input.Secret)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invitation cannot be accepted"})
		return
	}
	userID, err := newInvitationUserID()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to initialize invitation"})
		return
	}
	credential, err := identity.DeriveCredential(userID, invitation.Username, invitation.DisplayName, invitation.Role, input.Password)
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
	sealed, err := openfieldtotp.SealForUser(runtime.key, userID, secret)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to protect authenticator"})
		return
	}
	name := "OpenFieldRemote"
	if instanceName != nil && instanceName() != "" {
		name = instanceName()
	}
	uri, err := openfieldtotp.ProvisioningURI(encoded, name, invitation.Username)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to create authenticator setup"})
		return
	}
	expiresAt := time.Now().UTC().Add(10 * time.Minute)
	token, err := pending.begin(invitationEnrollment{
		invitationID: invitation.ID, invitationSecret: input.Secret, credential: credential,
		secret: append([]byte(nil), secret...), sealed: sealed, remoteIP: requestRemoteIP(r), expiresAt: expiresAt,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to initialize invitation"})
		return
	}
	setInvitationCookie(w, r, token, expiresAt)
	writeJSON(w, http.StatusOK, map[string]any{
		"invitation": invitation, "totpSecret": encoded, "provisioningUri": uri, "expiresAt": expiresAt,
		"algorithm": openfieldtotp.Algorithm, "digits": openfieldtotp.Digits, "periodSeconds": openfieldtotp.PeriodSeconds,
	})
}

func finishInvitationAcceptance(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store,
	directory *identity.Directory, pending *invitationEnrollmentStore) {
	w.Header().Set("Cache-Control", "no-store")
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for invitation acceptance"})
		return
	}
	cookie, err := r.Cookie(invitationCookieName)
	if err != nil || pending == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invitation setup is invalid"})
		return
	}
	entry, ok := pending.claim(cookie.Value, requestRemoteIP(r))
	if !ok {
		clearInvitationCookie(w, r)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invitation setup is invalid"})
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
	user, recoveryCodes, err := database.AcceptTeamInvitation(r.Context(), entry.invitationSecret, entry.credential, entry.sealed, step)
	if err != nil {
		pending.finish(cookie.Value)
		clearInvitationCookie(w, r)
		status := http.StatusUnauthorized
		if !errors.Is(err, store.ErrInvitationInvalid) {
			status = http.StatusInternalServerError
			logger.Error("accept team invitation", "invitation", entry.invitationID, "error", err)
		}
		writeJSON(w, status, map[string]string{"error": "invitation cannot be accepted"})
		return
	}
	runtimeErr := directory.AddCredential(entry.credential)
	pending.finish(cookie.Value)
	clearInvitationCookie(w, r)
	if runtimeErr != nil {
		logger.Error("activate accepted team invitation", "user", user.ID, "error", runtimeErr)
	}
	recordAudit(logger, database, r, store.AuditEvent{
		ActorType: "user", ActorID: user.ID, Action: "team.invitation.accept", TargetType: "team_invitation", TargetID: entry.invitationID, Outcome: "success",
		Metadata: map[string]any{"role": user.Role, "runtimeRestartRequired": runtimeErr != nil},
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"user": user, "recoveryCodes": recoveryCodes, "reauthenticate": true, "runtimeRestartRequired": runtimeErr != nil,
	})
}

func newInvitationUserID() (string, error) {
	var raw [18]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "user-" + base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func setInvitationCookie(w http.ResponseWriter, r *http.Request, token string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: invitationCookieName, Value: token, Path: "/api/v1/invitations/accept",
		Expires: expiresAt, MaxAge: int(time.Until(expiresAt).Seconds()), HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode,
	})
}

func clearInvitationCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: invitationCookieName, Value: "", Path: "/api/v1/invitations/accept",
		Expires: time.Unix(1, 0), MaxAge: -1, HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode,
	})
}
