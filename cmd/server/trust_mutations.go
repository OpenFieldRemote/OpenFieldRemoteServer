package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

// requireTrustMutation protects operations that create or destroy a durable
// device trust relationship. Local development mode has no account session to
// step up, but still remains restricted to a same-origin local request.
func requireTrustMutation(manager consoleIdentity, w http.ResponseWriter, r *http.Request) bool {
	return requireTrustMutationMethod(manager, w, r, false)
}

func requireTrustMutationMethod(manager consoleIdentity, w http.ResponseWriter, r *http.Request, allowResume bool) bool {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return false
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for device trust changes"})
		return false
	}
	if manager.Enabled() && !requireRecentAuthenticationMethod(manager, w, r, allowResume) {
		return false
	}
	return true
}

func requireSelfEnrollment(w http.ResponseWriter, r *http.Request) bool {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return false
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for device enrollment"})
		return false
	}
	return true
}

func viewerIdentitiesHandler(logger *slog.Logger, database *store.Store, manager consoleIdentity) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member")
		if !allowed {
			return
		}
		switch r.Method {
		case http.MethodGet:
			var items []store.ViewerIdentity
			var err error
			if manager.Enabled() {
				items, err = database.ListViewerIdentitiesForUser(r.Context(), principal.UserID)
			} else {
				items, err = database.ListViewerIdentities(r.Context())
			}
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list viewer identities"})
				return
			}
			views := make([]viewerIdentityView, 0, len(items))
			for _, item := range items {
				views = append(views, newViewerIdentityView(item))
			}
			writeJSON(w, http.StatusOK, map[string]any{"viewers": views})
		case http.MethodPost:
			registerViewerIdentity(w, r, logger, database, manager, principal)
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}
}

func registerViewerIdentity(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store, manager consoleIdentity, principal identity.Principal) {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var input struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		PublicKey string `json:"publicKey"`
		Signature string `json:"signature"`
	}
	if err := decodeJSONBody(r, &input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid viewer identity request"})
		return
	}
	input.Name = strings.TrimSpace(input.Name)
	publicKey, keyErr := base64.RawURLEncoding.DecodeString(input.PublicKey)
	signature, signatureErr := base64.RawURLEncoding.DecodeString(input.Signature)
	if !publicIdentityIDPattern.MatchString(input.ID) || input.Name == "" || utf8.RuneCountInString(input.Name) > 80 ||
		keyErr != nil || signatureErr != nil || len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize ||
		!ed25519.Verify(ed25519.PublicKey(publicKey), protocol.ViewerEnrollmentPayload(input.ID, input.Name, input.PublicKey), signature) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "viewer identity proof is invalid"})
		return
	}

	registered, err := existingViewerIdentity(r, database, manager, principal.UserID, input.ID, publicKey)
	if err != nil && !errors.Is(err, store.ErrViewerRevoked) && !errors.Is(err, store.ErrViewerKeyMismatch) {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to inspect viewer identity"})
		return
	}
	// A native app's own viewer key may be enrolled within the recent window
	// of either an email-code login or a resume-token login.
	if !registered && !requireTrustMutationMethod(manager, w, r, true) {
		recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "viewer_identity.enroll", TargetType: "viewer_identity", TargetID: input.ID, Outcome: "denied"})
		return
	}

	var created bool
	var item store.ViewerIdentity
	if manager.Enabled() {
		created, item, err = database.RegisterViewerIdentityForUser(r.Context(), principal.UserID, store.ViewerIdentity{ID: input.ID, Name: input.Name, PublicKey: publicKey})
	} else {
		created, item, err = database.RegisterViewerIdentity(r.Context(), store.ViewerIdentity{ID: input.ID, Name: input.Name, PublicKey: publicKey})
	}
	if err != nil {
		status := http.StatusConflict
		if !errors.Is(err, store.ErrViewerRevoked) && !errors.Is(err, store.ErrViewerKeyMismatch) && !errors.Is(err, store.ErrAccessDenied) {
			status = http.StatusInternalServerError
		}
		writeJSON(w, status, map[string]string{"error": "viewer identity cannot be registered"})
		return
	}
	action := "viewer_identity.connect"
	if created {
		action = "viewer_identity.enroll"
	}
	recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: action, TargetType: "viewer_identity", TargetID: item.ID, Outcome: "success"})
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{"viewer": newViewerIdentityView(item), "created": created})
}

func existingViewerIdentity(r *http.Request, database *store.Store, manager consoleIdentity, userID, viewerID string, publicKey []byte) (bool, error) {
	var err error
	if manager.Enabled() {
		_, err = database.AuthorizeViewerIdentityForUser(r.Context(), userID, viewerID, publicKey)
	} else {
		_, err = database.AuthorizeViewerIdentity(r.Context(), viewerID, publicKey)
	}
	if err == nil {
		return true, nil
	}
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrAccessDenied) {
		return false, nil
	}
	if errors.Is(err, store.ErrViewerRevoked) || errors.Is(err, store.ErrViewerKeyMismatch) {
		return true, err
	}
	return false, err
}

func viewerIdentityActionsHandler(logger *slog.Logger, database *store.Store, hub *relay.Hub, manager consoleIdentity) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/revoke") {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member")
		if !allowed {
			return
		}
		viewerID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/viewer-identities/"), "/revoke")
		if !publicIdentityIDPattern.MatchString(viewerID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid viewer identity ID"})
			return
		}
		if !requireTrustMutation(manager, w, r) {
			recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "viewer_identity.revoke", TargetType: "viewer_identity", TargetID: viewerID, Outcome: "denied"})
			return
		}
		var revoked bool
		var err error
		if manager.Enabled() {
			revoked, err = database.RevokeViewerIdentityForUser(r.Context(), principal.UserID, viewerID)
		} else {
			revoked, err = database.RevokeViewerIdentity(r.Context(), viewerID)
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to revoke viewer identity"})
			return
		}
		if !revoked {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "active viewer identity not found"})
			return
		}
		hub.DisconnectViewerIdentity(viewerID, "viewer_identity_revoked")
		recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "viewer_identity.revoke", TargetType: "viewer_identity", TargetID: viewerID, Outcome: "success"})
		w.WriteHeader(http.StatusNoContent)
	}
}

func enrollmentTokensHandler(logger *slog.Logger, database *store.Store, manager consoleIdentity) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member")
		if !allowed {
			return
		}
		switch r.Method {
		case http.MethodGet:
			if principal.Role != "owner" && principal.Role != "admin" {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
				return
			}
			items, err := database.ListEnrollmentTokens(r.Context())
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list enrollment tokens"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"tokens": items})
		case http.MethodPost:
			w.Header().Set("Cache-Control", "no-store")
			// A token only adds a device to the caller's own account (see
			// store.AuthorizeDevice), so the native apps can enrol the Mac
			// they are signed in on without a fresh re-confirmation.
			if !requireSelfEnrollment(w, r) {
				recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "enrollment_token.create", TargetType: "enrollment_token", TargetID: "new", Outcome: "denied"})
				return
			}
			var login string
			for _, session := range manager.Sessions(consoleSessionToken(r)) {
				if session.Current {
					login = session.LoginDevice
					if login == "" {
						login = session.ID
					}
					break
				}
			}
			if manager.Enabled() && (login == "" || !manager.Valid(consoleSessionToken(r))) {
				writeJSON(w, 401, map[string]string{"error": "authentication_required"})
				return
			}
			// A ticket handed to a different machine must never link the
			// issuing browser's credentials to that machine. Keep unmarked
			// native self-enrollment requests compatible with existing Macs.
			if r.URL.Query().Get("purpose") == "external" || r.Header.Get("Sec-Fetch-Mode") != "" {
				login = ""
			}
			secret, item, err := database.CreateLoginEnrollmentToken(r.Context(), principal.UserID, login, 10*time.Minute)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to create enrollment token"})
				return
			}
			recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "enrollment_token.create", TargetType: "enrollment_token", TargetID: item.ID, Outcome: "success"})
			writeJSON(w, http.StatusCreated, map[string]any{"token": secret, "enrollment": item})
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}
}
