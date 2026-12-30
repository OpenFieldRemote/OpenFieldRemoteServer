package main

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func (s *emailAuthService) personalDeviceHandler(logger *slog.Logger, hub *relay.Hub) http.HandlerFunc {
	return postOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		p, ok := requireConsoleRole(s.directory, w, r, "owner", "admin", "member")
		if !ok || !requireSelfEnrollment(w, r) {
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/account/devices/"), "/")
		if len(parts) != 2 || !publicIdentityIDPattern.MatchString(parts[0]) {
			writeJSON(w, 400, map[string]string{"error": "invalid_device"})
			return
		}
		id := parts[0]
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		var err error
		switch parts[1] {
		case "settings":
			var in store.DevicePreferences
			if decodeJSONBody(r, &in) != nil {
				writeJSON(w, 400, map[string]string{"error": "invalid_settings"})
				return
			}
			if !s.directory.Valid(consoleSessionToken(r)) {
				writeJSON(w, 401, map[string]string{"error": "session_expired"})
				return
			}
			var rev int64
			rev, err = s.database.SaveDevicePreferences(r.Context(), p.UserID, id, in)
			if err == nil {
				writeJSON(w, 200, map[string]any{"revision": rev})
				return
			}
		case "remove":
			var in struct {
				Confirm bool `json:"confirm"`
			}
			if decodeJSONBody(r, &in) != nil || !in.Confirm {
				writeJSON(w, 400, map[string]string{"error": "confirmation_required"})
				return
			}
			s.accountMu.Lock()
			if !s.directory.Valid(consoleSessionToken(r)) {
				s.accountMu.Unlock()
				writeJSON(w, 401, map[string]string{"error": "session_expired"})
				return
			}
			var logins []store.DeviceLogin
			logins, err = s.database.RemoveAccountDevice(r.Context(), p.UserID, id)
			if err == nil {
				for _, login := range logins {
					s.directory.RevokeHostLogin(login.UserID, login.LoginID)
				}
			}
			s.accountMu.Unlock()
			if err == nil {
				hub.DisconnectDevice(id, "device_revoked")
				recordAudit(logger, s.database, r, store.AuditEvent{ActorType: "user", ActorID: p.UserID, Action: "device.revoke", TargetType: "device", TargetID: id, Outcome: "success"})
				w.WriteHeader(204)
				return
			}
		default:
			err = store.ErrNotFound
		}
		switch {
		case errors.Is(err, store.ErrDeviceSettings):
			writeJSON(w, 400, map[string]string{"error": "invalid_settings"})
		case errors.Is(err, store.ErrAccessDenied), errors.Is(err, store.ErrNotFound):
			writeJSON(w, 404, map[string]string{"error": "device_unavailable"})
		default:
			writeJSON(w, 500, map[string]string{"error": "device_update_failed"})
		}
	})
}

// These two POST handlers do not read request bodies. Serialize issuance
// and admin revocation with resume-token attachment and personal removal.
func (s *emailAuthService) serializeHostLogin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && (r.URL.Path == "/api/v1/enrollment-tokens" || strings.HasSuffix(strings.TrimRight(r.URL.Path, "/"), "/revoke")) {
			s.accountMu.Lock()
			defer s.accountMu.Unlock()
		}
		next(w, r)
	}
}

func (s *emailAuthService) toolOrderHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	p, ok := requireConsoleRole(s.directory, w, r, "owner", "admin", "member")
	if !ok {
		return
	}
	var payload struct {
		Tools []string `json:"tools"`
	}
	var err error
	switch r.Method {
	case http.MethodGet:
		payload.Tools, err = s.database.ToolOrder(r.Context(), p.UserID)
	case http.MethodPost:
		if !requireSelfEnrollment(w, r) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 512)
		if decodeJSONBody(r, &payload) != nil {
			err = store.ErrDeviceSettings
		} else if !s.directory.Valid(consoleSessionToken(r)) {
			writeJSON(w, 401, map[string]string{"error": "session_expired"})
			return
		} else {
			err = s.database.SetToolOrder(r.Context(), p.UserID, payload.Tools)
		}
	default:
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(405)
		return
	}
	switch {
	case errors.Is(err, store.ErrDeviceSettings):
		writeJSON(w, 400, map[string]string{"error": "invalid_tools"})
	case errors.Is(err, store.ErrAccessDenied):
		writeJSON(w, 403, map[string]string{"error": "forbidden"})
	case err != nil:
		writeJSON(w, 500, map[string]string{"error": "tools_unavailable"})
	default:
		writeJSON(w, 200, payload)
	}
}
