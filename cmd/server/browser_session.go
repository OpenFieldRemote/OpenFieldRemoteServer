package main

import (
	"net/http"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

const resumeCookieName = "openfield_resume"

func browserResumeToken(r *http.Request) string {
	if c, err := r.Cookie(resumeCookieName); err == nil {
		return c.Value
	}
	return ""
}

func setBrowserResume(w http.ResponseWriter, r *http.Request, value string) {
	age := int(store.ResumeTokenLifetime / time.Second)
	if value == "" {
		age = -1
	}
	http.SetCookie(w, &http.Cookie{Name: resumeCookieName, Path: "/api/v1/auth/", Value: value, MaxAge: age, HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode})
}

func (s *emailAuthService) forgetBrowser(w http.ResponseWriter, r *http.Request) {
	if old := browserResumeToken(r); old != "" {
		_ = s.database.ForgetResumeToken(r.Context(), old)
		setBrowserResume(w, r, "")
	}
}

// The cookie is session-only on a shared computer. A remembered browser
// receives the durable secret exclusively in an HttpOnly, auth-scoped cookie.
func (s *emailAuthService) finishLogin(w http.ResponseWriter, r *http.Request, session string, expires time.Time, userID, resume string, browser bool, response map[string]any) {
	if resume != "" {
		// Sign-out must either see this binding or remove the durable row
		// before we look it up. Do not hold this lock during response writes.
		s.accountMu.Lock()
		id, err := s.database.LoginDeviceID(r.Context(), userID, resume)
		attached := err == nil && s.directory.AttachLoginDevice(session, id)
		s.accountMu.Unlock()
		if !attached {
			s.directory.Revoke(session)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "session_unavailable"})
			return
		}
	}
	if browser {
		if resume == "" {
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Path: "/", Value: session, HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode})
		} else {
			setSessionCookie(w, r, session, expires)
			setBrowserResume(w, r, resume)
		}
	} else {
		setSessionCookie(w, r, session, expires)
		if resume != "" {
			response["resumeToken"] = resume
		}
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *emailAuthService) loginDevicesHandler(w http.ResponseWriter, r *http.Request) {
	p, ok := requireConsoleRole(s.directory, w, r, "owner", "admin", "member", "auditor")
	if !ok || !emailAuthPreflight(w, r) {
		return
	}
	token := consoleSessionToken(r)
	sessions := s.directory.Sessions(token)
	var current string
	for _, session := range sessions {
		if session.Current {
			current = session.LoginDevice
			if current == "" {
				current = session.ID
			}
		}
	}
	if current == "" {
		writeJSON(w, 401, map[string]string{"error": "authentication_required"})
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		var in struct {
			ID     string `json:"id"`
			Others bool   `json:"others"`
		}
		if decodeJSONBody(r, &in) != nil || in.Others != (in.ID == "") || in.ID == current {
			writeJSON(w, 400, map[string]string{"error": "invalid_device"})
			return
		}
		s.accountMu.Lock()
		n, err := s.database.RemoveLoginDevice(r.Context(), p.UserID, current, in.ID, in.Others)
		if err != nil {
			s.accountMu.Unlock()
			writeJSON(w, 500, map[string]string{"error": "revoke_failed"})
			return
		}
		count := s.directory.SignOutLoginDevice(token, in.ID, in.Others)
		s.accountMu.Unlock()
		if !in.Others && n == 0 && count == 0 {
			writeJSON(w, 404, map[string]string{"error": "unknown_device"})
			return
		}
		s.recordAudit(r, "auth.sign_out_device", p.UserID, "success", map[string]any{"others": in.Others})
	} else if r.Method != http.MethodGet {
		w.WriteHeader(405)
		return
	}
	devices, err := accountLogins(r.Context(), s.database, s.directory.Sessions(token), p.UserID)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "devices_unavailable"})
		return
	}
	writeJSON(w, 200, map[string]any{"devices": devices, "selfErasure": s.allowSelfErasure(p.Role)})
}
