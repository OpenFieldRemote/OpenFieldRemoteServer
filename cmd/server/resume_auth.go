package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

// Durable resume tokens keep native apps signed in across app kills and
// server restarts. Login sessions themselves stay in memory; a resume token
// only mints a new session, rotating the token each time.

const (
	resumePerIPHour = 30
	resumeWindow    = time.Hour
)

// resumeRateLimiter is a per-IP sliding-window limiter kept in memory.
type resumeRateLimiter struct {
	mu       sync.Mutex
	limit    int
	window   time.Duration
	now      func() time.Time
	attempts map[string][]time.Time
}

func newResumeRateLimiter(limit int, window time.Duration) *resumeRateLimiter {
	return &resumeRateLimiter{limit: limit, window: window, now: time.Now, attempts: make(map[string][]time.Time)}
}

// allow records an attempt and returns the wait before the next allowed
// attempt when the limit is exceeded.
func (l *resumeRateLimiter) allow(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cutoff := now.Add(-l.window)
	if len(l.attempts) > 4096 {
		for key, times := range l.attempts {
			if len(times) == 0 || !times[len(times)-1].After(cutoff) {
				delete(l.attempts, key)
			}
		}
	}
	times := l.attempts[ip]
	kept := times[:0]
	for _, at := range times {
		if at.After(cutoff) {
			kept = append(kept, at)
		}
	}
	if len(kept) >= l.limit {
		l.attempts[ip] = kept
		return false, kept[0].Add(l.window).Sub(now)
	}
	l.attempts[ip] = append(kept, now)
	return true, 0
}

// issueResumeToken is used by email-login when the client asked to be
// remembered. A failure is logged and the login still succeeds without a token.
func (s *emailAuthService) issueResumeToken(r *http.Request, userID, clientName string) string {
	token, err := s.database.IssueResumeToken(r.Context(), userID, clientName)
	if err != nil {
		s.logger.Error("issue resume token", "error", err)
		return ""
	}
	return token
}

// POST /api/v1/auth/resume
func (s *emailAuthService) resumeHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !emailAuthPreflight(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	var input struct {
		Token      string `json:"token"`
		Browser    bool   `json:"browser"`
		ClientName string `json:"clientName"`
	}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	if input.Browser {
		input.Token = browserResumeToken(r)
		// An anonymous browser cannot inspect its HttpOnly cookies before
		// asking to resume. A missing cookie checks no credential and should
		// not consume the shared IP budget for signed-in clients.
		if input.Token == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "resume_invalid"})
			return
		}
	}
	remote := requestRemoteIP(r)
	if ok, wait := s.resumeLimiter.allow(remote); !ok {
		seconds := retryAfterSeconds(wait)
		s.recordAudit(r, "auth.resume", "unknown", "denied", map[string]any{"reason": "rate_limited"})
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate_limited", "retryAfter": seconds})
		return
	}
	clientName := strings.TrimSpace(input.ClientName)
	if utf8.RuneCountInString(clientName) > 80 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client_name"})
		return
	}
	ctx := r.Context()
	newToken, user, err := s.database.ResumeWithToken(ctx, input.Token, clientName)
	if errors.Is(err, store.ErrResumeTokenInvalid) {
		s.recordAudit(r, "auth.resume", "unknown", "denied", map[string]any{"reason": "resume_invalid"})
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "resume_invalid"})
		return
	}
	if err != nil {
		s.logger.Error("resume", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return
	}
	email, ok := identity.LoginEmail(user.Username)
	if !ok {
		email = user.Username
	}
	// ResumeWithToken already verified the account and refreshed its
	// User row by ID. Do not repeat registration and invitation lookups.
	if user.Disabled || user.SecurityResetRequired {
		err = store.ErrEmailAccountDisabled
	} else if !s.directory.HasAccount(user.ID) {
		var credential identity.Credential
		credential, _, err = s.ensureAccount(ctx, email, store.EmailAccountStatus{Exists: true})
		if err == nil && credential.UserID != user.ID {
			err = store.ErrEmailAccountDisabled
		}
	}
	if err != nil {
		if errors.Is(err, store.ErrEmailAccountDisabled) {
			_ = s.database.ForgetResumeToken(ctx, newToken)
			s.recordAudit(r, "auth.resume", user.ID, "denied", map[string]any{"reason": "account_disabled"})
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "resume_invalid"})
			return
		}
		s.logger.Error("load resumed account", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return
	}
	session, expiresAt, err := s.directory.AuthenticateExternalForUser(user.ID, remote, clientName, func() (bool, error) { return true, nil })
	if errors.Is(err, identity.ErrRateLimited) {
		w.Header().Set("Retry-After", "300")
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate_limited", "retryAfter": 300})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return
	}
	_, _ = s.directory.MarkRecentAuthentication(session, remote, identity.AuthenticationMethodResume)
	s.recordAudit(r, "auth.resume", user.ID, "success", nil)
	s.finishLogin(w, r, session, expiresAt, user.ID, newToken, input.Browser, map[string]any{"authenticated": true, "email": email})
}

// POST /api/v1/auth/forget always answers 204 so it reveals nothing about
// the token.
func (s *emailAuthService) forgetHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !emailAuthPreflight(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	var input struct {
		Token   string `json:"token"`
		Browser bool   `json:"browser"`
	}
	if decodeJSONBody(r, &input) == nil {
		if input.Browser {
			s.forgetBrowser(w, r)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if err := s.database.ForgetResumeToken(r.Context(), input.Token); err != nil {
			s.logger.Error("forget resume token", "error", err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

type statusRecordingWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusRecordingWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusRecordingWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(body)
}

// Keep the original login session endpoints used by native clients in
// sync with the durable device list, including individual revocations.
func revokeResumeTokensOnSignOutEverywhere(next http.HandlerFunc, manager consoleIdentity, database *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		action := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/auth/sessions"), "/")
		if r.Method != http.MethodPost || action != "revoke-others" && !strings.HasSuffix(action, "/revoke") {
			next(w, r)
			return
		}
		principal, ok := consolePrincipal(manager, r)
		var device string
		if ok && action != "revoke-others" {
			for _, item := range manager.Sessions(consoleSessionToken(r)) {
				if item.ID == strings.TrimSuffix(action, "/revoke") {
					device = item.LoginDevice
					break
				}
			}
		}
		recorder := &statusRecordingWriter{ResponseWriter: w}
		next(recorder, r)
		if !ok || principal.UserID == "" || recorder.status != http.StatusOK {
			return
		}
		ctx := context.WithoutCancel(r.Context())
		if action == "revoke-others" {
			_, _ = database.DeleteResumeTokensForUser(ctx, principal.UserID)
		} else if device != "" {
			_, _ = database.RemoveLoginDevice(ctx, principal.UserID, "", device, false)
		}
	}
}
