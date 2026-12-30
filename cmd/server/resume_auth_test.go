package main

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func (s *emailAuthTestServer) loginRemember(t *testing.T, client *http.Client, email string) string {
	t.Helper()
	status, body, _ := postJSON(t, client, s.server, "/api/v1/auth/email-code", map[string]any{"email": email})
	if status != http.StatusOK {
		t.Fatalf("email-code %d %v", status, body)
	}
	status, body, _ = postJSON(t, client, s.server, "/api/v1/auth/email-login", map[string]any{
		"email": email, "code": s.mail.last(t).Code, "clientName": "OpenFieldRemote macOS", "remember": true,
	})
	token, _ := body["resumeToken"].(string)
	if status != http.StatusOK || len(token) < 43 {
		t.Fatalf("remember login %d %v", status, body)
	}
	return token
}

func (s *emailAuthTestServer) resume(t *testing.T, client *http.Client, token string) (int, map[string]any) {
	t.Helper()
	status, body, _ := postJSON(t, client, s.server, "/api/v1/auth/resume", map[string]any{"token": token, "clientName": "OpenFieldRemote macOS"})
	return status, body
}

func TestEmailLoginRememberIssuesResumeToken(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	body := env.login(t, env.client(t), "owner@example.org")
	if _, ok := body["resumeToken"]; ok {
		t.Fatalf("login without remember returned a resume token: %v", body)
	}
	token := env.loginRemember(t, env.client(t), "owner@example.org")
	if token == "" {
		t.Fatal("no resume token")
	}
}

func TestResumeRotatesTokenAndIssuesSession(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	first := env.loginRemember(t, env.client(t), "owner@example.org")

	// A fresh client (app restarted) resumes with the stored token.
	client := env.client(t)
	status, body := env.resume(t, client, first)
	second, _ := body["resumeToken"].(string)
	if status != http.StatusOK || body["authenticated"] != true || body["email"] != "owner@example.org" || second == "" || second == first {
		t.Fatalf("resume %d %v", status, body)
	}
	status, session := getJSON(t, client, env.server, "/api/v1/auth/session")
	if status != http.StatusOK || session["authenticated"] != true {
		t.Fatalf("resumed session %d %v", status, session)
	}

	// The old token works once within the grace window, then fails.
	status, body = env.resume(t, env.client(t), first)
	third, _ := body["resumeToken"].(string)
	if status != http.StatusOK || third == "" {
		t.Fatalf("grace resume %d %v", status, body)
	}
	status, body = env.resume(t, env.client(t), first)
	if status != http.StatusUnauthorized || body["error"] != "resume_invalid" {
		t.Fatalf("replayed old token %d %v", status, body)
	}
	status, _ = env.resume(t, env.client(t), third)
	if status != http.StatusOK {
		t.Fatalf("latest token %d", status)
	}

	status, body = env.resume(t, env.client(t), "not-a-token")
	if status != http.StatusUnauthorized || body["error"] != "resume_invalid" {
		t.Fatalf("unknown token %d %v", status, body)
	}
}

func TestResumeForgetDisableAndSignOutEverywhere(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	ctx := context.Background()

	// forget always answers 204 and deletes the token.
	token := env.loginRemember(t, env.client(t), "owner@example.org")
	for _, value := range []string{token, token, "unknown"} {
		status, _, _ := postJSON(t, env.client(t), env.server, "/api/v1/auth/forget", map[string]any{"token": value})
		if status != http.StatusNoContent {
			t.Fatalf("forget %d", status)
		}
	}
	if status, _ := env.resume(t, env.client(t), token); status != http.StatusUnauthorized {
		t.Fatalf("forgotten token %d", status)
	}

	// Sign out everywhere deletes every resume token of the user.
	signedIn := env.client(t)
	kept := env.loginRemember(t, signedIn, "owner@example.org")
	other := env.loginRemember(t, env.client(t), "owner@example.org")
	status, body, _ := postJSON(t, signedIn, env.server, "/api/v1/auth/sessions/revoke-others", map[string]any{})
	if status != http.StatusOK {
		t.Fatalf("revoke-others %d %v", status, body)
	}
	for _, value := range []string{kept, other} {
		if status, _ := env.resume(t, env.client(t), value); status != http.StatusUnauthorized {
			t.Fatalf("token survived sign out everywhere: %d", status)
		}
	}

	// Disabling a user deletes their tokens.
	memberToken := env.loginRemember(t, env.client(t), "member@example.org")
	status, body = env.resume(t, env.client(t), memberToken)
	memberToken, _ = body["resumeToken"].(string)
	if status != http.StatusOK || memberToken == "" {
		t.Fatalf("member resume %d %v", status, body)
	}
	members, err := env.database.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range members {
		if user.Username != "member@example.org" {
			continue
		}
		if _, err := env.database.UpdateUserCAS(ctx, user.ID, user.DisplayName, user.Role, true, user.DisplayName, user.Role, false, false); err != nil {
			t.Fatal(err)
		}
		if count, _ := env.database.ResumeTokenCount(ctx, user.ID); count != 0 {
			t.Fatalf("disabled user keeps %d tokens", count)
		}
	}
	if status, body := env.resume(t, env.client(t), memberToken); status != http.StatusUnauthorized || body["error"] != "resume_invalid" {
		t.Fatalf("disabled user resume %d %v", status, body)
	}
}

func TestResumePerIPRateLimit(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	for i := 0; i < resumePerIPHour; i++ {
		if status, _ := env.resume(t, env.client(t), "unknown"); status != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, status)
		}
	}
	status, body := env.resume(t, env.client(t), "unknown")
	if status != http.StatusTooManyRequests || body["error"] != "rate_limited" || body["retryAfter"].(float64) < 1 {
		t.Fatalf("rate limit %d %v", status, body)
	}

	limiter := newResumeRateLimiter(2, time.Hour)
	now := time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
	limiter.now = func() time.Time { return now }
	limiter.allow("192.0.2.1")
	limiter.allow("192.0.2.1")
	if ok, wait := limiter.allow("192.0.2.1"); ok || wait != time.Hour {
		t.Fatalf("limiter %v %v", ok, wait)
	}
	if ok, _ := limiter.allow("192.0.2.2"); !ok {
		t.Fatal("limit is not per IP")
	}
	now = now.Add(time.Hour + time.Second)
	if ok, _ := limiter.allow("192.0.2.1"); !ok {
		t.Fatal("window did not slide")
	}
}

func TestResumeMissingBrowserCookieChecksNoToken(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	token := env.loginRemember(t, env.client(t), "member@example.org")
	anonymous := env.client(t)
	env.auth.resumeLimiter = newResumeRateLimiter(1, time.Hour)
	for i := 0; i < 2; i++ {
		status, body, _ := postJSON(t, anonymous, env.server, "/api/v1/auth/resume", map[string]any{"browser": true, "token": token})
		if status != http.StatusUnauthorized || body["error"] != "resume_invalid" {
			t.Fatalf("expected missing cookie error, got %d", status)
		}
	}
	if status, _ := env.resume(t, anonymous, token); status != http.StatusOK {
		t.Fatalf("anonymous requests exhausted IP limit: %d", status)
	}
	if status, _ := env.resume(t, anonymous, token); status != http.StatusTooManyRequests {
		t.Fatalf("expected token check to hit limit: %d", status)
	}
}
