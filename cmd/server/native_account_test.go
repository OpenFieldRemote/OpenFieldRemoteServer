package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNativeAccountAfterResume(t *testing.T) {
	t.Setenv("OPENFIELD_OFFICIAL_SERVICE", "1")
	env := newEmailAuthTestServer(t, "")
	env.server = httptest.NewTLSServer(env.server.Config.Handler)
	t.Cleanup(env.server.Close)
	client := func() *http.Client {
		c := env.client(t)
		c.Transport = env.server.Client().Transport
		return c
	}
	const oldEmail = "member@example.org"
	owner := client()
	env.login(t, owner, "owner@example.org")
	other := client()
	otherToken := env.loginRemember(t, other, oldEmail)
	token := env.loginRemember(t, client(), oldEmail)

	// Android starts with a durable token, then sends only the session cookie
	// and the server's Origin. It ignores non-Secure or domain cookies.
	phone := client()
	status, body, headers := postJSON(t, phone, env.server, "/api/v1/auth/resume", map[string]string{
		"token": token, "clientName": "OpenFieldRemote Android",
	})
	rotated, _ := body["resumeToken"].(string)
	cookies := (&http.Response{Header: headers}).Cookies()
	if status != 200 || rotated == "" || len(cookies) != 1 || cookies[0].Name != sessionCookieName ||
		!cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Domain != "" || cookies[0].Path != "/" {
		t.Fatal("native resume did not issue a usable session")
	}
	for _, op := range []string{"current-code", "current", "email-code", "email", "erase-code", "erase"} {
		req, err := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/account/"+op, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", "https://other.example.org")
		req.Header.Set("Content-Type", "application/json")
		if status, result, _ := doJSON(t, phone, req); status != 403 || result["error"] != "origin not allowed" {
			t.Fatalf("%s did not reject a cross-origin cookie request: %d", op, status)
		}
	}

	post := func(op string, data map[string]string, want int) map[string]any {
		t.Helper()
		return accountPost(t, env, phone, op, data, want)
	}
	locale := map[string]string{"locale": "zh-CN"}
	post("current-code", locale, 200)
	proof := map[string]string{"code": env.mail.last(t).Code}
	// A code cannot authorize a different session or a different purpose.
	accountPost(t, env, other, "current", proof, 401)
	if result := post("erase", proof, 401); result["error"] != "invalid_code" || result["attemptsLeft"] != float64(3) {
		t.Fatal("a wrong-purpose code must fail without ending the session")
	}
	if post("current", proof, 200)["verified"] != true {
		t.Fatal("current mailbox not verified")
	}
	dest := map[string]string{"email": "New@example.org", "locale": "zh-CN"}
	if accountPost(t, env, other, "email-code", dest, 428)["error"] != "verify_current_email" {
		t.Fatal("current mailbox proof leaked to another session")
	}
	if post("email-code", map[string]string{"email": "bad"}, 400)["error"] != "invalid_email" ||
		post("email-code", map[string]string{"email": "owner@example.org"}, 409)["error"] != "email_taken" {
		t.Fatal("unexpected destination validation error")
	}
	post("email-code", dest, 200)
	dest["code"] = env.mail.last(t).Code
	const newEmail = "new@example.org"
	if post("email", dest, 200)["username"] != newEmail {
		t.Fatal("change did not return the normalized login email")
	}
	if _, session := getJSON(t, other, env.server, "/api/v1/auth/session"); session["authenticated"] != false {
		t.Fatal("other session survived the change")
	}
	if status, _ := env.resume(t, client(), otherToken); status != 401 {
		t.Fatal("other device resumed after the change")
	}

	restarted := client()
	status, body = env.resume(t, restarted, rotated)
	next, _ := body["resumeToken"].(string)
	if status != 200 || body["email"] != newEmail || next == "" {
		t.Fatal("current device failed to resume with the new email")
	}
	accountPost(t, env, restarted, "erase-code", locale, 200)
	msg := env.mail.last(t)
	if msg.To != newEmail || msg.Locale != "zh-CN" || msg.Purpose != "account.erase_code" {
		t.Fatal("erasure code sent with the wrong recipient, locale or purpose")
	}
	erase := map[string]string{"code": msg.Code}
	if accountPost(t, env, owner, "erase", erase, 403)["error"] != "forbidden" {
		t.Fatal("erasure must reject non-member roles")
	}
	if accountPost(t, env, restarted, "erase", erase, 200)["erased"] != true {
		t.Fatal("erasure not confirmed")
	}
	if _, session := getJSON(t, phone, env.server, "/api/v1/auth/session"); session["authenticated"] != false {
		t.Fatal("old session survived erasure")
	}
	if status, _ := env.resume(t, client(), next); status != 401 {
		t.Fatal("current device resumed after erasure")
	}
}
