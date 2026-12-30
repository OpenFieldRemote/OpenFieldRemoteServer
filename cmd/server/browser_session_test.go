package main

import (
	"net/http"

	"testing"
)

func TestBrowserSessionsPersistentAndScoped(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	a, b, other := env.client(t), env.client(t), env.client(t)
	login := func(client *http.Client, remember bool) {
		t.Helper()
		const email = "demo@example.org"
		status, _, _ := postJSON(t, client, env.server, "/api/v1/auth/email-code", map[string]any{"email": email})
		if status != 200 {
			t.Fatalf("send %d", status)
		}
		env.auth.mailQueue.active.Wait()
		status, body, head := postJSON(t, client, env.server, "/api/v1/auth/email-login", map[string]any{"email": email, "code": env.mail.last(t).Code, "browser": true, "remember": remember})
		var session, persistent bool
		for _, cookie := range (&http.Response{Header: head}).Cookies() {
			if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
				t.Fatal("browser cookie flags")
			}
			if cookie.Name == sessionCookieName {
				session = true
				if (cookie.MaxAge > 0) != remember {
					t.Fatal("session cookie lifetime")
				}
			}
			if cookie.Name == resumeCookieName && cookie.MaxAge > 0 {
				persistent = true
			}
		}
		if status != 200 || body["resumeToken"] != nil || !session || persistent != remember {
			t.Fatal("unexpected browser cookies")
		}
	}
	status, _ := getJSON(t, other, env.server, "/api/v1/account/logins")
	if status != 401 {
		t.Fatalf("anonymous %d", status)
	}
	login(a, true)
	login(b, true)
	resume := func(client *http.Client, want int) {
		t.Helper()
		status, body, _ := postJSON(t, client, env.server, "/api/v1/auth/resume", map[string]any{"browser": true})
		if status != want || body["resumeToken"] != nil {
			t.Fatalf("resume %d, want %d", status, want)
		}
	}
	resume(a, 200)
	status, body := getJSON(t, a, env.server, "/api/v1/account/logins")
	items := body["devices"].([]any)
	if status != 200 || len(items) != 2 || !items[0].(map[string]any)["current"].(bool) {
		t.Fatal("rotated sessions must be grouped")
	}
	id := items[1].(map[string]any)["id"]
	env.login(t, other, "other@example.org")
	signOut := func(client *http.Client, body any, want int) {
		t.Helper()
		status, _, _ := postJSON(t, client, env.server, "/api/v1/account/logins", body)
		if status != want {
			t.Fatalf("sign out %d want %d", status, want)
		}
	}
	signOut(other, map[string]any{"id": id}, 404)
	signOut(a, map[string]any{"id": items[0].(map[string]any)["id"]}, 400)
	signOut(a, map[string]any{"id": id}, 200)
	resume(b, 401)
	_, state := getJSON(t, b, env.server, "/api/v1/auth/session")
	if state["authenticated"] != false {
		t.Fatal("signed out device remains active")
	}
	login(b, false)
	signOut(a, map[string]any{"others": true}, 200)
	resume(a, 200)
	postJSON(t, a, env.server, "/api/v1/auth/forget", map[string]any{"browser": true})
	resume(a, 401)
}

func TestLegacySingleSessionRevokeForgetsResume(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	a, b := env.client(t), env.client(t)
	env.login(t, a, "fixture@example.org")
	remembered := env.loginRemember(t, b, "fixture@example.org")
	_, state := getJSON(t, b, env.server, "/api/v1/auth/session")
	session := state["principal"].(map[string]any)["sessionId"].(string)
	status, _, _ := postJSON(t, a, env.server, "/api/v1/auth/sessions/"+session+"/revoke", map[string]any{})
	if status != 200 {
		t.Fatalf("revoke status %d", status)
	}
	if status, _ := env.resume(t, b, remembered); status != 401 {
		t.Fatal("revoked session resumed")
	}
}
