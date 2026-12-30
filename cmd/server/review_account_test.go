package main

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

func TestReviewAccount(t *testing.T) {
	env := newEmailAuthTestServer(t, "boss@example.org")
	env.auth.reviewer = reviewAccount{email: "review@example.org", code: "246810"}
	client := env.client(t)
	login := func(email, code string) (int, map[string]any) {
		status, body, _ := postJSON(t, client, env.server, "/api/v1/auth/email-login", map[string]any{"email": email, "code": code})
		return status, body
	}
	if status, _ := login("review@example.org", "246810"); status == http.StatusOK {
		t.Fatal("the fixed code must be requested first")
	}
	for _, email := range []string{"review@example.org", "lin@example.org"} {
		if status, body, _ := postJSON(t, client, env.server, "/api/v1/auth/email-code", map[string]any{"email": email}); status != http.StatusOK {
			t.Fatalf("%s: %d %v", email, status, body)
		}
	}
	if message := env.mail.last(t); message.To != "lin@example.org" || message.Code == "246810" {
		t.Fatalf("unexpected mail to %s", message.To)
	}
	if status, _ := login("lin@example.org", "246810"); status != http.StatusUnauthorized {
		t.Fatalf("the fixed code opened another account: %d", status)
	}
	if status, body := login("review@example.org", "135791"); status != http.StatusUnauthorized || body["attemptsLeft"] != float64(4) {
		t.Fatalf("wrong code %d %v", status, body)
	}
	if status, body := login("review@example.org", "246810"); status != http.StatusOK || body["authenticated"] != true {
		t.Fatalf("review login %d %v", status, body)
	}
	_, session := getJSON(t, client, env.server, "/api/v1/auth/session")
	if principal, _ := session["principal"].(map[string]any); principal["role"] != "member" {
		t.Fatalf("role %v", principal["role"])
	}
	if status, _ := login("review@example.org", "246810"); status == http.StatusOK {
		t.Fatal("a code works only once per request")
	}
}

func TestReviewAccountEnvironment(t *testing.T) {
	file := filepath.Join(t.TempDir(), "code")
	if err := os.WriteFile(file, []byte("246810\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENFIELD_REVIEW_CODE_FILE", file)
	for _, test := range []struct {
		email, owner string
		ok           bool
	}{{"", "", true}, {"Review@example.org", "boss@example.org", true}, {"review@example.org", "", false},
		{"boss@example.org", "boss@example.org", false}, {"nobody", "boss@example.org", false}} {
		t.Setenv("OPENFIELD_REVIEW_EMAIL", test.email)
		account, err := reviewAccountFromEnvironment(test.owner)
		if (err == nil) != test.ok || test.ok && test.email != "" && account != (reviewAccount{"review@example.org", "246810"}) {
			t.Errorf("%q with owner %q: %v", test.email, test.owner, err)
		}
	}
}
