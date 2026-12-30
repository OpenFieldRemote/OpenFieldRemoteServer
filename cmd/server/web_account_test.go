package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func accountPost(t *testing.T, env *emailAuthTestServer, client *http.Client, op string, body any, want int) map[string]any {
	t.Helper()
	status, result, _ := postJSON(t, client, env.server, "/api/v1/account/"+op, body)
	if status != want {
		t.Fatalf("%s status %d want %d: %v", op, status, want, result["error"])
	}
	return result
}

func TestAccountEmailProofAndRoleBoundaries(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	owner, member, anon := env.client(t), env.client(t), env.client(t)
	for _, op := range []string{"name", "current-code", "current", "email-code", "email", "erase-code", "erase", "logins"} {
		accountPost(t, env, anon, op, map[string]string{}, 401)
	}
	env.login(t, owner, "admin@example.org")
	env.login(t, member, "member@example.org")
	post := func(client *http.Client, op string, body map[string]string, want int) map[string]any {
		t.Helper()
		return accountPost(t, env, client, op, body, want)
	}
	post(member, "name", map[string]string{"name": " "}, 400)
	post(owner, "name", map[string]string{"name": " Lin "}, 200)
	_, state := getJSON(t, owner, env.server, "/api/v1/auth/session")
	if state["principal"].(map[string]any)["displayName"] != "Lin" {
		t.Fatal("principal not updated")
	}
	dest := map[string]string{"email": "new@example.org"}
	post(member, "email-code", dest, 428)
	post(member, "current-code", map[string]string{}, 200)
	code := env.mail.last(t).Code
	post(member, "current", map[string]string{"code": "wrong"}, 401)
	post(member, "current", map[string]string{"code": code}, 200)
	post(member, "email-code", map[string]string{"email": "admin@example.org"}, 409)
	post(member, "email-code", dest, 200)
	dest["code"] = env.mail.last(t).Code
	post(member, "email", dest, 200)
	if msg := env.mail.last(t); !msg.EmailChanged || msg.To != "member@example.org" {
		t.Fatal("no change notice")
	}
	post(member, "email", dest, 428)
	_, state = getJSON(t, member, env.server, "/api/v1/auth/session")
	if state["user"] != "new@example.org" {
		t.Fatal("email mismatch")
	}
	userID := state["principal"].(map[string]any)["userId"].(string)
	post(member, "email-code", map[string]string{"email": "other@example.org", "userId": "owner"}, 403)
	post(member, "name", map[string]string{"name": "other", "userId": "owner"}, 403)
	adminChange := map[string]string{"email": "member2@example.org", "userId": userID}
	post(owner, "email-code", adminChange, 200)
	adminChange["code"] = env.mail.last(t).Code
	post(owner, "email", adminChange, 200)
	_, state = getJSON(t, member, env.server, "/api/v1/auth/session")
	if state["authenticated"] != false {
		t.Fatal("admin email change must invalidate old logins")
	}
	// With a device the account is a way into someone's computer.
	if err := addOwnDevice(context.Background(), env.database, userID, store.Device{ID: "member-mac", Name: "Mac", Platform: "darwin", Version: "test", PublicKey: []byte("member-key")}); err != nil {
		t.Fatal(err)
	}
	adminChange = map[string]string{"email": "member3@example.org", "userId": userID}
	post(owner, "email-code", adminChange, 200)
	adminChange["code"] = env.mail.last(t).Code
	if result := post(owner, "email", adminChange, 403); result["error"] != "account_has_devices" {
		t.Fatalf("takeover error: %v", result["error"])
	}
}

func TestVerifiedOwnerChangePreservesStartupGuard(t *testing.T) {
	const configured = "initial@example.org"
	env := newEmailAuthTestServer(t, configured)
	owner := env.client(t)
	env.login(t, owner, configured)
	for _, address := range []string{"next@example.org", "updated@example.org", configured} {
		accountPost(t, env, owner, "current-code", map[string]string{}, 200)
		accountPost(t, env, owner, "current", map[string]string{"code": env.mail.last(t).Code}, 200)
		dest := map[string]string{"email": address}
		accountPost(t, env, owner, "email-code", dest, 200)
		dest["code"] = env.mail.last(t).Code
		accountPost(t, env, owner, "email", dest, 200)
		ctx := context.Background()
		cred, err := env.database.OwnerCredential(ctx)
		if err != nil || cred.Username != address || !env.database.OwnerEmailMatches(ctx, configured, cred.Username) {
			t.Fatal("verified change would prevent server restart")
		}
		if env.database.OwnerEmailMatches(ctx, "unrelated@example.org", cred.Username) ||
			env.database.OwnerEmailMatches(ctx, configured, "unverified@example.org") {
			t.Fatal("accepted unrelated owner configuration")
		}
	}
}

func TestVerifiedSelfErasureOnlyOnOfficialService(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	owner, member := env.client(t), env.client(t)
	env.login(t, owner, "admin@example.org")
	token := env.loginRemember(t, member, "member@example.org")
	t.Setenv("OPENFIELD_OFFICIAL_SERVICE", "")
	accountPost(t, env, member, "erase-code", map[string]string{}, 403)
	t.Setenv("OPENFIELD_OFFICIAL_SERVICE", "1")
	accountPost(t, env, owner, "erase-code", map[string]string{}, 403)
	accountPost(t, env, member, "erase-code", map[string]string{}, 200)
	code := env.mail.last(t).Code
	accountPost(t, env, member, "erase", map[string]string{"code": "bad"}, 401)
	accountPost(t, env, member, "erase", map[string]string{"code": code}, 200)
	if status, _ := env.resume(t, member, token); status != 401 {
		t.Fatal("erased member resumed")
	}
	status, err := env.database.EmailAccountStatus(context.Background(), "member@example.org")
	if err != nil || status.Exists {
		t.Fatal("email not released")
	}
}

func TestConnectionHistoryIsPersonal(t *testing.T) {
	ctx := context.Background()
	env := newEmailAuthTestServer(t, "")
	owner, member := env.client(t), env.client(t)
	env.login(t, owner, "admin@example.org")
	env.login(t, member, "member@example.org")
	_, state := getJSON(t, member, env.server, "/api/v1/auth/session")
	uid := state["principal"].(map[string]any)["userId"].(string)
	db := env.database
	token, _, err := db.CreateEnrollmentToken(ctx, uid, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.AuthorizeDevice(ctx, store.Device{ID: "unit-device", Name: "Office", Platform: "darwin", Version: "test", PublicKey: []byte("demo")}, token, false); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"session.start", "session.end", "assist_invite.redeem"} {
		outcome := "success"
		if strings.HasPrefix(action, "assist") {
			outcome = "denied"
		}
		err = db.RecordAudit(ctx, store.AuditEvent{ActorType: "viewer", ActorID: "fixture", TargetType: "device", TargetID: "unit-device", Action: action, Outcome: outcome, Metadata: map[string]any{"sessionId": "fixture", "transport": "relay", "endReason": "host_disconnect"}})
		if err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(connectionHistoryHandler(env.directory, db, nil))
	defer srv.Close()
	_, body := getJSON(t, member, srv, "/?filter=in")
	events := body["events"].([]any)
	if len(events) != 2 || events[0].(map[string]any)["result"] != "invalid_code" || events[1].(map[string]any)["reason"] != "host_disconnect" || events[1].(map[string]any)["sessionId"] != nil {
		t.Fatal("wrong history projection")
	}
	for _, tt := range []struct {
		c           *http.Client
		path        string
		want, count int
	}{{owner, "/", 200, 0}, {member, "/?filter=out", 200, 0}, {member, "/?filter=failed", 200, 1}, {member, "/?days=-1", 400, 0}, {env.client(t), "/", 401, 0}} {
		status, body := getJSON(t, tt.c, srv, tt.path)
		if status != tt.want || status == 200 && len(body["events"].([]any)) != tt.count {
			t.Fatalf("unexpected history %d", status)
		}
	}
}
