package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/mailer"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/webui"
)

func newConsoleFixture(t *testing.T) (*emailAuthTestServer, *adminConsole) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "console.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ctx := context.Background()
	if _, _, err := db.EnsureInstance(ctx, "Console fixture"); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory(nil)
	if err != nil {
		t.Fatal(err)
	}
	directory.RequireAuthentication()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	auth, err := newEmailAuthService(ctx, db, directory, logger, "", mailer.Config{}, false, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	mail := &fakeCodeMailer{queue: auth.mailQueue}
	auth.senderOverride = mail
	t.Cleanup(auth.mailQueue.active.Wait)
	var key [18]byte
	_, _ = rand.Read(key[:])
	console := &adminConsole{auth: auth, hub: relay.New(""), databasePath: path, setupCode: base64.RawURLEncoding.EncodeToString(key[:])}
	mux := http.NewServeMux()
	auth.registerRoutes(mux)
	registerTeamRoutes(mux, logger, db, directory)
	if err := console.register(mux); err != nil {
		t.Fatal(err)
	}
	mux.Handle("/", webui.Handler())
	srv := httptest.NewServer(securityHeaders(mux))
	t.Cleanup(srv.Close)
	return &emailAuthTestServer{server: srv, database: db, auth: auth, mail: mail, directory: directory}, console
}
func setupConsole(t *testing.T, e *emailAuthTestServer, c *adminConsole) *http.Client {
	t.Helper()
	owner := e.client(t)
	url := "/api/v1/admin/setup"
	request := map[string]any{"email": "owner@example.org", "setupCode": c.setupCode, "name": "Fixture", "origin": e.server.URL}
	if status, _, _ := postJSON(t, owner, e.server, url, request); status != 200 {
		t.Fatalf("setup start %d", status)
	}
	if status, _, _ := postJSON(t, owner, e.server, url, request); status != 429 {
		t.Fatalf("setup duplicate %d", status)
	}
	request["code"] = e.mail.last(t).Code
	if status, body, _ := postJSON(t, owner, e.server, url, request); status != 200 || body["authenticated"] != true {
		t.Fatalf("setup finish %d", status)
	}
	if status, _, _ := postJSON(t, owner, e.server, url, request); status != 410 {
		t.Fatal("setup reused")
	}
	return owner
}
func TestAdminSetupIsExclusive(t *testing.T) {
	t.Setenv("OPENFIELD_OFFICIAL_SERVICE", "")
	env, console := newConsoleFixture(t)
	guest := env.client(t)
	const path = "/api/v1/admin/setup"
	if status, v := getJSON(t, guest, env.server, path); status != 200 || v["required"] != true || len(v) != 1 {
		t.Fatal("not limited to setup")
	}
	if status, _, _ := postJSON(t, guest, env.server, "/api/v1/auth/email-code", map[string]any{"email": "member@example.org"}); status != 403 {
		t.Fatal("setup bypass")
	}
	if status, _, _ := postJSON(t, guest, env.server, path, map[string]any{"email": "member@example.org"}); status != 403 {
		t.Fatal("missing setup proof")
	}
	if status, _, _ := postJSON(t, guest, env.server, path, map[string]any{"email": "member@example.org", "setupCode": console.setupCode, "name": "x", "origin": "http://remote.invalid"}); status != 400 {
		t.Fatal("insecure origin")
	}
	owner := setupConsole(t, env, console)
	if status, v := getJSON(t, owner, env.server, path); status != 200 || v["required"] != false {
		t.Fatal("setup still enabled")
	}
	if status, view := getJSON(t, owner, env.server, "/api/v1/admin/auth-settings"); status != 200 || view["registration"] != "invite" {
		t.Fatal("owner or policy")
	}
	if status, _, _ := postJSON(t, guest, env.server, "/api/v1/auth/email-code", map[string]any{"email": "member@example.org"}); status != 403 {
		t.Fatal("unexpected open registration")
	}
	again := &adminConsole{auth: env.auth, hub: relay.New("")}
	if err := again.register(http.NewServeMux()); err != nil || env.auth.setupPending.Load() {
		t.Fatal("setup reopened")
	}
}

func TestOfficialSetupRequiresProofButAllowsRegistration(t *testing.T) {
	t.Setenv("OPENFIELD_OFFICIAL_SERVICE", "1")
	env, console := newConsoleFixture(t)
	guest := env.client(t)
	request := map[string]any{"email": "member@example.org"}
	send := func() int {
		status, _, _ := postJSON(t, guest, env.server, "/api/v1/auth/email-code", request)
		return status
	}
	if send() != 403 {
		t.Fatal("owner setup bypassed")
	}
	setupConsole(t, env, console)
	if send() != 200 {
		t.Fatal("expected open registration after official setup")
	}
}

func TestAdminConsolePermissionsAndInvitation(t *testing.T) {
	t.Setenv("OPENFIELD_INCOMPATIBLE_AGENT_VERSIONS", "0.1.0, 0.2.5-alpha, ,")
	env, console := newConsoleFixture(t)
	owner := setupConsole(t, env, console)
	const prefix = "/api/v1/admin/"
	post := func(client *http.Client, path string, body any, expected int) map[string]any {
		t.Helper()
		status, out, _ := postJSON(t, client, env.server, prefix+path, body)
		if status != expected {
			t.Fatalf("%s status %d, want %d", path, status, expected)
		}
		return out
	}
	guest := env.client(t)
	post(owner, "invite", map[string]any{"email": "u@example.org", "role": "owner"}, 400)
	guest.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	create := func(email, role string) *http.Client {
		t.Helper()
		result := post(owner, "invite", map[string]any{"email": email, "role": role}, 201)
		sent := env.mail.last(t)
		if sent.InvitationURL == "" || sent.InvitationURL != result["url"] || sent.Code != "" || sent.To != email {
			t.Fatal("invitation mail")
		}
		check := func(valid bool) {
			response, err := guest.Get(sent.InvitationURL)
			if err != nil {
				t.Fatal("request failed")
			}
			response.Body.Close()
			want := "/login?invite=expired"
			if valid {
				want = "/login?email=" + url.QueryEscape(email)
			}
			if response.StatusCode != 303 || response.Header.Get("Location") != want {
				t.Fatal("invitation redirect")
			}
		}
		check(true)
		user := env.client(t)
		env.login(t, user, email)
		check(false)
		return user
	}
	member := create("member@example.org", "member")
	admin := create("admin@example.org", "admin")
	for _, path := range []string{"system?modules=1", "directory?member=owner", "sessions", "logs"} {
		for client, want := range map[*http.Client]int{guest: 401, member: 403, owner: 200, admin: 200} {
			status, body := getJSON(t, client, env.server, prefix+path)
			if status != want {
				t.Fatalf("GET %s got %d, want %d", path, status, want)
			}
			if path == "directory?member=owner" && status == 200 && body["sessionCount"] != float64(1) {
				t.Fatal("owner logins")
			}
			if path == "directory?member=owner" && status == 200 {
				versions := body["incompatibleVersions"].([]any)
				if len(versions) != 2 || versions[0] != "0.1.0" || versions[1] != "0.2.5-alpha" || body["version"] != version {
					t.Fatal("incorrect build compatibility information")
				}
			}
		}
	}
	for _, path := range []string{"time-limits", "disconnect", "invite", "sign-out", "backup", "backup/verify"} {
		post(guest, path, map[string]any{}, 401)
		post(member, path, map[string]any{}, 403)
		req, _ := http.NewRequest("POST", env.server.URL+prefix+path, strings.NewReader("{}"))
		req.Header.Set("Origin", "https://other.invalid")
		if status, _, _ := doJSON(t, owner, req); status != 403 {
			t.Fatalf("%s accepted cross-origin", path)
		}
	}
	post(admin, "backup", map[string]any{}, 403)
	post(admin, "backup/verify", map[string]any{}, 403)
	post(admin, "sign-out", map[string]any{"userId": "owner"}, 403)
	post(admin, "disconnect", map[string]any{"deviceId": "unknown", "sessionId": "missing"}, 404)
	post(admin, "time-limits", timeCeilings{31, 10}, 400)
	post(admin, "time-limits", timeCeilings{15, 2}, 204)
	if console.ceilings != (timeCeilings{15, 2}) {
		t.Fatal("limits")
	}
	credential, err := env.database.UserCredentialByUsername(context.Background(), "member@example.org")
	if err != nil {
		t.Fatal(err)
	}
	post(admin, "sign-out", map[string]any{"userId": credential.UserID}, 204)
	if status, _ := getJSON(t, member, env.server, prefix+"system"); status != 401 {
		t.Fatal("sign-out ineffective")
	}
	if status, _ := getJSON(t, admin, env.server, prefix+"logs?days=400"); status != 400 {
		t.Fatal("unbounded logs")
	}
	if status, v := getJSON(t, admin, env.server, prefix+"logs"); status != 200 || len(v["events"].([]any)) < 3 {
		t.Fatal("missing admin events")
	}
}
func TestAdminBackupAndOfflineRestore(t *testing.T) {
	env, console := newConsoleFixture(t)
	owner := setupConsole(t, env, console)
	path := env.server.URL + "/api/v1/admin/backup"
	pass := make([]byte, 24)
	_, _ = rand.Read(pass)
	password := base64.RawURLEncoding.EncodeToString(pass)
	raw, _ := json.Marshal(map[string]string{"password": password})
	response, err := owner.Post(path, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || !bytes.HasPrefix(data, []byte("OFB1")) {
		t.Fatalf("backup %d", response.StatusCode)
	}
	verify := func(expected int) {
		var payload bytes.Buffer
		writer := multipart.NewWriter(&payload)
		_ = writer.WriteField("password", password)
		file, _ := writer.CreateFormFile("backup", "fixture.ofb")
		_, _ = file.Write(data)
		_ = writer.Close()
		req, _ := http.NewRequest(http.MethodPost, path+"/verify", &payload)
		req.Header.Set("Content-Type", writer.FormDataContentType())
		status, out, _ := doJSON(t, owner, req)
		if status != expected || status == 200 && out["users"] != float64(1) {
			t.Fatalf("verify %d", status)
		}
	}
	verify(200)
	folder := t.TempDir()
	backup := filepath.Join(folder, "fixture.ofb")
	target := filepath.Join(folder, "new.db")
	if err := os.WriteFile(backup, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := restoreOffline(backup, target, strings.NewReader(password+"\n")); err != nil {
		t.Fatal(err)
	}
	if info, err := store.InspectDatabase(context.Background(), target); err != nil || info.Users != 1 {
		t.Fatal("restore")
	}
	data[len(data)-1] ^= 1
	verify(400)
}
func TestAdminShellEmbedded(t *testing.T) {
	handler := securityHeaders(webui.Handler())
	for _, path := range []string{"setup", "setup/check", "", "members", "members/invite", "members/owner", "devices", "devices/fixture", "sessions", "logs", "network", "security", "clients", "maintenance", "about", "admin.js", "admin.css"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest("GET", "/admin/"+path, nil))
		body := response.Body.String()
		if response.Code != 200 || len(body) == 0 || !strings.Contains(response.Header().Get("Content-Security-Policy"), "script-src 'self'") {
			t.Fatal(path)
		}
		if !strings.HasPrefix(path, "admin.") && (!strings.Contains(body, "/admin/admin.js") || strings.Contains(body, "<script>")) {
			t.Fatal(path)
		}
	}
}
func TestAdminEventSelection(t *testing.T) {
	env, console := newConsoleFixture(t)
	owner := setupConsole(t, env, console)
	ctx := context.Background()
	for _, action := range []string{"session.start", "session.end", "auth.login", "assist_invite.lock"} {
		outcome := "success"
		if action == "assist_invite.lock" {
			outcome = "denied"
		}
		if err := env.database.RecordAudit(ctx, store.AuditEvent{ActorType: "viewer", ActorID: "test", Action: action, TargetType: "device", TargetID: "local", OccurredAt: time.Now(), Outcome: outcome, Metadata: map[string]any{"transport": "webrtc", "private": "fixture-omitted"}}); err != nil {
			t.Fatal(err)
		}
	}
	status, v := getJSON(t, owner, env.server, "/api/v1/admin/logs")
	raw, _ := json.Marshal(v)
	if status != 200 || len(v["events"].([]any)) != 3 || strings.Contains(string(raw), "fixture-omitted") {
		t.Fatal("selection or disclosure")
	}
	totals, err := env.database.ConsoleSummary(ctx)
	// Sessions from before routes were recorded do not count.
	if err != nil || totals.Today != 1 || totals.Sessions != 0 {
		t.Fatalf("summary %+v %v", totals, err)
	}
	recorder := &storeAgentAuthorizer{database: env.database, logger: slog.Default()}
	for _, metrics := range []protocol.SessionMetrics{
		{Route: "relay", Duration: 100, EverDirect: true, DirectSeconds: 60, RouteReason: "slow_direct"},
		{Route: "direct", Duration: 50, EverDirect: true, DirectSeconds: 48},
		{Route: "turn", Duration: 30, TURNSeconds: 25, RouteReason: "connect_failed"},
		{Route: "relay", Duration: 900, RouteReason: "relay_only"},
		{Route: "relay", Duration: 14, RouteReason: "connect_failed"},
	} {
		recorder.RecordRelayEvent(ctx, relay.RelayEvent{Action: "session.end", DeviceID: "local", SessionID: "s", ViewerID: "v", Outcome: "success", SessionMetrics: metrics})
	}
	totals, err = env.database.ConsoleSummary(ctx)
	if err != nil || totals.Sessions != 3 || totals.Direct != 2 || totals.Seconds != 180 || totals.DirectSeconds != 108 ||
		len(totals.Reasons) != 2 || totals.Reasons["slow_direct"] != 1 || totals.Reasons["connect_failed"] != 1 {
		t.Fatalf("route summary %+v %v", totals, err)
	}
}
func TestAdminVersionBackup(t *testing.T) {
	directory := t.TempDir()
	db, file := filepath.Join(directory, "upgrade.db"), filepath.Join(directory, "password")
	pass := make([]byte, 24)
	_, _ = rand.Read(pass)
	if err := os.WriteFile(file, []byte(base64.RawURLEncoding.EncodeToString(pass)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := protectUpgrade(db, file, "first"); err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	database.EnsureInstance(context.Background(), "Example")
	if err = database.Close(); err != nil {
		t.Fatal(err)
	}
	if err := protectUpgrade(db, file, "first"); err != nil {
		t.Fatal(err)
	}
	if err := protectUpgrade(db, file, "second"); err != nil {
		t.Fatal(err)
	}
	if err := protectUpgrade(db, file, "second"); err != nil {
		t.Fatal(err)
	}
	if backups, err := filepath.Glob(db + ".before-*.ofb"); err != nil || len(backups) != 1 {
		t.Fatal("version change must back up once")
	}
}

func TestAdminResumeCannotChangeRole(t *testing.T) {
	env, c := newConsoleFixture(t)
	owner := setupConsole(t, env, c)
	ctx := context.Background()
	email := "operator@example.org"
	_, _, err := env.database.CreateTeamInvitation(ctx, "owner", email, "Operator", "member", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	member := env.client(t)
	env.login(t, member, email)
	user, err := env.database.UserCredentialByUsername(ctx, email)
	if err != nil {
		t.Fatal(err)
	}
	token, err := env.database.IssueResumeToken(ctx, "owner", "test")
	if err != nil {
		t.Fatal(err)
	}
	resumed := env.client(t)
	if status, _, _ := postJSON(t, resumed, env.server, "/api/v1/auth/resume", map[string]string{"token": token}); status != 200 {
		t.Fatalf("resume %d", status)
	}
	mutation := map[string]any{"displayName": "Operator", "role": "admin", "disabled": false, "expectedDisplayName": "Operator", "expectedRole": "member", "expectedDisabled": false, "expectedSecurityResetRequired": false}
	path := "/api/v1/team/users/" + user.UserID
	if status, _, _ := postJSON(t, resumed, env.server, path, mutation); status != http.StatusPreconditionRequired {
		t.Fatalf("role mutation after resume %d", status)
	}
	if status, _, _ := postJSON(t, owner, env.server, path, mutation); status != 200 {
		t.Fatalf("role mutation with email auth %d", status)
	}
}
