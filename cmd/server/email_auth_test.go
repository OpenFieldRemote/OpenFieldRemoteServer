package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/mailer"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

type fakeCodeMailer struct {
	mu       sync.Mutex
	messages []mailer.Message
	fail     bool
	queue    *mailQueue
}

func (f *fakeCodeMailer) SendCode(_ context.Context, message mailer.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return io.ErrUnexpectedEOF
	}
	f.messages = append(f.messages, message)
	return nil
}

func (f *fakeCodeMailer) last(t *testing.T) mailer.Message {
	t.Helper()
	if f.queue != nil {
		f.queue.active.Wait()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.messages) == 0 {
		t.Fatal("no mail sent")
	}
	return f.messages[len(f.messages)-1]
}

type emailAuthTestServer struct {
	server    *httptest.Server
	database  *store.Store
	directory *identity.Directory
	auth      *emailAuthService
	mail      *fakeCodeMailer
}

func newEmailAuthTestServer(t *testing.T, ownerEmail string) *emailAuthTestServer {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "srv-email-auth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	directory, err := identity.NewDirectory(nil)
	if err != nil {
		t.Fatal(err)
	}
	directory.RequireAuthentication()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	auth, err := newEmailAuthService(context.Background(), database, directory, logger, ownerEmail, mailer.Config{}, false,
		func() string { return "测试服务器" }, nil)
	if err != nil {
		t.Fatal(err)
	}
	auth.mailQueue.retryDelay = time.Millisecond
	mail := &fakeCodeMailer{queue: auth.mailQueue}
	t.Cleanup(auth.mailQueue.active.Wait)
	auth.senderOverride = mail
	mux := http.NewServeMux()
	auth.registerRoutes(mux)
	mux.HandleFunc("/api/v1/auth/session", getOnly(authSessionStatusHandler(directory)))
	sessions := revokeResumeTokensOnSignOutEverywhere(authSessionsHandler(directory, nil, nil), directory, database)
	mux.HandleFunc("/api/v1/auth/sessions", sessions)
	mux.HandleFunc("/api/v1/auth/sessions/", sessions)
	mux.HandleFunc("/api/v1/server-info", getOnly(serverInfoHandler(auth, "ab12", func() string { return "测试服务器" })))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return &emailAuthTestServer{server: server, database: database, directory: directory, auth: auth, mail: mail}
}

func (s *emailAuthTestServer) client(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar}
}

func postJSON(t *testing.T, client *http.Client, server *httptest.Server, path string, body any) (int, map[string]any, http.Header) {
	t.Helper()
	payload, _ := json.Marshal(body)
	request, _ := http.NewRequest(http.MethodPost, server.URL+path, bytes.NewReader(payload))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", server.URL)
	return doJSON(t, client, request)
}

func doJSON(t *testing.T, client *http.Client, request *http.Request) (int, map[string]any, http.Header) {
	t.Helper()
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var decoded map[string]any
	_ = json.NewDecoder(response.Body).Decode(&decoded)
	return response.StatusCode, decoded, response.Header
}

func getJSON(t *testing.T, client *http.Client, server *httptest.Server, path string) (int, map[string]any) {
	t.Helper()
	request, _ := http.NewRequest(http.MethodGet, server.URL+path, nil)
	status, body, _ := doJSON(t, client, request)
	return status, body
}

func (s *emailAuthTestServer) login(t *testing.T, client *http.Client, email string) map[string]any {
	t.Helper()
	status, body, _ := postJSON(t, client, s.server, "/api/v1/auth/email-code", map[string]any{"email": email, "locale": "en-US"})
	if status != http.StatusOK || body["sent"] != true {
		t.Fatalf("email-code %d %v", status, body)
	}
	code := s.mail.last(t).Code
	status, body, _ = postJSON(t, client, s.server, "/api/v1/auth/email-login", map[string]any{"email": email, "code": code, "clientName": "OpenFieldRemote macOS"})
	if status != http.StatusOK || body["authenticated"] != true {
		t.Fatalf("email-login %d %v", status, body)
	}
	return body
}

func TestEmailCodeLoginEndToEnd(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	client := env.client(t)
	status, session := getJSON(t, client, env.server, "/api/v1/auth/session")
	if status != http.StatusOK || session["required"] != true || session["authenticated"] != false {
		t.Fatalf("anonymous session %d %v", status, session)
	}
	status, body, _ := postJSON(t, client, env.server, "/api/v1/auth/email-code", map[string]any{"email": "Lin@Example.org", "locale": "zh-CN"})
	if status != http.StatusOK || body["sent"] != true || body["expiresIn"] != float64(600) || body["resendAfter"] != float64(60) {
		t.Fatalf("email-code %d %v", status, body)
	}
	message := env.mail.last(t)
	if message.To != "lin@example.org" || message.Locale != "zh-CN" || !regexp.MustCompile(`^[0-9]{6}$`).MatchString(message.Code) ||
		message.Instance != "测试服务器" || message.Minutes != 10 {
		t.Fatalf("unexpected mail %+v", message)
	}
	status, body, _ = postJSON(t, client, env.server, "/api/v1/auth/email-code", map[string]any{"email": "lin@example.org"})
	if status != http.StatusTooManyRequests || body["error"] != "rate_limited" || body["retryAfter"].(float64) < 1 {
		t.Fatalf("resend limit %d %v", status, body)
	}
	wrong := "000000"
	if message.Code == wrong {
		wrong = "111111"
	}
	status, body, _ = postJSON(t, client, env.server, "/api/v1/auth/email-login", map[string]any{"email": "lin@example.org", "code": wrong})
	if status != http.StatusUnauthorized || body["error"] != "invalid_code" || body["attemptsLeft"] != float64(4) {
		t.Fatalf("wrong code %d %v", status, body)
	}
	status, body, headers := postJSON(t, client, env.server, "/api/v1/auth/email-login", map[string]any{
		"email": "lin@example.org", "code": message.Code, "clientName": "OpenFieldRemote macOS"})
	if status != http.StatusOK || body["authenticated"] != true || body["newAccount"] != true || body["email"] != "lin@example.org" {
		t.Fatalf("email-login %d %v", status, body)
	}
	if cookie := headers.Get("Set-Cookie"); !regexp.MustCompile(`^openfield_session=[^;]+;.*HttpOnly`).MatchString(cookie) {
		t.Fatalf("session cookie %q", cookie)
	}
	status, session = getJSON(t, client, env.server, "/api/v1/auth/session")
	principal, _ := session["principal"].(map[string]any)
	if status != http.StatusOK || session["authenticated"] != true || session["user"] != "lin@example.org" ||
		principal["role"] != "owner" || principal["userId"] != "owner" || principal["displayName"] != "lin" {
		t.Fatalf("authenticated session %d %v", status, session)
	}
	// The code is single use.
	status, body, _ = postJSON(t, env.client(t), env.server, "/api/v1/auth/email-login", map[string]any{"email": "lin@example.org", "code": message.Code})
	if status != http.StatusUnauthorized || body["error"] != "invalid_code" {
		t.Fatalf("code reuse %d %v", status, body)
	}
	// Login marks the session as recently authenticated.
	status, reauth := getJSON(t, client, env.server, "/api/v1/auth/reauth")
	if recent, _ := reauth["reauthentication"].(map[string]any); status != http.StatusOK || recent["recent"] != true || recent["method"] != "email" {
		t.Fatalf("reauth status %d %v", status, reauth)
	}
	// A second email becomes a member; the returning owner is not new.
	second := env.client(t)
	if body := env.login(t, second, "guest@example.org"); body["newAccount"] != true {
		t.Fatalf("guest %v", body)
	}
	_, session = getJSON(t, second, env.server, "/api/v1/auth/session")
	if principal, _ := session["principal"].(map[string]any); principal["role"] != "member" {
		t.Fatalf("guest role %v", session)
	}
	time.Sleep(0)
	if body := env.login(t, env.client(t), "Lin@example.org"); body["newAccount"] != false {
		t.Fatalf("returning owner %v", body)
	}
}

func TestEmailCodeLockAndExpiry(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	client := env.client(t)
	status, _, _ := postJSON(t, client, env.server, "/api/v1/auth/email-code", map[string]any{"email": "a@example.org"})
	if status != http.StatusOK {
		t.Fatal(status)
	}
	code := env.mail.last(t).Code
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	for i := 0; i < 4; i++ {
		postJSON(t, client, env.server, "/api/v1/auth/email-login", map[string]any{"email": "a@example.org", "code": wrong})
	}
	status, body, headers := postJSON(t, client, env.server, "/api/v1/auth/email-login", map[string]any{"email": "a@example.org", "code": wrong})
	if status != http.StatusLocked || body["error"] != "locked" || body["retryAfter"] != float64(900) || headers.Get("Retry-After") != "900" {
		t.Fatalf("lock %d %v", status, body)
	}
	status, body, _ = postJSON(t, client, env.server, "/api/v1/auth/email-login", map[string]any{"email": "a@example.org", "code": code})
	if status != http.StatusLocked {
		t.Fatalf("locked correct code %d %v", status, body)
	}
	status, body, _ = postJSON(t, client, env.server, "/api/v1/auth/email-code", map[string]any{"email": "a@example.org"})
	if status != http.StatusTooManyRequests || body["error"] != "rate_limited" {
		t.Fatalf("send while locked %d %v", status, body)
	}
	// Expiry: store a code whose TTL already elapsed.
	expired := emailCodeLimits
	expired.TTL = time.Nanosecond
	if err := env.database.IssueEmailCode(context.Background(), store.EmailCodeIssue{
		Email: "b@example.org", RemoteIP: "192.0.2.9", CodeHash: env.auth.codeHash("b@example.org", "123456"), Limits: expired,
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	status, body, _ = postJSON(t, client, env.server, "/api/v1/auth/email-login", map[string]any{"email": "b@example.org", "code": "123456"})
	if status != http.StatusGone || body["error"] != "code_expired" {
		t.Fatalf("expired %d %v", status, body)
	}
}

func TestEmailCodeInputValidationAndMailErrors(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	client := env.client(t)
	for _, email := range []string{"", "nope", "a@b", "中文@example.org"} {
		status, body, _ := postJSON(t, client, env.server, "/api/v1/auth/email-code", map[string]any{"email": email})
		if status != http.StatusBadRequest || body["error"] != "invalid_email" {
			t.Fatalf("email %q: %d %v", email, status, body)
		}
	}
	request, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/email-code", bytes.NewReader([]byte(`{"email":"a@example.org"}`)))
	request.Header.Set("Origin", "https://evil.example")
	if status, _, _ := doJSON(t, client, request); status != http.StatusForbidden {
		t.Fatalf("cross-origin %d", status)
	}
	env.mail.fail = true
	status, body, _ := postJSON(t, client, env.server, "/api/v1/auth/email-code", map[string]any{"email": "a@example.org"})
	if status != http.StatusOK || body["queued"] != true {
		t.Fatalf("mail was not queued %d %v", status, body)
	}
	env.auth.mailQueue.active.Wait()
	env.mail.fail = false
	// A failed delivery releases the resend interval.
	if status, _, _ := postJSON(t, client, env.server, "/api/v1/auth/email-code", map[string]any{"email": "a@example.org"}); status != http.StatusOK {
		t.Fatalf("retry after failed delivery %d", status)
	}
	env.auth.senderOverride = nil
	status, body, _ = postJSON(t, client, env.server, "/api/v1/auth/email-code", map[string]any{"email": "c@example.org"})
	if status != http.StatusServiceUnavailable || body["error"] != "mail_unavailable" {
		t.Fatalf("no mailer %d %v", status, body)
	}
}

func TestRegistrationPolicy(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	ctx := context.Background()
	owner := env.client(t)
	env.login(t, owner, "boss@corp.example")
	setPolicy := func(policy string, domains string) {
		if err := env.database.SetSettings(ctx, map[string]string{settingRegistrationPolicy: policy, settingRegistrationDomains: domains}); err != nil {
			t.Fatal(err)
		}
	}
	sendStatus := func(email string) (int, map[string]any) {
		status, body, _ := postJSON(t, env.client(t), env.server, "/api/v1/auth/email-code", map[string]any{"email": email})
		return status, body
	}
	setPolicy(registrationInvite, "")
	if status, body := sendStatus("stranger@example.org"); status != http.StatusForbidden || body["error"] != "registration_closed" {
		t.Fatalf("invite policy stranger %d %v", status, body)
	}
	if _, _, err := env.database.CreateTeamInvitation(ctx, "owner", "invited@example.org", "受邀成员", "member", time.Hour); err != nil {
		t.Fatal(err)
	}
	if status, _ := sendStatus("invited@example.org"); status != http.StatusOK {
		t.Fatalf("invited email %d", status)
	}
	// The existing account can always sign in.
	if body := env.login(t, env.client(t), "boss@corp.example"); body["newAccount"] != false {
		t.Fatal(body)
	}
	setPolicy(registrationDomain, "corp.example,other.example")
	if status, _ := sendStatus("dev@corp.example"); status != http.StatusOK {
		t.Fatalf("allowed domain %d", status)
	}
	if status, body := sendStatus("dev@sub.corp.example"); status != http.StatusForbidden || body["error"] != "registration_closed" {
		t.Fatalf("subdomain must not match %d %v", status, body)
	}
	setPolicy(registrationOpen, "")
	if status, _ := sendStatus("anyone@example.net"); status != http.StatusOK {
		t.Fatalf("open %d", status)
	}
	// Disabled accounts cannot request codes.
	guest := env.client(t)
	env.login(t, guest, "guest@example.org")
	credential, err := env.database.UserCredentialByUsername(ctx, "guest@example.org")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.database.UpdateUser(ctx, credential.UserID, "guest", "member", true); err != nil {
		t.Fatal(err)
	}
	if status, body := sendStatus("guest@example.org"); status != http.StatusForbidden || body["error"] != "account_disabled" {
		t.Fatalf("disabled %d %v", status, body)
	}
}

func TestRegistrationPolicyBootstrapAndConfiguredOwner(t *testing.T) {
	env := newEmailAuthTestServer(t, "boss@example.org")
	if err := env.database.SetSettings(context.Background(), map[string]string{settingRegistrationPolicy: registrationInvite}); err != nil {
		t.Fatal(err)
	}
	status, body, _ := postJSON(t, env.client(t), env.server, "/api/v1/auth/email-code", map[string]any{"email": "first@example.org"})
	if status != http.StatusForbidden || body["error"] != "registration_closed" {
		t.Fatalf("configured owner should not let a stranger bootstrap: %d %v", status, body)
	}
	client := env.client(t)
	env.login(t, client, "boss@example.org")
	_, session := getJSON(t, client, env.server, "/api/v1/auth/session")
	if principal, _ := session["principal"].(map[string]any); principal["role"] != "owner" {
		t.Fatalf("configured owner role %v", session)
	}
}

func TestServerInfoAndFingerprint(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	status, body := getJSON(t, env.client(t), env.server, "/api/v1/server-info")
	if status != http.StatusOK || body["name"] != "测试服务器" || body["version"] != version || body["fingerprint"] != "ab12" ||
		body["registration"] != "open" || body["mail"] != true {
		t.Fatalf("server-info %d %v", status, body)
	}
	certificate := []byte("leaf certificate der")
	digest := sha256.Sum256(certificate)
	if got := serverFingerprint(nil, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{certificate}}}}); got != hex.EncodeToString(digest[:]) {
		t.Fatalf("tls fingerprint %q", got)
	}
	if serverFingerprint(nil, nil) != "" {
		t.Fatal("no identity should give empty fingerprint")
	}
}

func TestAdminAuthSettingsAndReauth(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	owner := env.client(t)
	env.login(t, owner, "boss@example.org")
	status, settings := getJSON(t, owner, env.server, "/api/v1/admin/auth-settings")
	if status != http.StatusOK || settings["registration"] != "open" {
		t.Fatalf("settings %d %v", status, settings)
	}
	put := func(client *http.Client, body any) (int, map[string]any) {
		payload, _ := json.Marshal(body)
		request, _ := http.NewRequest(http.MethodPut, env.server.URL+"/api/v1/admin/auth-settings", bytes.NewReader(payload))
		request.Header.Set("Origin", env.server.URL)
		status, decoded, _ := doJSON(t, client, request)
		return status, decoded
	}
	status, settings = put(owner, map[string]any{
		"registration": "domain", "domains": []string{"@Example.org", "example.org"},
		"smtp": map[string]any{"host": "smtp.example.org", "port": 465, "username": "mailer", "password": "app-secret", "from": "no-reply@example.org"},
	})
	smtpView, _ := settings["smtp"].(map[string]any)
	if status != http.StatusOK || settings["registration"] != "domain" || len(settings["domains"].([]any)) != 1 ||
		smtpView["tls"] != "tls" || smtpView["passwordSet"] != true || smtpView["source"] != "admin" {
		t.Fatalf("put settings %d %v", status, settings)
	}
	if raw, _ := json.Marshal(settings); bytes.Contains(raw, []byte("app-secret")) {
		t.Fatal("SMTP password must never be returned")
	}
	// Omitting the password keeps it.
	status, settings = put(owner, map[string]any{"smtp": map[string]any{"host": "smtp.example.org", "port": 587, "from": "no-reply@example.org", "username": "mailer"}})
	smtpView, _ = settings["smtp"].(map[string]any)
	if stored, _, _ := env.database.Setting(context.Background(), settingSMTPPassword); status != http.StatusOK || smtpView["passwordSet"] != true || stored != "app-secret" {
		t.Fatalf("password should be kept %d %v", status, settings)
	}
	if status, _ := put(owner, map[string]any{"registration": "domain", "domains": []string{}}); status != http.StatusBadRequest {
		t.Fatalf("domain policy without domains %d", status)
	}
	if status, _ := put(owner, map[string]any{"registration": "everyone"}); status != http.StatusBadRequest {
		t.Fatalf("invalid policy %d", status)
	}
	// Members cannot read settings.
	member := env.client(t)
	if err := env.database.SetSettings(context.Background(), map[string]string{settingRegistrationPolicy: registrationOpen}); err != nil {
		t.Fatal(err)
	}
	env.login(t, member, "member@example.net")
	if status, _ := getJSON(t, member, env.server, "/api/v1/admin/auth-settings"); status != http.StatusForbidden {
		t.Fatalf("member settings %d", status)
	}
	// Test mail goes to the signed-in admin.
	status, body, _ := postJSON(t, owner, env.server, "/api/v1/admin/test-mail", map[string]any{"locale": "en-US"})
	if status != http.StatusOK || body["to"] != "boss@example.org" || env.mail.last(t).To != "boss@example.org" {
		t.Fatalf("test mail %d %v", status, body)
	}
	// Email step-up: send a code to the current account and confirm it.
	status, body, _ = postJSON(t, owner, env.server, "/api/v1/auth/reauth/email-code", map[string]any{})
	if status != http.StatusOK || body["sent"] != true {
		t.Fatalf("reauth code %d %v", status, body)
	}
	status, body, _ = postJSON(t, owner, env.server, "/api/v1/auth/reauth/email", map[string]any{"code": env.mail.last(t).Code})
	if recent, _ := body["reauthentication"].(map[string]any); status != http.StatusOK || recent["method"] != "email" {
		t.Fatalf("reauth confirm %d %v", status, body)
	}
	if status, _, _ := postJSON(t, env.client(t), env.server, "/api/v1/auth/reauth/email-code", map[string]any{}); status != http.StatusUnauthorized {
		t.Fatalf("anonymous reauth %d", status)
	}
}

func TestAdminAuthSettingsRequireRecentAuthentication(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	owner := env.client(t)
	env.login(t, owner, "boss@example.org")
	// Drop the login step-up by issuing a session without marking it.
	token, _, err := env.directory.AuthenticateExternalForUser("owner", "127.0.0.1", "test", func() (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	request, _ := http.NewRequest(http.MethodPut, env.server.URL+"/api/v1/admin/auth-settings", bytes.NewReader([]byte(`{"registration":"invite"}`)))
	request.Header.Set("Origin", env.server.URL)
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	status, body, _ := doJSON(t, http.DefaultClient, request)
	if status != http.StatusPreconditionRequired || body["code"] != "recent_authentication_required" {
		t.Fatalf("stale session %d %v", status, body)
	}
}
