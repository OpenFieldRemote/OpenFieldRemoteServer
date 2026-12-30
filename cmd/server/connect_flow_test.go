package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/webui"
)

// Flow A server rule: the account attestation forwarded to the host is the
// user's effective access, and only for that user's own, unrevoked key.
func TestAccountViewerAttestationForSameAccountOneTap(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	owner, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	alice, _ := identity.DeriveCredential("user-connect-alice", "alice", "Alice", "member", "alice connect password")
	bob, _ := identity.DeriveCredential("user-connect-bob", "bob", "Bob", "member", "bob connect password")
	for _, user := range []identity.Credential{alice, bob} {
		if _, err := database.CreateUser(ctx, user, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := database.AuthorizeDevice(ctx, store.Device{ID: "connect-mac", Name: "Mac", Platform: "darwin", Version: "test", PublicKey: []byte("connect-device-key")}, "", true); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserDeviceAccess(ctx, alice.UserID, "connect-mac", store.AccessControl, "owner"); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserDeviceAccess(ctx, bob.UserID, "connect-mac", store.AccessView, "owner"); err != nil {
		t.Fatal(err)
	}
	aliceKey, _, _ := ed25519.GenerateKey(rand.Reader)
	bobKey, _, _ := ed25519.GenerateKey(rand.Reader)
	aliceViewer := store.ViewerIdentity{ID: "ofr-alice-install", Name: "Alice Mac", PublicKey: aliceKey}
	bobViewer := store.ViewerIdentity{ID: "ofr-bob-install", Name: "Bob Mac", PublicKey: bobKey}
	if _, _, err := database.RegisterViewerIdentityForUser(ctx, alice.UserID, aliceViewer); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.RegisterViewerIdentityForUser(ctx, bob.UserID, bobViewer); err != nil {
		t.Fatal(err)
	}
	request := relay.AccountViewerRequest{DeviceID: "connect-mac", Mode: "control", Authorization: protocol.AuthorizationDeviceTrust,
		Capabilities: protocol.SessionCapabilities(true, false, true), Viewer: relay.ViewerIdentity{ViewerID: aliceViewer.ID, PublicKey: aliceKey}}

	viewer, _, err := authorizeAccountViewer(ctx, database, alice.UserID, request)
	if err != nil || viewer.AccountAccess != store.AccessControl || time.Since(viewer.RegisteredAt) > time.Minute {
		t.Fatalf("same account control: viewer=%+v err=%v", viewer, err)
	}
	// Bob (view access) watching is authorized but attested as "view", which
	// the host does not auto-accept.
	watch := request
	watch.Mode, watch.Capabilities = "watch", protocol.SessionCapabilities(false, false)
	watch.Viewer = relay.ViewerIdentity{ViewerID: bobViewer.ID, PublicKey: bobKey}
	if viewer, _, err := authorizeAccountViewer(ctx, database, bob.UserID, watch); err != nil || viewer.AccountAccess != store.AccessView {
		t.Fatalf("view account: viewer=%+v err=%v", viewer, err)
	}
	// Another account's key is refused even for a user with control access.
	other := request
	other.Viewer = relay.ViewerIdentity{ViewerID: bobViewer.ID, PublicKey: bobKey}
	if _, _, err := authorizeAccountViewer(ctx, database, alice.UserID, other); err == nil {
		t.Fatal("another account's viewer key was accepted")
	}
	// Alice's key presented by Bob's session is refused.
	if _, _, err := authorizeAccountViewer(ctx, database, bob.UserID, request); err == nil {
		t.Fatal("viewer key accepted for a different account")
	}
	// A revoked key is refused and cannot be re-registered.
	if revoked, err := database.RevokeViewerIdentityForUser(ctx, alice.UserID, aliceViewer.ID); err != nil || !revoked {
		t.Fatalf("revoke: %v %v", revoked, err)
	}
	if _, _, err := authorizeAccountViewer(ctx, database, alice.UserID, request); err == nil {
		t.Fatal("revoked viewer key was accepted")
	}
	if _, _, err := database.RegisterViewerIdentityForUser(ctx, alice.UserID, aliceViewer); err == nil {
		t.Fatal("revoked viewer key was re-registered")
	}
}

// A resume-token login counts as recent only for checks that opt in
// (native viewer-key enrollment), never for general step-up.
func TestResumeRecentAuthenticationOnlyAllowsViewerEnrollment(t *testing.T) {
	manager := &fakeIdentity{enabled: true, token: "session-token"}
	if _, err := manager.MarkRecentAuthentication("session-token", "127.0.0.1", identity.AuthenticationMethodResume); err != nil {
		t.Fatal(err)
	}
	request := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/viewer-identities", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-token"})
		return r
	}
	if requireRecentAuthentication(manager, httptest.NewRecorder(), request()) {
		t.Fatal("resume satisfied general step-up")
	}
	if !requireRecentAuthenticationMethod(manager, httptest.NewRecorder(), request(), true) {
		t.Fatal("resume did not satisfy viewer enrollment")
	}
	if _, err := manager.MarkRecentAuthentication("session-token", "127.0.0.1", identity.AuthenticationMethodEmail); err != nil {
		t.Fatal(err)
	}
	if !requireRecentAuthentication(manager, httptest.NewRecorder(), request()) {
		t.Fatal("email login did not satisfy step-up")
	}
}

type fakeRedeemer struct {
	err       error
	lookupErr error
	calls     int
	code      string
}

func (f *fakeRedeemer) RedeemAssistInvite(id, code, _ string) (relay.AssistRedemption, error) {
	f.calls++
	f.code = code
	if f.err != nil {
		return relay.AssistRedemption{}, f.err
	}
	return relay.AssistRedemption{DeviceID: "connect-mac", AgentKey: "agent-key", Share: protocol.AssistanceShare{Version: 2, DeviceID: "connect-mac", AgentKey: "agent-key", ExpiresAt: 42}}, nil
}

func (f *fakeRedeemer) LookupAssistInvite(id, _ string) (relay.AssistInviteInfo, error) {
	if f.lookupErr != nil {
		return relay.AssistInviteInfo{}, f.lookupErr
	}
	return relay.AssistInviteInfo{DeviceName: "Lin's <MacBook>", ExpiresAt: time.Now().Add(29 * time.Minute)}, nil
}

func TestAssistRedeemEndpointMapsErrors(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{nil, http.StatusOK, ""},
		{&relay.AssistInviteCodeError{AttemptsLeft: 3}, http.StatusUnauthorized, "invalid_code"},
		{relay.ErrAssistInviteNotFound, http.StatusGone, "invite_expired"},
		{relay.ErrDeviceOffline, http.StatusConflict, "device_offline"},
		{relay.ErrAssistInviteLocked, http.StatusTooManyRequests, "invite_locked"},
		{relay.ErrAssistInviteRateLimited, http.StatusTooManyRequests, "rate_limited"},
	} {
		redeemer := &fakeRedeemer{err: tc.err}
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/assist/redeem", strings.NewReader(`{"id":"ABCD2345","code":"123456"}`))
		r.RemoteAddr = "127.0.0.1:40000"
		w := httptest.NewRecorder()
		assistRedeemHandler(redeemer).ServeHTTP(w, r)
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if w.Code != tc.status || (tc.code != "" && body["error"] != tc.code) {
			t.Fatalf("err=%v status=%d body=%s", tc.err, w.Code, w.Body.String())
		}
		if tc.code == "invalid_code" && body["attemptsLeft"] != float64(3) {
			t.Fatalf("attemptsLeft missing: %s", w.Body.String())
		}
		if tc.err == nil && (body["deviceId"] != "connect-mac" || body["share"] == nil) {
			t.Fatalf("success body: %s", w.Body.String())
		}
	}
	cross := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/assist/redeem", strings.NewReader(`{"id":"ABCD2345","code":"123456"}`))
	cross.Header.Set("Origin", "https://evil.example")
	cross.RemoteAddr = "127.0.0.1:40000"
	w := httptest.NewRecorder()
	redeemer := &fakeRedeemer{}
	assistRedeemHandler(redeemer).ServeHTTP(w, cross)
	if w.Code != http.StatusForbidden || redeemer.calls != 0 {
		t.Fatalf("cross-origin redeem status=%d calls=%d", w.Code, redeemer.calls)
	}
}

func assistPageRequest(t *testing.T, handler http.Handler, method, target, body, language string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if method == http.MethodPost {
		r = httptest.NewRequest(method, target, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, target, nil)
	}
	r.RemoteAddr = "127.0.0.1:40000"
	if language != "" {
		r.Header.Set("Accept-Language", language)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w
}

func TestAssistShortLinkPage(t *testing.T) {
	redeemer := &fakeRedeemer{}
	handler := assistPageHandler(redeemer)

	// Live invite, Chinese browser: brand, device name (escaped), deep link,
	// six digit boxes, install notes, language switch, same-origin assets only.
	w := assistPageRequest(t, handler, http.MethodGet, "http://127.0.0.1/a/ABCD2345", "", "zh-CN,zh;q=0.9,en;q=0.5")
	page := w.Body.String()
	for _, want := range []string{
		`lang="zh-CN"`, "开野远程", "有人邀请你远程协助", "Lin&#39;s &lt;MacBook&gt;", "在开野远程 App 中打开",
		`href="openfieldremote://a/ABCD2345?origin=` + url.QueryEscape("http://127.0.0.1") + `"`,
		"在浏览器中协助", "还没有安装？", "ABCD 2345", `href="/a/ABCD2345?lang=en"`, ">English<",
		`href="/assist.css"`, `src="/assist.js"`, "约 29 分钟后失效",
	} {
		if !strings.Contains(page, want) {
			t.Fatalf("live page missing %q:\n%s", want, page)
		}
	}
	if w.Code != http.StatusOK || strings.Count(page, `name="d"`) != 6 || redeemer.calls != 0 ||
		strings.Contains(page, "<style") || strings.Contains(page, "http://") && strings.Contains(page, `src="http`) {
		t.Fatalf("live page status=%d calls=%d", w.Code, redeemer.calls)
	}
	// English by browser preference and by explicit switch; non-Chinese falls back to English.
	for _, c := range []struct{ target, language string }{
		{"http://127.0.0.1/a/ABCD2345", "en-US,en;q=0.9"},
		{"http://127.0.0.1/a/ABCD2345", "fr-FR"},
		{"http://127.0.0.1/a/ABCD2345?lang=en", "zh-CN"},
	} {
		page := assistPageRequest(t, handler, http.MethodGet, c.target, "", c.language).Body.String()
		if !strings.Contains(page, `lang="en"`) || !strings.Contains(page, "You&#39;re invited to help remotely") || !strings.Contains(page, ">中文<") {
			t.Fatalf("%s %s not English", c.target, c.language)
		}
	}

	w = assistPageRequest(t, handler, http.MethodGet, "http://127.0.0.1/a/abcd-2345?lang=en", "", "")
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/a/ABCD2345?lang=en" {
		t.Fatalf("normalising redirect status=%d location=%q", w.Code, w.Header().Get("Location"))
	}
	if w = assistPageRequest(t, handler, http.MethodGet, "http://127.0.0.1/a/not-an-id!", "", ""); w.Code != http.StatusNotFound {
		t.Fatalf("invalid ID status=%d", w.Code)
	}

	// Six boxes post as repeated d fields and hand off to the web guest flow.
	w = assistPageRequest(t, handler, http.MethodPost, "http://127.0.0.1/a/ABCD2345", "d=1&d=2&d=3&d=4&d=5&d=6", "")
	location := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(location, "/#assist=") || redeemer.code != "123456" {
		t.Fatalf("browser redeem status=%d location=%q", w.Code, location)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(location, "/#assist="))
	var wrapper struct {
		Version int                      `json:"version"`
		Code    string                   `json:"code"`
		Share   protocol.AssistanceShare `json:"share"`
	}
	if err != nil || json.Unmarshal(raw, &wrapper) != nil || wrapper.Version != 2 || wrapper.Code != "123456" || wrapper.Share.DeviceID != "connect-mac" {
		t.Fatalf("browser hand-off wrapper=%+v err=%v", wrapper, err)
	}
	// A single code field (no-JS fallback) also works.
	if w = assistPageRequest(t, handler, http.MethodPost, "http://127.0.0.1/a/ABCD2345", "code=123+456", ""); w.Code != http.StatusSeeOther {
		t.Fatalf("single code field status=%d", w.Code)
	}
	// Incomplete code: friendly message, nothing sent to the relay.
	calls := redeemer.calls
	w = assistPageRequest(t, handler, http.MethodPost, "http://127.0.0.1/a/ABCD2345?lang=en", "d=1&d=2", "")
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Enter all 6 digits") || redeemer.calls != calls {
		t.Fatalf("incomplete code status=%d", w.Code)
	}

	// Wrong code: attempts left, form still shown, code never echoed.
	redeemer.err = &relay.AssistInviteCodeError{AttemptsLeft: 4}
	w = assistPageRequest(t, handler, http.MethodPost, "http://127.0.0.1/a/ABCD2345?lang=zh-CN", "d=0&d=0&d=0&d=0&d=0&d=7", "")
	body := w.Body.String()
	if w.Code != http.StatusUnauthorized || !strings.Contains(body, "验证码不正确，还可以再试 4 次。") || !strings.Contains(body, `role="alert"`) ||
		!strings.Contains(body, `aria-invalid="true"`) || strings.Contains(body, "000007") || strings.Count(body, `name="d"`) != 6 {
		t.Fatalf("wrong code page status=%d", w.Code)
	}
	// The last wrong code burned the invite: shown as locked, not expired.
	redeemer.err, redeemer.lookupErr = &relay.AssistInviteCodeError{AttemptsLeft: 1}, relay.ErrAssistInviteNotFound
	w = assistPageRequest(t, handler, http.MethodPost, "http://127.0.0.1/a/ABCD2345", "d=0&d=0&d=0&d=0&d=0&d=7", "zh-CN")
	if !strings.Contains(w.Body.String(), "验证码错误次数过多") || strings.Count(w.Body.String(), `name="d"`) != 0 {
		t.Fatalf("burned invite page: %d", w.Code)
	}

	// Dead-invite states on GET and POST, each with a friendly message and no form or raw code.
	for _, c := range []struct {
		method    string
		redeem    error
		lookup    error
		status    int
		zh, en    string
		retryLink bool
	}{
		{http.MethodGet, nil, relay.ErrAssistInviteNotFound, http.StatusGone, "这个邀请已失效", "This invite is no longer valid", false},
		{http.MethodGet, nil, relay.ErrDeviceOffline, http.StatusConflict, "对方设备当前不在线", "Their device is offline", true},
		{http.MethodGet, nil, relay.ErrAssistInviteRateLimited, http.StatusTooManyRequests, "尝试太频繁", "Too many attempts", true},
		{http.MethodPost, relay.ErrAssistInviteLocked, nil, http.StatusTooManyRequests, "验证码错误次数过多", "Too many wrong codes", false},
		{http.MethodPost, relay.ErrAssistInviteNotFound, nil, http.StatusGone, "这个邀请已失效", "This invite is no longer valid", false},
		{http.MethodPost, relay.ErrAssistInviteRateLimited, nil, http.StatusTooManyRequests, "尝试太频繁", "Too many attempts", true},
	} {
		redeemer.err, redeemer.lookupErr = c.redeem, c.lookup
		for language, want := range map[string]string{"zh-CN": c.zh, "en": c.en} {
			w := assistPageRequest(t, handler, c.method, "http://127.0.0.1/a/ABCD2345?lang="+language, "d=1&d=2&d=3&d=4&d=5&d=6", "")
			body := w.Body.String()
			if w.Code != c.status || !strings.Contains(body, want) || strings.Contains(body, `name="d"`) ||
				strings.Contains(body, "invite_") || strings.Contains(body, "rate_limited") || strings.Contains(body, "123456") ||
				strings.Contains(body, `href="/a/ABCD2345?lang=`+language+`">`) != c.retryLink {
				t.Fatalf("%s %v/%v %s: status=%d\n%s", c.method, c.redeem, c.lookup, language, w.Code, body)
			}
		}
	}
}

func TestAssistPageAssetsAreEmbedded(t *testing.T) {
	handler := webui.Handler()
	for _, path := range []string{"/assist.css", "/assist.js", "/openfield-logo-192.png"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil))
		if w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Fatalf("%s status=%d", path, w.Code)
		}
		if strings.HasSuffix(path, ".png") {
			continue
		}
		if strings.Contains(w.Body.String(), "http://") || strings.Contains(w.Body.String(), "https://") {
			t.Fatalf("%s references an external resource", path)
		}
	}
}
