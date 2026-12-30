package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relaylimit"
)

func relayLimitsTestRequest(method, path, body, origin string, authenticated bool) *http.Request {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request := httptest.NewRequest(method, "http://127.0.0.1:8787"+path, reader)
	request.RemoteAddr = "127.0.0.1:42001"
	if origin != "" {
		request.Header.Set("Origin", origin)
	}
	if authenticated {
		request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "limits-session"})
	}
	return request
}

func relayLimitsTestManager(role string) *principalFakeIdentity {
	return &principalFakeIdentity{
		fakeIdentity: &fakeIdentity{enabled: true, token: "limits-session"},
		principal:    identity.Principal{UserID: "operator", Username: "operator", Role: role, SessionID: "login-limits"},
	}
}

func TestRelayLimitsAdminAPI(t *testing.T) {
	dir := t.TempDir()
	limits, err := relaylimit.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := relayLimitsHandler(logger, relayLimitsTestManager("admin"), nil, limits)

	recorder := httptest.NewRecorder()
	handler(recorder, relayLimitsTestRequest(http.MethodGet, "/api/v1/admin/relay-limits", "", "", true))
	var got relaylimit.Config
	if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &got) != nil || got != relaylimit.DefaultConfig() {
		t.Fatalf("GET defaults: %d %s", recorder.Code, recorder.Body)
	}
	if !strings.Contains(recorder.Body.String(), `"fileBytesPerSecond":1048576`) || !strings.Contains(recorder.Body.String(), `"screenBitsPerSecond":4000000`) ||
		!strings.Contains(recorder.Body.String(), `"monthlyQuotaGB":0`) || !strings.Contains(recorder.Body.String(), `"slowDirectSwitch":true`) {
		t.Fatalf("GET wire format: %s", recorder.Body)
	}

	body := `{"fileBytesPerSecond":2097152,"screenBitsPerSecond":3000000,"monthlyQuotaGB":100,"slowDirectSwitch":false}`
	recorder = httptest.NewRecorder()
	handler(recorder, relayLimitsTestRequest(http.MethodPut, "/api/v1/admin/relay-limits", body, "http://127.0.0.1:8787", true))
	if recorder.Code != http.StatusOK {
		t.Fatalf("PUT: %d %s", recorder.Code, recorder.Body)
	}
	want := relaylimit.Config{FileBytesPerSecond: 2 << 20, ScreenBitsPerSecond: 3_000_000, MonthlyQuotaGB: 100}
	if limits.Config() != want {
		t.Fatalf("stored config=%+v", limits.Config())
	}
	if reopened, err := relaylimit.Open(dir); err != nil || reopened.Config() != want {
		t.Fatalf("persisted config=%+v err=%v", reopened.Config(), err)
	}

	for name, request := range map[string]*http.Request{
		"cross origin": relayLimitsTestRequest(http.MethodPut, "/api/v1/admin/relay-limits", body, "https://evil.example", true),
		"negative":     relayLimitsTestRequest(http.MethodPut, "/api/v1/admin/relay-limits", `{"fileBytesPerSecond":-1,"screenBitsPerSecond":0,"monthlyQuotaGB":0,"slowDirectSwitch":true}`, "", true),
		"unknown":      relayLimitsTestRequest(http.MethodPut, "/api/v1/admin/relay-limits", `{"fileBytesPerSecond":0,"extra":1}`, "", true),
		"anonymous":    relayLimitsTestRequest(http.MethodGet, "/api/v1/admin/relay-limits", "", "", false),
		"method":       relayLimitsTestRequest(http.MethodDelete, "/api/v1/admin/relay-limits", "", "", true),
	} {
		recorder := httptest.NewRecorder()
		handler(recorder, request)
		if recorder.Code == http.StatusOK {
			t.Fatalf("%s accepted: %s", name, recorder.Body)
		}
	}
	if limits.Config() != want {
		t.Fatalf("rejected requests changed config: %+v", limits.Config())
	}

	recorder = httptest.NewRecorder()
	relayLimitsHandler(logger, relayLimitsTestManager("member"), nil, limits)(recorder, relayLimitsTestRequest(http.MethodGet, "/api/v1/admin/relay-limits", "", "", true))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("member read relay limits: %d", recorder.Code)
	}
}

func TestRelayTrafficAdminAPI(t *testing.T) {
	limits, _ := relaylimit.Open("")
	session := limits.OpenSession("acct")
	session.AddRelay(900)
	session.TakeScreen(100)
	session.AddP2P(5000)
	recorder := httptest.NewRecorder()
	relayTrafficHandler(relayLimitsTestManager("owner"), limits)(recorder, relayLimitsTestRequest(http.MethodGet, "/api/v1/admin/traffic", "", "", true))
	if recorder.Code != http.StatusOK || strings.TrimSpace(recorder.Body.String()) != `{"p2pBytes":5000,"relayBytes":1000,"relaySessions":1}` {
		t.Fatalf("traffic: %d %s", recorder.Code, recorder.Body)
	}
	recorder = httptest.NewRecorder()
	relayTrafficHandler(relayLimitsTestManager("member"), limits)(recorder, relayLimitsTestRequest(http.MethodGet, "/api/v1/admin/traffic", "", "", true))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("member read traffic: %d", recorder.Code)
	}
}
