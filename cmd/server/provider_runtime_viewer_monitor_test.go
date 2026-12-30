package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

type viewerMonitorStoreFake struct {
	mu               sync.Mutex
	reservedRevision int64
	reserveErr       error
	completed        [3]string
	snapshot         store.RelayViewerMonitorSnapshot
}

func (fake *viewerMonitorStoreFake) ReserveRelayViewerMonitorSample(_ context.Context, revision int64, _ store.RelayMonitorConfig) (string, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	fake.reservedRevision = revision
	return "AAAAAAAAAAAAAAAAAAAAAA", fake.reserveErr
}

func (fake *viewerMonitorStoreFake) CompleteRelayViewerMonitorSample(_ context.Context, id, outcome, stage string) error {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	fake.completed = [3]string{id, outcome, stage}
	return nil
}

func (fake *viewerMonitorStoreFake) RelayViewerMonitorSnapshot(_ context.Context, revision int64, _ store.RelayMonitorConfig, _ int) (store.RelayViewerMonitorSnapshot, error) {
	result := fake.snapshot
	result.SourceRevision = revision
	return result, nil
}

func viewerMonitorHTTPRequest(path, body, session, remote string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787"+path, strings.NewReader(body))
	request.RemoteAddr = remote
	request.Header.Set("Origin", "http://127.0.0.1:8787")
	request.Header.Set("Content-Type", "application/json")
	if session != "" {
		request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
	}
	return request
}

func activateViewerMonitorConsent(t *testing.T, handler http.HandlerFunc, session, remote string) viewerMonitorConsentResponse {
	t.Helper()
	response := httptest.NewRecorder()
	handler(response, viewerMonitorHTTPRequest("/api/v1/auth/providers/relay-runtime/viewer-monitoring/consents", `{"action":"activate"}`, session, remote))
	var consent viewerMonitorConsentResponse
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &consent) != nil || consent.SchemaVersion != 1 || consent.ConsentToken == "" || consent.ExpiresAt <= time.Now().Unix() {
		t.Fatalf("activate status=%d body=%s consent=%+v", response.Code, response.Body.String(), consent)
	}
	if _, ok := canonicalViewerMonitorToken(consent.ConsentToken); !ok {
		t.Fatalf("invalid consent token %q", consent.ConsentToken)
	}
	return consent
}

func TestRelayRuntimeViewerMonitorConsentPrepareCompleteAndReplay(t *testing.T) {
	manager := relayRuntimeProbeTestManager("owner", true)
	runtime := newAgentMonitorRuntimeFake(17)
	consents := newViewerMonitorConsentStore()
	pending := newViewerMonitorProbeStore()
	database := &viewerMonitorStoreFake{}
	config := relayRuntimeMonitorTestConfig()
	consentHandler := relayRuntimeViewerMonitorConsentHandler(manager, runtime, consents, true)
	consent := activateViewerMonitorConsent(t, consentHandler, "probe-session", "127.0.0.1:44001")
	probeHandler := relayRuntimeViewerMonitorProbeHandler(manager, runtime, runtime, database, config, true, consents, pending)

	prepared := httptest.NewRecorder()
	prepareBody := `{"action":"prepare","consentToken":"` + consent.ConsentToken + `"}`
	probeHandler(prepared, viewerMonitorHTTPRequest("/api/v1/auth/providers/relay-runtime/viewer-monitoring/probes", prepareBody, "probe-session", "127.0.0.1:44001"))
	preparation := decodeViewerDataPlanePreparation(t, prepared)
	if prepared.Code != http.StatusOK || preparation.ProbeID == "" || len(preparation.OffererServers) == 0 || len(preparation.AnswererServers) == 0 || database.reservedRevision != 17 {
		t.Fatalf("prepare status=%d body=%s preparation=%+v revision=%d", prepared.Code, prepared.Body.String(), preparation, database.reservedRevision)
	}
	for _, forbidden := range []string{"account", "session", "source", "address", "providerId", "error"} {
		if strings.Contains(prepared.Body.String(), forbidden) {
			t.Fatalf("prepare leaked %q: %s", forbidden, prepared.Body.String())
		}
	}

	completeBody := `{"action":"complete","consentToken":"` + consent.ConsentToken + `","probeId":"` + preparation.ProbeID + `","outcome":"passed","stage":"complete"}`
	completed := httptest.NewRecorder()
	probeHandler(completed, viewerMonitorHTTPRequest("/api/v1/auth/providers/relay-runtime/viewer-monitoring/probes", completeBody, "probe-session", "127.0.0.1:44001"))
	if completed.Code != http.StatusOK || !strings.Contains(completed.Body.String(), `"purpose":"periodic"`) || !strings.Contains(completed.Body.String(), `"outcome":"passed"`) {
		t.Fatalf("complete status=%d body=%s", completed.Code, completed.Body.String())
	}
	database.mu.Lock()
	completion := database.completed
	database.mu.Unlock()
	if completion != [3]string{"AAAAAAAAAAAAAAAAAAAAAA", "passed", "complete"} {
		t.Fatalf("completion=%v", completion)
	}
	replay := httptest.NewRecorder()
	probeHandler(replay, viewerMonitorHTTPRequest("/api/v1/auth/providers/relay-runtime/viewer-monitoring/probes", completeBody, "probe-session", "127.0.0.1:44001"))
	if replay.Code != http.StatusConflict || !strings.Contains(replay.Body.String(), "receipt_unavailable") {
		t.Fatalf("replay status=%d body=%s", replay.Code, replay.Body.String())
	}
}

func TestRelayRuntimeViewerMonitorConsentIsRecentBoundMemoryOnly(t *testing.T) {
	runtime := newAgentMonitorRuntimeFake(3)
	consents := newViewerMonitorConsentStore()
	stale := relayRuntimeViewerMonitorConsentHandler(relayRuntimeProbeTestManager("owner", false), runtime, consents, true)
	response := httptest.NewRecorder()
	stale(response, viewerMonitorHTTPRequest("/api/v1/auth/providers/relay-runtime/viewer-monitoring/consents", `{"action":"activate"}`, "probe-session", "127.0.0.1:44002"))
	if response.Code == http.StatusOK {
		t.Fatalf("stale authentication activated consent: %s", response.Body.String())
	}

	manager := relayRuntimeProbeTestManager("admin", true)
	handler := relayRuntimeViewerMonitorConsentHandler(manager, runtime, consents, true)
	consent := activateViewerMonitorConsent(t, handler, "probe-session", "127.0.0.1:44003")
	bindingRequest := viewerMonitorHTTPRequest("/api/v1/auth/providers/relay-runtime/viewer-monitoring/probes", `{}`, "probe-session", "127.0.0.1:44003")
	principal, ok := consolePrincipal(manager, bindingRequest)
	if !ok || !consents.valid(consent.ConsentToken, viewerDataPlaneProbeBinding(principal, bindingRequest)) {
		t.Fatal("fresh consent is not valid for exact binding")
	}
	wrongSource := viewerMonitorHTTPRequest("/api/v1/auth/providers/relay-runtime/viewer-monitoring/probes", `{}`, "probe-session", "127.0.0.2:44003")
	if consents.valid(consent.ConsentToken, viewerDataPlaneProbeBinding(principal, wrongSource)) {
		t.Fatal("consent crossed source binding")
	}
	wrongSession := viewerMonitorHTTPRequest("/api/v1/auth/providers/relay-runtime/viewer-monitoring/probes", `{}`, "other-session", "127.0.0.1:44003")
	wrongPrincipal, authenticated := consolePrincipal(manager, wrongSession)
	if authenticated && consents.valid(consent.ConsentToken, viewerDataPlaneProbeBinding(wrongPrincipal, wrongSession)) {
		t.Fatal("consent crossed login session binding")
	}

	deactivated := httptest.NewRecorder()
	handler(deactivated, viewerMonitorHTTPRequest("/api/v1/auth/providers/relay-runtime/viewer-monitoring/consents", `{"action":"deactivate","consentToken":"`+consent.ConsentToken+`"}`, "probe-session", "127.0.0.1:44003"))
	if deactivated.Code != http.StatusOK || !strings.Contains(deactivated.Body.String(), `"deactivated":true`) {
		t.Fatalf("deactivate status=%d body=%s", deactivated.Code, deactivated.Body.String())
	}
}

func TestRelayRuntimeViewerMonitorReadAPIIsAggregateOnly(t *testing.T) {
	database := &viewerMonitorStoreFake{snapshot: store.RelayViewerMonitorSnapshot{BudgetUsed24H: 2,
		Windows: []store.RelayViewerMonitorWindow{{Hours: 24}, {Hours: 168}, {Hours: 720}},
		Events:  []store.RelayMonitorEvent{{OccurredAt: time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC), Outcome: "passed", Stage: "complete"}}}}
	handler := relayRuntimeViewerMonitorHandler(relayRuntimeProbeTestManager("owner", true), newRelayRuntimeMonitorProviderFake(7), database, relayRuntimeMonitorTestConfig(), true)
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/auth/providers/relay-runtime/viewer-monitoring", nil)
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "probe-session"})
	response := httptest.NewRecorder()
	handler(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"vantage":"viewer"`) || !strings.Contains(response.Body.String(), `"budgetUsed24h":2`) {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	for _, forbidden := range []string{"userId", "sessionId", "deviceId", "browserId", "remoteAddr", "consentToken", "turn.example"} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Fatalf("aggregate leaked %q: %s", forbidden, response.Body.String())
		}
	}
	member := httptest.NewRecorder()
	relayRuntimeViewerMonitorHandler(relayRuntimeProbeTestManager("member", true), newRelayRuntimeMonitorProviderFake(7), database, relayRuntimeMonitorTestConfig(), true)(member, request)
	if member.Code != http.StatusForbidden {
		t.Fatalf("member status=%d body=%s", member.Code, member.Body.String())
	}
}

func TestRelayRuntimeViewerMonitorRejectsUnknownAndUnconsentedRequests(t *testing.T) {
	manager := relayRuntimeProbeTestManager("owner", true)
	runtime := newAgentMonitorRuntimeFake(5)
	consents := newViewerMonitorConsentStore()
	database := &viewerMonitorStoreFake{}
	handler := relayRuntimeViewerMonitorProbeHandler(manager, runtime, runtime, database, relayRuntimeMonitorTestConfig(), true, consents, newViewerMonitorProbeStore())
	for name, body := range map[string]string{
		"unknown":    `{"action":"prepare","consentToken":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","deviceId":"private"}`,
		"duplicate":  `{"action":"prepare","action":"prepare","consentToken":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`,
		"no consent": `{"action":"prepare","consentToken":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`,
	} {
		response := httptest.NewRecorder()
		handler(response, viewerMonitorHTTPRequest("/api/v1/auth/providers/relay-runtime/viewer-monitoring/probes", body, "probe-session", "127.0.0.1:44004"))
		if response.Code == http.StatusOK {
			t.Fatalf("%s accepted: %s", name, response.Body.String())
		}
	}
}
