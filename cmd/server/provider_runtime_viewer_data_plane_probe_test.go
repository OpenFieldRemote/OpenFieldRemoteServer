package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type viewerDataPlaneAuditEvent struct {
	action   string
	outcome  string
	metadata map[string]any
}

func viewerDataPlaneProbeHTTPRequest(body, session, remoteAddr string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/auth/providers/relay-runtime/viewer-data-plane-probes", strings.NewReader(body))
	request.RemoteAddr = remoteAddr
	request.Header.Set("Origin", "http://127.0.0.1:8787")
	request.Header.Set("Content-Type", "application/json")
	if session != "" {
		request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
	}
	return request
}

func decodeViewerDataPlanePreparation(t *testing.T, response *httptest.ResponseRecorder) viewerDataPlaneProbePreparation {
	t.Helper()
	var payload struct {
		SchemaVersion int                             `json:"schemaVersion"`
		Preparation   viewerDataPlaneProbePreparation `json:"preparation"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.SchemaVersion != relayRuntimeViewerDataPlaneProbeSchemaVersion || payload.Preparation.SchemaVersion != relayRuntimeViewerDataPlaneProbeSchemaVersion {
		t.Fatalf("invalid schema: %+v", payload)
	}
	return payload.Preparation
}

func TestRelayRuntimeViewerDataPlaneProbePrepareCompleteAndReplay(t *testing.T) {
	runtime := &exclusiveRelayRuntimeDataPlaneProvider{fixedRelayRuntimeDataPlaneProvider: validRelayRuntimeDataPlaneProvider()}
	store := newViewerDataPlaneProbeStore()
	gate := &relayRuntimeProbeGate{}
	var mu sync.Mutex
	var audits []viewerDataPlaneAuditEvent
	handler := relayRuntimeViewerDataPlaneProbeHandler(relayRuntimeProbeTestManager("owner", true), runtime, store,
		func(_ *http.Request, action, outcome string, metadata map[string]any) error {
			mu.Lock()
			defer mu.Unlock()
			audits = append(audits, viewerDataPlaneAuditEvent{action: action, outcome: outcome, metadata: metadata})
			return nil
		}, gate)

	prepared := httptest.NewRecorder()
	handler(prepared, viewerDataPlaneProbeHTTPRequest(`{"action":"prepare"}`, "probe-session", "127.0.0.1:43001"))
	preparation := decodeViewerDataPlanePreparation(t, prepared)
	runtime.muExclusive.Lock()
	exclusiveCalls := runtime.exclusiveCalls
	runtime.muExclusive.Unlock()
	if prepared.Code != http.StatusOK || prepared.Header().Get("Cache-Control") != "no-store" || prepared.Header().Get("Pragma") != "no-cache" ||
		exclusiveCalls != 1 || len(runtime.endpointSnapshot()) != 2 || len(preparation.OffererServers) == 0 || len(preparation.AnswererServers) == 0 ||
		preparation.ProbeID == "" || preparation.TimeoutSeconds != 20 || preparation.Deadline <= time.Now().Unix() {
		t.Fatalf("status=%d headers=%v preparation=%+v exclusive=%d endpoints=%q", prepared.Code, prepared.Header(), preparation, exclusiveCalls, runtime.endpointSnapshot())
	}
	for _, forbidden := range []string{"providerId", "manifest", "candidate", "sharedSecret", "error"} {
		if strings.Contains(prepared.Body.String(), forbidden) {
			t.Fatalf("prepare response leaked %q: %s", forbidden, prepared.Body.String())
		}
	}
	if _, retry, allowed := gate.begin(); allowed || retry <= 0 {
		t.Fatalf("shared probe gate released before browser receipt: allowed=%v retry=%d", allowed, retry)
	}

	completeBody := `{"action":"complete","probeId":"` + preparation.ProbeID + `","outcome":"passed","stage":"complete"}`
	completed := httptest.NewRecorder()
	handler(completed, viewerDataPlaneProbeHTTPRequest(completeBody, "probe-session", "127.0.0.1:43001"))
	var result struct {
		SchemaVersion int                        `json:"schemaVersion"`
		Probe         viewerDataPlaneProbeResult `json:"probe"`
	}
	if completed.Code != http.StatusOK || json.Unmarshal(completed.Body.Bytes(), &result) != nil ||
		result.SchemaVersion != 1 || result.Probe != (viewerDataPlaneProbeResult{SchemaVersion: 1, Vantage: "viewer", Outcome: "passed", Stage: "complete"}) {
		t.Fatalf("complete status=%d body=%s result=%+v", completed.Code, completed.Body.String(), result)
	}
	mu.Lock()
	auditSnapshot := append([]viewerDataPlaneAuditEvent(nil), audits...)
	mu.Unlock()
	if len(auditSnapshot) != 2 || auditSnapshot[0].action != "provider.relay_viewer_data_plane_probe_prepare" || auditSnapshot[0].outcome != "success" ||
		auditSnapshot[1].action != "provider.relay_viewer_data_plane_probe" || auditSnapshot[1].outcome != "success" ||
		auditSnapshot[1].metadata["vantage"] != "viewer" || auditSnapshot[1].metadata["stage"] != "complete" {
		t.Fatalf("audits=%+v", auditSnapshot)
	}

	replay := httptest.NewRecorder()
	handler(replay, viewerDataPlaneProbeHTTPRequest(completeBody, "probe-session", "127.0.0.1:43001"))
	if replay.Code != http.StatusConflict || !strings.Contains(replay.Body.String(), "receipt_unavailable") {
		t.Fatalf("replay status=%d body=%s", replay.Code, replay.Body.String())
	}
}

func TestRelayRuntimeViewerDataPlaneProbeReceiptIsBoundAndNotConsumedByMismatch(t *testing.T) {
	store := newViewerDataPlaneProbeStore()
	handler := relayRuntimeViewerDataPlaneProbeHandler(relayRuntimeProbeTestManager("admin", true), validRelayRuntimeDataPlaneProvider(), store, nil, &relayRuntimeProbeGate{})
	prepared := httptest.NewRecorder()
	handler(prepared, viewerDataPlaneProbeHTTPRequest(`{"action":"prepare"}`, "probe-session", "127.0.0.1:43002"))
	preparation := decodeViewerDataPlanePreparation(t, prepared)
	body := `{"action":"complete","probeId":"` + preparation.ProbeID + `","outcome":"failed","stage":"echo"}`

	wrongSource := httptest.NewRecorder()
	handler(wrongSource, viewerDataPlaneProbeHTTPRequest(body, "probe-session", "127.0.0.2:43002"))
	wrongSession := httptest.NewRecorder()
	handler(wrongSession, viewerDataPlaneProbeHTTPRequest(body, "other-session", "127.0.0.1:43002"))
	correct := httptest.NewRecorder()
	handler(correct, viewerDataPlaneProbeHTTPRequest(body, "probe-session", "127.0.0.1:43002"))
	if wrongSource.Code != http.StatusConflict || wrongSession.Code != http.StatusUnauthorized || correct.Code != http.StatusOK ||
		!strings.Contains(correct.Body.String(), `"outcome":"failed"`) || !strings.Contains(correct.Body.String(), `"stage":"echo"`) {
		t.Fatalf("wrong source=%d/%s wrong session=%d/%s correct=%d/%s", wrongSource.Code, wrongSource.Body.String(), wrongSession.Code, wrongSession.Body.String(), correct.Code, correct.Body.String())
	}
}

func TestRelayRuntimeViewerDataPlaneProbeFailsClosedOnAudit(t *testing.T) {
	gate := &relayRuntimeProbeGate{}
	prepareFailure := relayRuntimeViewerDataPlaneProbeHandler(relayRuntimeProbeTestManager("owner", true), validRelayRuntimeDataPlaneProvider(), newViewerDataPlaneProbeStore(),
		func(*http.Request, string, string, map[string]any) error { return errors.New("private audit database") }, gate)
	response := httptest.NewRecorder()
	prepareFailure(response, viewerDataPlaneProbeHTTPRequest(`{"action":"prepare"}`, "probe-session", "127.0.0.1:43003"))
	if response.Code != http.StatusInternalServerError || strings.Contains(response.Body.String(), "turn.example") || strings.Contains(response.Body.String(), "temporary-") || strings.Contains(response.Body.String(), "private audit") {
		t.Fatalf("prepare audit failure status=%d body=%s", response.Code, response.Body.String())
	}
	gate.mu.Lock()
	running := gate.running
	gate.mu.Unlock()
	if running {
		t.Fatal("prepare audit failure did not release shared probe gate")
	}

	var failCompletion bool
	store := newViewerDataPlaneProbeStore()
	handler := relayRuntimeViewerDataPlaneProbeHandler(relayRuntimeProbeTestManager("owner", true), validRelayRuntimeDataPlaneProvider(), store,
		func(_ *http.Request, action, _ string, _ map[string]any) error {
			if failCompletion && action == "provider.relay_viewer_data_plane_probe" {
				return errors.New("private completion audit")
			}
			return nil
		}, &relayRuntimeProbeGate{})
	prepared := httptest.NewRecorder()
	handler(prepared, viewerDataPlaneProbeHTTPRequest(`{"action":"prepare"}`, "probe-session", "127.0.0.1:43004"))
	preparation := decodeViewerDataPlanePreparation(t, prepared)
	failCompletion = true
	completed := httptest.NewRecorder()
	handler(completed, viewerDataPlaneProbeHTTPRequest(`{"action":"complete","probeId":"`+preparation.ProbeID+`","outcome":"suppressed","stage":"unsupported"}`, "probe-session", "127.0.0.1:43004"))
	if completed.Code != http.StatusInternalServerError || strings.Contains(completed.Body.String(), "private completion") {
		t.Fatalf("complete audit failure status=%d body=%s", completed.Code, completed.Body.String())
	}
}

func TestRelayRuntimeViewerDataPlaneProbeRejectsUnsafeRequestsAndRoles(t *testing.T) {
	for _, role := range []string{"member", "auditor"} {
		runtime := validRelayRuntimeDataPlaneProvider()
		response := httptest.NewRecorder()
		relayRuntimeViewerDataPlaneProbeHandler(relayRuntimeProbeTestManager(role, true), runtime, nil, nil, nil)(response,
			viewerDataPlaneProbeHTTPRequest(`{"action":"prepare"}`, "probe-session", "127.0.0.1:43005"))
		if response.Code != http.StatusForbidden || len(runtime.endpointSnapshot()) != 0 {
			t.Fatalf("role=%s status=%d endpoints=%q", role, response.Code, runtime.endpointSnapshot())
		}
	}
	for name, test := range map[string]struct {
		body   string
		mutate func(*http.Request)
	}{
		"origin":     {body: `{"action":"prepare"}`, mutate: func(r *http.Request) { r.Header.Del("Origin") }},
		"media type": {body: `{"action":"prepare"}`, mutate: func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-8") }},
		"query":      {body: `{"action":"prepare"}`, mutate: func(r *http.Request) { r.URL.RawQuery = "debug=1" }},
		"duplicate":  {body: `{"action":"prepare","action":"prepare"}`},
		"unknown":    {body: `{"action":"prepare","credential":true}`},
		"trailing":   {body: `{"action":"prepare"}{}`},
		"bad result": {body: `{"action":"complete","probeId":"AAAAAAAAAAAAAAAAAAAAAA","outcome":"passed","stage":"echo"}`},
	} {
		request := viewerDataPlaneProbeHTTPRequest(test.body, "probe-session", "127.0.0.1:43006")
		if test.mutate != nil {
			test.mutate(request)
		}
		response := httptest.NewRecorder()
		relayRuntimeViewerDataPlaneProbeHandler(relayRuntimeProbeTestManager("owner", true), validRelayRuntimeDataPlaneProvider(), nil, nil, nil)(response, request)
		if response.Code != http.StatusBadRequest && response.Code != http.StatusForbidden {
			t.Fatalf("%s status=%d body=%s", name, response.Code, response.Body.String())
		}
	}
}

func TestViewerDataPlaneProbeStoreExpiryReleasesGate(t *testing.T) {
	now := time.Date(2026, 7, 29, 17, 0, 0, 0, time.UTC)
	store := newViewerDataPlaneProbeStore()
	store.now = func() time.Time { return now }
	gate := &relayRuntimeProbeGate{}
	finish, _, allowed := gate.begin()
	if !allowed {
		t.Fatal("unable to acquire probe gate")
	}
	binding := [32]byte{1}
	probeID, err := store.reserve(binding, now.Add(time.Hour), finish)
	if err != nil {
		t.Fatal(err)
	}
	key, valid := viewerDataPlaneProbeKey(probeID)
	if !valid {
		t.Fatal("invalid generated probe ID")
	}
	store.mu.Lock()
	entry := store.entries[key]
	store.mu.Unlock()
	store.expire(key, entry)
	gate.mu.Lock()
	running := gate.running
	gate.mu.Unlock()
	if running {
		t.Fatal("expired Viewer probe did not release shared gate")
	}
}
