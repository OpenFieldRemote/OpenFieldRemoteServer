package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

type relayProviderPoolRuntimeFake struct {
	mu         sync.Mutex
	snapshot   providerbridge.RelayProviderPoolSnapshot
	selectErr  error
	mismatch   bool
	disabled   bool
	selectCall int
}

func (runtime *relayProviderPoolRuntimeFake) Snapshot() providerbridge.RelayProviderPoolSnapshot {
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	snapshot := runtime.snapshot
	snapshot.IDs = append([]string(nil), snapshot.IDs...)
	if runtime.disabled {
		snapshot.Available = false
	}
	return snapshot
}

func (runtime *relayProviderPoolRuntimeFake) Select(providerID string, expectedGeneration uint64) (providerbridge.RelayProviderPoolSnapshot, bool, error) {
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	runtime.selectCall++
	if runtime.selectErr != nil {
		return providerbridge.RelayProviderPoolSnapshot{}, false, runtime.selectErr
	}
	changed := providerID != runtime.snapshot.ActiveID
	if expectedGeneration != runtime.snapshot.Generation {
		return providerbridge.RelayProviderPoolSnapshot{}, false, providerbridge.ErrRelayProviderPoolSelectionConflict
	}
	if changed {
		runtime.snapshot.ActiveID = providerID
		runtime.snapshot.Generation++
	}
	result := runtime.snapshot
	result.IDs = append([]string(nil), result.IDs...)
	if runtime.mismatch {
		result.Generation++
	}
	return result, changed, nil
}

func (runtime *relayProviderPoolRuntimeFake) Disable() {
	runtime.mu.Lock()
	runtime.disabled = true
	runtime.mu.Unlock()
}

type relayProviderPoolSelectionStoreFake struct {
	mu         sync.Mutex
	providerID string
	revision   int64
	err        error
	calls      int
	actorID    string
	remoteIP   string
	instanceID string
}

func (database *relayProviderPoolSelectionStoreFake) CompareAndSwapRelayProviderSelectionWithAudit(
	_ context.Context, _ []string, providerID string, expectedRevision int64, actorID, remoteIP, instanceID string,
) (store.RelayProviderSelection, bool, error) {
	database.mu.Lock()
	defer database.mu.Unlock()
	database.calls++
	database.actorID, database.remoteIP, database.instanceID = actorID, remoteIP, instanceID
	if database.err != nil {
		return store.RelayProviderSelection{}, false, database.err
	}
	if expectedRevision != database.revision {
		return store.RelayProviderSelection{}, false, store.ErrRelayProviderSelectionConflict
	}
	changed := providerID != database.providerID
	if changed {
		database.providerID = providerID
		database.revision++
	}
	return store.RelayProviderSelection{ProviderID: database.providerID, Revision: database.revision}, changed, nil
}

func validRelayProviderPoolController(role string, recent bool) (*relayProviderPoolController, *relayProviderPoolRuntimeFake, *relayProviderPoolSelectionStoreFake) {
	runtime := &relayProviderPoolRuntimeFake{snapshot: providerbridge.RelayProviderPoolSnapshot{
		ActiveID: "primary", IDs: []string{"primary", "standby"}, Generation: 1, Available: true,
	}}
	database := &relayProviderPoolSelectionStoreFake{providerID: "primary", revision: 1}
	return newRelayProviderPoolController(nil, relayRuntimeProbeTestManager(role, recent), runtime, database,
		[]string{"primary", "standby"}, "instance-1"), runtime, database
}

func relayProviderPoolGetRequest(authenticated bool) *http.Request {
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/auth/providers/relay-pool", nil)
	request.RemoteAddr = "127.0.0.1:42001"
	if authenticated {
		request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "probe-session"})
	}
	return request
}

func relayProviderPoolSelectionRequestFor(body string, authenticated bool) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/auth/providers/relay-pool/selection", strings.NewReader(body))
	request.RemoteAddr = "127.0.0.1:42001"
	request.Header.Set("Origin", "http://127.0.0.1:8787")
	request.Header.Set("Content-Type", "application/json")
	if authenticated {
		request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "probe-session"})
	}
	return request
}

func TestRelayProviderPoolStatusHandlerReturnsOnlyPublicSelection(t *testing.T) {
	controller, _, _ := validRelayProviderPoolController("owner", true)
	response := httptest.NewRecorder()
	controller.statusHandler()(response, relayProviderPoolGetRequest(true))
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status=%d headers=%+v body=%s", response.Code, response.Header(), response.Body.String())
	}
	var payload relayProviderPoolResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.SchemaVersion != 1 || payload.ActiveProviderID != "primary" || payload.Revision != 1 || len(payload.Providers) != 2 ||
		!payload.Providers[0].Active || payload.Providers[1].Active {
		t.Fatalf("payload=%+v", payload)
	}
	for _, forbidden := range []string{"manifest", "trust", "turn:", "credential", "signed_sidecar"} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Fatalf("response leaked %q: %s", forbidden, response.Body.String())
		}
	}

	member, _, _ := validRelayProviderPoolController("member", true)
	denied := httptest.NewRecorder()
	member.statusHandler()(denied, relayProviderPoolGetRequest(true))
	if denied.Code != http.StatusForbidden {
		t.Fatalf("member status=%d body=%s", denied.Code, denied.Body.String())
	}

	notConfigured := newRelayProviderPoolController(nil, relayRuntimeProbeTestManager("owner", true), nil, nil, nil, "instance-1")
	unavailable := httptest.NewRecorder()
	notConfigured.statusHandler()(unavailable, relayProviderPoolGetRequest(true))
	if unavailable.Code != http.StatusConflict || !strings.Contains(unavailable.Body.String(), "relay_provider_pool_not_configured") {
		t.Fatalf("unconfigured status=%d body=%s", unavailable.Code, unavailable.Body.String())
	}
}

func TestRelayProviderPoolSelectionHandlerSwitchesAndAudits(t *testing.T) {
	for _, role := range []string{"owner", "admin"} {
		controller, runtime, database := validRelayProviderPoolController(role, true)
		response := httptest.NewRecorder()
		controller.selectionHandler()(response, relayProviderPoolSelectionRequestFor(`{"providerId":"standby","expectedRevision":1}`, true))
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("role=%s status=%d body=%s", role, response.Code, response.Body.String())
		}
		var payload relayProviderPoolSelectionResponse
		if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		if !payload.Changed || payload.ActiveProviderID != "standby" || payload.Revision != 2 || runtime.selectCall != 1 ||
			database.calls != 1 || database.actorID != "operator" || database.remoteIP != "127.0.0.1" || database.instanceID != "instance-1" {
			t.Fatalf("role=%s payload=%+v runtime=%+v database=%+v", role, payload, runtime, database)
		}

		idempotent := httptest.NewRecorder()
		controller.selectionHandler()(idempotent, relayProviderPoolSelectionRequestFor(`{"expectedRevision":2,"providerId":"standby"}`, true))
		if idempotent.Code != http.StatusOK {
			t.Fatalf("idempotent status=%d body=%s", idempotent.Code, idempotent.Body.String())
		}
		payload = relayProviderPoolSelectionResponse{}
		if err := json.Unmarshal(idempotent.Body.Bytes(), &payload); err != nil || payload.Changed || payload.Revision != 2 {
			t.Fatalf("idempotent payload=%+v err=%v", payload, err)
		}
	}
}

func TestRelayProviderPoolSelectionHandlerRejectsAmbiguousBodies(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		contentType string
		mutate      func(*http.Request)
	}{
		{name: "duplicate provider", body: `{"providerId":"standby","providerId":"primary","expectedRevision":1}`, contentType: "application/json"},
		{name: "duplicate revision", body: `{"providerId":"standby","expectedRevision":1,"expectedRevision":1}`, contentType: "application/json"},
		{name: "unknown", body: `{"providerId":"standby","expectedRevision":1,"extra":false}`, contentType: "application/json"},
		{name: "trailing", body: `{"providerId":"standby","expectedRevision":1}{}`, contentType: "application/json"},
		{name: "missing", body: `{"providerId":"standby"}`, contentType: "application/json"},
		{name: "fraction", body: `{"providerId":"standby","expectedRevision":1.5}`, contentType: "application/json"},
		{name: "wrong content type", body: `{"providerId":"standby","expectedRevision":1}`, contentType: "application/json; charset=utf-8"},
		{name: "query", body: `{"providerId":"standby","expectedRevision":1}`, contentType: "application/json", mutate: func(r *http.Request) { r.URL.RawQuery = "force=true" }},
		{name: "transfer encoding", body: `{"providerId":"standby","expectedRevision":1}`, contentType: "application/json", mutate: func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			controller, runtime, database := validRelayProviderPoolController("owner", true)
			request := relayProviderPoolSelectionRequestFor(test.body, true)
			request.Header.Set("Content-Type", test.contentType)
			if test.mutate != nil {
				test.mutate(request)
			}
			response := httptest.NewRecorder()
			controller.selectionHandler()(response, request)
			if response.Code != http.StatusBadRequest || runtime.selectCall != 0 || database.calls != 0 {
				t.Fatalf("status=%d body=%s runtime=%d store=%d", response.Code, response.Body.String(), runtime.selectCall, database.calls)
			}
		})
	}
}

func TestRelayProviderPoolSelectionHandlerEnforcesSecurityAndRevision(t *testing.T) {
	member, _, _ := validRelayProviderPoolController("member", true)
	response := httptest.NewRecorder()
	member.selectionHandler()(response, relayProviderPoolSelectionRequestFor(`{"providerId":"standby","expectedRevision":1}`, true))
	if response.Code != http.StatusForbidden {
		t.Fatalf("member status=%d body=%s", response.Code, response.Body.String())
	}

	staleAuth, _, _ := validRelayProviderPoolController("owner", false)
	response = httptest.NewRecorder()
	staleAuth.selectionHandler()(response, relayProviderPoolSelectionRequestFor(`{"providerId":"standby","expectedRevision":1}`, true))
	if response.Code != http.StatusPreconditionRequired {
		t.Fatalf("stale auth status=%d body=%s", response.Code, response.Body.String())
	}

	controller, runtime, database := validRelayProviderPoolController("owner", true)
	crossOrigin := relayProviderPoolSelectionRequestFor(`{"providerId":"standby","expectedRevision":1}`, true)
	crossOrigin.Header.Set("Origin", "http://evil.example")
	response = httptest.NewRecorder()
	controller.selectionHandler()(response, crossOrigin)
	if response.Code != http.StatusForbidden {
		t.Fatalf("cross origin status=%d body=%s", response.Code, response.Body.String())
	}

	insecure := httptest.NewRequest(http.MethodPost, "http://console.example/api/v1/auth/providers/relay-pool/selection",
		strings.NewReader(`{"providerId":"standby","expectedRevision":1}`))
	insecure.Host = "console.example"
	insecure.RemoteAddr = "203.0.113.5:42001"
	insecure.Header.Set("Origin", "http://console.example")
	insecure.Header.Set("Content-Type", "application/json")
	insecure.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "probe-session"})
	response = httptest.NewRecorder()
	controller.selectionHandler()(response, insecure)
	if response.Code != http.StatusUpgradeRequired {
		t.Fatalf("insecure status=%d body=%s", response.Code, response.Body.String())
	}

	conflict := relayProviderPoolSelectionRequestFor(`{"providerId":"standby","expectedRevision":2}`, true)
	response = httptest.NewRecorder()
	controller.selectionHandler()(response, conflict)
	if response.Code != http.StatusConflict || runtime.selectCall != 0 || database.calls != 0 {
		t.Fatalf("conflict status=%d body=%s runtime=%d store=%d", response.Code, response.Body.String(), runtime.selectCall, database.calls)
	}
}

func TestRelayProviderPoolSelectionHandlerFailsClosedOnRuntimeDivergence(t *testing.T) {
	controller, runtime, _ := validRelayProviderPoolController("owner", true)
	runtime.mismatch = true
	response := httptest.NewRecorder()
	controller.selectionHandler()(response, relayProviderPoolSelectionRequestFor(`{"providerId":"standby","expectedRevision":1}`, true))
	if response.Code != http.StatusInternalServerError || !runtime.disabled || !strings.Contains(response.Body.String(), "relay_provider_selection_apply_failed") {
		t.Fatalf("status=%d disabled=%v body=%s", response.Code, runtime.disabled, response.Body.String())
	}
	status := httptest.NewRecorder()
	controller.statusHandler()(status, relayProviderPoolGetRequest(true))
	if status.Code != http.StatusInternalServerError || !strings.Contains(status.Body.String(), "relay_provider_pool_unavailable") {
		t.Fatalf("post-failure status=%d body=%s", status.Code, status.Body.String())
	}
}

func TestRelayProviderPoolSelectionHandlerSurfacesPersistenceConflict(t *testing.T) {
	controller, runtime, database := validRelayProviderPoolController("owner", true)
	database.err = store.ErrRelayProviderSelectionConflict
	response := httptest.NewRecorder()
	controller.selectionHandler()(response, relayProviderPoolSelectionRequestFor(`{"providerId":"standby","expectedRevision":1}`, true))
	if response.Code != http.StatusConflict || runtime.selectCall != 0 || database.calls != 1 {
		t.Fatalf("status=%d body=%s runtime=%d store=%d", response.Code, response.Body.String(), runtime.selectCall, database.calls)
	}

	database.err = errors.New("database unavailable")
	response = httptest.NewRecorder()
	controller.selectionHandler()(response, relayProviderPoolSelectionRequestFor(`{"providerId":"standby","expectedRevision":1}`, true))
	if response.Code != http.StatusInternalServerError || runtime.selectCall != 0 {
		t.Fatalf("persistence status=%d body=%s runtime=%d", response.Code, response.Body.String(), runtime.selectCall)
	}
}
