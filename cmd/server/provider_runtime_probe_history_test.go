package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

type relayRuntimeProbeHistoryStoreStub struct {
	history store.RelayProbeHistory
	err     error
	calls   int
}

func (stub *relayRuntimeProbeHistoryStoreStub) RelayProbeHistory(context.Context, int) (store.RelayProbeHistory, error) {
	stub.calls++
	return stub.history, stub.err
}

func validRelayRuntimeProbeHistoryFixture() store.RelayProbeHistory {
	return store.RelayProbeHistory{
		Windows: []store.RelayProbeHistoryWindow{
			{Days: 7, Interface: store.RelayProbeSampleCounts{Samples: 2, Passed: 1, Failed: 1}, DataPlane: store.RelayProbeSampleCounts{Samples: 1, Passed: 1}},
			{Days: 30, Interface: store.RelayProbeSampleCounts{Samples: 4, Passed: 2, Suppressed: 1, Failed: 1}, DataPlane: store.RelayProbeSampleCounts{Samples: 2, Passed: 1, Failed: 1}},
		},
		Events: []store.RelayProbeHistoryEvent{
			{Kind: "data_plane", Outcome: "passed", Stage: "complete", OccurredAt: time.Date(2026, 7, 29, 12, 34, 0, 0, time.UTC)},
			{Kind: "interface", Outcome: "failed", Stage: "credentials", OccurredAt: time.Date(2026, 7, 28, 9, 10, 0, 0, time.UTC)},
		},
	}
}

func relayRuntimeProbeHistoryRequest(method string, authenticated bool) *http.Request {
	request := httptest.NewRequest(method, "http://127.0.0.1/api/v1/auth/providers/relay-runtime/probe-history", nil)
	request.RemoteAddr = "127.0.0.1:43210"
	if authenticated {
		request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "probe-session"})
	}
	return request
}

func TestRelayRuntimeProbeHistoryOwnerAndAdminReceiveExactNoStoreResponse(t *testing.T) {
	for _, role := range []string{"owner", "admin"} {
		stub := &relayRuntimeProbeHistoryStoreStub{history: validRelayRuntimeProbeHistoryFixture()}
		response := httptest.NewRecorder()
		relayRuntimeProbeHistoryHandler(relayRuntimeProbeTestManager(role, true), stub)(response, relayRuntimeProbeHistoryRequest(http.MethodGet, true))
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || stub.calls != 1 {
			t.Fatalf("role=%s code=%d cache=%q calls=%d body=%s", role, response.Code, response.Header().Get("Cache-Control"), stub.calls, response.Body.String())
		}
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil || len(payload) != 3 || payload["schemaVersion"] == nil || payload["windows"] == nil || payload["events"] == nil {
			t.Fatalf("role=%s payload=%s err=%v", role, response.Body.String(), err)
		}
		body := response.Body.String()
		for _, secret := range []string{"probe-session", "203.0.113.7", "turn:private", "admin-secret", "secret-password"} {
			if strings.Contains(body, secret) {
				t.Errorf("response leaked %q: %s", secret, body)
			}
		}
	}
}

func TestRelayRuntimeProbeHistoryRejectsUnauthorizedAndMalformedRequestsBeforeStore(t *testing.T) {
	for _, role := range []string{"member", "auditor"} {
		stub := &relayRuntimeProbeHistoryStoreStub{history: validRelayRuntimeProbeHistoryFixture()}
		response := httptest.NewRecorder()
		relayRuntimeProbeHistoryHandler(relayRuntimeProbeTestManager(role, true), stub)(response, relayRuntimeProbeHistoryRequest(http.MethodGet, true))
		if response.Code != http.StatusForbidden || stub.calls != 0 {
			t.Fatalf("role=%s code=%d calls=%d", role, response.Code, stub.calls)
		}
	}
	unauthenticated := &relayRuntimeProbeHistoryStoreStub{history: validRelayRuntimeProbeHistoryFixture()}
	response := httptest.NewRecorder()
	relayRuntimeProbeHistoryHandler(relayRuntimeProbeTestManager("owner", true), unauthenticated)(response, relayRuntimeProbeHistoryRequest(http.MethodGet, false))
	if response.Code != http.StatusUnauthorized || unauthenticated.calls != 0 {
		t.Fatalf("unauthenticated code=%d calls=%d", response.Code, unauthenticated.calls)
	}

	for _, mutate := range []func(*http.Request){
		func(request *http.Request) { request.Method = http.MethodPost },
		func(request *http.Request) { request.URL.RawQuery = "limit=1" },
		func(request *http.Request) { request.Body = http.NoBody; request.ContentLength = 1 },
		func(request *http.Request) { request.TransferEncoding = []string{"chunked"} },
	} {
		stub := &relayRuntimeProbeHistoryStoreStub{history: validRelayRuntimeProbeHistoryFixture()}
		request := relayRuntimeProbeHistoryRequest(http.MethodGet, true)
		mutate(request)
		response := httptest.NewRecorder()
		relayRuntimeProbeHistoryHandler(relayRuntimeProbeTestManager("owner", true), stub)(response, request)
		if response.Code < 400 || stub.calls != 0 {
			t.Fatalf("malformed code=%d calls=%d", response.Code, stub.calls)
		}
	}
}

func TestRelayRuntimeProbeHistoryFailsClosedForStoreOrShapeErrors(t *testing.T) {
	tests := []relayRuntimeProbeHistoryStoreStub{
		{err: errors.New("sqlite says turn:private")},
		{history: store.RelayProbeHistory{}},
		{history: func() store.RelayProbeHistory {
			history := validRelayRuntimeProbeHistoryFixture()
			history.Windows[0].Interface.Samples++
			return history
		}()},
		{history: func() store.RelayProbeHistory {
			history := validRelayRuntimeProbeHistoryFixture()
			history.Events[0].Stage = "private-stage"
			return history
		}()},
	}
	for index := range tests {
		response := httptest.NewRecorder()
		relayRuntimeProbeHistoryHandler(relayRuntimeProbeTestManager("owner", true), &tests[index])(response, relayRuntimeProbeHistoryRequest(http.MethodGet, true))
		if response.Code != http.StatusInternalServerError || strings.Contains(response.Body.String(), "turn:private") || strings.Contains(response.Body.String(), "private-stage") {
			t.Fatalf("case=%d code=%d body=%s", index, response.Code, response.Body.String())
		}
	}
}

func TestRelayRuntimeProbeResultsPersistThenAppearInHistory(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	manager := relayRuntimeProbeTestManager("owner", true)
	record := func(action string) relayRuntimeProbeAudit {
		return func(r *http.Request, outcome string, metadata map[string]any) error {
			return database.RecordAudit(r.Context(), store.AuditEvent{
				ActorType: "user", ActorID: "operator", Action: action, TargetType: "instance", TargetID: "default",
				Outcome: outcome, Metadata: metadata,
			})
		}
	}
	interfaceResponse := httptest.NewRecorder()
	relayRuntimeProbeHandler(manager, validRelayRuntimeProbeProvider(), record("provider.relay_probe"))(
		interfaceResponse, relayRuntimeProbeRequest(http.MethodPost, true))
	if interfaceResponse.Code != http.StatusOK {
		t.Fatalf("interface status=%d body=%s", interfaceResponse.Code, interfaceResponse.Body.String())
	}
	dataPlaneResponse := httptest.NewRecorder()
	relayRuntimeDataPlaneProbeHandler(manager, validRelayRuntimeDataPlaneProvider(), successfulRelayRuntimeDataPlaneCheck,
		relayRuntimeDataPlaneProbeAudit(record("provider.relay_data_plane_probe")), nil)(
		dataPlaneResponse, relayRuntimeDataPlaneProbeRequest(http.MethodPost, true))
	if dataPlaneResponse.Code != http.StatusOK {
		t.Fatalf("data-plane status=%d body=%s", dataPlaneResponse.Code, dataPlaneResponse.Body.String())
	}

	historyResponse := httptest.NewRecorder()
	relayRuntimeProbeHistoryHandler(manager, database)(historyResponse, relayRuntimeProbeHistoryRequest(http.MethodGet, true))
	if historyResponse.Code != http.StatusOK {
		t.Fatalf("history status=%d body=%s", historyResponse.Code, historyResponse.Body.String())
	}
	var payload relayRuntimeProbeHistoryResponse
	if err := json.Unmarshal(historyResponse.Body.Bytes(), &payload); err != nil || len(payload.Events) != 2 ||
		payload.Windows[0].Interface.Passed != 1 || payload.Windows[0].DataPlane.Passed != 1 {
		t.Fatalf("history=%+v err=%v body=%s", payload, err, historyResponse.Body.String())
	}
}
