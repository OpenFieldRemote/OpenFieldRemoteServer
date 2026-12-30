package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestRelayRuntimeMonitorAlertHandlerIsReadOnlyBoundedAndRoleGated(t *testing.T) {
	runtime := newRelayRuntimeMonitorProviderFake(23)
	opened := time.Date(2026, 7, 29, 12, 30, 0, 0, time.UTC)
	database := &relayRuntimeMonitorStoreFake{alertSnapshot: store.RelayMonitorAlertSnapshot{
		CurrentSLOState: "missing",
		Active:          &store.RelayMonitorAlert{ID: "private-alert-id", Kind: "slo_missing", Status: "open", OpenedAt: opened, Resolution: ""},
		Recent:          []store.RelayMonitorAlert{{ID: "private-alert-id", Kind: "slo_missing", Status: "open", OpenedAt: opened, Resolution: ""}},
	}}
	request := func(role, method, suffix string) *httptest.ResponseRecorder {
		manager := relayRuntimeProbeTestManager(role, true)
		r := httptest.NewRequest(method, "http://127.0.0.1:8787/api/v1/auth/providers/relay-runtime/monitor-alerts"+suffix, nil)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "probe-session"})
		w := httptest.NewRecorder()
		relayRuntimeMonitorAlertHandler(manager, runtime, database, relayRuntimeMonitorTestConfig(), true)(w, r)
		return w
	}
	response := request("owner", http.MethodGet, "")
	var body relayRuntimeMonitorAlertResponse
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &body) != nil ||
		!body.Configured || body.Vantage != "server" || body.SourceRevision != 23 || body.CurrentSLOState != "missing" ||
		body.ActiveAlert == nil || body.ActiveAlert.Kind != "slo_missing" || len(body.Recent) != 1 ||
		strings.Contains(response.Body.String(), "private-alert-id") {
		t.Fatalf("status=%d body=%s parsed=%+v", response.Code, response.Body.String(), body)
	}
	if invalid := request("admin", http.MethodGet, "?ack=true"); invalid.Code != http.StatusBadRequest || strings.Contains(invalid.Body.String(), "ack") {
		t.Fatalf("invalid status=%d body=%s", invalid.Code, invalid.Body.String())
	}
	if wrongMethod := request("owner", http.MethodPost, ""); wrongMethod.Code != http.StatusMethodNotAllowed || wrongMethod.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("method status=%d body=%s", wrongMethod.Code, wrongMethod.Body.String())
	}
	for _, role := range []string{"member", "auditor"} {
		if denied := request(role, http.MethodGet, ""); denied.Code != http.StatusForbidden {
			t.Fatalf("role=%s status=%d body=%s", role, denied.Code, denied.Body.String())
		}
	}
}

func TestRelayRuntimeMonitorAlertHandlerHasExplicitDisabledAndPendingStates(t *testing.T) {
	manager := relayRuntimeProbeTestManager("owner", true)
	request := func(handler http.HandlerFunc) relayRuntimeMonitorAlertResponse {
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/auth/providers/relay-runtime/monitor-alerts", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "probe-session"})
		w := httptest.NewRecorder()
		handler(w, r)
		var body relayRuntimeMonitorAlertResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		return body
	}
	disabled := request(relayRuntimeMonitorAlertHandler(manager, nil, nil, store.RelayMonitorConfig{}, false))
	if disabled.Configured || disabled.CurrentSLOState != "disabled" || disabled.Recent == nil || disabled.ActiveAlert != nil {
		t.Fatalf("disabled=%+v", disabled)
	}
	pending := request(relayRuntimeMonitorAlertHandler(manager, newRelayRuntimeMonitorProviderFake(1), &relayRuntimeMonitorStoreFake{}, relayRuntimeMonitorTestConfig(), true))
	if !pending.Configured || pending.CurrentSLOState != "pending" || pending.SourceRevision != 1 || pending.Recent == nil {
		t.Fatalf("pending=%+v", pending)
	}
}
