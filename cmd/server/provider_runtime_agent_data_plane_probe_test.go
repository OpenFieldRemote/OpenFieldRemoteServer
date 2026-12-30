package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
)

type fakeAgentDataPlaneProbeHub struct {
	request  protocol.RelayDataPlaneProbe
	deviceID string
	err      error
	outcome  string
	stage    string
	offline  bool
}

func (hub *fakeAgentDataPlaneProbeHub) AgentOnline(string) bool { return !hub.offline }

func (hub *fakeAgentDataPlaneProbeHub) ProbeAgentRelayDataPlane(_ context.Context, deviceID string, request protocol.RelayDataPlaneProbe) (protocol.RelayDataPlaneProbe, error) {
	hub.deviceID, hub.request = deviceID, request
	if hub.err != nil {
		return protocol.RelayDataPlaneProbe{}, hub.err
	}
	return protocol.RelayDataPlaneProbe{Version: protocol.RelayDataPlaneProbeVersion, RequestID: request.RequestID, Outcome: hub.outcome, Stage: hub.stage}, nil
}

func agentDataPlaneProbeRequest(body string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/auth/providers/relay-runtime/agent-data-plane-probes", strings.NewReader(body))
	request.RemoteAddr = "127.0.0.1:42003"
	request.Header.Set("Origin", "http://127.0.0.1:8787")
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "probe-session"})
	return request
}

func TestRelayRuntimeAgentDataPlaneProbeUsesTargetAgentAndReturnsAggregateOnly(t *testing.T) {
	runtime := &exclusiveRelayRuntimeDataPlaneProvider{fixedRelayRuntimeDataPlaneProvider: validRelayRuntimeDataPlaneProvider()}
	hub := &fakeAgentDataPlaneProbeHub{outcome: "passed", stage: "complete"}
	var auditDevice, auditOutcome string
	var auditMetadata map[string]any
	handler := relayRuntimeAgentDataPlaneProbeHandler(relayRuntimeProbeTestManager("owner", true), runtime, hub,
		func(_ *http.Request, deviceID, outcome string, metadata map[string]any) error {
			auditDevice, auditOutcome, auditMetadata = deviceID, outcome, metadata
			return nil
		}, nil)
	response := httptest.NewRecorder()
	handler(response, agentDataPlaneProbeRequest(`{"deviceId":"studio-agent"}`))
	var payload struct {
		SchemaVersion int                                   `json:"schemaVersion"`
		Probe         relayRuntimeAgentDataPlaneProbeResult `json:"probe"`
	}
	runtime.muExclusive.Lock()
	exclusiveCalls := runtime.exclusiveCalls
	runtime.muExclusive.Unlock()
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &payload) != nil ||
		payload.SchemaVersion != 1 || payload.Probe != (relayRuntimeAgentDataPlaneProbeResult{SchemaVersion: 1, Vantage: "agent", Outcome: "passed", Stage: "complete"}) ||
		hub.deviceID != "studio-agent" || !protocol.ValidRelayDataPlaneProbeRequest(&hub.request, time.Now().UTC()) ||
		len(hub.request.OffererServers) == 0 || len(hub.request.AnswererServers) == 0 || exclusiveCalls != 1 ||
		auditDevice != "studio-agent" || auditOutcome != "success" || auditMetadata["vantage"] != "agent" || auditMetadata["stage"] != "complete" {
		t.Fatalf("status=%d body=%s payload=%+v hub=%+v exclusive=%d audit=%s/%s/%v", response.Code, response.Body.String(), payload, hub, exclusiveCalls, auditDevice, auditOutcome, auditMetadata)
	}
	for _, forbidden := range []string{"temporary-user", "temporary-credential", "turn.example", "requestId", "offererServers", "answererServers", "candidate", "elapsed"} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Fatalf("response leaked %q: %s", forbidden, response.Body.String())
		}
	}
}

func TestRelayRuntimeAgentDataPlaneProbeRequiresOwnerAdminRecentAuthAndSafeBody(t *testing.T) {
	for _, role := range []string{"member", "auditor"} {
		runtime := validRelayRuntimeDataPlaneProvider()
		hub := &fakeAgentDataPlaneProbeHub{outcome: "passed", stage: "complete"}
		response := httptest.NewRecorder()
		relayRuntimeAgentDataPlaneProbeHandler(relayRuntimeProbeTestManager(role, true), runtime, hub, nil, nil)(response, agentDataPlaneProbeRequest(`{"deviceId":"studio-agent"}`))
		if response.Code != http.StatusForbidden || hub.deviceID != "" || len(runtime.endpointSnapshot()) != 0 {
			t.Fatalf("role=%s status=%d hub=%+v endpoints=%q", role, response.Code, hub, runtime.endpointSnapshot())
		}
	}
	staleRuntime := validRelayRuntimeDataPlaneProvider()
	staleHub := &fakeAgentDataPlaneProbeHub{outcome: "passed", stage: "complete"}
	stale := httptest.NewRecorder()
	relayRuntimeAgentDataPlaneProbeHandler(relayRuntimeProbeTestManager("owner", false), staleRuntime, staleHub, nil, nil)(stale, agentDataPlaneProbeRequest(`{"deviceId":"studio-agent"}`))
	if stale.Code != http.StatusPreconditionRequired || staleHub.deviceID != "" || len(staleRuntime.endpointSnapshot()) != 0 {
		t.Fatalf("stale status=%d body=%s", stale.Code, stale.Body.String())
	}
	for name, mutate := range map[string]func(*http.Request){
		"missing origin":  func(request *http.Request) { request.Header.Del("Origin") },
		"query":           func(request *http.Request) { request.URL.RawQuery = "debug=1" },
		"media type":      func(request *http.Request) { request.Header.Set("Content-Type", "application/json; charset=utf-8") },
		"unknown field":   func(request *http.Request) {},
		"duplicate field": func(request *http.Request) {},
	} {
		body := `{"deviceId":"studio-agent"}`
		if name == "unknown field" {
			body = `{"deviceId":"studio-agent","credentials":true}`
		} else if name == "duplicate field" {
			body = `{"deviceId":"studio-agent","deviceId":"other-agent"}`
		}
		request := agentDataPlaneProbeRequest(body)
		mutate(request)
		response := httptest.NewRecorder()
		relayRuntimeAgentDataPlaneProbeHandler(relayRuntimeProbeTestManager("owner", true), validRelayRuntimeDataPlaneProvider(), &fakeAgentDataPlaneProbeHub{}, nil, nil)(response, request)
		if response.Code != http.StatusBadRequest && response.Code != http.StatusForbidden {
			t.Fatalf("%s status=%d body=%s", name, response.Code, response.Body.String())
		}
	}
}

func TestRelayRuntimeAgentDataPlaneProbeAuditsOfflineWithoutLeakingError(t *testing.T) {
	runtime := validRelayRuntimeDataPlaneProvider()
	hub := &fakeAgentDataPlaneProbeHub{offline: true, err: relay.ErrDeviceOffline}
	var outcome string
	var metadata map[string]any
	response := httptest.NewRecorder()
	relayRuntimeAgentDataPlaneProbeHandler(relayRuntimeProbeTestManager("admin", true), runtime, hub,
		func(_ *http.Request, _ string, value string, fields map[string]any) error {
			outcome, metadata = value, fields
			return nil
		}, nil)(response, agentDataPlaneProbeRequest(`{"deviceId":"offline-agent"}`))
	if response.Code != http.StatusConflict || outcome != "denied" || metadata["stage"] != "offline" ||
		strings.Contains(response.Body.String(), "temporary") || strings.Contains(response.Body.String(), "turn:") {
		t.Fatalf("status=%d body=%s audit=%s/%v", response.Code, response.Body.String(), outcome, metadata)
	}

	auditFailure := httptest.NewRecorder()
	relayRuntimeAgentDataPlaneProbeHandler(relayRuntimeProbeTestManager("owner", true), validRelayRuntimeDataPlaneProvider(), &fakeAgentDataPlaneProbeHub{offline: true, err: relay.ErrDeviceOffline},
		func(*http.Request, string, string, map[string]any) error { return errors.New("private database path") }, nil)(auditFailure, agentDataPlaneProbeRequest(`{"deviceId":"offline-agent"}`))
	if auditFailure.Code != http.StatusInternalServerError || strings.Contains(auditFailure.Body.String(), "private database") {
		t.Fatalf("audit failure status=%d body=%s", auditFailure.Code, auditFailure.Body.String())
	}
}
