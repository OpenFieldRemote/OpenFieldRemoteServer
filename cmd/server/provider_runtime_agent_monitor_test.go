package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

type agentMonitorStoreFake struct {
	reservedRevision int64
	completed        [3]string
	snapshot         store.RelayAgentMonitorSnapshot
}

func (fake *agentMonitorStoreFake) ReserveRelayAgentMonitorSample(_ context.Context, revision int64, _ store.RelayMonitorConfig) (string, error) {
	fake.reservedRevision = revision
	return "AAAAAAAAAAAAAAAAAAAAAA", nil
}
func (fake *agentMonitorStoreFake) CompleteRelayAgentMonitorSample(_ context.Context, id, outcome, stage string) error {
	fake.completed = [3]string{id, outcome, stage}
	return nil
}
func (fake *agentMonitorStoreFake) RelayAgentMonitorSnapshot(_ context.Context, revision int64, _ store.RelayMonitorConfig, _ int) (store.RelayAgentMonitorSnapshot, error) {
	result := fake.snapshot
	result.SourceRevision = revision
	return result, nil
}

type agentMonitorHubFake struct {
	candidates []string
	selected   string
	request    protocol.RelayDataPlaneProbe
	response   protocol.RelayDataPlaneProbe
}

type agentMonitorRuntimeFake struct {
	*fixedRelayRuntimeDataPlaneProvider
	generation uint64
}

func (fake *agentMonitorRuntimeFake) AgentDefaults() []protocol.ICEServer { return nil }
func (fake *agentMonitorRuntimeFake) RuntimeProbe() providerbridge.RelayRuntimeProbeResult {
	return providerbridge.RelayRuntimeProbeResult{SchemaVersion: providerbridge.RelayRuntimeProbeSchemaVersion, AgentDefaults: providerbridge.RelayRuntimeProbePassed, Issue: providerbridge.RelayRuntimeProbePassed}
}
func (fake *agentMonitorRuntimeFake) Snapshot() providerbridge.RelayProviderPoolSnapshot {
	return providerbridge.RelayProviderPoolSnapshot{Available: true, ActiveID: "primary", IDs: []string{"primary"}, Generation: fake.generation}
}
func (fake *agentMonitorRuntimeFake) WithActiveEndpointIssuerAtGeneration(run func(providerbridge.EndpointICEIssuer, uint64, providerbridge.RelayRuntimeStatus) error) error {
	return run(fake.ForEndpoint, fake.generation, fake.RuntimeStatus())
}
func newAgentMonitorRuntimeFake(generation uint64) *agentMonitorRuntimeFake {
	return &agentMonitorRuntimeFake{fixedRelayRuntimeDataPlaneProvider: validRelayRuntimeDataPlaneProvider(), generation: generation}
}

func (fake *agentMonitorHubFake) RelayMonitoringCandidates() []string {
	return append([]string(nil), fake.candidates...)
}
func (fake *agentMonitorHubFake) ProbeAgentRelayDataPlane(_ context.Context, id string, request protocol.RelayDataPlaneProbe) (protocol.RelayDataPlaneProbe, error) {
	fake.selected = id
	fake.request = request
	response := fake.response
	response.Version = protocol.RelayDataPlaneProbeVersion
	response.RequestID = request.RequestID
	return response, nil
}

func TestRelayRuntimeAgentMonitorRunsOneOptedInAnonymousSample(t *testing.T) {
	runtime := newAgentMonitorRuntimeFake(7)
	database := &agentMonitorStoreFake{}
	hub := &agentMonitorHubFake{candidates: []string{"host-a", "host-b"}, response: protocol.RelayDataPlaneProbe{Outcome: "passed", Stage: "complete"}}
	monitor := &relayRuntimeAgentMonitor{runtime: runtime, hub: hub, database: database, config: relayRuntimeMonitorTestConfig(), now: func() time.Time { return time.Unix(1784430000, 0) }}
	monitor.runOnce(context.Background())
	if database.reservedRevision != 7 || database.completed[1] != "passed" || database.completed[2] != "complete" || hub.selected == "" || hub.request.Purpose != "periodic" || !protocol.ValidRelayDataPlaneProbeRequest(&hub.request, time.Unix(1784430000, 0)) {
		t.Fatalf("revision=%d completed=%v selected=%q request=%+v", database.reservedRevision, database.completed, hub.selected, hub.request)
	}
}

func TestRelayRuntimeAgentMonitorNoEligibleHostIsTruthfulSuppression(t *testing.T) {
	database := &agentMonitorStoreFake{}
	monitor := &relayRuntimeAgentMonitor{runtime: newRelayRuntimeMonitorProviderFake(1), hub: &agentMonitorHubFake{}, database: database, config: relayRuntimeMonitorTestConfig()}
	monitor.runOnce(context.Background())
	if database.completed[1] != "suppressed" || database.completed[2] != "no_eligible" {
		t.Fatalf("completed=%v", database.completed)
	}
}

func TestRelayRuntimeAgentMonitorReadAPIIsAggregateOnly(t *testing.T) {
	hub := &agentMonitorHubFake{candidates: []string{"private-host-a", "private-host-b"}}
	database := &agentMonitorStoreFake{snapshot: store.RelayAgentMonitorSnapshot{BudgetUsed24H: 2, Windows: []store.RelayAgentMonitorWindow{}, Events: []store.RelayMonitorEvent{}}}
	handler := relayRuntimeAgentMonitorHandler(relayRuntimeProbeTestManager("owner", true), newRelayRuntimeMonitorProviderFake(3), hub, database, relayRuntimeMonitorTestConfig(), true)
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/auth/providers/relay-runtime/agent-monitoring", nil)
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "probe-session"})
	response := httptest.NewRecorder()
	handler(response, request)
	var body relayRuntimeAgentMonitorResponse
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || body.EligibleAgents != 2 || body.Vantage != "agent" {
		t.Fatalf("code=%d body=%s", response.Code, response.Body.String())
	}
	for _, private := range []string{"private-host-a", "private-host-b"} {
		if strings.Contains(response.Body.String(), private) {
			t.Fatalf("response leaked %q", private)
		}
	}
}
