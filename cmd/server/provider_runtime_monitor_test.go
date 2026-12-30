package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turncheck"
)

type relayRuntimeMonitorStoreFake struct {
	mu            sync.Mutex
	revisions     []int64
	reservations  []string
	completions   [][3]string
	snapshot      store.RelayMonitorSnapshot
	alertSnapshot store.RelayMonitorAlertSnapshot
	reconciles    []int64
	reserveErr    error
}

func (database *relayRuntimeMonitorStoreFake) ReconcileRelayMonitorAlert(_ context.Context, revision int64, _ store.RelayMonitorConfig) (store.RelayMonitorAlertSnapshot, error) {
	database.mu.Lock()
	defer database.mu.Unlock()
	database.reconciles = append(database.reconciles, revision)
	result := database.alertSnapshot
	result.SourceRevision = revision
	return result, nil
}

func (database *relayRuntimeMonitorStoreFake) RelayMonitorAlerts(_ context.Context, revision int64, _ store.RelayMonitorConfig, _ int) (store.RelayMonitorAlertSnapshot, error) {
	database.mu.Lock()
	defer database.mu.Unlock()
	result := database.alertSnapshot
	result.SourceRevision = revision
	if result.CurrentSLOState == "" {
		result.CurrentSLOState = "pending"
	}
	if result.Recent == nil {
		result.Recent = make([]store.RelayMonitorAlert, 0)
	}
	return result, nil
}

func (database *relayRuntimeMonitorStoreFake) ReserveRelayMonitorSample(_ context.Context, revision int64, _ store.RelayMonitorConfig) (string, error) {
	database.mu.Lock()
	defer database.mu.Unlock()
	database.revisions = append(database.revisions, revision)
	if database.reserveErr != nil {
		return "", database.reserveErr
	}
	id := "sample-" + strconv.Itoa(len(database.reservations)+1)
	database.reservations = append(database.reservations, id)
	return id, nil
}

func (database *relayRuntimeMonitorStoreFake) CompleteRelayMonitorSample(_ context.Context, id, outcome, stage string) error {
	database.mu.Lock()
	defer database.mu.Unlock()
	database.completions = append(database.completions, [3]string{id, outcome, stage})
	return nil
}

func (database *relayRuntimeMonitorStoreFake) RelayMonitorSnapshot(_ context.Context, revision int64, _ store.RelayMonitorConfig, _ int) (store.RelayMonitorSnapshot, error) {
	database.mu.Lock()
	defer database.mu.Unlock()
	snapshot := database.snapshot
	snapshot.SourceRevision = revision
	return snapshot, nil
}

func (database *relayRuntimeMonitorStoreFake) state() ([]int64, [][3]string) {
	database.mu.Lock()
	defer database.mu.Unlock()
	return append([]int64(nil), database.revisions...), append([][3]string(nil), database.completions...)
}

func (database *relayRuntimeMonitorStoreFake) reconcileState() []int64 {
	database.mu.Lock()
	defer database.mu.Unlock()
	return append([]int64(nil), database.reconciles...)
}

type relayRuntimeMonitorProviderFake struct {
	status             providerbridge.RelayRuntimeStatus
	snapshotGeneration uint64
	callbackGeneration uint64
	exclusiveCalls     int
}

func newRelayRuntimeMonitorProviderFake(generation uint64) *relayRuntimeMonitorProviderFake {
	return &relayRuntimeMonitorProviderFake{
		status: providerbridge.RelayRuntimeStatus{
			SchemaVersion: providerbridge.RelayRuntimeStatusSchemaVersion, Configured: true,
			AgentDefaults: providerbridge.RelayOperationRuntimeStatus{State: providerbridge.RelayCircuitClosed},
			Issue:         providerbridge.RelayOperationRuntimeStatus{State: providerbridge.RelayCircuitClosed},
		},
		snapshotGeneration: generation, callbackGeneration: generation,
	}
}

func (provider *relayRuntimeMonitorProviderFake) AgentDefaults() []protocol.ICEServer { return nil }

func (provider *relayRuntimeMonitorProviderFake) ForEndpoint(_ string, now time.Time) ([]protocol.ICEServer, int64) {
	return []protocol.ICEServer{{URLs: []string{"turn:monitor.example.test:3478"}, Username: "temporary-user", Credential: "temporary-credential"}}, now.Add(time.Minute).Unix()
}

func (provider *relayRuntimeMonitorProviderFake) RuntimeStatus() providerbridge.RelayRuntimeStatus {
	return provider.status
}

func (provider *relayRuntimeMonitorProviderFake) RuntimeProbe() providerbridge.RelayRuntimeProbeResult {
	return providerbridge.RelayRuntimeProbeResult{
		SchemaVersion: providerbridge.RelayRuntimeProbeSchemaVersion,
		AgentDefaults: providerbridge.RelayRuntimeProbePassed, Issue: providerbridge.RelayRuntimeProbePassed,
	}
}

func (provider *relayRuntimeMonitorProviderFake) Snapshot() providerbridge.RelayProviderPoolSnapshot {
	return providerbridge.RelayProviderPoolSnapshot{Available: true, ActiveID: "primary", IDs: []string{"primary"}, Generation: provider.snapshotGeneration}
}

func (provider *relayRuntimeMonitorProviderFake) WithActiveEndpointIssuerAtGeneration(run func(providerbridge.EndpointICEIssuer, uint64, providerbridge.RelayRuntimeStatus) error) error {
	provider.exclusiveCalls++
	return run(provider.ForEndpoint, provider.callbackGeneration, provider.status)
}

func relayRuntimeMonitorTestConfig() store.RelayMonitorConfig {
	return store.RelayMonitorConfig{Interval: 5 * time.Minute, DailyBudget: 24, SLOTargetBPS: 9900}
}

func TestParseRelayRuntimeMonitorConfigIsExplicitAndBounded(t *testing.T) {
	values := map[string]string{}
	getenv := func(key string) string { return values[key] }
	if config, configured, err := parseRelayRuntimeMonitorConfig(getenv); err != nil || configured || config != (store.RelayMonitorConfig{}) {
		t.Fatalf("disabled config=%+v configured=%v err=%v", config, configured, err)
	}
	values["OPENFIELD_RELAY_MONITOR_INTERVAL"] = "5m"
	if _, _, err := parseRelayRuntimeMonitorConfig(getenv); err == nil {
		t.Fatal("partial configuration passed")
	}
	values["OPENFIELD_RELAY_MONITOR_DAILY_BUDGET"] = "24"
	values["OPENFIELD_RELAY_MONITOR_SLO_BPS"] = "9900"
	config, configured, err := parseRelayRuntimeMonitorConfig(getenv)
	if err != nil || !configured || config != relayRuntimeMonitorTestConfig() {
		t.Fatalf("config=%+v configured=%v err=%v", config, configured, err)
	}
	values["OPENFIELD_RELAY_MONITOR_DAILY_BUDGET"] = "289"
	if _, _, err := parseRelayRuntimeMonitorConfig(getenv); err == nil {
		t.Fatal("over-budget configuration passed")
	}
}

func TestRelayRuntimeMonitorHandlerReturnsDisabledAndCurrentRevisionEvidence(t *testing.T) {
	manager := relayRuntimeProbeTestManager("owner", true)
	request := func(handler http.HandlerFunc, method, suffix string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:8787/api/v1/auth/providers/relay-runtime/monitoring"+suffix, nil)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "probe-session"})
		w := httptest.NewRecorder()
		handler(w, r)
		return w
	}
	disabled := request(relayRuntimeMonitorHandler(manager, nil, nil, store.RelayMonitorConfig{}, false), http.MethodGet, "")
	var disabledBody relayRuntimeMonitorResponse
	if disabled.Code != http.StatusOK || disabled.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(disabled.Body.Bytes(), &disabledBody) != nil ||
		disabledBody.Configured || disabledBody.Vantage != "server" || disabledBody.Windows == nil || disabledBody.Events == nil {
		t.Fatalf("disabled status=%d body=%s parsed=%+v", disabled.Code, disabled.Body.String(), disabledBody)
	}
	runtime := newRelayRuntimeMonitorProviderFake(17)
	database := &relayRuntimeMonitorStoreFake{snapshot: store.RelayMonitorSnapshot{
		BudgetUsed24H: 3,
		Windows:       []store.RelayMonitorWindow{{Hours: 24, ExpectedSlots: 24, Passed: 20, Conclusive: 20, AvailabilityBPS: 10000, CoverageBPS: 8333, SLOState: "meeting"}},
		Events:        []store.RelayMonitorEvent{{Outcome: "passed", Stage: "complete", OccurredAt: time.Date(2026, 7, 29, 12, 30, 0, 0, time.UTC)}},
	}}
	handler := relayRuntimeMonitorHandler(manager, runtime, database, relayRuntimeMonitorTestConfig(), true)
	response := request(handler, http.MethodGet, "")
	var body relayRuntimeMonitorResponse
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || !body.Configured || body.SourceRevision != 17 ||
		body.IntervalSeconds != 300 || body.DailyBudget != 24 || body.SLOTargetBPS != 9900 || body.BudgetUsed24H != 3 ||
		len(body.Windows) != 1 || len(body.Events) != 1 || strings.Contains(response.Body.String(), "primary") || strings.Contains(response.Body.String(), "credential") {
		t.Fatalf("status=%d body=%s parsed=%+v", response.Code, response.Body.String(), body)
	}
	if invalid := request(handler, http.MethodGet, "?provider=private"); invalid.Code != http.StatusBadRequest || strings.Contains(invalid.Body.String(), "private") {
		t.Fatalf("query status=%d body=%s", invalid.Code, invalid.Body.String())
	}
	if wrongMethod := request(handler, http.MethodPost, ""); wrongMethod.Code != http.StatusMethodNotAllowed || wrongMethod.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("method status=%d headers=%v body=%s", wrongMethod.Code, wrongMethod.Header(), wrongMethod.Body.String())
	}
}

func TestRelayRuntimeMonitorHandlerRequiresOperatorRole(t *testing.T) {
	for _, role := range []string{"admin", "owner", "member", "auditor"} {
		manager := relayRuntimeProbeTestManager(role, true)
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/auth/providers/relay-runtime/monitoring", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "probe-session"})
		w := httptest.NewRecorder()
		relayRuntimeMonitorHandler(manager, nil, nil, store.RelayMonitorConfig{}, false)(w, r)
		want := http.StatusOK
		if role == "member" || role == "auditor" {
			want = http.StatusForbidden
		}
		if w.Code != want {
			t.Fatalf("role=%s status=%d body=%s", role, w.Code, w.Body.String())
		}
	}
}

func TestRelayRuntimeMonitorBindsSampleToExactGeneration(t *testing.T) {
	runtime := newRelayRuntimeMonitorProviderFake(7)
	runtime.callbackGeneration = 8
	database := &relayRuntimeMonitorStoreFake{}
	monitor := &relayRuntimeMonitor{
		runtime: runtime, database: database, config: relayRuntimeMonitorTestConfig(), gate: &relayRuntimeProbeGate{},
		check: func(_ context.Context, _ turncheck.EndpointIssuer, timeout time.Duration) (turncheck.Result, error) {
			if timeout != turncheck.DefaultTimeout {
				return turncheck.Result{}, errors.New("timeout drift")
			}
			return turncheck.Result{Status: "passed", Path: "turn-relay", Transport: "relay", ElapsedMillis: 9}, nil
		},
	}
	monitor.runOnce(context.Background())
	revisions, completions := database.state()
	reconciles := database.reconcileState()
	if runtime.exclusiveCalls != 1 || len(revisions) != 1 || revisions[0] != 8 || len(completions) != 1 || completions[0][1] != "passed" || completions[0][2] != "complete" || len(reconciles) != 1 || reconciles[0] != 7 {
		t.Fatalf("exclusive=%d revisions=%v completions=%v reconciles=%v", runtime.exclusiveCalls, revisions, completions, reconciles)
	}
}

func TestRelayRuntimeMonitorRecordsBusyAndCircuitSuppression(t *testing.T) {
	runtime := newRelayRuntimeMonitorProviderFake(11)
	database := &relayRuntimeMonitorStoreFake{}
	gate := &relayRuntimeProbeGate{}
	finish, _, accepted := gate.begin()
	if !accepted {
		t.Fatal("unable to occupy shared gate")
	}
	monitor := &relayRuntimeMonitor{
		runtime: runtime, database: database, config: relayRuntimeMonitorTestConfig(), gate: gate,
		check: func(context.Context, turncheck.EndpointIssuer, time.Duration) (turncheck.Result, error) {
			return turncheck.Result{}, errors.New("must not run while busy")
		},
	}
	monitor.runOnce(context.Background())
	finish()
	_, completions := database.state()
	if len(completions) != 1 || completions[0][1] != "suppressed" || completions[0][2] != "busy" || runtime.exclusiveCalls != 0 || len(database.reconcileState()) != 1 {
		t.Fatalf("busy completions=%v exclusive=%d reconciles=%v", completions, runtime.exclusiveCalls, database.reconcileState())
	}

	runtime.status.Issue = providerbridge.RelayOperationRuntimeStatus{State: providerbridge.RelayCircuitOpen, FailureStreak: 3, RetryAfterSeconds: 30}
	monitor.gate = &relayRuntimeProbeGate{}
	monitor.check = func(context.Context, turncheck.EndpointIssuer, time.Duration) (turncheck.Result, error) {
		return turncheck.Result{}, turncheckStageErrorForMonitor(t, turncheck.FailureStageCredentials)
	}
	monitor.runOnce(context.Background())
	_, completions = database.state()
	if len(completions) != 2 || completions[1][1] != "suppressed" || completions[1][2] != "credentials" {
		t.Fatalf("circuit completions=%v", completions)
	}
}

func TestRelayRuntimeMonitorReconcilesWhenRollingBudgetIsExhausted(t *testing.T) {
	runtime := newRelayRuntimeMonitorProviderFake(29)
	database := &relayRuntimeMonitorStoreFake{reserveErr: store.ErrRelayMonitorBudgetExhausted}
	monitor := &relayRuntimeMonitor{
		runtime: runtime, database: database, config: relayRuntimeMonitorTestConfig(), gate: &relayRuntimeProbeGate{},
		check: func(context.Context, turncheck.EndpointIssuer, time.Duration) (turncheck.Result, error) {
			return turncheck.Result{}, errors.New("check must not run without a reservation")
		},
	}
	monitor.runOnce(context.Background())
	revisions, completions := database.state()
	reconciles := database.reconcileState()
	if runtime.exclusiveCalls != 1 || len(revisions) != 1 || revisions[0] != 29 || len(completions) != 0 || len(reconciles) != 1 || reconciles[0] != 29 {
		t.Fatalf("exclusive=%d revisions=%v completions=%v reconciles=%v", runtime.exclusiveCalls, revisions, completions, reconciles)
	}
}

func turncheckStageErrorForMonitor(t *testing.T, stage string) error {
	t.Helper()
	if stage != turncheck.FailureStageCredentials {
		t.Fatal("unsupported test stage")
	}
	_, err := turncheck.CheckWithIssuer(context.Background(), nil, turncheck.MinTimeout)
	return err
}

func TestRelayRuntimeMonitorWaitsOneFullIntervalBeforeFirstSample(t *testing.T) {
	runtime := newRelayRuntimeMonitorProviderFake(3)
	database := &relayRuntimeMonitorStoreFake{}
	waits := 0
	monitor := &relayRuntimeMonitor{
		runtime: runtime, database: database, config: relayRuntimeMonitorTestConfig(), gate: &relayRuntimeProbeGate{},
		check: func(context.Context, turncheck.EndpointIssuer, time.Duration) (turncheck.Result, error) {
			return turncheck.Result{Status: "passed", Path: "turn-relay", Transport: "relay"}, nil
		},
		wait: func(_ context.Context, interval time.Duration) bool {
			waits++
			revisions, _ := database.state()
			if waits == 1 && (interval != 5*time.Minute || len(revisions) != 0) {
				t.Fatalf("first wait interval=%s revisions=%v", interval, revisions)
			}
			return waits == 1
		},
	}
	monitor.Run(context.Background())
	revisions, completions := database.state()
	if waits != 2 || len(revisions) != 1 || len(completions) != 1 {
		t.Fatalf("waits=%d revisions=%v completions=%v", waits, revisions, completions)
	}
}
