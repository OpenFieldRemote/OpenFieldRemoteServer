package providerbridge

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

type recordingRelayProvider struct {
	mu       sync.Mutex
	defaults int
	requests []provider.RelayRequest
	result   provider.RelayResult
	err      error
	wait     bool
}

func (runtime *recordingRelayProvider) ProviderDescriptor() provider.Descriptor {
	return relayTestDescriptor()
}

func (runtime *recordingRelayProvider) AgentDefaults(context.Context) (provider.RelayResult, error) {
	runtime.mu.Lock()
	runtime.defaults++
	runtime.mu.Unlock()
	return provider.RelayResult{SchemaVersion: 1, Servers: []provider.ICEServer{{URLs: []string{"stun:stun.example.test:3478"}}}}, nil
}

func (runtime *recordingRelayProvider) Issue(ctx context.Context, request provider.RelayRequest) (provider.RelayResult, error) {
	runtime.mu.Lock()
	runtime.requests = append(runtime.requests, request)
	runtime.mu.Unlock()
	if runtime.wait {
		<-ctx.Done()
		return provider.RelayResult{}, provider.ErrUnavailable
	}
	return provider.CloneRelayResult(runtime.result), runtime.err
}

func TestSessionICEAdapterHidesRawEndpointAndRejectsProviderFailures(t *testing.T) {
	now := time.Date(2026, 7, 29, 4, 0, 0, 0, time.UTC)
	runtime := &recordingRelayProvider{result: provider.RelayResult{
		SchemaVersion: 1,
		Servers: []provider.ICEServer{{
			URLs: []string{"turn:turn.example.test:3478"}, Username: "temporary-user", Credential: "temporary-password",
		}},
		ExpiresAt: now.Add(10 * time.Minute),
	}}
	adapter, err := NewSessionICEAdapter(runtime)
	if err != nil {
		t.Fatal(err)
	}
	rawViewer := "viewer\x00private-viewer\x00private-session\x00private-negotiation"
	servers, expiresAt := adapter.ForEndpoint(rawViewer, now)
	if len(servers) != 1 || expiresAt != now.Add(10*time.Minute).Unix() {
		t.Fatalf("issued servers=%+v expiry=%d", servers, expiresAt)
	}
	servers[0].URLs[0] = "turn:mutated.example"
	if defaults := adapter.AgentDefaults(); len(defaults) != 1 || defaults[0].URLs[0] != "stun:stun.example.test:3478" {
		t.Fatalf("defaults=%+v", defaults)
	}
	if _, _ = adapter.ForEndpoint(rawViewer, now); len(runtime.requests) != 2 {
		t.Fatalf("requests=%+v", runtime.requests)
	}
	first := runtime.requests[0]
	if first.Role != provider.RelayRoleViewer || !strings.HasPrefix(first.EndpointRef, "hmac-sha256-") ||
		first.EndpointRef != runtime.requests[1].EndpointRef || strings.Contains(first.EndpointRef, "private") {
		t.Fatalf("provider request leaked or drifted: %+v", first)
	}
	if _, expiry := adapter.ForEndpoint("owner\x00private", now); expiry != 0 || len(runtime.requests) != 2 {
		t.Fatal("invalid role reached provider")
	}
	runtime.err = provider.ErrRejected
	if issued, expiry := adapter.ForEndpoint(rawViewer, now); issued != nil || expiry != 0 {
		t.Fatalf("rejected provider issued=%+v expiry=%d", issued, expiry)
	}
	runtime.err = nil
	runtime.result.ExpiresAt = now.Add(time.Minute)
	if issued, expiry := adapter.ForEndpoint(rawViewer, now); issued != nil || expiry != 0 {
		t.Fatalf("invalid TTL issued=%+v expiry=%d", issued, expiry)
	}
}

func TestSessionICEAdapterBoundsProviderCall(t *testing.T) {
	runtime := &recordingRelayProvider{wait: true}
	adapter, err := NewSessionICEAdapter(runtime)
	if err != nil {
		t.Fatal(err)
	}
	adapter.timeout = 10 * time.Millisecond
	started := time.Now()
	endpoint := "agent\x00private-device\x00private-session\x00private-neg"
	for index := 0; index < relayCircuitFailureThreshold; index++ {
		if servers, expiry := adapter.ForEndpoint(endpoint, time.Now().UTC()); servers != nil || expiry != 0 {
			t.Fatalf("timeout %d issued=%+v expiry=%d", index, servers, expiry)
		}
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("provider cancellation took %s", elapsed)
	}
	before := len(runtime.requests)
	started = time.Now()
	if servers, expiry := adapter.ForEndpoint(endpoint, time.Now().UTC()); servers != nil || expiry != 0 {
		t.Fatalf("open timeout circuit issued=%+v expiry=%d", servers, expiry)
	}
	if len(runtime.requests) != before || time.Since(started) > 100*time.Millisecond {
		t.Fatalf("open circuit invoked or waited for provider: before=%d after=%d elapsed=%s", before, len(runtime.requests), time.Since(started))
	}
}

func TestRelayRuntimeProbeUsesCircuitsAndReturnsNoProviderMaterial(t *testing.T) {
	runtime := &recordingRelayProvider{result: provider.RelayResult{
		SchemaVersion: provider.SchemaVersion,
		Servers: []provider.ICEServer{{
			URLs: []string{"turn:private-probe.example.test:3478"}, Username: "private-probe-user", Credential: "private-probe-secret",
		}},
		ExpiresAt: time.Now().UTC().Add(10 * time.Minute),
	}}
	adapter, err := NewSessionICEAdapter(runtime)
	if err != nil {
		t.Fatal(err)
	}
	first := adapter.RuntimeProbe()
	second := adapter.RuntimeProbe()
	if first != (RelayRuntimeProbeResult{SchemaVersion: RelayRuntimeProbeSchemaVersion, AgentDefaults: RelayRuntimeProbePassed, Issue: RelayRuntimeProbePassed}) ||
		second != first || ValidateRelayRuntimeProbeResult(first) != nil {
		t.Fatalf("probe first=%+v second=%+v", first, second)
	}
	if runtime.defaults != 2 || len(runtime.requests) != 2 {
		t.Fatalf("probe calls defaults=%d issue=%d", runtime.defaults, len(runtime.requests))
	}
	for index, request := range runtime.requests {
		if request.Role != provider.RelayRoleViewer || !strings.HasPrefix(request.EndpointRef, "hmac-sha256-") ||
			strings.Contains(request.EndpointRef, "probe") || strings.Contains(request.EndpointRef, "private") {
			t.Fatalf("request %d leaked probe input: %+v", index, request)
		}
	}
	if runtime.requests[0].EndpointRef == runtime.requests[1].EndpointRef {
		t.Fatal("synthetic probe reused a linkable endpoint reference")
	}
	body, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"private-probe", "turn:", "credential", "username", "endpoint", "error", "expires"} {
		if strings.Contains(string(body), forbidden) {
			t.Fatalf("probe response leaked %q: %s", forbidden, body)
		}
	}
}

func TestRelayRuntimeProbeReportsRejectedFailedAndSuppressedExactly(t *testing.T) {
	runtime := &recordingRelayProvider{err: provider.ErrRejected}
	adapter, err := NewSessionICEAdapter(runtime)
	if err != nil {
		t.Fatal(err)
	}
	result := adapter.RuntimeProbe()
	if result.AgentDefaults != RelayRuntimeProbePassed || result.Issue != RelayRuntimeProbeRejected {
		t.Fatalf("rejected probe=%+v", result)
	}
	runtime.err = provider.ErrUnavailable
	for index := 0; index < relayCircuitFailureThreshold; index++ {
		result = adapter.RuntimeProbe()
	}
	if result.Issue != RelayRuntimeProbeFailed {
		t.Fatalf("threshold probe=%+v", result)
	}
	before := len(runtime.requests)
	result = adapter.RuntimeProbe()
	if result.Issue != RelayRuntimeProbeSuppressed || len(runtime.requests) != before {
		t.Fatalf("suppressed probe=%+v requests=%d before=%d", result, len(runtime.requests), before)
	}
	if nilResult := (*SessionICEAdapter)(nil).RuntimeProbe(); nilResult.AgentDefaults != RelayRuntimeProbeSuppressed ||
		nilResult.Issue != RelayRuntimeProbeSuppressed || ValidateRelayRuntimeProbeResult(nilResult) != nil {
		t.Fatalf("nil probe=%+v", nilResult)
	}
}

func TestValidateRelayRuntimeProbeResultRejectsUnknownOrPartialResults(t *testing.T) {
	valid := RelayRuntimeProbeResult{SchemaVersion: RelayRuntimeProbeSchemaVersion, AgentDefaults: RelayRuntimeProbePassed, Issue: RelayRuntimeProbeSuppressed}
	if ValidateRelayRuntimeProbeResult(valid) != nil {
		t.Fatal("valid probe result rejected")
	}
	for _, invalid := range []RelayRuntimeProbeResult{
		{},
		{SchemaVersion: 2, AgentDefaults: RelayRuntimeProbePassed, Issue: RelayRuntimeProbePassed},
		{SchemaVersion: 1, AgentDefaults: "provider-error", Issue: RelayRuntimeProbePassed},
		{SchemaVersion: 1, AgentDefaults: RelayRuntimeProbePassed},
	} {
		if ValidateRelayRuntimeProbeResult(invalid) == nil {
			t.Fatalf("invalid probe result accepted: %+v", invalid)
		}
	}
}

func TestSessionICEAdapterCircuitOpensAndRecoversWithoutFallback(t *testing.T) {
	now := time.Date(2026, 7, 29, 8, 0, 0, 0, time.UTC)
	runtime := &recordingRelayProvider{err: provider.ErrUnavailable}
	events := make([]RelayCircuitEvent, 0, 3)
	adapter, err := NewSessionICEAdapterWithObserver(runtime, func(event RelayCircuitEvent) {
		events = append(events, event)
	})
	if err != nil {
		t.Fatal(err)
	}
	adapter.issueCircuit.clock = func() time.Time { return now }
	endpoint := "viewer\x00private-viewer\x00private-session\x00private-negotiation"
	for index := 0; index < relayCircuitFailureThreshold; index++ {
		if servers, expiry := adapter.ForEndpoint(endpoint, now); servers != nil || expiry != 0 {
			t.Fatalf("failure %d issued=%+v expiry=%d", index, servers, expiry)
		}
	}
	if len(runtime.requests) != relayCircuitFailureThreshold || len(events) != 1 ||
		events[0] != (RelayCircuitEvent{Operation: RelayCircuitIssue, State: RelayCircuitOpen, Reason: RelayCircuitFailureThresholdReached, CooldownSeconds: 30}) {
		t.Fatalf("requests=%d events=%+v", len(runtime.requests), events)
	}
	if servers, expiry := adapter.ForEndpoint(endpoint, now); servers != nil || expiry != 0 || len(runtime.requests) != relayCircuitFailureThreshold {
		t.Fatalf("open circuit invoked provider: issued=%+v expiry=%d requests=%d", servers, expiry, len(runtime.requests))
	}
	if defaults := adapter.AgentDefaults(); len(defaults) != 1 || runtime.defaults != 1 {
		t.Fatalf("independent defaults circuit=%+v calls=%d", defaults, runtime.defaults)
	}
	if servers, expiry := adapter.ForEndpoint(endpoint, now); servers != nil || expiry != 0 || len(runtime.requests) != relayCircuitFailureThreshold {
		t.Fatalf("healthy defaults closed issue circuit: issued=%+v expiry=%d requests=%d", servers, expiry, len(runtime.requests))
	}

	runtime.err = nil
	runtime.result = provider.RelayResult{
		SchemaVersion: provider.SchemaVersion,
		Servers: []provider.ICEServer{{
			URLs: []string{"turn:turn.example.test:3478"}, Username: "temporary-user", Credential: "temporary-password",
		}},
		ExpiresAt: now.Add(relayCircuitCooldown).Add(10 * time.Minute),
	}
	now = now.Add(relayCircuitCooldown)
	servers, expiry := adapter.ForEndpoint(endpoint, now)
	if len(servers) != 1 || expiry != now.Add(10*time.Minute).Unix() || len(runtime.requests) != relayCircuitFailureThreshold+1 {
		t.Fatalf("probe issued=%+v expiry=%d requests=%d", servers, expiry, len(runtime.requests))
	}
	if len(events) != 3 || events[1].State != RelayCircuitHalfOpen || events[1].Reason != RelayCircuitProbeStarted ||
		events[2].State != RelayCircuitClosed || events[2].Reason != RelayCircuitProbeSucceeded {
		t.Fatalf("recovery events=%+v", events)
	}
}

func TestRelayCircuitRejectedResponseResetsFailures(t *testing.T) {
	now := time.Date(2026, 7, 29, 9, 0, 0, 0, time.UTC)
	runtime := &recordingRelayProvider{err: provider.ErrUnavailable}
	adapter, err := NewSessionICEAdapter(runtime)
	if err != nil {
		t.Fatal(err)
	}
	adapter.issueCircuit.clock = func() time.Time { return now }
	endpoint := "agent\x00private-device\x00private-session\x00private-negotiation"
	for index := 0; index < relayCircuitFailureThreshold-1; index++ {
		_, _ = adapter.ForEndpoint(endpoint, now)
	}
	runtime.err = provider.ErrRejected
	_, _ = adapter.ForEndpoint(endpoint, now)
	runtime.err = provider.ErrUnavailable
	for index := 0; index < relayCircuitFailureThreshold-1; index++ {
		_, _ = adapter.ForEndpoint(endpoint, now)
	}
	before := len(runtime.requests)
	_, _ = adapter.ForEndpoint(endpoint, now)
	if len(runtime.requests) != before+1 {
		t.Fatalf("rejected response did not reset failure run: before=%d after=%d", before, len(runtime.requests))
	}
	before = len(runtime.requests)
	_, _ = adapter.ForEndpoint(endpoint, now)
	if len(runtime.requests) != before {
		t.Fatalf("threshold did not open circuit: before=%d after=%d", before, len(runtime.requests))
	}
}

func TestRelayCircuitAllowsOneProbeAfterCooldown(t *testing.T) {
	now := time.Date(2026, 7, 29, 10, 0, 0, 0, time.UTC)
	circuit := newRelayCircuit(RelayCircuitIssue, nil)
	circuit.clock = func() time.Time { return now }
	for index := 0; index < relayCircuitFailureThreshold; index++ {
		permit, allowed := circuit.begin()
		if !allowed {
			t.Fatalf("initial call %d denied", index)
		}
		circuit.finish(permit, false)
	}
	now = now.Add(relayCircuitCooldown)
	const contenders = 32
	start := make(chan struct{})
	results := make(chan bool, contenders)
	permits := make(chan relayCircuitPermit, contenders)
	var group sync.WaitGroup
	for index := 0; index < contenders; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			permit, allowed := circuit.begin()
			results <- allowed
			if allowed {
				permits <- permit
			}
		}()
	}
	close(start)
	group.Wait()
	close(results)
	close(permits)
	allowed := 0
	for result := range results {
		if result {
			allowed++
		}
	}
	if allowed != 1 {
		t.Fatalf("half-open probes=%d want=1", allowed)
	}
	for permit := range permits {
		circuit.finish(permit, false)
	}
	if _, allowed := circuit.begin(); allowed {
		t.Fatal("failed probe did not restart cooldown")
	}
}

func TestRelayCircuitIgnoresCompletionFromSupersededGeneration(t *testing.T) {
	now := time.Date(2026, 7, 29, 11, 0, 0, 0, time.UTC)
	circuit := newRelayCircuit(RelayCircuitIssue, nil)
	circuit.clock = func() time.Time { return now }
	permits := make([]relayCircuitPermit, relayCircuitFailureThreshold+1)
	for index := range permits {
		var allowed bool
		permits[index], allowed = circuit.begin()
		if !allowed {
			t.Fatalf("closed call %d denied", index)
		}
	}
	for index := 0; index < relayCircuitFailureThreshold; index++ {
		circuit.finish(permits[index], false)
	}
	// This call started before the threshold transition. Its late success must
	// not erase the newer open generation.
	circuit.finish(permits[len(permits)-1], true)
	if _, allowed := circuit.begin(); allowed {
		t.Fatal("stale success closed a newer open circuit")
	}
	now = now.Add(relayCircuitCooldown)
	if _, allowed := circuit.begin(); !allowed {
		t.Fatal("cooldown did not admit a probe")
	}
}

func TestRelayRuntimeStatusIsBoundedReadOnlyAndOperationScoped(t *testing.T) {
	now := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	runtime := &recordingRelayProvider{err: provider.ErrUnavailable}
	adapter, err := NewSessionICEAdapter(runtime)
	if err != nil {
		t.Fatal(err)
	}
	adapter.issueCircuit.clock = func() time.Time { return now }
	initial := adapter.RuntimeStatus()
	if err := ValidateRelayRuntimeStatus(initial); err != nil || !initial.Configured ||
		initial.AgentDefaults != (RelayOperationRuntimeStatus{State: RelayCircuitClosed}) ||
		initial.Issue != (RelayOperationRuntimeStatus{State: RelayCircuitClosed}) {
		t.Fatalf("initial status=%+v err=%v", initial, err)
	}
	endpoint := "viewer\x00private-viewer\x00private-session\x00private-negotiation"
	for index := 0; index < relayCircuitFailureThreshold-1; index++ {
		_, _ = adapter.ForEndpoint(endpoint, now)
	}
	partial := adapter.RuntimeStatus()
	if partial.Issue.State != RelayCircuitClosed || partial.Issue.FailureStreak != 2 ||
		partial.AgentDefaults.FailureStreak != 0 || len(runtime.requests) != 2 {
		t.Fatalf("partial status=%+v requests=%d", partial, len(runtime.requests))
	}
	_, _ = adapter.ForEndpoint(endpoint, now)
	opened := adapter.RuntimeStatus()
	if opened.Issue != (RelayOperationRuntimeStatus{State: RelayCircuitOpen, FailureStreak: 3, RetryAfterSeconds: 30}) ||
		opened.AgentDefaults != (RelayOperationRuntimeStatus{State: RelayCircuitClosed}) {
		t.Fatalf("open status=%+v", opened)
	}
	now = now.Add(10*time.Second + time.Millisecond)
	if got := adapter.RuntimeStatus().Issue.RetryAfterSeconds; got != 20 {
		t.Fatalf("rounded retry seconds=%d", got)
	}
	now = now.Add(20 * time.Second)
	ready := adapter.RuntimeStatus()
	if ready.Issue.State != RelayCircuitOpen || ready.Issue.RetryAfterSeconds != 0 || len(runtime.requests) != 3 {
		t.Fatalf("status read started probe: status=%+v requests=%d", ready, len(runtime.requests))
	}
	var nilAdapter *SessionICEAdapter
	if disabled := nilAdapter.RuntimeStatus(); ValidateRelayRuntimeStatus(disabled) != nil || disabled.Configured {
		t.Fatalf("nil status=%+v", disabled)
	}
}

func TestValidateRelayRuntimeStatusRejectsContradictions(t *testing.T) {
	valid := RelayRuntimeStatus{
		SchemaVersion: RelayRuntimeStatusSchemaVersion, Configured: true,
		AgentDefaults: RelayOperationRuntimeStatus{State: RelayCircuitClosed, FailureStreak: 2},
		Issue:         RelayOperationRuntimeStatus{State: RelayCircuitOpen, FailureStreak: 3, RetryAfterSeconds: 30},
	}
	if err := ValidateRelayRuntimeStatus(valid); err != nil {
		t.Fatal(err)
	}
	tests := []RelayRuntimeStatus{
		{},
		{SchemaVersion: 2},
		{SchemaVersion: 1, AgentDefaults: RelayOperationRuntimeStatus{State: RelayCircuitClosed}, Issue: RelayOperationRuntimeStatus{State: RelayCircuitDisabled}},
		{SchemaVersion: 1, Configured: true, AgentDefaults: RelayOperationRuntimeStatus{State: RelayCircuitDisabled}, Issue: valid.Issue},
		{SchemaVersion: 1, Configured: true, AgentDefaults: RelayOperationRuntimeStatus{State: RelayCircuitClosed, FailureStreak: 3}, Issue: valid.Issue},
		{SchemaVersion: 1, Configured: true, AgentDefaults: RelayOperationRuntimeStatus{State: RelayCircuitOpen, FailureStreak: 2, RetryAfterSeconds: 1}, Issue: valid.Issue},
		{SchemaVersion: 1, Configured: true, AgentDefaults: RelayOperationRuntimeStatus{State: RelayCircuitHalfOpen, FailureStreak: 3, RetryAfterSeconds: 1}, Issue: valid.Issue},
		{SchemaVersion: 1, Configured: true, AgentDefaults: RelayOperationRuntimeStatus{State: "private-endpoint", FailureStreak: 1}, Issue: valid.Issue},
	}
	for index, status := range tests {
		if err := ValidateRelayRuntimeStatus(status); err == nil {
			t.Fatalf("invalid status %d accepted: %+v", index, status)
		}
	}
}

type recordingSessionSource struct {
	endpoint string
	fail     bool
}

func (source *recordingSessionSource) AgentDefaults() []protocol.ICEServer {
	return []protocol.ICEServer{{URLs: []string{"stun:stun.example.test:3478"}}}
}

func (source *recordingSessionSource) ForEndpoint(endpoint string, now time.Time) ([]protocol.ICEServer, int64) {
	source.endpoint = endpoint
	if source.fail {
		return nil, 0
	}
	return []protocol.ICEServer{{
		URLs: []string{"turn:turn.example.test:3478"}, Username: "temporary-user", Credential: "temporary-password",
	}}, now.Add(10 * time.Minute).Unix()
}

func TestRelayRuntimeAdaptsExistingIssuerAndFailsClosed(t *testing.T) {
	source := &recordingSessionSource{}
	runtime, err := NewRelayRuntime(relayTestDescriptor(), source)
	if err != nil {
		t.Fatal(err)
	}
	request := provider.RelayRequest{
		SchemaVersion: 1, Role: provider.RelayRoleAgent,
		EndpointRef: testOpaqueReference(0x11),
		RequestedAt: time.Date(2026, 7, 29, 4, 0, 0, 0, time.UTC),
	}
	result, err := runtime.Issue(context.Background(), request)
	if err != nil || len(result.Servers) != 1 || source.endpoint != request.EndpointRef {
		t.Fatalf("result=%+v source endpoint=%q err=%v", result, source.endpoint, err)
	}
	result.Servers[0].URLs[0] = "turn:mutated.example"
	second, err := runtime.Issue(context.Background(), request)
	if err != nil || second.Servers[0].URLs[0] != "turn:turn.example.test:3478" {
		t.Fatalf("source result mutated: %+v err=%v", second, err)
	}
	source.fail = true
	if _, err := runtime.Issue(context.Background(), request); !errors.Is(err, provider.ErrUnavailable) {
		t.Fatalf("failed source err=%v", err)
	}
}

func relayTestDescriptor() provider.Descriptor {
	return provider.Descriptor{
		SchemaVersion: 1, ID: "test.turn", ProtocolVersion: 1,
		Classes: []provider.Class{provider.ClassRelay},
	}
}

func testOpaqueReference(value byte) string {
	data := make([]byte, 32)
	for index := range data {
		data[index] = value
	}
	return "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(data)
}
