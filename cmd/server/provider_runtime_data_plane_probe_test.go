package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turnauth"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turncheck"
	providersdk "github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
	"github.com/pion/logging"
	"github.com/pion/turn/v4"
)

type fixedRelayRuntimeDataPlaneProvider struct {
	mu        sync.Mutex
	status    providerbridge.RelayRuntimeStatus
	endpoints []string
}

func (provider *fixedRelayRuntimeDataPlaneProvider) ForEndpoint(endpoint string, now time.Time) ([]protocol.ICEServer, int64) {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	provider.endpoints = append(provider.endpoints, endpoint)
	digest := sha256.Sum256([]byte(endpoint))
	return []protocol.ICEServer{{URLs: []string{"turn:turn.example.test:3478"}, Username: "temporary-user-" + base64.RawURLEncoding.EncodeToString(digest[:8]), Credential: "temporary-credential"}}, now.Add(10 * time.Minute).Unix()
}

func (provider *fixedRelayRuntimeDataPlaneProvider) RuntimeStatus() providerbridge.RelayRuntimeStatus {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	return provider.status
}

func (provider *fixedRelayRuntimeDataPlaneProvider) endpointSnapshot() []string {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	return append([]string(nil), provider.endpoints...)
}

func validRelayRuntimeDataPlaneProvider() *fixedRelayRuntimeDataPlaneProvider {
	return &fixedRelayRuntimeDataPlaneProvider{status: providerbridge.RelayRuntimeStatus{
		SchemaVersion: providerbridge.RelayRuntimeStatusSchemaVersion,
		Configured:    true,
		AgentDefaults: providerbridge.RelayOperationRuntimeStatus{State: providerbridge.RelayCircuitClosed},
		Issue:         providerbridge.RelayOperationRuntimeStatus{State: providerbridge.RelayCircuitClosed},
	}}
}

func relayRuntimeDataPlaneProbeRequest(method string, authenticated bool) *http.Request {
	request := httptest.NewRequest(method, "http://127.0.0.1:8787/api/v1/auth/providers/relay-runtime/data-plane-probes", nil)
	request.RemoteAddr = "127.0.0.1:42002"
	request.Header.Set("Origin", "http://127.0.0.1:8787")
	if authenticated {
		request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "probe-session"})
	}
	return request
}

func successfulRelayRuntimeDataPlaneCheck(_ context.Context, issuer turncheck.EndpointIssuer, timeout time.Duration) (turncheck.Result, error) {
	if timeout != turncheck.DefaultTimeout {
		return turncheck.Result{}, errors.New("unexpected timeout")
	}
	first, firstExpiry := issuer("viewer\x00data-plane-test\x00first", time.Now().UTC())
	second, secondExpiry := issuer("viewer\x00data-plane-test\x00second", time.Now().UTC())
	if len(first) == 0 || len(second) == 0 || firstExpiry == 0 || secondExpiry == 0 {
		return turncheck.Result{}, errors.New("missing credentials")
	}
	return turncheck.Result{Status: "passed", Path: "turn-relay", Transport: "relay", ElapsedMillis: 7}, nil
}

type exclusiveRelayRuntimeDataPlaneProvider struct {
	*fixedRelayRuntimeDataPlaneProvider
	muExclusive    sync.Mutex
	exclusiveCalls int
}

func (provider *exclusiveRelayRuntimeDataPlaneProvider) WithActiveEndpointIssuer(run func(providerbridge.EndpointICEIssuer) error) error {
	provider.muExclusive.Lock()
	provider.exclusiveCalls++
	provider.muExclusive.Unlock()
	return run(provider.ForEndpoint)
}

func TestRelayRuntimeDataPlaneProbeUsesPoolExclusiveIssuerBoundary(t *testing.T) {
	runtime := &exclusiveRelayRuntimeDataPlaneProvider{fixedRelayRuntimeDataPlaneProvider: validRelayRuntimeDataPlaneProvider()}
	response := httptest.NewRecorder()
	relayRuntimeDataPlaneProbeHandler(relayRuntimeProbeTestManager("owner", true), runtime,
		successfulRelayRuntimeDataPlaneCheck, nil, nil)(response, relayRuntimeDataPlaneProbeRequest(http.MethodPost, true))
	runtime.muExclusive.Lock()
	exclusiveCalls := runtime.exclusiveCalls
	runtime.muExclusive.Unlock()
	if response.Code != http.StatusOK || exclusiveCalls != 1 || len(runtime.endpointSnapshot()) != 2 {
		t.Fatalf("status=%d exclusive=%d endpoints=%+v body=%s", response.Code, exclusiveCalls, runtime.endpointSnapshot(), response.Body.String())
	}
}

func TestRelayRuntimeDataPlaneProbeRequiresOperatorAndReturnsExactResponse(t *testing.T) {
	for _, role := range []string{"owner", "admin"} {
		runtime := validRelayRuntimeDataPlaneProvider()
		var auditOutcome string
		var auditMetadata map[string]any
		handler := relayRuntimeDataPlaneProbeHandler(relayRuntimeProbeTestManager(role, true), runtime, successfulRelayRuntimeDataPlaneCheck,
			func(_ *http.Request, outcome string, metadata map[string]any) error {
				auditOutcome, auditMetadata = outcome, metadata
				return nil
			}, nil)
		response := httptest.NewRecorder()
		handler(response, relayRuntimeDataPlaneProbeRequest(http.MethodPost, true))
		var body relayRuntimeDataPlaneProbeResponse
		endpoints := runtime.endpointSnapshot()
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" ||
			json.Unmarshal(response.Body.Bytes(), &body) != nil || body.SchemaVersion != relayRuntimeDataPlaneProbeSchemaVersion ||
			validateRelayRuntimeDataPlaneProbeResult(body.Probe) != nil || body.Probe.Outcome != "passed" || body.Probe.Stage != "complete" ||
			providerbridge.ValidateRelayRuntimeStatus(body.RuntimeStatus) != nil || len(endpoints) != 2 || endpoints[0] == endpoints[1] ||
			auditOutcome != "success" || auditMetadata["outcome"] != "passed" || auditMetadata["stage"] != "complete" {
			t.Fatalf("role=%s status=%d body=%s parsed=%+v endpoints=%q audit=%s/%v", role, response.Code, response.Body.String(), body, endpoints, auditOutcome, auditMetadata)
		}
		for _, forbidden := range []string{"turn.example", "temporary-user", "temporary-credential", "endpoint", "providerId", "manifest", "candidate", "elapsed"} {
			if strings.Contains(response.Body.String(), forbidden) {
				t.Fatalf("role=%s leaked %q: %s", role, forbidden, response.Body.String())
			}
		}
	}

	for _, role := range []string{"member", "auditor"} {
		runtime := validRelayRuntimeDataPlaneProvider()
		response := httptest.NewRecorder()
		relayRuntimeDataPlaneProbeHandler(relayRuntimeProbeTestManager(role, true), runtime, successfulRelayRuntimeDataPlaneCheck, nil, nil)(response, relayRuntimeDataPlaneProbeRequest(http.MethodPost, true))
		if response.Code != http.StatusForbidden || len(runtime.endpointSnapshot()) != 0 {
			t.Fatalf("role=%s status=%d endpoints=%q", role, response.Code, runtime.endpointSnapshot())
		}
	}
	unauthenticatedRuntime := validRelayRuntimeDataPlaneProvider()
	unauthenticated := httptest.NewRecorder()
	relayRuntimeDataPlaneProbeHandler(relayRuntimeProbeTestManager("owner", true), unauthenticatedRuntime, successfulRelayRuntimeDataPlaneCheck, nil, nil)(unauthenticated, relayRuntimeDataPlaneProbeRequest(http.MethodPost, false))
	if unauthenticated.Code != http.StatusUnauthorized || len(unauthenticatedRuntime.endpointSnapshot()) != 0 {
		t.Fatalf("unauthenticated status=%d endpoints=%q", unauthenticated.Code, unauthenticatedRuntime.endpointSnapshot())
	}
	staleRuntime := validRelayRuntimeDataPlaneProvider()
	stale := httptest.NewRecorder()
	relayRuntimeDataPlaneProbeHandler(relayRuntimeProbeTestManager("owner", false), staleRuntime, successfulRelayRuntimeDataPlaneCheck, nil, nil)(stale, relayRuntimeDataPlaneProbeRequest(http.MethodPost, true))
	if stale.Code != http.StatusPreconditionRequired || !strings.Contains(stale.Body.String(), "recent_authentication_required") || len(staleRuntime.endpointSnapshot()) != 0 {
		t.Fatalf("stale status=%d endpoints=%q body=%s", stale.Code, staleRuntime.endpointSnapshot(), stale.Body.String())
	}
}

func TestRelayRuntimeDataPlaneProbeFailsClosedWhenResultCannotBePersisted(t *testing.T) {
	runtime := validRelayRuntimeDataPlaneProvider()
	response := httptest.NewRecorder()
	relayRuntimeDataPlaneProbeHandler(relayRuntimeProbeTestManager("owner", true), runtime, successfulRelayRuntimeDataPlaneCheck,
		func(*http.Request, string, map[string]any) error { return errors.New("sqlite turn:private") }, nil)(
		response, relayRuntimeDataPlaneProbeRequest(http.MethodPost, true))
	if response.Code != http.StatusInternalServerError ||
		strings.Contains(response.Body.String(), "sqlite") || strings.Contains(response.Body.String(), "turn:private") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestRelayRuntimeDataPlaneProbeRejectsUnsafeRequestsAndInvalidRuntime(t *testing.T) {
	manager := relayRuntimeProbeTestManager("owner", true)
	request := func(runtime relayRuntimeDataPlaneProbeProvider, check relayRuntimeDataPlaneCheck, mutate func(*http.Request)) *httptest.ResponseRecorder {
		r := relayRuntimeDataPlaneProbeRequest(http.MethodPost, true)
		if mutate != nil {
			mutate(r)
		}
		w := httptest.NewRecorder()
		relayRuntimeDataPlaneProbeHandler(manager, runtime, check, nil, nil)(w, r)
		return w
	}
	runtime := validRelayRuntimeDataPlaneProvider()
	if response := request(runtime, successfulRelayRuntimeDataPlaneCheck, func(r *http.Request) { r.Header.Del("Origin") }); response.Code != http.StatusForbidden {
		t.Fatalf("missing origin status=%d", response.Code)
	}
	if response := request(runtime, successfulRelayRuntimeDataPlaneCheck, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }); response.Code != http.StatusForbidden {
		t.Fatalf("cross origin status=%d", response.Code)
	}
	if response := request(runtime, successfulRelayRuntimeDataPlaneCheck, func(r *http.Request) { r.Method = http.MethodGet }); response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("method status=%d allow=%q", response.Code, response.Header().Get("Allow"))
	}
	if response := request(runtime, successfulRelayRuntimeDataPlaneCheck, func(r *http.Request) { r.URL.RawQuery = "region=private" }); response.Code != http.StatusBadRequest {
		t.Fatalf("query status=%d", response.Code)
	}
	if response := request(runtime, successfulRelayRuntimeDataPlaneCheck, func(r *http.Request) { r.ContentLength = 1 }); response.Code != http.StatusBadRequest {
		t.Fatalf("body status=%d", response.Code)
	}
	if response := request(runtime, successfulRelayRuntimeDataPlaneCheck, func(r *http.Request) {
		r.URL.Scheme, r.URL.Host, r.Host = "http", "relay.example", "relay.example"
		r.Header.Set("Origin", "http://relay.example")
		r.RemoteAddr = "192.0.2.20:42002"
	}); response.Code != http.StatusUpgradeRequired {
		t.Fatalf("insecure status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(nil, successfulRelayRuntimeDataPlaneCheck, nil); response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "relay_runtime_data_plane_probe_not_configured") {
		t.Fatalf("not configured status=%d body=%s", response.Code, response.Body.String())
	}
	invalidStatus := validRelayRuntimeDataPlaneProvider()
	invalidStatus.status = providerbridge.DisabledRelayRuntimeStatus()
	if response := request(invalidStatus, successfulRelayRuntimeDataPlaneCheck, nil); response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), "relay_runtime_data_plane_probe_unavailable") {
		t.Fatalf("invalid status=%d body=%s", response.Code, response.Body.String())
	}
	invalidResult := func(context.Context, turncheck.EndpointIssuer, time.Duration) (turncheck.Result, error) {
		return turncheck.Result{Status: "passed", Path: "direct", Transport: "udp"}, nil
	}
	if response := request(runtime, invalidResult, nil); response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), "relay_runtime_data_plane_probe_unavailable") {
		t.Fatalf("invalid result status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestRelayRuntimeDataPlaneProbeMapsFixedFailuresAndAudit(t *testing.T) {
	credentialFailure := func(ctx context.Context, _ turncheck.EndpointIssuer, _ time.Duration) (turncheck.Result, error) {
		return turncheck.CheckWithIssuer(ctx, nil, turncheck.MinTimeout)
	}
	for _, test := range []struct {
		name        string
		state       providerbridge.RelayCircuitState
		check       relayRuntimeDataPlaneCheck
		wantOutcome string
		wantStage   string
		wantAudit   string
	}{
		{name: "credentials", state: providerbridge.RelayCircuitClosed, check: credentialFailure, wantOutcome: "failed", wantStage: "credentials", wantAudit: "failed"},
		{name: "suppressed", state: providerbridge.RelayCircuitOpen, check: credentialFailure, wantOutcome: "suppressed", wantStage: "credentials", wantAudit: "suppressed"},
		{name: "allocation", state: providerbridge.RelayCircuitClosed, check: func(context.Context, turncheck.EndpointIssuer, time.Duration) (turncheck.Result, error) {
			return turncheck.Result{}, errors.New("private 10.0.0.4:3478 provider detail")
		}, wantOutcome: "failed", wantStage: "allocation", wantAudit: "failed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			runtime := validRelayRuntimeDataPlaneProvider()
			runtime.status.Issue.State = test.state
			if test.state == providerbridge.RelayCircuitOpen {
				runtime.status.Issue.FailureStreak = 3
				runtime.status.Issue.RetryAfterSeconds = 30
			}
			var auditOutcome string
			var auditMetadata map[string]any
			response := httptest.NewRecorder()
			relayRuntimeDataPlaneProbeHandler(relayRuntimeProbeTestManager("owner", true), runtime, test.check,
				func(_ *http.Request, outcome string, metadata map[string]any) error {
					auditOutcome, auditMetadata = outcome, metadata
					return nil
				}, nil)(response, relayRuntimeDataPlaneProbeRequest(http.MethodPost, true))
			var body relayRuntimeDataPlaneProbeResponse
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || body.Probe.Outcome != test.wantOutcome ||
				body.Probe.Stage != test.wantStage || auditOutcome != test.wantAudit || auditMetadata["outcome"] != test.wantOutcome ||
				auditMetadata["stage"] != test.wantStage || strings.Contains(response.Body.String(), "10.0.0.4") || strings.Contains(response.Body.String(), "private") {
				t.Fatalf("status=%d body=%s parsed=%+v audit=%s/%v", response.Code, response.Body.String(), body, auditOutcome, auditMetadata)
			}
		})
	}

	valid := []relayRuntimeDataPlaneProbeResult{
		{SchemaVersion: 1, Outcome: "passed", Stage: "complete"},
		{SchemaVersion: 1, Outcome: "suppressed", Stage: "credentials"},
		{SchemaVersion: 1, Outcome: "failed", Stage: "credentials"},
		{SchemaVersion: 1, Outcome: "failed", Stage: "allocation"},
		{SchemaVersion: 1, Outcome: "failed", Stage: "echo"},
	}
	for _, result := range valid {
		if err := validateRelayRuntimeDataPlaneProbeResult(result); err != nil {
			t.Fatalf("valid result=%+v err=%v", result, err)
		}
	}
	for _, result := range []relayRuntimeDataPlaneProbeResult{
		{SchemaVersion: 2, Outcome: "passed", Stage: "complete"},
		{SchemaVersion: 1, Outcome: "passed", Stage: "allocation"},
		{SchemaVersion: 1, Outcome: "suppressed", Stage: "echo"},
		{SchemaVersion: 1, Outcome: "private", Stage: "complete"},
	} {
		if err := validateRelayRuntimeDataPlaneProbeResult(result); err == nil {
			t.Fatalf("invalid result passed=%+v", result)
		}
	}
}

func TestRelayRuntimeDataPlaneProbeHasFiveMinuteRateLimitAndSharesSingleFlight(t *testing.T) {
	now := time.Date(2026, 7, 29, 14, 0, 0, 0, time.UTC)
	gate := &relayRuntimeProbeGate{clock: func() time.Time { return now }}
	runtime := validRelayRuntimeDataPlaneProvider()
	handler := relayRuntimeDataPlaneProbeHandler(relayRuntimeProbeTestManager("owner", true), runtime, successfulRelayRuntimeDataPlaneCheck, nil, gate)
	first := httptest.NewRecorder()
	handler(first, relayRuntimeDataPlaneProbeRequest(http.MethodPost, true))
	second := httptest.NewRecorder()
	handler(second, relayRuntimeDataPlaneProbeRequest(http.MethodPost, true))
	if first.Code != http.StatusOK || second.Code != http.StatusTooManyRequests || second.Header().Get("Retry-After") != "300" {
		t.Fatalf("first=%d second=%d retry=%q body=%s", first.Code, second.Code, second.Header().Get("Retry-After"), second.Body.String())
	}
	now = now.Add(5 * time.Minute)
	finish, retry, accepted := gate.begin()
	if !accepted || retry != 0 || finish == nil {
		t.Fatalf("interface begin allowed=%v retry=%d", accepted, retry)
	}
	blocked := httptest.NewRecorder()
	handler(blocked, relayRuntimeDataPlaneProbeRequest(http.MethodPost, true))
	if blocked.Code != http.StatusTooManyRequests || blocked.Header().Get("Retry-After") != "1" {
		t.Fatalf("cross-probe status=%d retry=%q body=%s", blocked.Code, blocked.Header().Get("Retry-After"), blocked.Body.String())
	}
	finish()
}

type turnDataPlaneSDKProvider struct {
	mu       sync.Mutex
	issuer   *turnauth.Provider
	requests []providersdk.RelayRequest
}

func (runtime *turnDataPlaneSDKProvider) ProviderDescriptor() providersdk.Descriptor {
	return providersdk.Descriptor{SchemaVersion: providersdk.SchemaVersion, ID: "data-plane-test", ProtocolVersion: 1, Classes: []providersdk.Class{providersdk.ClassRelay}}
}

func (runtime *turnDataPlaneSDKProvider) AgentDefaults(context.Context) (providersdk.RelayResult, error) {
	return providersdk.RelayResult{SchemaVersion: providersdk.SchemaVersion}, nil
}

func (runtime *turnDataPlaneSDKProvider) Issue(_ context.Context, request providersdk.RelayRequest) (providersdk.RelayResult, error) {
	runtime.mu.Lock()
	runtime.requests = append(runtime.requests, request)
	runtime.mu.Unlock()
	servers, expiresAt := runtime.issuer.ForEndpoint(request.EndpointRef, request.RequestedAt)
	result := providersdk.RelayResult{SchemaVersion: providersdk.SchemaVersion, Servers: make([]providersdk.ICEServer, len(servers)), ExpiresAt: time.Unix(expiresAt, 0).UTC()}
	for index, server := range servers {
		result.Servers[index] = providersdk.ICEServer{URLs: append([]string(nil), server.URLs...), Username: server.Username, Credential: server.Credential}
	}
	return result, nil
}

func (runtime *turnDataPlaneSDKProvider) requestSnapshot() []providersdk.RelayRequest {
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	return append([]providersdk.RelayRequest(nil), runtime.requests...)
}

func TestRelayRuntimeDataPlaneProbeUsesRealAdapterAndRelayOnlyData(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	const secret = "data-plane-test-secret-0123456789abcdef"
	server, err := turn.NewServer(turn.ServerConfig{
		AuthHandler: turn.LongTermTURNRESTAuthHandler(secret, nil),
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: listener,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP("127.0.0.1"), Address: "127.0.0.1",
			},
		}},
		Realm: "openfield-data-plane.test", LoggerFactory: logging.NewDefaultLoggerFactory(),
	})
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	defer server.Close()
	issuer, err := turnauth.New([]protocol.ICEServer{{URLs: []string{"turn:" + listener.LocalAddr().String() + "?transport=udp"}}}, secret, turnauth.DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}
	sdkRuntime := &turnDataPlaneSDKProvider{issuer: issuer}
	adapter, err := providerbridge.NewSessionICEAdapter(sdkRuntime)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	relayRuntimeDataPlaneProbeHandler(relayRuntimeProbeTestManager("owner", true), adapter, turncheck.CheckWithIssuer, nil, nil)(response, relayRuntimeDataPlaneProbeRequest(http.MethodPost, true))
	var body relayRuntimeDataPlaneProbeResponse
	requests := sdkRuntime.requestSnapshot()
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || body.Probe.Outcome != "passed" || body.Probe.Stage != "complete" || len(requests) != 2 {
		t.Fatalf("status=%d body=%s parsed=%+v requests=%+v", response.Code, response.Body.String(), body, requests)
	}
	for index, request := range requests {
		if request.Role != providersdk.RelayRoleViewer || !strings.HasPrefix(request.EndpointRef, "hmac-sha256-") || strings.Contains(request.EndpointRef, "data-plane") {
			t.Fatalf("request %d leaked or drifted: %+v", index, request)
		}
	}
	if requests[0].EndpointRef == requests[1].EndpointRef {
		t.Fatalf("two allocations reused endpoint reference: %+v", requests)
	}
}
