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

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
)

type fixedRelayRuntimeProbeProvider struct {
	mu     sync.Mutex
	probe  providerbridge.RelayRuntimeProbeResult
	status providerbridge.RelayRuntimeStatus
	calls  int
}

func (provider *fixedRelayRuntimeProbeProvider) RuntimeProbe() providerbridge.RelayRuntimeProbeResult {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	provider.calls++
	return provider.probe
}

func (provider *fixedRelayRuntimeProbeProvider) RuntimeStatus() providerbridge.RelayRuntimeStatus {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	return provider.status
}

func (provider *fixedRelayRuntimeProbeProvider) callCount() int {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	return provider.calls
}

func validRelayRuntimeProbeProvider() *fixedRelayRuntimeProbeProvider {
	return &fixedRelayRuntimeProbeProvider{
		probe: providerbridge.RelayRuntimeProbeResult{
			SchemaVersion: providerbridge.RelayRuntimeProbeSchemaVersion,
			AgentDefaults: providerbridge.RelayRuntimeProbePassed,
			Issue:         providerbridge.RelayRuntimeProbeRejected,
		},
		status: providerbridge.RelayRuntimeStatus{
			SchemaVersion: providerbridge.RelayRuntimeStatusSchemaVersion,
			Configured:    true,
			AgentDefaults: providerbridge.RelayOperationRuntimeStatus{State: providerbridge.RelayCircuitClosed},
			Issue:         providerbridge.RelayOperationRuntimeStatus{State: providerbridge.RelayCircuitClosed},
		},
	}
}

func relayRuntimeProbeTestManager(role string, recent bool) *principalFakeIdentity {
	return &principalFakeIdentity{
		fakeIdentity: &fakeIdentity{enabled: true, token: "probe-session", recent: identity.RecentAuthenticationInfo{Recent: recent}},
		principal:    identity.Principal{UserID: "operator", Username: "operator", Role: role, SessionID: "login-probe"},
	}
}

func relayRuntimeProbeRequest(method string, authenticated bool) *http.Request {
	request := httptest.NewRequest(method, "http://127.0.0.1:8787/api/v1/auth/providers/relay-runtime/probes", nil)
	request.RemoteAddr = "127.0.0.1:42001"
	request.Header.Set("Origin", "http://127.0.0.1:8787")
	if authenticated {
		request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "probe-session"})
	}
	return request
}

func TestRelayRuntimeProbeHandlerRequiresOperatorRecentAuthenticationAndReturnsExactResponse(t *testing.T) {
	for _, role := range []string{"owner", "admin"} {
		runtime := validRelayRuntimeProbeProvider()
		var auditOutcome string
		var auditMetadata map[string]any
		handler := relayRuntimeProbeHandler(relayRuntimeProbeTestManager(role, true), runtime,
			func(_ *http.Request, outcome string, metadata map[string]any) error {
				auditOutcome, auditMetadata = outcome, metadata
				return nil
			})
		response := httptest.NewRecorder()
		handler(response, relayRuntimeProbeRequest(http.MethodPost, true))
		var body relayRuntimeProbeResponse
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" ||
			json.Unmarshal(response.Body.Bytes(), &body) != nil || body.SchemaVersion != relayRuntimeProbeResponseSchemaVersion ||
			providerbridge.ValidateRelayRuntimeProbeResult(body.Probe) != nil || providerbridge.ValidateRelayRuntimeStatus(body.RuntimeStatus) != nil ||
			runtime.callCount() != 1 || auditOutcome != "success" || auditMetadata["agentDefaults"] != "passed" || auditMetadata["issue"] != "rejected" {
			t.Fatalf("role=%s status=%d headers=%v body=%s parsed=%+v calls=%d audit=%s/%v", role, response.Code, response.Header(), response.Body.String(), body, runtime.callCount(), auditOutcome, auditMetadata)
		}
		for _, forbidden := range []string{"providerId", "manifest", "endpoint", "credential", "username", "error", "path", "expiresAt", "requestedAt"} {
			if strings.Contains(response.Body.String(), forbidden) {
				t.Fatalf("role=%s leaked %q: %s", role, forbidden, response.Body.String())
			}
		}
	}

	for _, role := range []string{"member", "auditor"} {
		runtime := validRelayRuntimeProbeProvider()
		response := httptest.NewRecorder()
		relayRuntimeProbeHandler(relayRuntimeProbeTestManager(role, true), runtime, nil)(response, relayRuntimeProbeRequest(http.MethodPost, true))
		if response.Code != http.StatusForbidden || runtime.callCount() != 0 {
			t.Fatalf("role=%s status=%d calls=%d body=%s", role, response.Code, runtime.callCount(), response.Body.String())
		}
	}
	unauthenticatedRuntime := validRelayRuntimeProbeProvider()
	unauthenticated := httptest.NewRecorder()
	relayRuntimeProbeHandler(relayRuntimeProbeTestManager("owner", true), unauthenticatedRuntime, nil)(unauthenticated, relayRuntimeProbeRequest(http.MethodPost, false))
	if unauthenticated.Code != http.StatusUnauthorized || unauthenticatedRuntime.callCount() != 0 {
		t.Fatalf("unauthenticated status=%d calls=%d", unauthenticated.Code, unauthenticatedRuntime.callCount())
	}
	staleRuntime := validRelayRuntimeProbeProvider()
	stale := httptest.NewRecorder()
	relayRuntimeProbeHandler(relayRuntimeProbeTestManager("owner", false), staleRuntime, nil)(stale, relayRuntimeProbeRequest(http.MethodPost, true))
	if stale.Code != http.StatusPreconditionRequired || !strings.Contains(stale.Body.String(), "recent_authentication_required") || staleRuntime.callCount() != 0 {
		t.Fatalf("stale status=%d calls=%d body=%s", stale.Code, staleRuntime.callCount(), stale.Body.String())
	}
}

func TestRelayRuntimeProbeFailsClosedWhenResultCannotBePersisted(t *testing.T) {
	runtime := validRelayRuntimeProbeProvider()
	response := httptest.NewRecorder()
	relayRuntimeProbeHandler(relayRuntimeProbeTestManager("owner", true), runtime,
		func(*http.Request, string, map[string]any) error { return errors.New("sqlite turn:private") })(
		response, relayRuntimeProbeRequest(http.MethodPost, true))
	if response.Code != http.StatusInternalServerError || runtime.callCount() != 1 ||
		strings.Contains(response.Body.String(), "sqlite") || strings.Contains(response.Body.String(), "turn:private") {
		t.Fatalf("status=%d calls=%d body=%s", response.Code, runtime.callCount(), response.Body.String())
	}
}

func TestRelayRuntimeProbeHandlerRejectsOriginMethodBodyConfigurationAndInvalidRuntime(t *testing.T) {
	manager := relayRuntimeProbeTestManager("owner", true)
	request := func(runtime relayRuntimeProbeProvider, mutate func(*http.Request)) *httptest.ResponseRecorder {
		r := relayRuntimeProbeRequest(http.MethodPost, true)
		if mutate != nil {
			mutate(r)
		}
		w := httptest.NewRecorder()
		relayRuntimeProbeHandler(manager, runtime, nil)(w, r)
		return w
	}
	runtime := validRelayRuntimeProbeProvider()
	if response := request(runtime, func(r *http.Request) { r.Header.Del("Origin") }); response.Code != http.StatusForbidden || runtime.callCount() != 0 {
		t.Fatalf("missing origin status=%d calls=%d", response.Code, runtime.callCount())
	}
	if response := request(runtime, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }); response.Code != http.StatusForbidden || runtime.callCount() != 0 {
		t.Fatalf("cross origin status=%d calls=%d", response.Code, runtime.callCount())
	}
	if response := request(runtime, func(r *http.Request) { r.Method = http.MethodGet }); response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != http.MethodPost || runtime.callCount() != 0 {
		t.Fatalf("method status=%d calls=%d", response.Code, runtime.callCount())
	}
	if response := request(runtime, func(r *http.Request) { r.URL.RawQuery = "force=true" }); response.Code != http.StatusBadRequest || runtime.callCount() != 0 {
		t.Fatalf("query status=%d calls=%d", response.Code, runtime.callCount())
	}
	if response := request(runtime, func(r *http.Request) { r.ContentLength = 2 }); response.Code != http.StatusBadRequest || runtime.callCount() != 0 {
		t.Fatalf("body status=%d calls=%d", response.Code, runtime.callCount())
	}
	if response := request(runtime, func(r *http.Request) {
		r.URL.Scheme, r.URL.Host, r.Host = "http", "relay.example", "relay.example"
		r.Header.Set("Origin", "http://relay.example")
		r.RemoteAddr = "192.0.2.10:42001"
	}); response.Code != http.StatusUpgradeRequired || runtime.callCount() != 0 {
		t.Fatalf("insecure remote status=%d calls=%d body=%s", response.Code, runtime.callCount(), response.Body.String())
	}
	if response := request(nil, nil); response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "relay_runtime_probe_not_configured") {
		t.Fatalf("not configured status=%d body=%s", response.Code, response.Body.String())
	}
	invalid := validRelayRuntimeProbeProvider()
	invalid.probe.Issue = "private-provider-error"
	if response := request(invalid, nil); response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), "relay_runtime_probe_unavailable") || strings.Contains(response.Body.String(), "private-provider-error") {
		t.Fatalf("invalid status=%d body=%s", response.Code, response.Body.String())
	}
	disabled := validRelayRuntimeProbeProvider()
	disabled.status = providerbridge.DisabledRelayRuntimeStatus()
	if response := request(disabled, nil); response.Code != http.StatusInternalServerError || !strings.Contains(response.Body.String(), "relay_runtime_probe_unavailable") {
		t.Fatalf("disabled runtime status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestRelayRuntimeProbeHandlerRateLimitsAcceptedChecks(t *testing.T) {
	runtime := validRelayRuntimeProbeProvider()
	handler := relayRuntimeProbeHandler(relayRuntimeProbeTestManager("owner", true), runtime, nil)
	first := httptest.NewRecorder()
	handler(first, relayRuntimeProbeRequest(http.MethodPost, true))
	second := httptest.NewRecorder()
	handler(second, relayRuntimeProbeRequest(http.MethodPost, true))
	if first.Code != http.StatusOK || second.Code != http.StatusTooManyRequests || second.Header().Get("Retry-After") != "30" ||
		!strings.Contains(second.Body.String(), "relay_runtime_probe_rate_limited") || runtime.callCount() != 1 {
		t.Fatalf("first=%d second=%d retry=%q calls=%d body=%s", first.Code, second.Code, second.Header().Get("Retry-After"), runtime.callCount(), second.Body.String())
	}
}

func TestRelayRuntimeProbeGateIsSingleFlightAndUsesBoundedCooldown(t *testing.T) {
	now := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	gate := &relayRuntimeProbeGate{clock: func() time.Time { return now }}
	finish, retry, allowed := gate.begin()
	if !allowed || retry != 0 || finish == nil {
		t.Fatalf("first allowed=%v retry=%d finish=%v", allowed, retry, finish != nil)
	}
	const contenders = 32
	results := make(chan int64, contenders)
	var group sync.WaitGroup
	for index := 0; index < contenders; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			_, retryAfter, accepted := gate.begin()
			if accepted {
				results <- -1
				return
			}
			results <- retryAfter
		}()
	}
	group.Wait()
	close(results)
	for retryAfter := range results {
		if retryAfter != 30 {
			t.Fatalf("concurrent retry=%d", retryAfter)
		}
	}
	finish()
	now = now.Add(29*time.Second + time.Millisecond)
	if _, retryAfter, accepted := gate.begin(); accepted || retryAfter != 1 {
		t.Fatalf("cooldown accepted=%v retry=%d", accepted, retryAfter)
	}
	now = now.Add(time.Second)
	finish, retry, allowed = gate.begin()
	if !allowed || retry != 0 || finish == nil {
		t.Fatalf("after cooldown allowed=%v retry=%d", allowed, retry)
	}
	finish()
}

func TestRelayRuntimeProbeAuditOutcomeIsClosedAndConservative(t *testing.T) {
	result := providerbridge.RelayRuntimeProbeResult{SchemaVersion: 1, AgentDefaults: providerbridge.RelayRuntimeProbePassed, Issue: providerbridge.RelayRuntimeProbeRejected}
	if got := relayRuntimeProbeAuditOutcome(result); got != "success" {
		t.Fatalf("success outcome=%q", got)
	}
	result.Issue = providerbridge.RelayRuntimeProbeSuppressed
	if got := relayRuntimeProbeAuditOutcome(result); got != "suppressed" {
		t.Fatalf("suppressed outcome=%q", got)
	}
	result.AgentDefaults = providerbridge.RelayRuntimeProbeFailed
	if got := relayRuntimeProbeAuditOutcome(result); got != "failed" {
		t.Fatalf("failed outcome=%q", got)
	}
}
