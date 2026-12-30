package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
)

type fixedRelayRuntimeStatusProvider struct {
	status providerbridge.RelayRuntimeStatus
}

func (provider fixedRelayRuntimeStatusProvider) RuntimeStatus() providerbridge.RelayRuntimeStatus {
	return provider.status
}

func TestRelayRuntimeStatusHandlerRequiresOperatorRoleAndReturnsExactStatus(t *testing.T) {
	status := providerbridge.RelayRuntimeStatus{
		SchemaVersion: providerbridge.RelayRuntimeStatusSchemaVersion, Configured: true,
		AgentDefaults: providerbridge.RelayOperationRuntimeStatus{State: providerbridge.RelayCircuitClosed, FailureStreak: 1},
		Issue:         providerbridge.RelayOperationRuntimeStatus{State: providerbridge.RelayCircuitOpen, FailureStreak: 3, RetryAfterSeconds: 17},
	}
	request := func(role, method string, authenticated bool) *httptest.ResponseRecorder {
		manager := &principalFakeIdentity{
			fakeIdentity: &fakeIdentity{enabled: true, token: "operator-session"},
			principal:    identity.Principal{UserID: "operator", Username: "operator", Role: role, SessionID: "login-operator"},
		}
		r := httptest.NewRequest(method, "http://127.0.0.1/api/v1/auth/providers/relay-runtime", nil)
		if authenticated {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
		}
		w := httptest.NewRecorder()
		relayRuntimeStatusHandler(manager, fixedRelayRuntimeStatusProvider{status: status})(w, r)
		return w
	}
	for _, role := range []string{"owner", "admin"} {
		response := request(role, http.MethodGet, true)
		var got providerbridge.RelayRuntimeStatus
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" ||
			json.Unmarshal(response.Body.Bytes(), &got) != nil || got != status || providerbridge.ValidateRelayRuntimeStatus(got) != nil {
			t.Fatalf("role=%s status=%d headers=%v body=%s got=%+v", role, response.Code, response.Header(), response.Body.String(), got)
		}
		for _, forbidden := range []string{"providerId", "manifest", "endpoint", "credential", "error", "path"} {
			if strings.Contains(response.Body.String(), forbidden) {
				t.Fatalf("role=%s leaked %q: %s", role, forbidden, response.Body.String())
			}
		}
	}
	for _, role := range []string{"member", "auditor"} {
		if response := request(role, http.MethodGet, true); response.Code != http.StatusForbidden {
			t.Fatalf("role=%s status=%d body=%s", role, response.Code, response.Body.String())
		}
	}
	if response := request("owner", http.MethodGet, false); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request("owner", http.MethodPost, true); response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("method status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
}

func TestRelayRuntimeStatusHandlerDisabledAndInvalidFailClosed(t *testing.T) {
	manager := &principalFakeIdentity{
		fakeIdentity: &fakeIdentity{enabled: true, token: "operator-session"},
		principal:    identity.Principal{UserID: "operator", Username: "operator", Role: "owner", SessionID: "login-operator"},
	}
	request := func(runtime relayRuntimeStatusProvider) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/auth/providers/relay-runtime", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
		w := httptest.NewRecorder()
		relayRuntimeStatusHandler(manager, runtime)(w, r)
		return w
	}
	disabled := request(nil)
	var disabledStatus providerbridge.RelayRuntimeStatus
	if disabled.Code != http.StatusOK || json.Unmarshal(disabled.Body.Bytes(), &disabledStatus) != nil ||
		disabledStatus != providerbridge.DisabledRelayRuntimeStatus() {
		t.Fatalf("disabled status=%d body=%s parsed=%+v", disabled.Code, disabled.Body.String(), disabledStatus)
	}
	invalid := request(fixedRelayRuntimeStatusProvider{status: providerbridge.RelayRuntimeStatus{
		SchemaVersion: 1, Configured: true,
		AgentDefaults: providerbridge.RelayOperationRuntimeStatus{State: "private-endpoint", FailureStreak: 1},
		Issue:         providerbridge.RelayOperationRuntimeStatus{State: providerbridge.RelayCircuitClosed},
	}})
	if invalid.Code != http.StatusInternalServerError || !strings.Contains(invalid.Body.String(), "relay_runtime_status_unavailable") ||
		strings.Contains(invalid.Body.String(), "private-endpoint") {
		t.Fatalf("invalid status=%d body=%s", invalid.Code, invalid.Body.String())
	}
}
