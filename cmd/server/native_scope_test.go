package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/nativeauthscope"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
)

func TestNativeOperationScopeMiddlewareRequiresExactHeaderSourceAndRoute(t *testing.T) {
	credential, err := identity.DeriveOwnerCredential("native operation scope password")
	if err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{credential})
	if err != nil {
		t.Fatal(err)
	}
	nativeToken, expiresAt, err := directory.Authenticate("native operation scope password", "192.0.2.10", "Native Viewer")
	if err != nil {
		t.Fatal(err)
	}
	browserToken, _, err := directory.Authenticate("native operation scope password", "192.0.2.20", "Browser")
	if err != nil {
		t.Fatal(err)
	}
	scopes := nativeauthscope.NewStore()
	if err := scopes.Register(nativeToken, "terminal", "192.0.2.10", expiresAt); err != nil {
		t.Fatal(err)
	}
	seenScope := false
	var auditReasons []string
	handler := nativeOperationScopeMiddleware(directory, scopes, func(_ *http.Request, operation, outcome, reason string) {
		auditReasons = append(auditReasons, operation+":"+outcome+":"+reason)
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scope, scoped := nativeOperationScope(r)
		seenScope = scoped && scope.Operation == "terminal"
		w.WriteHeader(http.StatusNoContent)
	}))

	request := func(token, operation, source, method, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://remote.example"+path, nil)
		r.RemoteAddr = source + ":443"
		if token != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		}
		if operation != "" {
			r.Header.Set(nativeauthscope.Header, operation)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	if response := request(nativeToken, "terminal", "192.0.2.10", http.MethodGet, "/api/v1/devices"); response.Code != http.StatusNoContent || !seenScope {
		t.Fatalf("allowed status=%d body=%s seen=%v", response.Code, response.Body.String(), seenScope)
	}
	for _, denied := range []struct{ operation, source, method, path string }{
		{"", "192.0.2.10", http.MethodGet, "/api/v1/devices"},
		{"files-list", "192.0.2.10", http.MethodGet, "/api/v1/devices"},
		{"terminal", "192.0.2.11", http.MethodGet, "/api/v1/devices"},
		{"terminal", "192.0.2.10", http.MethodGet, "/api/v1/auth/sessions"},
		{"terminal", "192.0.2.10", http.MethodPost, "/api/v1/devices"},
	} {
		response := request(nativeToken, denied.operation, denied.source, denied.method, denied.path)
		if response.Code != http.StatusForbidden || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("denied=%+v status=%d body=%s", denied, response.Code, response.Body.String())
		}
	}
	if response := request(browserToken, "", "192.0.2.20", http.MethodGet, "/api/v1/auth/sessions"); response.Code != http.StatusNoContent {
		t.Fatalf("ordinary browser session status=%d body=%s", response.Code, response.Body.String())
	}
	if len(auditReasons) != 5 || auditReasons[0] != "terminal:denied:operation_header" || auditReasons[2] != "terminal:denied:source" || auditReasons[4] != "terminal:denied:route" {
		t.Fatalf("scope audit reasons=%v", auditReasons)
	}
}

func TestNativeViewerScopeRejectsCapabilityEscalationBeforeRelayAuthorization(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "https://remote.example/ws/viewer", nil)
	request = request.WithContext(context.WithValue(request.Context(), nativeScopeContextKey{}, nativeauthscope.Scope{
		Operation: "terminal", Intent: nativeauthscope.Intent{Version: nativeauthscope.IntentVersion, DeviceID: "studio-mac"}, Source: "192.0.2.10", ExpiresAt: time.Now().Add(time.Hour),
	}))
	if !nativeViewerRequestAllowed(request, relay.AccountViewerRequest{DeviceID: "studio-mac", Mode: "watch", Capabilities: []string{protocol.CapabilityTerminal}}) {
		t.Fatal("exact terminal capability was rejected")
	}
	if nativeViewerRequestAllowed(request, relay.AccountViewerRequest{DeviceID: "other-mac", Mode: "watch", Capabilities: []string{protocol.CapabilityTerminal}}) ||
		nativeViewerRequestAllowed(request, relay.AccountViewerRequest{DeviceID: "studio-mac", Mode: "watch", Capabilities: []string{protocol.CapabilityFiles}}) ||
		nativeViewerRequestAllowed(request, relay.AccountViewerRequest{DeviceID: "studio-mac", Mode: "watch", Capabilities: []string{protocol.CapabilityTerminal, protocol.CapabilityPorts}}) ||
		nativeViewerRequestAllowed(request, relay.AccountViewerRequest{DeviceID: "studio-mac", Mode: "control", Capabilities: []string{protocol.CapabilityTerminal}}) {
		t.Fatal("capability escalation was accepted")
	}
}
