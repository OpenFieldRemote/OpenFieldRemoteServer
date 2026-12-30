package nativeauthscope

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

func TestScopeStoresOnlyDigestAndExpiresFailClosed(t *testing.T) {
	store := NewStore()
	now := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	token := "private-session-token"
	if err := store.Register(token, "terminal", "192.0.2.10", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, exists := store.entries[sha256DigestForTest(token)]; !exists {
		t.Fatal("session digest was not registered")
	}
	for hash := range store.entries {
		if string(hash[:]) == token {
			t.Fatal("raw token was retained")
		}
	}
	scope, scoped, err := store.Lookup(token)
	if err != nil || !scoped || scope.Operation != "terminal" || scope.Source != "192.0.2.10" {
		t.Fatalf("scope=%+v scoped=%v err=%v", scope, scoped, err)
	}
	now = now.Add(time.Minute)
	if _, scoped, err := store.Lookup(token); !scoped || !errors.Is(err, ErrExpired) {
		t.Fatalf("expired scoped=%v err=%v", scoped, err)
	}
	if _, scoped, err := store.Lookup(token); scoped || err != nil {
		t.Fatalf("removed scope scoped=%v err=%v", scoped, err)
	}
}

func TestSessionSummaryIsAuthoritativeMinimalAndRemovedWithEveryScopePath(t *testing.T) {
	store := NewStore()
	now := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	token := "private-native-session-token"
	sessionID := "login-native-session"
	intent := Intent{Version: IntentVersion, DeviceID: "studio-mac"}
	if err := store.RegisterSessionIntent(token, sessionID, "terminal", intent, "192.0.2.10", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	summary, ok := store.SummaryForSession(sessionID)
	if !ok || summary != (SessionSummary{Version: SessionSummaryVersion, Operation: "terminal"}) {
		t.Fatalf("summary=%+v ok=%v", summary, ok)
	}
	encoded, err := json.Marshal(summary)
	if err != nil || string(encoded) != `{"version":1,"operation":"terminal"}` {
		t.Fatalf("public summary=%s err=%v", encoded, err)
	}
	for _, forbidden := range []string{token, intent.DeviceID, "192.0.2.10", "digest", "source", "expiresAt"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("public summary contains %q: %s", forbidden, encoded)
		}
	}
	hash := sha256DigestForTest(token)
	store.RevokeHash(hash)
	if _, ok := store.SummaryForSession(sessionID); ok || len(store.entries) != 0 || len(store.sessions) != 0 {
		t.Fatalf("hash revoke retained scope entries=%d sessions=%d", len(store.entries), len(store.sessions))
	}
	if err := store.RegisterSessionIntent(token, sessionID, "terminal", intent, "192.0.2.10", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	store.Revoke(token)
	if _, ok := store.SummaryForSession(sessionID); ok || len(store.sessions) != 0 {
		t.Fatal("token revoke retained the session projection")
	}
	if err := store.RegisterSessionIntent(token, sessionID, "terminal", intent, "192.0.2.10", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if _, ok := store.SummaryForSession(sessionID); ok || len(store.entries) != 0 || len(store.sessions) != 0 {
		t.Fatal("expiry retained the session projection")
	}
}

func TestSessionSummaryRejectsInvalidOrCollidingSessionIDs(t *testing.T) {
	store := NewStore()
	now := time.Now().UTC()
	intent := Intent{Version: IntentVersion, DeviceID: "studio-mac"}
	for _, sessionID := range []string{"", "short", "login/invalid", strings.Repeat("a", 97)} {
		if err := store.RegisterSessionIntent("token-"+sessionID, sessionID, "terminal", intent, "127.0.0.1", now.Add(time.Minute)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("sessionID=%q err=%v", sessionID, err)
		}
	}
	if err := store.RegisterSessionIntent("token-one", "login-collision", "terminal", intent, "127.0.0.1", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := store.RegisterSessionIntent("token-two", "login-collision", "terminal", intent, "127.0.0.1", now.Add(time.Minute)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("colliding session id err=%v", err)
	}
	if summary, ok := store.SummaryForSession("login-collision"); !ok || summary.Operation != "terminal" || len(store.entries) != 1 || len(store.sessions) != 1 {
		t.Fatalf("collision damaged original summary=%+v ok=%v entries=%d sessions=%d", summary, ok, len(store.entries), len(store.sessions))
	}
}

func TestOperationHTTPAndViewerCapabilityMatrix(t *testing.T) {
	if !AllowsHTTPRequest("account-status", http.MethodGet, "/api/v1/auth/session") ||
		AllowsHTTPRequest("account-status", http.MethodGet, "/api/v1/devices") ||
		!AllowsHTTPRequest("devices", http.MethodGet, "/api/v1/devices") ||
		AllowsHTTPRequest("devices", http.MethodPost, "/api/v1/viewer-identities") ||
		!AllowsHTTPRequest("terminal", http.MethodPost, "/api/v1/viewer-identities") ||
		!AllowsHTTPRequest("terminal", http.MethodPost, "/api/v1/offline-access-leases") ||
		!AllowsHTTPRequest("terminal", http.MethodGet, "/ws/viewer") ||
		AllowsHTTPRequest("terminal", http.MethodGet, "/api/v1/auth/sessions") {
		t.Fatal("unexpected HTTP operation matrix")
	}
	if !AllowsViewerRequest("terminal", "watch", []string{protocol.CapabilityTerminal}) ||
		AllowsViewerRequest("terminal", "watch", []string{protocol.CapabilityFiles}) ||
		AllowsViewerRequest("terminal", "control", []string{protocol.CapabilityTerminal}) ||
		AllowsViewerRequest("terminal", "watch", []string{protocol.CapabilityTerminal, protocol.CapabilityPorts}) ||
		!AllowsViewerRequest("power-restart", "watch", []string{protocol.CapabilityPower}) ||
		!AllowsViewerRequest("file-put", "watch", []string{protocol.CapabilityFiles}) {
		t.Fatal("unexpected Viewer capability matrix")
	}
}

func TestAllBrowserHandoffOperationsHaveClosedScopeDefinitions(t *testing.T) {
	operations := map[string]string{
		"account-status": "", "devices": "", "port-forward": protocol.CapabilityPorts,
		"terminal": protocol.CapabilityTerminal, "wake-targets": protocol.CapabilityWake, "wake": protocol.CapabilityWake,
		"power-shutdown": protocol.CapabilityPower, "power-restart": protocol.CapabilityPower,
		"files-list": protocol.CapabilityFiles, "file-get": protocol.CapabilityFiles, "file-put": protocol.CapabilityFiles,
		"directories-list": protocol.CapabilityFiles, "directory-get": protocol.CapabilityFiles, "directory-put": protocol.CapabilityFiles,
	}
	if len(allowedOperations) != len(operations) {
		t.Fatalf("allowed operations=%v", allowedOperations)
	}
	for operation, capability := range operations {
		if !ValidOperation(operation) {
			t.Fatalf("operation %q is not valid", operation)
		}
		got, scoped := Capability(operation)
		if got != capability || scoped != (capability != "") {
			t.Fatalf("operation=%q capability=%q scoped=%v", operation, got, scoped)
		}
	}
	for _, invalid := range []string{"", " terminal", "terminal ", "server-status", "files-*", "TERMINAL"} {
		if ValidOperation(invalid) || AllowsHTTPRequest(invalid, http.MethodGet, "/api/v1/auth/session") {
			t.Fatalf("invalid operation %q was accepted", invalid)
		}
	}
}

func TestEndpointActionCaveatsRejectSiblingOperations(t *testing.T) {
	tests := []struct {
		operation string
		allowed   []string
		denied    []string
	}{
		{"file-get", []string{"file.download", "file.cancel"}, []string{"file.upload", "files.list", "directory.download"}},
		{"file-put", []string{"file.upload", "file.cancel"}, []string{"file.download", "directories.list"}},
		{"directory-get", []string{"directory.download", "directory.cancel"}, []string{"directory.upload", "file.download"}},
		{"directory-put", []string{"directory.upload", "directory.cancel"}, []string{"directory.download", "file.upload"}},
		{"files-list", []string{"files.list"}, []string{"directories.list", "file.download", "file.upload"}},
		{"directories-list", []string{"directories.list"}, []string{"files.list", "directory.download", "directory.upload"}},
		{"wake-targets", []string{"wake.targets"}, []string{"wake.execute"}},
		{"wake", []string{"wake.targets", "wake.execute"}, []string{"power.restart"}},
		{"power-shutdown", []string{"power.shutdown"}, []string{"power.restart"}},
		{"power-restart", []string{"power.restart"}, []string{"power.shutdown"}},
	}
	for _, test := range tests {
		for _, action := range test.allowed {
			if !AllowsAction(test.operation, action) {
				t.Errorf("operation %q rejected action %q", test.operation, action)
			}
		}
		for _, action := range test.denied {
			if AllowsAction(test.operation, action) {
				t.Errorf("operation %q accepted sibling action %q", test.operation, action)
			}
		}
	}
	if !AllowsAction("", "file.upload") || AllowsAction("unknown", "file.upload") || AllowsAction("account-status", "files.list") {
		t.Fatal("legacy or non-session operation behavior is not fail-closed")
	}
}

func TestExactIntentDigestBindsDeviceAndEncryptedOperandWithoutLocalPaths(t *testing.T) {
	file := Intent{Version: IntentVersion, DeviceID: "studio-mac", Name: "季度报告.txt"}
	digest, err := DigestIntent("file-get", file)
	if err != nil || !ValidDigest(digest) || !MatchesIntent("file-get", digest, file) {
		t.Fatalf("digest=%q err=%v", digest, err)
	}
	for _, changed := range []Intent{
		{Version: IntentVersion, DeviceID: "other-mac", Name: file.Name},
		{Version: IntentVersion, DeviceID: file.DeviceID, Name: "另一份.txt"},
	} {
		if MatchesIntent("file-get", digest, changed) {
			t.Fatalf("cross-target intent matched: %+v", changed)
		}
	}
	if _, err := DigestIntent("file-get", Intent{Version: IntentVersion, DeviceID: file.DeviceID, Name: "/Users/operator/private.txt"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("local/path-shaped operand err=%v", err)
	}
	port := Intent{Version: IntentVersion, DeviceID: file.DeviceID, Port: 5432}
	if digest, err := DigestIntent("port-forward", port); err != nil || !MatchesIntent("port-forward", digest, port) || MatchesIntent("port-forward", digest, Intent{Version: IntentVersion, DeviceID: file.DeviceID, Port: 22}) {
		t.Fatalf("port digest=%q err=%v", digest, err)
	}
	wake := Intent{Version: IntentVersion, DeviceID: file.DeviceID, TargetID: "AAAAAAAAAAAAAAAAAAAAAA"}
	if digest, err := DigestIntent("wake", wake); err != nil || !MatchesIntent("wake", digest, wake) {
		t.Fatalf("wake digest=%q err=%v", digest, err)
	}
}

func sha256DigestForTest(value string) [32]byte {
	return sha256.Sum256([]byte(value))
}
