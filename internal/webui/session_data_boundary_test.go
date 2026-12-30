package webui

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSessionDataBoundaryIsAgentSignedSecretFreeAndVisible(t *testing.T) {
	modulePayload, err := assets.ReadFile("static/session_data_boundary.js")
	if err != nil {
		t.Fatal(err)
	}
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	stylesPayload, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	module, index, app, styles := string(modulePayload), string(indexPayload), string(appPayload), string(stylesPayload)

	for _, contract := range []string{
		`id="session-data-boundary" data-state="unavailable" aria-live="polite" aria-atomic="true"`,
		`id="session-data-boundary-status"`, `id="session-data-boundary-credential"`,
		`id="session-data-boundary-microphone"`, `id="session-data-boundary-audio"`,
		`id="session-data-boundary-preferences"`, `<script src="/session_data_boundary.js" defer></script>`,
		"这份声明由当前 Agent 身份针对本次 session 单独签名",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("session data boundary markup is missing %q", contract)
		}
	}
	moduleAt := strings.Index(index, `<script src="/session_data_boundary.js" defer></script>`)
	appAt := strings.Index(index, `<script src="/app.js" defer></script>`)
	if moduleAt < 0 || appAt < 0 || moduleAt > appAt {
		t.Fatal("session data boundary module must load before the application")
	}
	for _, contract := range []string{
		`.session-data-boundary {`, `.session-data-boundary[data-state="verified_e2ee"]`,
		`.session-data-boundary[data-state="unavailable"]`, `.session-data-boundary dl div`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("session data boundary styling is missing %q", contract)
		}
	}
	for _, forbidden := range []string{
		"fetch(", "WebSocket", "localStorage", "sessionStorage", "indexedDB", "document.", "location.",
		"navigator.", "Date.", "Math.random", "crypto.",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("session data boundary module contains authority, persistence, or ambient-data primitive %q", forbidden)
		}
	}
	for _, contract := range []string{
		`sessionDataBoundary: null`, `function renderSessionDataBoundary()`,
		`boundaryAPI?.normalize?.(message.sessionDataBoundary)`,
		`boundaryAPI?.payload?.(message.sessionId, message.deviceId, boundary)`,
		`throw new Error("被控端会话数据边界签名无效")`,
		`state.sessionDataBoundary = sessionDataBoundary`, `state.sessionDataBoundary = null`,
		`Agent 签名与本次 E2EE 已验证`, `页面不作安全推断`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("session data boundary integration is missing %q", contract)
		}
	}
	readyStart := strings.Index(app, "async function acceptViewerReady(message)")
	readyEnd := strings.Index(app[readyStart:], "\n\tfunction screenAAD")
	if readyStart < 0 || readyEnd < 0 {
		t.Fatal("cannot isolate Viewer Grant acceptance")
	}
	ready := app[readyStart : readyStart+readyEnd]
	grantVerifyAt := strings.Index(ready, `crypto.subtle.verify("Ed25519", identityKey, signature, sessionGrantPayload`)
	boundaryVerifyAt := strings.Index(ready, `crypto.subtle.verify("Ed25519", identityKey, boundarySignature`)
	commitAt := strings.Index(ready, `state.sessionDataBoundary = sessionDataBoundary`)
	if grantVerifyAt < 0 || boundaryVerifyAt <= grantVerifyAt || commitAt <= boundaryVerifyAt {
		t.Fatal("boundary can be accepted before Grant verification or committed before its own signature verification")
	}
	for _, forbidden := range []string{"password", "token", "code", "viewerId", "account", "remoteIp", "candidate"} {
		if strings.Contains(module, forbidden) {
			t.Errorf("session data boundary schema contains forbidden secret or identity concept %q", forbidden)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the session data boundary executable contract")
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	modulePath := filepath.Join(filepath.Dir(source), "static", "session_data_boundary.js")
	script := `
const api = require(process.argv[1]);
function check(value, message) { if (!value) throw new Error(message); }
function boundary(overrides = {}) {
  return {version:1, osUnlockCredentials:"not_collected", microphoneCapture:"not_implemented",
    systemAudioCapture:"explicit_host_opt_in", sessionPreferences:"viewer_memory_only",
    mutable:false, signature:"A".repeat(86), ...overrides};
}
const value = api.normalize(boundary());
check(value && Object.isFrozen(value), "valid boundary was rejected or mutable");
check(api.payload("session-one", "host-one", value) ===
  "openfield-session-data-boundary-v1\nsession-one\nhost-one\n1\nnot_collected\nnot_implemented\nexplicit_host_opt_in\nviewer_memory_only\nfalse", "payload mismatch");
check(api.payload("session\none", "host-one", value) === "", "newline identifier was accepted");
check(api.projection(value, true, false).status === "verified_waiting_e2ee", "pre-E2EE state overstated");
check(api.projection(value, true, true).status === "verified_e2ee", "verified projection mismatch");
check(api.projection(value, false, true).status === "unavailable", "unverified boundary was presented");
for (const attack of [
  {version:2}, {osUnlockCredentials:"locally_encrypted"}, {microphoneCapture:"enabled"},
  {systemAudioCapture:"account_enabled"}, {sessionPreferences:"account_persisted"},
  {mutable:true}, {signature:"short"}, {extra:true},
]) check(api.normalize(boundary(attack)) === null, "mutated boundary was accepted: "+JSON.stringify(attack));
`
	command := exec.Command(node, "-e", script, modulePath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("session data boundary executable contract failed: %v\n%s", err, output)
	}
}
