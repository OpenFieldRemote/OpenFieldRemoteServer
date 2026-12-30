package webui

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestViewerAgentLeaseHasNoAmbientAuthority(t *testing.T) {
	payload, err := assets.ReadFile("static/viewer_agent_lease.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(payload)
	for _, forbidden := range []string{
		"document", "window", "fetch(", "WebSocket", "localStorage", "sessionStorage", "indexedDB", "crypto", "setTimeout", "eval(", "Function(",
	} {
		if strings.Contains(source, forbidden) {
			t.Errorf("Viewer-Agent lease unexpectedly contains %q", forbidden)
		}
	}
	for _, contract := range []string{
		"probeIntervalMilliseconds = 5000", "leaseMilliseconds = 20000",
		`challengePattern = /^[A-Za-z0-9_-]{21}[AQgw]$/u`, `state.outstanding === ""`,
		"now - state.lastReceiptAt >= leaseMilliseconds", "challenge !== state.outstanding", "Object.freeze",
	} {
		if !strings.Contains(source, contract) {
			t.Errorf("Viewer-Agent lease is missing %q", contract)
		}
	}
}

func TestViewerAgentLeaseExecutableContract(t *testing.T) {
	if runtime.GOOS == "js" {
		t.Skip("Node is not available under js")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is not available")
	}
	modulePath, err := filepath.Abs("static/viewer_agent_lease.js")
	if err != nil {
		t.Fatal(err)
	}
	script := `
const assert = require("node:assert/strict");
const lease = require(process.argv[1]);
const challengeA = "AAAAAAAAAAAAAAAAAAAAAA";
const challengeB = "_-7dzLuqXkP0Xz_WTjM2Vw";
assert.equal(Object.isFrozen(lease), true);
assert.equal(lease.probeIntervalMilliseconds, 5000);
assert.equal(lease.leaseMilliseconds, 20000);
let state = lease.initial(0);
assert.equal(lease.expired(state, 19999), false);
assert.equal(lease.expired(state, 20000), true);
state = lease.prepare(state, challengeA, 0);
assert.equal(lease.prepare(state, challengeB, 1), null);
assert.equal(lease.accept(state, challengeB, 1000), null);
state = lease.accept(state, challengeA, 1000);
assert.deepEqual([state.lastReceiptAt, state.outstanding, state.outstandingAt], [1000, "", null]);
assert.equal(lease.accept(state, challengeA, 1001), null);
assert.equal(lease.expired(state, 20999), false);
assert.equal(lease.expired(state, 21000), true);
assert.equal(lease.validChallenge("AAAAAAAAAAAAAAAAAAAAAB"), false);
assert.equal(lease.expired({}, 1), true);
`
	command := exec.Command(node, "-e", script, modulePath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Viewer-Agent lease executable contract failed: %v\n%s", err, output)
	}
}

func TestViewerAgentLeaseLoadsAndIntegratesFailClosed(t *testing.T) {
	htmlPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlPayload)
	moduleAt := strings.Index(html, `<script src="/viewer_agent_lease.js" defer></script>`)
	appAt := strings.Index(html, `<script src="/app.js" defer></script>`)
	if moduleAt < 0 || appAt < 0 || moduleAt > appAt {
		t.Fatal("Viewer-Agent lease must load before app.js")
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appPayload)
	for _, contract := range []string{
		`agent_liveness_unavailable: { title: "端到端存活检查不可用"`,
		`agent_liveness_expired: { title: "远端 Agent 存活检查已超时"`,
		`api.probeIntervalMilliseconds !== 5000 || api.leaseMilliseconds !== 20000`,
		`const agentProbeBytes = new Uint8Array(16)`, `crypto.getRandomValues(agentProbeBytes)`,
		`type: "e2ee_liveness_probe"`, `type: "secure_liveness"`,
		`Object.keys(payload).sort().join(",") !== "pingId,sessionId,type"`,
		`const next = api.accept(context.agentLease, payload.pingId, now)`,
		`handleTerminalConnectionFailure("agent_liveness_expired", "secure_channel_failed")`,
		`if (!startViewerAgentLease(context)) return;`, `clearInterval(state.agentLivenessTimer)`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("Viewer-Agent lease integration is missing %q", contract)
		}
	}
}
