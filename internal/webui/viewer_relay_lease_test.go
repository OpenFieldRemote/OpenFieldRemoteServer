package webui

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestViewerRelayLeaseHasNoAmbientAuthority(t *testing.T) {
	payload, err := assets.ReadFile("static/viewer_relay_lease.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(payload)
	for _, forbidden := range []string{
		"document", "window", "fetch(", "WebSocket", "localStorage", "sessionStorage", "indexedDB", "crypto", "setTimeout", "eval(", "Function(",
	} {
		if strings.Contains(source, forbidden) {
			t.Errorf("Viewer Relay lease unexpectedly contains %q", forbidden)
		}
	}
	for _, contract := range []string{
		"probeIntervalMilliseconds = 3000", "leaseMilliseconds = 12000",
		`challengePattern = /^[A-Za-z0-9_-]{21}[AQgw]$/u`,
		`state.outstanding === ""`, "now - state.lastReceiptAt >= leaseMilliseconds",
		"challenge !== state.outstanding", "Object.freeze",
	} {
		if !strings.Contains(source, contract) {
			t.Errorf("Viewer Relay lease is missing %q", contract)
		}
	}
}

func TestViewerRelayLeaseExecutableContract(t *testing.T) {
	if runtime.GOOS == "js" {
		t.Skip("Node is not available under js")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is not available")
	}
	modulePath, err := filepath.Abs("static/viewer_relay_lease.js")
	if err != nil {
		t.Fatal(err)
	}
	script := `
const assert = require("node:assert/strict");
const lease = require(process.argv[1]);
const challengeA = "AAAAAAAAAAAAAAAAAAAAAA";
const challengeB = "_-7dzLuqXkP0Xz_WTjM2Vw";

assert.equal(Object.isFrozen(lease), true);
assert.equal(lease.probeIntervalMilliseconds, 3000);
assert.equal(lease.leaseMilliseconds, 12000);
for (const value of [challengeA, challengeB]) assert.equal(lease.validChallenge(value), true);
for (const value of ["", "diag-1", "AAAAAAAAAAAAAAAAAAAAA=", "AAAAAAAAAAAAAAAAAAAAAB", "AAAAAAAAAAAAAAAAAAAAAAextra"]) {
  assert.equal(lease.validChallenge(value), false);
}

let state = lease.initial(0);
assert.equal(Object.isFrozen(state), true);
assert.equal(lease.valid(state), true);
assert.equal(lease.expired(state, 11999), false);
assert.equal(lease.expired(state, 12000), true);
assert.equal(lease.initial(-1), null);
assert.equal(lease.initial(NaN), null);

state = lease.prepare(state, challengeA, 0);
assert.equal(Object.isFrozen(state), true);
assert.deepEqual([state.outstanding, state.outstandingAt], [challengeA, 0]);
assert.equal(lease.prepare(state, challengeB, 1), null);
assert.equal(lease.accept(state, challengeB, 1000), null);
assert.equal(lease.accept(state, challengeA, -1), null);

state = lease.accept(state, challengeA, 1000);
assert.deepEqual([state.lastReceiptAt, state.outstanding, state.outstandingAt], [1000, "", null]);
assert.equal(lease.accept(state, challengeA, 1001), null);
assert.equal(lease.expired(state, 12999), false);
assert.equal(lease.expired(state, 13000), true);
assert.equal(lease.prepare(state, challengeB, 999), null);
assert.equal(lease.prepare(state, challengeB, 13000), null);
assert.equal(lease.valid({}), false);
assert.equal(lease.expired({}, 1), true);
`
	command := exec.Command(node, "-e", script, modulePath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Viewer Relay lease executable contract failed: %v\n%s", err, output)
	}
}

func TestViewerRelayLeaseLoadsBeforeViewerApplication(t *testing.T) {
	payload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(payload)
	moduleAt := strings.Index(html, `<script src="/viewer_relay_lease.js" defer></script>`)
	appAt := strings.Index(html, `<script src="/app.js" defer></script>`)
	if moduleAt < 0 || appAt < 0 || moduleAt > appAt {
		t.Fatal("Viewer Relay lease must load before app.js")
	}
}

func TestViewerRelayLeaseIsIntegratedFailClosed(t *testing.T) {
	payload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(payload)
	for _, contract := range []string{
		`relay_liveness_unavailable: { title: "连接存活检查不可用"`,
		`relay_liveness_expired: { title: "连接存活检查已超时"`,
		`api.probeIntervalMilliseconds !== 3000 || api.leaseMilliseconds !== 12000`,
		`state.relayLeaseSocket = socket`, `const challengeBytes = new Uint8Array(16)`,
		`crypto.getRandomValues(challengeBytes)`, `if (lease.outstanding !== "") return;`,
		`Object.keys(message).sort().join(",") !== "pingId,sentAt,type"`,
		`const next = api.accept(lease, message.pingId, now)`,
		`handleTerminalConnectionFailure("relay_liveness_expired", "transport_closed")`,
		`state.relayLease = null`, `state.relayLeaseSocket = null`,
		`if (!startStats()) return;`, `window.OpenFieldViewerRelayLease.probeIntervalMilliseconds`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("Viewer Relay lease integration is missing %q", contract)
		}
	}
	for _, forbidden := range []string{"diagnostics.pingCounter", "diagnostics.pendingPings", "`diag-${"} {
		if strings.Contains(app, forbidden) {
			t.Errorf("legacy non-authoritative ping tracking remains: %q", forbidden)
		}
	}
	expiryAt := strings.Index(app, "if (api.expired(lease, now))")
	randomAt := strings.Index(app, "crypto.getRandomValues(challengeBytes)")
	if expiryAt < 0 || randomAt < 0 || expiryAt > randomAt {
		t.Fatal("lease expiry must be checked before generating or sending another challenge")
	}
}
