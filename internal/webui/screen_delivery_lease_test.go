package webui

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestScreenDeliveryLeaseHasNoAmbientAuthority(t *testing.T) {
	payload, err := assets.ReadFile("static/screen_delivery_lease.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(payload)
	for _, forbidden := range []string{
		"document", "window", "fetch(", "WebSocket", "localStorage", "sessionStorage", "indexedDB", "crypto", "setTimeout", "eval(", "Function(",
	} {
		if strings.Contains(source, forbidden) {
			t.Errorf("Screen delivery lease unexpectedly contains %q", forbidden)
		}
	}
	for _, contract := range []string{
		"checkIntervalMilliseconds = 3000", "leaseMilliseconds = 12000", "recoveryMilliseconds = 8000",
		`modes = Object.freeze(["active", "suspended", "recovering"])`,
		`now - state.lastProofAt >= leaseMilliseconds`, `now - state.recoveryAt >= recoveryMilliseconds`,
		`captureId !== state.captureId || displayEpoch !== state.displayEpoch`, "invalidateWatermark", "Object.freeze",
	} {
		if !strings.Contains(source, contract) {
			t.Errorf("Screen delivery lease is missing %q", contract)
		}
	}
}

func TestScreenDeliveryLeaseExecutableContract(t *testing.T) {
	if runtime.GOOS == "js" {
		t.Skip("Node is not available under js")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is not available")
	}
	modulePath, err := filepath.Abs("static/screen_delivery_lease.js")
	if err != nil {
		t.Fatal(err)
	}
	script := `
const assert = require("node:assert/strict");
const lease = require(process.argv[1]);
assert.equal(Object.isFrozen(lease), true);
assert.deepEqual([lease.checkIntervalMilliseconds, lease.leaseMilliseconds, lease.recoveryMilliseconds], [3000, 12000, 8000]);
let state = lease.initial(0);
assert.equal(lease.status(state, 11999), "current");
assert.equal(lease.acceptIdle(state, 1, 1, 1), null);
state = lease.acceptFrame(state, 4, 2, 1000);
assert.deepEqual([state.captureId, state.displayEpoch], [4, 2]);
assert.equal(lease.acceptFrame(state, 4, 2, 1001), null);
assert.equal(lease.acceptFrame(state, 5, 1, 1001), null);
assert.equal(lease.acceptIdle(state, 3, 2, 2000), null);
state = lease.acceptIdle(state, 4, 2, 2000);
assert.equal(state.lastProofAt, 2000);
state = lease.invalidateWatermark(state);
assert.deepEqual([state.captureId, state.displayEpoch, state.lastProofAt], [0, 0, 2000]);
assert.equal(lease.acceptIdle(state, 4, 2, 2001), null);
state = lease.acceptFrame(state, 5, 2, 2002);
assert.equal(lease.acceptIdle(state, 4, 2, 14000), null);
assert.equal(lease.status(state, 14002), "recover");
state = lease.beginRecovery(state, 14002);
assert.equal(lease.acceptIdle(state, 4, 2, 14001), null);
assert.equal(lease.status(state, 22001), "recovering");
assert.equal(lease.acceptFrame(state, 6, 2, 22002), null);
assert.equal(lease.status(state, 22002), "expired");
state = lease.beginRecovery(lease.acceptIdle(lease.acceptFrame(lease.initial(0), 1, 1, 1), 1, 1, 2), 12002);
state = lease.acceptFrame(state, 2, 1, 12003);
assert.equal(lease.status(state, 24002), "current");
assert.equal(lease.status(state, 24003), "recover");
state = lease.suspend(state);
assert.equal(lease.status(state, 999999), "suspended");
assert.equal(lease.acceptIdle(state, 2, 1, 999999), null);
state = lease.resume(state, 1000000);
assert.deepEqual([state.captureId, state.displayEpoch], [0, 0]);
assert.equal(lease.acceptIdle(state, 2, 1, 1000001), null);
assert.equal(lease.status({}, 0), "invalid");
`
	command := exec.Command(node, "-e", script, modulePath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Screen delivery lease executable contract failed: %v\n%s", err, output)
	}
}

func TestScreenDeliveryLeaseLoadsBeforeApp(t *testing.T) {
	htmlPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlPayload)
	moduleAt := strings.Index(html, `<script src="/screen_delivery_lease.js" defer></script>`)
	appAt := strings.Index(html, `<script src="/app.js" defer></script>`)
	if moduleAt < 0 || appAt < 0 || moduleAt > appAt {
		t.Fatal("Screen delivery lease must load before app.js")
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appPayload)
	for _, contract := range []string{
		`screen_delivery_unavailable: { title: "认证画面交付检查不可用"`,
		`screen_delivery_expired: { title: "远端画面交付已停止"`,
		`api.checkIntervalMilliseconds !== 3000 || api.leaseMilliseconds !== 12000 || api.recoveryMilliseconds !== 8000`,
		`if (!startViewerScreenDeliveryLease(context)) return;`,
		`invalidateScreenDisplayLease(context, "认证画面交付租约已进入恢复窗口")`,
		`fallbackToRelay("认证画面交付超时")`,
		`if (!acceptViewerScreenDeliveryFrame(context, frame)) return false;`,
		`Object.keys(payload).sort().join(",") !== "captureId,displayEpoch,sessionId,type"`,
		`payload?.type === "screen_delivery_idle"`,
		`context.screenDeliveryLease = deliveryAPI.invalidateWatermark(context.screenDeliveryLease)`,
		`handleTerminalConnectionFailure("screen_delivery_expired", "secure_channel_failed")`,
		`clearInterval(state.screenDeliveryTimer)`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("Screen delivery lease integration is missing %q", contract)
		}
	}
}
