package webui

import (
	"fmt"
	"os/exec"
	"testing"
)

func TestViewerRelayMonitorRequiresMemoryConsentVisibilityAndDurableLocalBudget(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	payload, err := assets.ReadFile("static/viewer_relay_monitor.js")
	if err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf(`
const assert = require("assert");
globalThis.atob = value => Buffer.from(value, "base64").toString("binary");
globalThis.btoa = value => Buffer.from(value, "binary").toString("base64");
eval(%q);
const monitor = globalThis.OpenFieldViewerRelayMonitor;
assert(monitor && monitor.schemaVersion === 1);
const token = Buffer.alloc(32, 7).toString("base64url");
let now = 1784430000000;
const consent = {schemaVersion: 1, consentToken: token, expiresAt: Math.floor(now / 1000) + 8 * 60 * 60};
assert(monitor.validConsentResponse(consent, Math.floor(now / 1000)));
assert(!monitor.validConsentResponse({...consent, accountId: "private"}, Math.floor(now / 1000)));
assert(monitor.validProbeReceipt({schemaVersion:1,probe:{schemaVersion:1,vantage:"viewer",purpose:"periodic",outcome:"passed",stage:"complete"}}));
assert(!monitor.validProbeReceipt({schemaVersion:1,probe:{schemaVersion:1,vantage:"viewer",purpose:"manual",outcome:"passed",stage:"complete"}}));

class MemoryStorage {
  constructor() { this.values = new Map(); }
  getItem(key) { return this.values.has(key) ? this.values.get(key) : null; }
  setItem(key, value) { this.values.set(key, String(value)); }
}
const budgetStorage = new MemoryStorage();
assert.strictEqual(monitor.reserveBudget(budgetStorage, "standard", now).accepted, true);
let blocked = monitor.reserveBudget(budgetStorage, "standard", now + 60 * 1000);
assert.strictEqual(blocked.accepted, false);
assert.strictEqual(blocked.nextAt, now + 60 * 60 * 1000);
assert.strictEqual(monitor.reserveBudget(budgetStorage, "standard", now + 60 * 60 * 1000).accepted, true);
budgetStorage.setItem("openfield-viewer-relay-monitor-budget-v1", JSON.stringify({version:1,timestamps:[1],accountId:"private"}));
assert.throws(() => monitor.reserveBudget(budgetStorage, "standard", now + 2 * 60 * 60 * 1000), /viewer_monitor_storage/);

const storage = new MemoryStorage();
let scheduled = null, sequence = 0, runCount = 0, visible = true, focused = true, active = true, snapshots = [];
const controller = monitor.createController({
  storage,
  now: () => now,
  setTimeout: (fn, delay) => { scheduled = {id: ++sequence, fn, delay}; return sequence; },
  clearTimeout: id => { if (scheduled?.id === id) scheduled = null; },
  visible: () => visible,
  focused: () => focused,
  active: () => active,
  run: async () => { runCount += 1; return {outcome:"passed",stage:"complete"}; },
  onChange: value => snapshots.push(value),
});
assert.strictEqual(controller.snapshot().policy, "off");
assert.strictEqual(runCount, 0);
controller.setPolicy("standard", consent);
assert.strictEqual(controller.snapshot().policy, "standard");
assert.strictEqual(scheduled.delay, 60 * 60 * 1000);
assert.strictEqual(runCount, 0, "activation must not create an immediate allocation");
now += 60 * 60 * 1000;
scheduled.fn();
await new Promise(resolve => setImmediate(resolve));
assert.strictEqual(runCount, 1);
assert.strictEqual(controller.snapshot().used24h, 1);
visible = false;
now += 60 * 60 * 1000;
scheduled.fn();
await new Promise(resolve => setImmediate(resolve));
assert.strictEqual(runCount, 1, "hidden page must not consume a second sample");
assert.strictEqual(controller.snapshot().reason, "paused");
visible = true;
focused = true;
active = true;
controller.stop();
assert.strictEqual(controller.snapshot().policy, "off");
assert.strictEqual(controller.snapshot().nextAt, 0);
assert(snapshots.every(value => !("consentToken" in value)), "public state leaked consent token");
controller.dispose();
`, string(payload))
	command := exec.Command(node, "-e", `(async()=>{`+script+`})().catch(error=>{console.error(error);process.exit(1)})`)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Viewer Relay monitor contract failed: %v\n%s", err, output)
	}
}
