package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestInstancePolicySummaryIsPureAggregateMetadata(t *testing.T) {
	payload, err := assets.ReadFile("static/instance_policy_summary.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(payload)
	for _, forbidden := range []string{
		"fetch(", "XMLHttpRequest", "WebSocket", "localStorage", "sessionStorage", "indexedDB",
		"document.", "location.", "history.", "Date(", "Date.now", "Math.random", "setTimeout", ".click(", ".submit(",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("instance policy summary module contains forbidden authority %q", forbidden)
		}
	}
	for _, contract := range []string{
		`const capabilityOrder = Object.freeze([`,
		`function validPolicy(policy, deviceID)`, `function validAcknowledgement(acknowledgement, deviceID)`,
		`function acknowledgementWithinPolicy(acknowledgement, policy)`, `function resolve(devices, nowSeconds)`,
		`devices.length > 100000`, `seen.has(device.id)`, `acknowledgement.policyExpiresAt <= nowSeconds`,
		`counts.desiredVariants = variants.size`, `Object.freeze({ ...counts })`,
		`globalThis.OpenFieldInstancePolicySummary = Object.freeze({ resolve, capabilityOrder })`,
	} {
		if !strings.Contains(module, contract) {
			t.Errorf("instance policy summary module is missing %q", contract)
		}
	}
}

func TestInstancePolicySummaryExecutableEvidenceBoundaries(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the instance policy summary executable contract")
	}
	script := `
const assert = require("node:assert/strict");
require("./static/instance_policy_summary.js");
const api = globalThis.OpenFieldInstancePolicySummary;
const now = 2000000000;
const signature = "A".repeat(86);
const allCapabilities = [...api.capabilityOrder];
const policy = (deviceId, overrides = {}) => ({
  allowedCapabilities: allCapabilities, configured: true, deviceId, enforced: true,
  maxSessionDuration: "4h", maxTrustLease: "30d", revision: 4,
  updatedAt: "2033-05-18T03:32:00Z", updatedBy: "user-owner", ...overrides,
});
const ack = (deviceId, overrides = {}) => ({
  acceptedAt: now - 60, deviceId, effectiveCapabilities: ["screen", "control"],
  effectiveMaxSessionDuration: "1h", effectiveMaxTrustLease: "7d", policyExpiresAt: now + 3600,
  policyKeyId: "ed25519-" + "A".repeat(43), revision: 4, signature, state: "enforced", version: 2, ...overrides,
});
const device = (id, policyOverrides = {}, ackOverrides = {}, deviceOverrides = {}) => ({
  id, online: true, status: "active", teamTrustPolicy: policy(id, policyOverrides),
  teamTrustPolicyAck: ackOverrides === null ? null : ack(id, ackOverrides), name: "must-not-leak", ...deviceOverrides,
});

assert.ok(Object.isFrozen(api));
assert.ok(Object.isFrozen(api.capabilityOrder));
assert.equal(api.resolve(null, now), null);
assert.equal(api.resolve([], 0), null);
const empty = api.resolve([], now);
assert.equal(empty.mode, "empty");
assert.equal(empty.counts.active, 0);

const ready = api.resolve([device("host-one")], now);
assert.equal(ready.mode, "ready");
assert.equal(ready.counts.confirmed, 1);
assert.equal(ready.counts.desiredVariants, 1);
assert.deepEqual(ready.rows.map(row => row.kind), ["coverage", "desired", "evidence", "gaps", "online"]);
assert.ok(Object.isFrozen(ready) && Object.isFrozen(ready.counts) && Object.isFrozen(ready.rows));
assert.ok(ready.rows.every(row => Object.isFrozen(row)));
assert.ok(!JSON.stringify(ready).includes("host-one") && !JSON.stringify(ready).includes("must-not-leak"));

const unmanagedPolicy = {allowedCapabilities: [], configured: false, deviceId: "host-unmanaged", enforced: false, maxSessionDuration: "", maxTrustLease: "", revision: 1, updatedAt: null, updatedBy: ""};
const unmanaged = {id: "host-unmanaged", online: false, status: "active", teamTrustPolicy: unmanagedPolicy, teamTrustPolicyAck: null};
const revoked = device("host-revoked", {}, {}, {status: "revoked", online: false});
const review = api.resolve([device("host-one"), unmanaged, revoked], now);
assert.equal(review.mode, "review");
assert.deepEqual([review.counts.active, review.counts.unmanaged, review.counts.revoked], [2, 1, 1]);

const removed = device("host-removed", {allowedCapabilities: [], enforced: false, maxSessionDuration: "", maxTrustLease: ""},
  {effectiveCapabilities: [], effectiveMaxSessionDuration: "30m", effectiveMaxTrustLease: "8h", state: "removed"});
const heterogeneous = api.resolve([device("host-one"), removed], now);
assert.equal(heterogeneous.mode, "review");
assert.equal(heterogeneous.counts.desiredVariants, 2);
assert.equal(heterogeneous.counts.confirmed, 2);

const waiting = device("host-waiting", {}, null);
const drift = device("host-drift", {}, {revision: 3});
const expired = device("host-expired", {}, {policyExpiresAt: now});
const contradiction = device("host-contradiction", {}, {effectiveMaxTrustLease: "manual"});
const attention = api.resolve([waiting, drift, expired, contradiction], now);
assert.equal(attention.mode, "attention");
assert.deepEqual({waiting: attention.counts.waiting, drift: attention.counts.revisionDrift, expired: attention.counts.expired,
  contradiction: attention.counts.contradiction},
  {waiting: 1, drift: 1, expired: 1, contradiction: 1});
assert.equal(attention.rows.find(row => row.kind === "gaps").value, "4 台");
assert.match(attention.boundary, /不是当前合规率/);

assert.equal(api.resolve([device("duplicate"), device("duplicate")], now), null);
assert.equal(api.resolve([device("bad-capability", {allowedCapabilities:["control","screen"]})], now), null);
assert.equal(api.resolve([device("unknown-policy", {unknown:true})], now), null);
assert.equal(api.resolve([device("bad-signature", {}, {signature:"bad"})], now), null);
assert.equal(api.resolve([device("unknown-ack", {}, {unknown:true})], now), null);
assert.equal(api.resolve([device("v1-ack", {}, {version: 1, effectiveCapabilities: [], effectiveMaxSessionDuration: ""})], now), null);
`
	command := exec.Command(node, "-e", script)
	command.Dir = "."
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("instance policy summary executable contract failed: %v\n%s", err, output)
	}
}

func TestInstancePolicySummaryDOMAndRendererContract(t *testing.T) {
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
	index, app, styles := string(indexPayload), string(appPayload), string(stylesPayload)
	for _, contract := range []string{
		`id="instance-policy-summary-card" data-roles="owner admin" data-settings-category="team"`,
		`id="instance-policy-summary-heading">实例策略覆盖与证据`,
		`id="instance-policy-summary-label" role="status" aria-live="polite"`,
		`id="instance-policy-summary-list" aria-label="实例策略覆盖匿名汇总"`,
		`不会探测 Agent、修改策略或把历史回执包装成当前合规`,
		`<script src="/instance_policy_summary.js" defer></script>`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("instance policy summary markup is missing %q", contract)
		}
	}
	if strings.Index(index, `/instance_policy_summary.js`) > strings.Index(index, `/app.js`) {
		t.Error("instance policy summary module must load before the application")
	}
	for _, contract := range []string{
		`const instancePolicySummary = globalThis.OpenFieldInstancePolicySummary;`,
		`function renderInstancePolicySummary()`, `renderInstancePolicySummary();`,
		`instancePolicySummary?.resolve?.(state.devices, Math.floor(Date.now() / 1000))`,
		`elements.instancePolicySummaryList.replaceChildren()`, `document.createElement("dt")`,
		`term.textContent = row.label`, `detail.textContent = row.detail`,
		`本次设备目录读取未完成；旧汇总已撤下`,
		`至少一项设备策略或 Agent 回执未通过本地闭集校验`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("instance policy summary behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`.instance-policy-summary-card .management-card-title { align-items: flex-start;`,
		`.instance-policy-summary-list { display: grid;`,
		`.instance-policy-summary-list > div { display: grid; grid-template-columns:`,
		`[data-policy-summary-mode="attention"]`,
		`.instance-policy-summary-list > div { grid-template-columns: minmax(0,1fr); gap: 3px; }`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("instance policy summary style is missing %q", contract)
		}
	}
	start := strings.Index(app, "function renderInstancePolicySummary()")
	if start < 0 {
		t.Fatal("cannot isolate instance policy summary renderer")
	}
	end := strings.Index(app[start:], "\n\tfunction deviceKind")
	if end < 0 {
		t.Fatal("cannot isolate instance policy summary renderer")
	}
	renderer := app[start : start+end]
	for _, forbidden := range []string{"innerHTML", "fetch(", ".click(", ".submit(", "request("} {
		if strings.Contains(renderer, forbidden) {
			t.Errorf("instance policy summary renderer contains forbidden behavior %q", forbidden)
		}
	}
}
