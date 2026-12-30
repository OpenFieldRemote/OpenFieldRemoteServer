package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestRelayMonitorAlertsModuleIsPureExactAndExecutable(t *testing.T) {
	payload, err := assets.ReadFile("static/relay_monitor_alerts.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(payload)
	for _, forbidden := range []string{
		"fetch(", "XMLHttpRequest", "WebSocket", "localStorage", "sessionStorage", "indexedDB", "document.",
		"location.", "history.", ".click(", ".submit(", "Math.random", "innerHTML",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("Relay monitor alert module contains forbidden authority %q", forbidden)
		}
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for Relay monitor alert contract")
	}
	script := `
const assert = require("node:assert/strict");
require("./static/relay_monitor_alerts.js");
const api = globalThis.OpenFieldRelayMonitorAlerts;
assert.ok(Object.isFrozen(api));
const base = Object.freeze({schemaVersion: 1, configured: true, vantage: "server", intervalSeconds: 300, dailyBudget: 24, sloTargetBps: 9900, sourceRevision: 7});
const open = Object.freeze({kind: "slo_missing", status: "open", openedAt: "2026-07-29T12:30:00Z", resolvedAt: null, resolution: ""});
const resolved = Object.freeze({kind: "evidence_insufficient", status: "resolved", openedAt: "2026-07-28T10:00:00Z", resolvedAt: "2026-07-29T11:00:00Z", resolution: "meeting"});
const missing = Object.freeze({...base, currentSloState: "missing", activeAlert: open, recent: Object.freeze([open, resolved])});
assert.equal(api.validResponse(missing), true);
const summary = api.resolve({role: "owner", response: missing});
assert.ok(Object.isFrozen(summary));
assert.ok(Object.isFrozen(summary.events));
assert.equal(summary.mode, "attention");
assert.match(summary.label, /告警中.*未达到/);
assert.match(summary.boundary, /revision 7.*不会自动切换/);
assert.deepEqual(summary.events[0], {mode: "attention", label: "24 小时 SLO 未达到", time: "2026-07-29 12:30 UTC"});
assert.equal(summary.events[1].mode, "verified");
const superseded = {...resolved, resolution: "superseded"};
assert.equal(api.resolve({role: "owner", response: {...base, currentSloState: "insufficient", activeAlert: null, recent: [superseded]}}).events[0].mode, "empty");
const meeting = Object.freeze({...base, currentSloState: "meeting", activeAlert: null, recent: Object.freeze([{...open, status: "resolved", resolvedAt: "2026-07-29T13:00:00Z", resolution: "meeting"}])});
assert.equal(api.validResponse(meeting), true);
assert.equal(api.resolve({role: "admin", response: meeting}).mode, "verified");
const insufficientBaseline = Object.freeze({...base, currentSloState: "insufficient", activeAlert: null, recent: Object.freeze([])});
assert.equal(api.validResponse(insufficientBaseline), true);
assert.equal(api.resolve({role: "owner", response: insufficientBaseline}).mode, "empty");
const pending = Object.freeze({...base, currentSloState: "pending", activeAlert: null, recent: Object.freeze([])});
assert.equal(api.validResponse(pending), true);
assert.match(api.resolve({role: "owner", response: pending}).label, /baseline/);
const disabled = Object.freeze({schemaVersion: 1, configured: false, vantage: "server", intervalSeconds: 0, dailyBudget: 0, sloTargetBps: 0, sourceRevision: 0, currentSloState: "disabled", activeAlert: null, recent: Object.freeze([])});
assert.equal(api.validResponse(disabled), true);
assert.equal(api.resolve({role: "owner", response: disabled}).mode, "disabled");
assert.equal(api.resolve({role: "member", response: missing}), null);
assert.equal(api.resolve({role: "auditor", response: missing}), null);
assert.equal(api.validResponse({...missing, providerId: "secret"}), false);
assert.equal(api.validResponse({...missing, recent: [{...open, error: "secret"}]}), false);
assert.equal(api.validResponse({...missing, activeAlert: {...open, kind: "evidence_insufficient"}}), false);
assert.equal(api.validResponse({...missing, activeAlert: null}), false);
assert.equal(api.validResponse({...missing, currentSloState: "meeting"}), false);
assert.equal(api.validResponse({...missing, recent: [resolved, open]}), false);
assert.equal(api.validResponse({...meeting, recent: [open]}), false);
assert.equal(api.validResponse({...pending, recent: [resolved]}), false);
assert.equal(api.validResponse({...missing, recent: [{...open, openedAt: "2026-07-29T12:30:10Z"}, resolved]}), false);
`
	command := exec.Command(node, "-e", script)
	command.Dir = "."
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Relay monitor alert executable contract failed: %v\n%s", err, output)
	}
}

func TestRelayMonitorAlertsAccountCenterContract(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	index, app := string(indexPayload), string(appPayload)
	for _, contract := range []string{
		`data-roles="owner admin"><dt>周期告警</dt>`,
		`id="account-center-relay-monitor-alert-title" aria-live="polite"`,
		`id="account-center-relay-monitor-alerts" data-roles="owner admin"`,
		`id="account-center-relay-monitor-alert-boundary" data-roles="owner admin"`,
		`刷新页面不会创建、解决或确认告警`,
		`<script src="/relay_monitor_alerts.js" defer></script>`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("Relay monitor alert markup is missing %q", contract)
		}
	}
	if strings.Index(index, `/relay_monitor_alerts.js`) < 0 || strings.Index(index, `/relay_monitor_alerts.js`) > strings.Index(index, `/app.js`) {
		t.Fatal("Relay monitor alert module must load before the application")
	}
	for _, contract := range []string{
		`const relayMonitorAlerts = globalThis.OpenFieldRelayMonitorAlerts;`,
		`function renderRelayRuntimeMonitorAlerts()`, `async function loadRelayRuntimeMonitorAlerts()`,
		`fetch("/api/v1/auth/providers/relay-runtime/monitor-alerts", {cache: "no-store"})`,
		`relayMonitorAlerts.validResponse(payload)`, `accountWorkspaceReadIsCurrent(read)`,
		`loadGeneration !== state.relayRuntimeMonitorAlertsLoadGeneration`,
		`elements.accountCenterRelayMonitorAlertTitle.textContent = summary.label`,
		`void loadRelayRuntimeMonitorAlerts();`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("Relay monitor alert behavior is missing %q", contract)
		}
	}
	start := strings.Index(app, "function renderRelayRuntimeMonitorAlerts")
	if start < 0 {
		t.Fatal("cannot isolate Relay monitor alert renderer")
	}
	end := strings.Index(app[start:], "\n\tasync function loadRelayRuntimeMonitorAlerts")
	if end < 0 {
		t.Fatal("cannot isolate Relay monitor alert renderer")
	}
	for _, forbidden := range []string{"innerHTML", "fetch(", ".click(", ".submit("} {
		if strings.Contains(app[start:start+end], forbidden) {
			t.Errorf("Relay monitor alert renderer contains forbidden authority %q", forbidden)
		}
	}
}
