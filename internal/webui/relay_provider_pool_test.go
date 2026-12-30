package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestRelayProviderPoolModuleIsPureAndExecutable(t *testing.T) {
	payload, err := assets.ReadFile("static/relay_provider_pool.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(payload)
	for _, forbidden := range []string{
		"fetch(", "XMLHttpRequest", "WebSocket", "localStorage", "sessionStorage", "indexedDB",
		"location.", "history.", "document.", ".click(", ".submit(", "Date(", "Math.random", "innerHTML",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("Relay Provider pool module contains forbidden authority %q", forbidden)
		}
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for Relay Provider pool contract")
	}
	script := `
const assert = require("node:assert/strict");
require("./static/relay_provider_pool.js");
const api = globalThis.OpenFieldRelayProviderPool;
assert.ok(Object.isFrozen(api));
const pool = Object.freeze({
  schemaVersion: 1,
  activeProviderId: "primary",
  revision: 7,
  providers: Object.freeze([
    Object.freeze({providerId: "primary", active: true}),
    Object.freeze({providerId: "standby.eu-1", active: false}),
  ]),
});
assert.equal(api.validPoolResponse(pool), true);
const summary = api.resolve({role: "owner", response: pool});
assert.ok(Object.isFrozen(summary));
assert.ok(Object.isFrozen(summary.providers));
assert.ok(Object.isFrozen(summary.providers[0]));
assert.deepEqual(summary, {
  mode: "manual",
  label: "活动节点：primary（2 个可选 · r7）",
  boundary: "只影响之后的新建、重协商、恢复与凭据续期；当前会话不会被主动断开。系统不会根据检查样本、熔断或错误自动切换。",
  activeProviderId: "primary",
  revision: 7,
  providers: [
    {providerId: "primary", active: true, label: "primary（当前）"},
    {providerId: "standby.eu-1", active: false, label: "standby.eu-1"},
  ],
});
assert.equal(api.resolve({role: "admin", response: {...pool, providers: [{providerId: "primary", active: true}]}}).mode, "single");
assert.equal(api.resolve({role: "member", response: pool}), null);
assert.equal(api.resolve({role: "auditor", response: pool}), null);
assert.deepEqual(api.selectionBody({role: "admin", providerId: "standby.eu-1", revision: 7}), {
  providerId: "standby.eu-1", expectedRevision: 7,
});
assert.ok(Object.isFrozen(api.selectionBody({role: "owner", providerId: "primary", revision: 1})));
assert.equal(api.selectionBody({role: "member", providerId: "primary", revision: 1}), null);
assert.equal(api.selectionBody({role: "owner", providerId: "Primary", revision: 1}), null);
const selection = {...pool, activeProviderId: "standby.eu-1", revision: 8, changed: true, providers: [
  {providerId: "primary", active: false}, {providerId: "standby.eu-1", active: true},
]};
assert.equal(api.validSelectionResponse(selection), true);
for (const invalid of [
  {...pool, endpoint: "turn:secret"},
  {...pool, revision: 0},
  {...pool, revision: Number.MAX_SAFE_INTEGER + 1},
  {...pool, activeProviderId: "standby.eu-1"},
  {...pool, providers: [...pool.providers].reverse()},
  {...pool, providers: [pool.providers[0], pool.providers[0]]},
  {...pool, providers: [{...pool.providers[0], path: "/private/provider"}, pool.providers[1]]},
  {...pool, providers: [{providerId: "Primary", active: true}, pool.providers[1]]},
  {...pool, providers: []},
  {...pool, providers: Array.from({length: 5}, (_, index) => ({providerId: "p" + index, active: index === 0}))},
]) assert.equal(api.validPoolResponse(invalid), false);
assert.equal(api.validSelectionResponse({...selection, changed: "true"}), false);
assert.equal(api.validSelectionResponse({...selection, credential: "secret"}), false);
assert.equal(api.validPoolResponse(selection), false);
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Relay Provider pool executable contract failed: %v\n%s", err, output)
	}
}

func TestRelayProviderPoolAccountCenterContract(t *testing.T) {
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
		`data-roles="owner admin"><dt>活动中继节点</dt>`,
		`id="account-center-relay-pool" aria-live="polite"`,
		`id="account-center-relay-pool-boundary" data-roles="owner admin"`,
		`id="account-center-relay-selection" aria-describedby="account-center-relay-selection-boundary" disabled`,
		`id="account-center-relay-selection-apply" type="button"`,
		`id="account-center-relay-selection-status" role="status" aria-live="polite"`,
		`id="account-center-relay-selection-boundary" data-roles="owner admin"`,
		`不主动断开当前会话`, `绝不根据检查样本、熔断或错误自动故障转移`,
		`<script src="/relay_provider_pool.js" defer></script>`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("Relay Provider pool account center markup is missing %q", contract)
		}
	}
	if strings.Index(index, `/relay_provider_pool.js`) < 0 || strings.Index(index, `/relay_provider_pool.js`) > strings.Index(index, `/app.js`) {
		t.Fatal("Relay Provider pool module must load before the application")
	}
	for _, contract := range []string{
		`const relayProviderPool = globalThis.OpenFieldRelayProviderPool;`,
		`function renderRelayProviderPool()`, `async function loadRelayProviderPool()`, `async function switchRelayProviderPoolSelection()`,
		`fetch("/api/v1/auth/providers/relay-pool", {cache: "no-store"})`,
		`fetch("/api/v1/auth/providers/relay-pool/selection", {`,
		`"Content-Type": "application/json"`, `body: JSON.stringify(requestBody)`,
		`relayProviderPool.validPoolResponse(payload)`, `relayProviderPool.validSelectionResponse(payload)`,
		`payload.revision !== summary.revision + 1`, `payload.activeProviderId !== requestedID`,
		`accountWorkspaceReadIsCurrent(read)`, `loadGeneration !== state.relayProviderPoolLoadGeneration`,
		`switchGeneration !== state.relayProviderPoolSwitchGeneration`,
		`state.relayProviderPoolSwitchError = true`, `void loadRelayProviderPool();`,
		`reportManagementFailure(error, "relay_provider_selection"`,
		`elements.accountCenterRelaySelection.addEventListener("change"`,
		`elements.accountCenterRelaySelectionApply.addEventListener("click"`,
		`"provider.relay_selection": "切换活动中继节点"`,
		`"provider.relay_selection_repair": "离线修复活动中继节点"`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("Relay Provider pool account center behavior is missing %q", contract)
		}
	}
	if strings.Count(app, "switchRelayProviderPoolSelection()") != 2 {
		t.Fatal("Relay Provider selection must only have a function declaration and one explicit click call")
	}
	start := strings.Index(app, "function renderRelayProviderPool")
	end := strings.Index(app[start:], "\n\tasync function loadRelayProviderPool")
	if start < 0 || end < 0 {
		t.Fatal("cannot isolate Relay Provider pool renderer")
	}
	renderer := app[start : start+end]
	for _, forbidden := range []string{"innerHTML", "fetch(", ".click(", ".submit("} {
		if strings.Contains(renderer, forbidden) {
			t.Errorf("Relay Provider pool renderer contains authority %q", forbidden)
		}
	}
	for _, offlineOnly := range []string{
		"relay-provider-selection", "expected-current", "expected-revision",
	} {
		if strings.Contains(index, offlineOnly) || strings.Contains(app, offlineOnly) {
			t.Errorf("account center exposes offline-only repair authority %q", offlineOnly)
		}
	}
	if strings.Count(app, "provider.relay_selection_repair") != 1 {
		t.Fatal("offline repair audit action must appear only in its passive display label")
	}
}
