package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestAccountServiceBoundaryIsPurePublicMetadata(t *testing.T) {
	payload, err := assets.ReadFile("static/account_service_boundary.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(payload)
	for _, forbidden := range []string{
		"fetch(", "XMLHttpRequest", "WebSocket", "localStorage", "sessionStorage", "indexedDB",
		"location.", "history.", "document.", ".click(", ".submit(", "Date(", "Math.random",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("account service boundary contains forbidden authority %q", forbidden)
		}
	}
	for _, contract := range []string{
		`const managed = Object.freeze({`, `const development = Object.freeze({`, `const localDirect = Object.freeze({`, `const signedOut = Object.freeze({`,
		`function validManifest(value)`, `function validIntegrationManifest(value)`, `function integrationSummary(value)`,
		`function resolve(input)`, `Object.keys(input).sort().join(",")`,
		`globalThis.OpenFieldAccountServiceBoundary = Object.freeze({ resolve, validManifest, validIntegrationManifest })`,
	} {
		if !strings.Contains(module, contract) {
			t.Errorf("account service boundary is missing %q", contract)
		}
	}
}

func TestAccountServiceBoundaryExecutableModesAndFailureContract(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the account service boundary contract")
	}
	script := `
const assert = require("node:assert/strict");
require("./static/account_service_boundary.js");
const api = globalThis.OpenFieldAccountServiceBoundary;
assert.ok(Object.isFrozen(api));
const managedManifest = Object.freeze({
  schemaVersion: 1, mode: "managed-self-hosted", operator: "deployment-operator", billing: "not-provided", centralFileStorage: "not-provided",
  accountRecords: "instance-database", auditRecords: "instance-database", hostSettings: "endpoint-local", trustRecords: "endpoint-local", remoteFileContent: "endpoint-session-only",
});
const developmentManifest = Object.freeze({
  schemaVersion: 1, mode: "server-development", operator: "development-process-owner", billing: "not-provided", centralFileStorage: "not-provided",
  accountRecords: "not-persistent", auditRecords: "instance-database", hostSettings: "endpoint-local", trustRecords: "endpoint-local", remoteFileContent: "endpoint-session-only",
});
const localManifest = Object.freeze({
  schemaVersion: 1, mode: "local-direct", operator: "local-os-user", billing: "not-provided", centralFileStorage: "not-provided",
  accountRecords: "not-persistent", auditRecords: "endpoint-local", hostSettings: "endpoint-local", trustRecords: "endpoint-local", remoteFileContent: "endpoint-session-only",
});
const noIntegrations = Object.freeze({schemaVersion: 1, oidc: false, ice: false, securityNotifications: false, operationsNotifications: false});
const allIntegrations = Object.freeze({schemaVersion: 1, oidc: true, ice: true, securityNotifications: true, operationsNotifications: true});
assert.equal(api.validManifest(managedManifest), true);
assert.equal(api.validManifest(developmentManifest), true);
assert.equal(api.validManifest(localManifest), true);
assert.equal(api.validIntegrationManifest(noIntegrations), true);
assert.equal(api.validIntegrationManifest(allIntegrations), true);

const managed = api.resolve({authenticated: true, authenticationRequired: true, manifest: managedManifest, integrations: allIntegrations});
assert.ok(Object.isFrozen(managed));
	assert.deepEqual(Object.keys(managed).sort(), ["billing", "boundary", "files", "integrations", "label", "mode", "preview", "residency", "service"]);
	assert.equal(managed.mode, "managed-self-hosted");
	assert.match(managed.preview, /无中心云盘/);
assert.match(managed.service, /当前部署方/);
assert.match(managed.files, /不进入中心云盘/);
assert.match(managed.billing, /无内置积分/);
assert.match(managed.integrations, /OIDC 身份、STUN\/TURN 中继、安全通知、Relay 运维通知/);
assert.match(managed.boundary, /不是零成本承诺/);

const development = api.resolve({authenticated: true, authenticationRequired: false, manifest: developmentManifest, integrations: noIntegrations});
assert.equal(development.mode, "server-development");
assert.match(development.service, /没有持久账号服务/);
assert.match(development.residency, /审计在开发实例/);
assert.equal(development.integrations, "未配置可选外部接入");
const local = api.resolve({authenticated: true, authenticationRequired: false, manifest: localManifest, integrations: noIntegrations});
assert.equal(local.mode, "local-direct");
assert.match(local.service, /本机 Agent 网关/);
assert.match(local.residency, /都留在端点/);
const signedOut = api.resolve({authenticated: false, authenticationRequired: true, manifest: managedManifest, integrations: allIntegrations});
assert.equal(signedOut.mode, "signed-out");
assert.match(signedOut.files, /不会预读文件内容/);

assert.equal(api.resolve(null), null);
assert.equal(api.resolve([]), null);
assert.equal(api.resolve({authenticated: true}), null);
assert.equal(api.resolve({authenticated: true, authenticationRequired: true, manifest: managedManifest, username: "secret"}), null);
assert.equal(api.resolve({authenticated: "true", authenticationRequired: true, manifest: managedManifest}), null);
assert.equal(api.resolve({authenticated: true, authenticationRequired: false, manifest: managedManifest, integrations: noIntegrations}), null);
assert.equal(api.resolve({authenticated: true, authenticationRequired: true, manifest: developmentManifest, integrations: noIntegrations}), null);
assert.equal(api.resolve({authenticated: false, authenticationRequired: false, manifest: localManifest, integrations: noIntegrations}), null);
for (const key of Object.keys(managedManifest)) {
  const changed = {...managedManifest};
  changed[key] = key === "schemaVersion" ? 2 : "attacker-value";
  assert.equal(api.validManifest(changed), false, "accepted changed manifest key " + key);
}
assert.equal(api.validManifest({...managedManifest, providerToken: "secret"}), false);
for (const key of Object.keys(noIntegrations)) {
  const changed = {...noIntegrations};
  changed[key] = key === "schemaVersion" ? 2 : "true";
  assert.equal(api.validIntegrationManifest(changed), false, "accepted changed integration key " + key);
}
assert.equal(api.validIntegrationManifest({...noIntegrations, providerName: "secret"}), false);
assert.equal(api.resolve({authenticated: true, authenticationRequired: true, manifest: managedManifest, integrations: {...noIntegrations, endpoint: "https://secret.example"}}), null);
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("account service boundary executable contract failed: %v\n%s", err, output)
	}
}

func TestAccountServiceBoundaryDOMAccessibilityAndNoAuthorizationContract(t *testing.T) {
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
		`<details class="account-center-service" id="account-center-service" aria-describedby="account-center-service-boundary account-center-service-integration-boundary account-center-relay-pool-boundary account-center-relay-selection-boundary account-center-relay-runtime-boundary account-center-relay-monitor-boundary account-center-relay-agent-monitor-boundary account-center-relay-viewer-monitor-boundary account-center-relay-evidence-matrix-boundary account-center-relay-monitor-alert-boundary account-center-relay-operations-notification-boundary account-center-relay-probe-boundary account-center-relay-data-plane-probe-boundary account-center-relay-viewer-data-plane-probe-boundary account-center-relay-probe-history-boundary">`,
		`<summary><span><strong id="account-center-service-title">服务与数据边界</strong><small id="account-center-service-preview">正在计算</small></span>`,
		`<dl aria-label="当前账号服务与数据摘要">`, `id="account-center-service-owner"`,
		`id="account-center-service-files"`, `id="account-center-service-billing"`, `id="account-center-service-residency"`,
		`id="account-center-service-integrations"`, `id="account-center-service-integration-boundary"`, `id="account-center-relay-runtime-boundary"`,
		`<script src="/account_service_boundary.js" defer></script>`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("account service boundary markup is missing %q", contract)
		}
	}
	if strings.Index(index, `/account_service_boundary.js`) > strings.Index(index, `/app.js`) {
		t.Error("account service boundary must load before the application")
	}
	for _, contract := range []string{
		`const accountServiceBoundary = globalThis.OpenFieldAccountServiceBoundary;`,
		`function renderAccountServiceBoundary(authenticated)`, `renderAccountServiceBoundary(authenticated);`,
		`accountServiceBoundary.resolve({`, `authenticated: Boolean(authenticated)`,
		`authenticationRequired: Boolean(state.config?.authenticationRequired)`, `manifest: state.config?.serviceBoundary`, `integrations: state.config?.serviceIntegrations`,
		`typeof accountServiceBoundary.validManifest !== "function"`, `!accountServiceBoundary.validManifest(configPayload.serviceBoundary)`,
		`typeof accountServiceBoundary.validIntegrationManifest !== "function"`, `!accountServiceBoundary.validIntegrationManifest(configPayload.serviceIntegrations)`,
		`configPayload.serviceBoundary.mode !== "local-direct"`, `configPayload.serviceBoundary.mode !== "managed-self-hosted"`,
		`configPayload.serviceBoundary.mode !== "server-development"`,
		`elements.accountCenterServiceOwner.textContent = summary.service`,
		`elements.accountCenterServicePreview.textContent = summary.preview`,
		`elements.accountCenterServiceFiles.textContent = summary.files`,
		`elements.accountCenterServiceBilling.textContent = summary.billing`,
		`elements.accountCenterServiceResidency.textContent = summary.residency`,
		`elements.accountCenterServiceIntegrations.textContent = summary.integrations`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("account service boundary behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`.account-center-service { margin-top: 10px;`,
		`.account-center-service dl div { display: grid; grid-template-columns: 58px minmax(0,1fr);`,
		`.account-center-service dd { min-width: 0;`, `overflow-wrap: anywhere;`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("account service boundary style is missing %q", contract)
		}
	}
	start := strings.Index(app, "function renderAccountServiceBoundary")
	if start < 0 {
		t.Fatal("cannot isolate account service boundary renderer")
	}
	end := strings.Index(app[start:], "\n\tfunction renderRelayProviderPool")
	if end < 0 {
		t.Fatal("cannot isolate account service boundary renderer")
	}
	renderer := app[start : start+end]
	for _, forbidden := range []string{"innerHTML", "fetch(", ".click(", ".submit(", "request("} {
		if strings.Contains(renderer, forbidden) {
			t.Errorf("account service boundary renderer contains forbidden authorization behavior %q", forbidden)
		}
	}
}
