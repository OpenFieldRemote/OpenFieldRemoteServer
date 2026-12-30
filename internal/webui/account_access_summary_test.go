package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestAccountAccessSummaryIsPureRoleMetadata(t *testing.T) {
	payload, err := assets.ReadFile("static/account_access_summary.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(payload)
	for _, forbidden := range []string{
		"fetch(", "XMLHttpRequest", "WebSocket", "localStorage", "sessionStorage", "indexedDB",
		"location.", "history.", "document.", ".click(", ".submit(", "Date(", "Math.random",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("account access summary contains forbidden authority %q", forbidden)
		}
	}
	for _, contract := range []string{
		`const records = Object.freeze({`, `const roles = Object.freeze(Object.keys(records))`,
		`function resolve(input)`, `Object.keys(input).sort().join(",")`,
		`globalThis.OpenFieldAccountAccessSummary = Object.freeze({ resolve, roles })`,
	} {
		if !strings.Contains(module, contract) {
			t.Errorf("account access summary is missing %q", contract)
		}
	}
}

func TestAccountAccessSummaryExecutableRoleAndFailureContract(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the account access summary contract")
	}
	script := `
const assert = require("node:assert/strict");
require("./static/account_access_summary.js");
const api = globalThis.OpenFieldAccountAccessSummary;
assert.ok(Object.isFrozen(api));
assert.ok(Object.isFrozen(api.roles));
assert.deepEqual(api.roles, ["owner", "admin", "member", "auditor"]);

const expected = {
  owner: ["所有者", "全实例设备目录", true],
  admin: ["管理员", "全实例设备目录", true],
  member: ["操作员", "仅已分配的设备与设备组", true],
  auditor: ["审计员", "仅已分配的审计范围", false],
};
for (const role of api.roles) {
  const result = api.resolve({role, authenticated: true, authenticationRequired: true});
  assert.ok(Object.isFrozen(result));
  assert.deepEqual(Object.keys(result).sort(), ["boundary", "directory", "label", "remote", "role", "settings"]);
  assert.equal(result.role, role);
  assert.equal(result.label, expected[role][0]);
  assert.equal(result.directory, expected[role][1]);
  assert.equal(result.remote.includes("不提供远控连接入口"), !expected[role][2]);
  for (const key of ["boundary", "directory", "label", "remote", "settings"]) assert.ok(result[key].length > 0);
}

const local = api.resolve({role: "owner", authenticated: true, authenticationRequired: false});
assert.equal(local.role, "local-development");
assert.match(local.settings, /没有持久账号/);
const signedOut = api.resolve({role: "owner", authenticated: false, authenticationRequired: true});
assert.equal(signedOut.role, "signed-out");
const unknown = api.resolve({role: "super-admin", authenticated: true, authenticationRequired: true});
assert.equal(unknown.role, "unknown");
assert.match(unknown.remote, /不提供远控入口/);

assert.equal(api.resolve(null), null);
assert.equal(api.resolve([]), null);
assert.equal(api.resolve({role: "owner", authenticated: true}), null);
assert.equal(api.resolve({role: "owner", authenticated: true, authenticationRequired: true, deviceId: "secret"}), null);
assert.equal(api.resolve({role: "owner", authenticated: "true", authenticationRequired: true}), null);
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("account access summary executable contract failed: %v\n%s", err, output)
	}
}

func TestAccountAccessSummaryDOMAccessibilityAndNoAuthorizationContract(t *testing.T) {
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
		`id="account-center-access" role="note" aria-labelledby="account-center-access-title" aria-describedby="account-center-access-boundary"`,
		`<dl aria-label="当前账号有效访问摘要">`, `id="account-center-access-directory"`,
		`id="account-center-access-remote"`, `id="account-center-access-settings"`,
		`<script src="/account_access_summary.js" defer></script>`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("account access summary markup is missing %q", contract)
		}
	}
	if strings.Index(index, `/account_access_summary.js`) > strings.Index(index, `/app.js`) {
		t.Error("account access summary must load before the application")
	}
	for _, contract := range []string{
		`const accountAccessSummary = globalThis.OpenFieldAccountAccessSummary;`,
		`function renderAccountAccessSummary(authenticated)`, `renderAccountAccessSummary(authenticated);`,
		`accountAccessSummary.resolve({`, `authenticated: Boolean(authenticated)`,
		`authenticationRequired: Boolean(state.config?.authenticationRequired)`,
		`role: String(state.config?.principal?.role || "")`,
		`elements.accountCenterAccessRole.textContent = summary.label`,
		`elements.accountCenterAccessDirectory.textContent = summary.directory`,
		`elements.accountCenterAccessRemote.textContent = summary.remote`,
		`elements.accountCenterAccessSettings.textContent = summary.settings`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("account access summary behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`.account-center { position: fixed;`, `max-height: calc(100vh - 108px); overflow: auto;`,
		`.account-center-access { margin-top: 10px;`,
		`.account-center-access dl div { display: grid; grid-template-columns: 58px minmax(0,1fr);`,
		`.account-center-access dd { min-width: 0;`, `overflow-wrap: anywhere;`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("account access summary style is missing %q", contract)
		}
	}
	start := strings.Index(app, "function renderAccountAccessSummary")
	if start < 0 {
		t.Fatal("cannot isolate account access summary renderer")
	}
	end := strings.Index(app[start:], "\n\tfunction renderRelayProviderPool")
	if end < 0 {
		t.Fatal("cannot isolate account access summary renderer")
	}
	renderer := app[start : start+end]
	for _, forbidden := range []string{"innerHTML", "fetch(", ".click(", ".submit(", "request("} {
		if strings.Contains(renderer, forbidden) {
			t.Errorf("account access renderer contains forbidden authorization behavior %q", forbidden)
		}
	}
}
