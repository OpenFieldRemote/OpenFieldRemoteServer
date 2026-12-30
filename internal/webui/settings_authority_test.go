package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestSettingsAuthorityIsPureFixedLocalMetadata(t *testing.T) {
	payload, err := assets.ReadFile("static/settings_authority.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(payload)
	for _, forbidden := range []string{
		"fetch(", "XMLHttpRequest", "WebSocket", "localStorage", "sessionStorage", "indexedDB",
		"location.", "history.", "document.", ".click(", ".submit(", "Date(", "Math.random",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("settings authority module contains forbidden authority %q", forbidden)
		}
	}
	for _, contract := range []string{
		`const records = Object.freeze([`,
		`const keys = Object.freeze(records.map(record => record.key || record.target))`,
		`function resolve(key, allowedKeys)`,
		`if (!allowed.has(key)) return null`,
		`Object.freeze({ resolve, keys })`,
	} {
		if !strings.Contains(module, contract) {
			t.Errorf("settings authority module is missing %q", contract)
		}
	}
}

func TestSettingsAuthorityExecutableAllowlistAndParityContract(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the settings authority executable contract")
	}
	script := `
const assert = require("node:assert/strict");
require("./static/settings_search.js");
require("./static/settings_authority.js");
const search = globalThis.OpenFieldSettingsSearch;
const authority = globalThis.OpenFieldSettingsAuthority;
assert.ok(Object.isFrozen(authority));
assert.ok(Object.isFrozen(authority.keys));
assert.equal(authority.keys.length, 29);
assert.equal(new Set(authority.keys).size, 29);
assert.deepEqual(authority.keys, search.keys);

for (const key of authority.keys) {
  const record = authority.resolve(key, authority.keys);
  assert.ok(record, key);
  assert.ok(Object.isFrozen(record));
  assert.deepEqual(Object.keys(record).sort(), ["authority", "gate", "key", "persistence", "scope", "target"]);
  assert.equal(record.key, key);
  for (const key of ["authority", "gate", "persistence", "scope"]) {
    assert.equal(typeof record[key], "string");
    assert.ok(record[key].trim().length > 0);
  }
}

assert.equal(authority.resolve("password-card", ["oidc-card"]), null);
const install = authority.resolve("web-install-card", authority.keys);
assert.match(install.scope, /来源/);
assert.match(install.authority, /实例名.*当前部署自报/);
assert.match(install.scope, /备份\/恢复谱系/);
assert.match(install.gate, /canonical origin/);
assert.match(install.gate, /谱系 ID 不是签名/);
assert.match(install.persistence, /谱系 ID 随实例数据库备份\/恢复/);
const viewerEvidence = authority.resolve("relay-viewer-evidence", authority.keys);
assert.equal(viewerEvidence.target, "account-center-service");
assert.match(viewerEvidence.authority, /owner \/ admin/);
assert.match(viewerEvidence.gate, /页面可见且窗口聚焦/);
assert.match(viewerEvidence.persistence, /本页内存/);
const diagnostics = authority.resolve("relay-manual-diagnostics", authority.keys);
assert.match(diagnostics.gate, /少量流量/);
assert.match(diagnostics.persistence, /TURN 凭据/);
const matrix = authority.resolve("relay-evidence-matrix", authority.keys);
assert.match(matrix.gate, /分母不得合并/);
assert.match(matrix.persistence, /不新增 SLO/);
const fleet = authority.resolve("instance-policy-summary-card", authority.keys);
assert.match(fleet.authority, /Agent 回执由设备身份签署/);
assert.match(fleet.gate, /不计算合规率/);
assert.match(fleet.persistence, /不新增数据库/);
const templates = authority.resolve("policy-template-card", authority.keys);
assert.match(templates.authority, /owner \/ admin/);
assert.match(templates.gate, /不选择目标.*不预览.*不提交.*不联系 Agent/);
assert.match(templates.persistence, /不保存签名.*设备修订/);
assert.equal(authority.resolve("unknown-target", authority.keys), null);
assert.equal(authority.resolve("password-card", null), null);
assert.equal(authority.resolve(null, authority.keys), null);
assert.equal(authority.resolve("password-card", new Set(["password-card"])).target, "password-card");
`
	command := exec.Command(node, "-e", script)
	command.Dir = "."
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("settings authority executable contract failed: %v\n%s", err, output)
	}
}

func TestSettingsAuthorityDOMAccessibilityAndNoAuthorizationContract(t *testing.T) {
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
		`搜索结果还会解释谁能操作、影响范围、额外安全门与保存期限`,
		`不会读取或上传用户名、设备名、ID、策略正文或秘密`,
		`<script src="/settings_authority.js" defer></script>`,
		`<script src="/settings_search.js" defer></script>`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("settings authority markup is missing %q", contract)
		}
	}
	if strings.Index(index, `/settings_authority.js`) > strings.Index(index, `/settings_search.js`) {
		t.Error("settings authority metadata must load before settings search activation")
	}
	for _, contract := range []string{
		`const settingsAuthority = globalThis.OpenFieldSettingsAuthority;`,
		`function resolveSettingsAuthority(key)`,
		`settingsAuthority.resolve(key, allowedSettingsSearchKeys())`,
		`function renderSettingsAuthorityDetail(target, entry, authority)`,
		`[aria-describedby~="settings-authority-detail"]`,
		`$$(".settings-authority-detail").forEach(detail => detail.remove())`,
		`detail.id = "settings-authority-detail"`,
		`detail.setAttribute("role", "note")`,
		`detail.setAttribute("aria-label", "当前设置权限与生效边界")`,
		`["决定者", authority.authority]`, `["影响范围", authority.scope]`,
		`["安全门", authority.gate]`, `["保存与期限", authority.persistence]`,
		`renderSettingsAuthorityDetail(target, entry, authority)`,
		`else if (serviceBody) serviceBody.prepend(detail)`,
		`anchor.setAttribute("aria-describedby"`,
		`authority.textContent =`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("settings authority behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`.settings-search-results button { width: 100%; min-height: 74px;`,
		`.settings-search-results .authority { overflow: visible;`,
		`.settings-authority-detail { margin: 12px 0 4px;`,
		`.settings-authority-detail dl { display: grid; grid-template-columns: max-content minmax(0,1fr);`,
		`.settings-authority-detail dd { min-width: 0; margin: 0; overflow-wrap: anywhere;`,
		`.account-center-service .settings-authority-detail { margin: 10px 0 4px;`,
		`.account-center-service .is-settings-search-target { outline: 2px solid`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("settings authority style is missing %q", contract)
		}
	}

	start := strings.Index(app, "function renderSettingsAuthorityDetail")
	if start < 0 {
		t.Fatal("cannot isolate settings authority renderer")
	}
	end := strings.Index(app[start:], "\n\tfunction activateSettingsSearchResult")
	if end < 0 {
		t.Fatal("cannot isolate settings authority renderer")
	}
	renderer := app[start : start+end]
	for _, forbidden := range []string{"innerHTML", "fetch(", ".click(", ".submit(", "request("} {
		if strings.Contains(renderer, forbidden) {
			t.Errorf("settings authority renderer contains forbidden authorization behavior %q", forbidden)
		}
	}
	for _, safe := range []string{`document.createElement("aside")`, `term.textContent = label`, `description.textContent = value`} {
		if !strings.Contains(renderer, safe) {
			t.Errorf("settings authority renderer is missing safe DOM contract %q", safe)
		}
	}
}
