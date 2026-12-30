package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestSettingsSearchHasFixedLocalLeastAuthorityIndex(t *testing.T) {
	payload, err := assets.ReadFile("static/settings_search.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(payload)
	for _, forbidden := range []string{
		"fetch(", "XMLHttpRequest", "WebSocket", "localStorage", "sessionStorage",
		"location.", "history.", "document.", ".click(", ".submit(",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("settings search module contains forbidden authority %q", forbidden)
		}
	}
	for _, contract := range []string{
		`value.slice(0, 80)`, `.normalize("NFKC")`, `.slice(0, 8)`,
		`left.rank - right.rank || left.index - right.index`,
		`function navigationIndex(count, current, key)`, `case "ArrowDown"`, `case "ArrowUp"`,
		`const keys = Object.freeze(records.map(record => record.key))`,
		`const access = Object.freeze(records.map(record => Object.freeze({ key: record.key, target: record.access, surface: record.surface })))`,
		`Object.freeze({ search, navigationIndex, keys, access, categories })`,
	} {
		if !strings.Contains(module, contract) {
			t.Errorf("settings search module is missing %q", contract)
		}
	}
}

func TestSettingsSearchExecutableRoleAndPrivacyContract(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the settings search executable contract")
	}
	script := `
const assert = require("node:assert/strict");
require("./static/settings_search.js");
const api = globalThis.OpenFieldSettingsSearch;
assert.ok(Object.isFrozen(api));
assert.ok(Object.isFrozen(api.keys));
assert.ok(Object.isFrozen(api.access));
assert.deepEqual(api.categories, ["instance", "team", "security", "identity"]);
assert.equal(api.keys.length, 29);
assert.equal(new Set(api.keys).size, 29);
assert.equal(api.access.length, 29);
assert.ok(api.access.every(entry => Object.isFrozen(entry)));
assert.equal(api.navigationIndex(4, 0, "ArrowDown"), 1);
assert.equal(api.navigationIndex(4, 3, "ArrowDown"), 0);
assert.equal(api.navigationIndex(4, 0, "ArrowUp"), 3);
assert.equal(api.navigationIndex(4, 2, "Home"), 0);
assert.equal(api.navigationIndex(4, 1, "End"), 3);
assert.equal(api.navigationIndex(4, 1, "Enter"), -1);
assert.equal(api.navigationIndex(0, 0, "ArrowDown"), -1);
assert.equal(api.navigationIndex(2, 2, "ArrowDown"), -1);

const all = api.keys;
const password = api.search("密码", all);
assert.ok(password.some(result => result.target === "password-card"));
assert.equal(password[0].target, "password-card");
assert.equal(api.search("控制身份", all)[0].target, "viewer-identity-card");
assert.ok(api.search("企业 SSO", all).some(result => result.target === "oidc-card"));
const webInstall = { anchor: "web-install-card", category: "instance", key: "web-install-card", surface: "settings", target: "web-install-card", title: "安装 Web 控制端" };
assert.deepEqual(api.search("安装 控制端", all)[0], webInstall);
assert.deepEqual(api.search("来源 在线核验", all)[0], webInstall);
assert.deepEqual(api.search("安装 实例身份", all)[0], webInstall);
assert.equal(api.search("部署谱系 备份恢复", all)[0].target, "instance-card");
assert.deepEqual(api.search("贡献频率", all)[0], { anchor: "account-center-relay-viewer-monitor-policy", category: "instance", key: "relay-viewer-evidence", surface: "account_center", target: "account-center-service", title: "本页 Viewer 证据贡献" });
assert.equal(api.search("Provider 切换", all)[0].key, "relay-provider-selection");
assert.equal(api.search("三视角 revision", all)[0].key, "relay-evidence-matrix");
assert.equal(api.search("TURN allocation", all)[0].key, "relay-manual-diagnostics");
assert.equal(api.search("跨策略 汇总", all)[0].key, "instance-policy-summary-card");
assert.equal(api.search("策略 模板", all)[0].key, "policy-template-card");
assert.deepEqual(api.search("ＯＩＤＣ", all), api.search("oidc", all));
assert.ok(api.search("oidc" + " ".repeat(100), all).some(result => result.target === "oidc-card"));

assert.deepEqual(api.search("代理", ["instance-card"]), []);
assert.deepEqual(api.search("代理", new Set(["proxy-card"])), [
  { anchor: "proxy-card", category: "instance", key: "proxy-card", surface: "settings", target: "proxy-card", title: "代理与公开入口" },
]);
assert.deepEqual(api.search("团队", ["team-management-card"]), [
  { anchor: "team-management-card", category: "team", key: "team-management-card", surface: "settings", target: "team-management-card", title: "团队与权限" },
]);
assert.deepEqual(api.search("加入令牌", ["viewer-identity-card"]), []);
assert.deepEqual(api.search("企业", ["oidc-card", "unknown-target"]), [
  { anchor: "oidc-card", category: "security", key: "oidc-card", surface: "settings", target: "oidc-card", title: "企业 OIDC 登录" },
]);
assert.deepEqual(api.search("TURN", ["instance-card"]), []);
assert.equal(api.search("TURN", ["relay-manual-diagnostics"])[0].key, "relay-manual-diagnostics");

const broad = api.search("i", all);
assert.equal(broad.length, 8);
assert.deepEqual(broad, api.search("i", all));
for (const result of broad) {
  assert.deepEqual(Object.keys(result).sort(), ["anchor", "category", "key", "surface", "target", "title"]);
  assert.ok(Object.isFrozen(result));
}
assert.deepEqual(api.search("", all), []);
assert.deepEqual(api.search(null, all), []);
assert.deepEqual(api.search("密码", null), []);
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("settings search executable contract failed: %v\n%s", err, output)
	}
}

func TestSettingsSearchDOMAndKeyboardContract(t *testing.T) {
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
		`class="settings-search" role="search" aria-labelledby="settings-search-title"`,
		`id="settings-search" type="search" maxlength="80" autocomplete="off"`,
		`id="settings-search-status" role="status" aria-live="polite"`,
		`id="settings-search-results" aria-label="设置搜索结果" hidden`,
		`可定位账号中心内的实例级项目`, `不会执行检查、切换节点或保存设置`,
		`不会读取或上传用户名、设备名、ID、策略正文或秘密`,
		`id="password-card"`, `id="oidc-card"`, `id="viewer-identity-card"`,
		`id="account-center-relay-selection"`, `id="account-center-relay-viewer-monitor-policy"`,
		`id="account-center-relay-evidence-matrix-title"`, `id="account-center-relay-probe"`,
		`<script src="/settings_search.js" defer></script>`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("settings search markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`function allowedSettingsSearchKeys()`, `accessTarget?.closest("[data-roles]")`,
		`function renderSettingsSearch()`, `settingsSearch.search(query, allowedSettingsSearchKeys())`,
		`document.createElement("button")`, `title.textContent = entry.title`,
		`button.addEventListener("click", () => activateSettingsSearchResult(entry))`,
		`button.dataset.settingsSearchKey = entry.key`, `focusSettingsCard(entry.category, target, "auto")`,
		`function focusSettingsSearchAnchor(anchor)`, `setAccountCenterOpen(true, true, elements.settingsSearchInput)`,
		`if (target.matches("details")) target.open = true`, `setTimeout(() => focusSettingsSearchAnchor(anchor), 0)`,
		`elements.settingsSearchInput.addEventListener("input", renderSettingsSearch)`,
		`event.key === "Escape"`, `event.key === "ArrowDown"`, `event.key === "Enter"`,
		`function handleSettingsSearchResultKeydown(event)`,
		`elements.settingsSearchResults.addEventListener("keydown", handleSettingsSearchResultKeydown)`,
		`settingsSearch.navigationIndex(buttons.length, current, event.key)`,
		`elements.settingsSearchInput.focus()`, `buttons[next].focus()`,
		`方向键浏览，Enter 打开，Escape 返回搜索框。`,
		"selectSettingsCategory(state.settingsCategory);\n\t\trenderSettingsSearch();",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("settings search behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`.settings-search { display: grid;`, `.settings-search-field input { width: 100%; min-height: 44px;`,
		`.settings-search-results { grid-column: 1 / -1;`, `.settings-search-results button:focus-visible`,
		`.settings-search-results { grid-template-columns: minmax(0,1fr); }`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("settings search style is missing %q", contract)
		}
	}
	start := strings.Index(app, "function renderSettingsSearch()")
	if start < 0 {
		t.Fatal("cannot isolate settings search renderer")
	}
	end := strings.Index(app[start:], "\n\tfunction settingsLayerSessionIsCurrent()")
	if end < 0 {
		t.Fatal("cannot isolate settings search renderer")
	}
	renderer := app[start : start+end]
	if strings.Contains(renderer, "innerHTML") || strings.Contains(renderer, "fetch(") {
		t.Error("settings search renderer must use DOM text nodes and have no network authority")
	}
	activationStart := strings.Index(app, "function activateSettingsSearchResult(entry)")
	if activationStart < 0 {
		t.Fatal("cannot isolate settings search activation")
	}
	activationEnd := strings.Index(app[activationStart:], "\n\tfunction renderSettingsSearch()")
	if activationEnd < 0 {
		t.Fatal("cannot isolate settings search activation")
	}
	activation := app[activationStart : activationStart+activationEnd]
	for _, forbidden := range []string{"fetch(", ".click(", ".submit(", "request("} {
		if strings.Contains(activation, forbidden) {
			t.Errorf("settings search activation contains forbidden mutation authority %q", forbidden)
		}
	}
}

func TestSettingsSearchResultKeyboardNavigationExecutable(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the settings result keyboard contract")
	}
	payload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(payload)
	start := strings.Index(app, "function handleSettingsSearchResultKeydown(event)")
	end := strings.Index(app, "\n\tfunction settingsLayerSessionIsCurrent()")
	if start < 0 || end <= start {
		t.Fatal("cannot isolate settings result keyboard handler")
	}
	handler := app[start:end]
	script := `
const assert = require("node:assert/strict");
const makeButton = () => ({
  focused: 0,
  focus() { this.focused += 1; },
  closest(selector) { return selector === "button[data-settings-search-target]" ? this : null; },
});
const buttons = [makeButton(), makeButton(), makeButton()];
const input = { focused: 0, focus() { this.focused += 1; } };
const results = {
  contains(value) { return buttons.includes(value); },
  querySelectorAll(selector) { assert.equal(selector, "button[data-settings-search-target]"); return buttons; },
};
const elements = { settingsSearchInput: input, settingsSearchResults: results };
const settingsSearch = {
  navigationIndex(count, current, key) {
    if (key === "ArrowDown") return (current + 1) % count;
    if (key === "ArrowUp") return (current - 1 + count) % count;
    if (key === "Home") return 0;
    if (key === "End") return count - 1;
    return -1;
  },
};
function keyEvent(key, target, extra = {}) {
  return { key, target, prevented: 0, stopped: 0, preventDefault() { this.prevented += 1; }, stopPropagation() { this.stopped += 1; }, ...extra };
}
` + handler + `
let event = keyEvent("ArrowDown", buttons[0]);
handleSettingsSearchResultKeydown(event);
assert.equal(buttons[1].focused, 1);
assert.equal(event.prevented, 1);

event = keyEvent("ArrowUp", buttons[0]);
handleSettingsSearchResultKeydown(event);
assert.equal(buttons[2].focused, 1);

event = keyEvent("Home", buttons[2]);
handleSettingsSearchResultKeydown(event);
assert.equal(buttons[0].focused, 1);

event = keyEvent("End", buttons[0]);
handleSettingsSearchResultKeydown(event);
assert.equal(buttons[2].focused, 2);

event = keyEvent("Escape", buttons[1]);
handleSettingsSearchResultKeydown(event);
assert.equal(input.focused, 1);
assert.equal(event.prevented, 1);
assert.equal(event.stopped, 1);

event = keyEvent("ArrowDown", buttons[0], { isComposing: true });
handleSettingsSearchResultKeydown(event);
assert.equal(event.prevented, 0);
event = keyEvent("ArrowDown", buttons[0], { ctrlKey: true });
handleSettingsSearchResultKeydown(event);
assert.equal(event.prevented, 0);
event = keyEvent("Enter", buttons[0]);
handleSettingsSearchResultKeydown(event);
assert.equal(event.prevented, 0);
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("settings result keyboard contract failed: %v\n%s", err, output)
	}
}
