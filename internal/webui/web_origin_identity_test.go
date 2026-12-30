package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestWebOriginIdentityPolicyIsPureExactAndExecutable(t *testing.T) {
	payload, err := assets.ReadFile("static/web_origin_identity.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(payload)
	for _, forbidden := range []string{
		"document.", "window.", "navigator.", "location.", "history.", "fetch(", "XMLHttpRequest", "WebSocket",
		"localStorage", "sessionStorage", "indexedDB", "serviceWorker", "caches.", "Date(", "Math.random", "setTimeout",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("web origin identity policy contains forbidden authority %q", forbidden)
		}
	}
	for _, contract := range []string{
		`value.length > 255`, `parsed.origin !== value`, `parsed.protocol !== "https:"`, `parsed.protocol !== "http:"`,
		`hostname === "localhost"`, `hostname === "[::1]"`, `/^127(?:\.[0-9]{1,3}){3}$/.test(hostname)`,
		`Object.keys(value).sort().join(",") !== "id,lineageId,name"`, `/^ofi-[A-Za-z0-9_-]{32}$/.test(value.lineageId)`, `nameLength >= 1 && nameLength <= 80`,
		`Object.keys(input).sort().join(",") !== "configVerified,instance,origin,secureContext,standalone"`,
		`input.configVerified ? !validInstance(input.instance) : input.instance !== null`,
		`globalThis.OpenFieldWebOriginIdentity = Object.freeze({ resolve })`,
	} {
		if !strings.Contains(module, contract) {
			t.Errorf("web origin identity policy is missing %q", contract)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the web origin identity executable contract")
	}
	script := `
const assert = require("node:assert/strict");
require("./static/web_origin_identity.js");
const api = globalThis.OpenFieldWebOriginIdentity;
assert.ok(Object.isFrozen(api));
function check(input, expected) {
  const value = api.resolve(input);
  assert.ok(value);
  assert.ok(Object.isFrozen(value));
  assert.deepEqual(Object.keys(value).sort(), ["detail", "instanceLineageId", "instanceName", "label", "origin", "state", "verified", "visible"]);
  for (const [key, wanted] of Object.entries(expected)) assert.equal(value[key], wanted, key);
}
const lineage = "ofi-" + "A".repeat(32);
const instance = Object.freeze({id: "default", lineageId: lineage, name: "家庭远程"});
check({configVerified: false, instance: null, origin: "https://remote.example", secureContext: true, standalone: false},
  {instanceLineageId: null, instanceName: "", origin: "https://remote.example", state: "browser", verified: false, visible: false});
check({configVerified: true, instance, origin: "https://remote.example", secureContext: true, standalone: false},
  {instanceLineageId: lineage, instanceName: "家庭远程", state: "browser", verified: false, visible: false});
check({configVerified: false, instance: null, origin: "https://remote.example", secureContext: true, standalone: true},
  {instanceName: "", state: "checking", verified: false, visible: true});
check({configVerified: true, instance, origin: "https://remote.example", secureContext: true, standalone: true},
  {instanceName: "家庭远程", label: "家庭远程 · 本次启动已采用配置", state: "verified", verified: true, visible: true});
check({configVerified: true, instance, origin: "http://remote.example", secureContext: true, standalone: true},
  {state: "insecure", verified: false, visible: true});
check({configVerified: true, instance, origin: "http://127.example", secureContext: true, standalone: true},
  {state: "insecure", verified: false, visible: true});
check({configVerified: true, instance, origin: "https://remote.example", secureContext: false, standalone: true},
  {state: "insecure", verified: false, visible: true});
for (const origin of ["http://localhost:8080", "http://127.0.0.1:18787", "http://127.4.5.6", "http://[::1]:8080"]) {
  check({configVerified: true, instance, origin, secureContext: true, standalone: true},
    {origin, state: "verified", verified: true, visible: true});
}
for (const origin of [
  "", "https://remote.example/", "https://remote.example/path", "https://remote.example?token=x",
  "https://remote.example#session", "https://user:secret@remote.example", "ftp://remote.example",
  "https://remote.example:443", "https://例子.example", "x".repeat(256),
]) assert.equal(api.resolve({configVerified: false, instance: null, origin, secureContext: true, standalone: false}), null, origin);
for (const badInstance of [
  null, {}, {id: "default"}, {id: "default", lineageId: lineage, name: ""}, {id: "default", lineageId: lineage, name: " x"},
  {id: "default", lineageId: lineage, name: "x\nspoof"}, {id: "default", lineageId: lineage, name: "x\u2028spoof"},
  {id: "default", lineageId: lineage, name: "x\u202espoof"}, {id: "default", lineageId: lineage, name: "x\u200bspoof"},
  {id: "default", lineageId: lineage, name: "x".repeat(81)}, {id: "", lineageId: lineage, name: "x"},
  {id: " default", lineageId: lineage, name: "x"}, {id: "default", lineageId: "ofi-short", name: "x"},
  {id: "default", lineageId: "ofi-" + "!".repeat(32), name: "x"},
  {id: "default", lineageId: lineage, name: "x", token: "secret"},
]) assert.equal(api.resolve({configVerified: true, instance: badInstance, origin: "https://remote.example", secureContext: true, standalone: true}), null);
check({configVerified: true, instance: {id: "lan-local", lineageId: null, name: "本机直连"}, origin: "https://agent.home.arpa:8790", secureContext: true, standalone: true},
  {instanceLineageId: null, state: "verified", verified: true, visible: true});
assert.equal(api.resolve({configVerified: false, instance, origin: "https://remote.example", secureContext: true, standalone: true}), null);
assert.equal(api.resolve({configVerified: true, instance, origin: "https://remote.example", secureContext: true, standalone: true, token: "secret"}), null);
assert.equal(api.resolve({configVerified: "true", instance, origin: "https://remote.example", secureContext: true, standalone: true}), null);
assert.equal(api.resolve(null), null);
`
	command := exec.Command(node, "-e", script)
	command.Dir = "."
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("web origin identity executable contract failed: %v\n%s", err, output)
	}
}

func TestWebOriginIdentityDOMUsesCurrentOriginAndCurrentConfigReadOnly(t *testing.T) {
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
		`id="web-origin-strip" data-origin-state="checking" role="status" aria-live="polite" aria-atomic="true"`,
		`id="web-origin-label"`, `id="web-origin-instance"`, `id="web-origin-value"`, `id="web-origin-detail"`,
		`class="web-install-origin" role="note" aria-label="当前安装来源"`, `id="web-install-instance"`, `id="web-install-lineage"`, `id="web-install-origin"`,
		`id="instance-lineage-id"`, `谱系 ID 随备份恢复`, `<script src="/web_origin_identity.js" defer></script>`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("web origin identity markup is missing %q", contract)
		}
	}
	if strings.Index(index, `/web_origin_identity.js`) > strings.Index(index, `/app.js`) {
		t.Error("web origin identity policy must load before the DOM adapter")
	}
	for _, contract := range []string{
		`webOriginConfigVerified: false`, `const webOriginIdentity = globalThis.OpenFieldWebOriginIdentity;`,
		`function webOriginIsStandalone()`, `return webInstallCompleted || webOriginIsStandalone()`,
		`function renderWebOriginIdentity()`, `origin: window.location.origin`, `secureContext: window.isSecureContext === true`,
		`const standalone = webOriginIsStandalone()`, `configVerified: state.webOriginConfigVerified`,
		`lineageId: state.config.localDirect ? null : state.config.instance.lineageId`,
		`elements.webOriginStrip.hidden = !view.visible`, `elements.webInstallInstance.textContent = view.instanceName`,
		`elements.webInstallLineage.textContent = view.instanceLineageId`,
		`elements.webInstallOrigin.textContent = view.origin`, `elements.webOriginInstance.textContent = view.instanceName`,
		`webIdentityInstanceName: ""`, `state.webIdentityInstanceName = view.state === "insecure" ? "" : view.instanceName`,
		`function renderDocumentTitle()`, `document.title = parts.join(" · ") || defaultDocumentTitle`,
		`elements.webOriginValue.textContent = view.origin`, `function validServiceInstance(item, localDirect)`,
		`!validServiceInstance(configPayload.instance, configPayload.localDirect === true)`,
		`function renderWebPresentation()`, `state.webOriginConfigVerified = true`,
		`state.config.instance = payload.instance`, `renderWebPresentation();`,
		`window.matchMedia?.("(display-mode: standalone)")?.addEventListener?.("change", renderWebPresentation)`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("web origin identity adapter is missing %q", contract)
		}
	}
	originStandaloneStart := strings.Index(app, "function webOriginIsStandalone()")
	originStandaloneEnd := strings.Index(app[originStandaloneStart:], "\n\tfunction webInstallIsStandalone()")
	if originStandaloneStart < 0 || originStandaloneEnd < 0 {
		t.Fatal("cannot isolate current-window standalone detector")
	}
	if strings.Contains(app[originStandaloneStart:originStandaloneStart+originStandaloneEnd], "webInstallCompleted") {
		t.Fatal("an install-completed event must not make the current browser tab claim standalone source presentation")
	}
	for _, contract := range []string{
		`.web-origin-strip { display: grid;`, `.web-origin-strip[hidden] { display: none !important;`,
		`.web-origin-strip[data-origin-state="checking"]`, `.web-origin-strip[data-origin-state="insecure"]`,
		`.web-install-origin strong { min-width: 0; overflow: hidden;`, `.web-install-origin code { min-width: 0; overflow: hidden;`, `.settings-list #instance-lineage-id`,
		`.web-origin-strip { grid-template-columns: minmax(0,1fr);`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("web origin identity styles are missing %q", contract)
		}
	}

	renderStart := strings.Index(app, "function renderWebOriginIdentity()")
	renderEnd := strings.Index(app[renderStart:], "\n\tfunction renderWebPresentation()")
	if renderStart < 0 || renderEnd < 0 {
		t.Fatal("cannot isolate web origin identity renderer")
	}
	renderer := app[renderStart : renderStart+renderEnd]
	for _, forbidden := range []string{"innerHTML", "fetch(", "XMLHttpRequest", "WebSocket", "localStorage", "sessionStorage", "indexedDB", ".click(", ".submit("} {
		if strings.Contains(renderer, forbidden) {
			t.Errorf("web origin identity renderer contains forbidden authority %q", forbidden)
		}
	}

	loadStart := strings.Index(app, "async function loadConfig(options = {})")
	loadEnd := strings.Index(app[loadStart:], "\n\tfunction forwardedHeaderStatus")
	if loadStart < 0 || loadEnd < 0 {
		t.Fatal("cannot isolate service config adoption")
	}
	loader := app[loadStart : loadStart+loadEnd]
	startUnverified := strings.Index(loader, "state.webOriginConfigVerified = false")
	fetchConfig := strings.Index(loader, `fetch("/api/v1/config"`)
	adoptConfig := strings.Index(loader, "state.config = configPayload")
	verified := strings.Index(loader, "state.webOriginConfigVerified = true")
	if startUnverified < 0 || fetchConfig < 0 || adoptConfig < 0 || verified < 0 || !(startUnverified < fetchConfig && fetchConfig < adoptConfig && adoptConfig < verified) {
		t.Fatal("origin freshness must begin unknown and become verified only after exact config adoption")
	}
	if strings.Count(loader, "state.webOriginConfigVerified = false") < 2 {
		t.Fatal("service config failure must clear origin freshness")
	}
}
