package webui

import (
	"bytes"
	"encoding/json"
	"image"
	_ "image/png"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"strings"
	"testing"
)

type webManifestIcon struct {
	Src     string `json:"src"`
	Sizes   string `json:"sizes"`
	Type    string `json:"type"`
	Purpose string `json:"purpose"`
}

type webManifest struct {
	Name                      string            `json:"name"`
	ShortName                 string            `json:"short_name"`
	Description               string            `json:"description"`
	Lang                      string            `json:"lang"`
	ID                        string            `json:"id"`
	StartURL                  string            `json:"start_url"`
	Scope                     string            `json:"scope"`
	Display                   string            `json:"display"`
	Orientation               string            `json:"orientation"`
	ThemeColor                string            `json:"theme_color"`
	BackgroundColor           string            `json:"background_color"`
	PreferRelatedApplications bool              `json:"prefer_related_applications"`
	Icons                     []webManifestIcon `json:"icons"`
}

func readStrictWebManifest(t *testing.T) webManifest {
	t.Helper()
	payload, err := assets.ReadFile("static/app.webmanifest")
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var manifest webManifest
	if err := decoder.Decode(&manifest); err != nil {
		t.Fatal(err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		t.Fatalf("manifest has trailing JSON: %v", err)
	}
	return manifest
}

func TestInstallableWebControllerManifestIsSameOriginAndSecretFree(t *testing.T) {
	manifest := readStrictWebManifest(t)
	if manifest.Name != "开野远程" || manifest.ShortName != "开野远程" || manifest.Lang != "zh-CN" {
		t.Fatalf("unexpected manifest identity: %#v", manifest)
	}
	if manifest.ID != "/" || manifest.StartURL != "/" || manifest.Scope != "/" {
		t.Fatalf("manifest navigation boundary is not canonical root: %#v", manifest)
	}
	if manifest.Display != "standalone" || manifest.Orientation != "any" || manifest.ThemeColor != "#0b1734" || manifest.BackgroundColor != "#0b1220" {
		t.Fatalf("unexpected installed presentation: %#v", manifest)
	}
	if manifest.PreferRelatedApplications || manifest.Description == "" {
		t.Fatal("manifest must remain self-hosted and descriptive")
	}
	expected := []webManifestIcon{
		{Src: "/openfield-pwa-192.png", Sizes: "192x192", Type: "image/png", Purpose: "any"},
		{Src: "/openfield-pwa-512.png", Sizes: "512x512", Type: "image/png", Purpose: "any"},
		{Src: "/openfield-logo.svg", Sizes: "any", Type: "image/svg+xml", Purpose: "maskable"},
	}
	if len(manifest.Icons) != len(expected) {
		t.Fatalf("unexpected icon count: %d", len(manifest.Icons))
	}
	for index, icon := range manifest.Icons {
		if icon != expected[index] {
			t.Fatalf("icon %d changed: %#v", index, icon)
		}
		parsed, err := url.Parse(icon.Src)
		if err != nil || parsed.IsAbs() || !strings.HasPrefix(parsed.Path, "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
			t.Fatalf("icon %d is not a canonical same-origin path: %q", index, icon.Src)
		}
		lower := strings.ToLower(icon.Src)
		for _, secretBearing := range []string{"token", "session", "assist", "device", "code", "#", "?"} {
			if strings.Contains(lower, secretBearing) {
				t.Fatalf("icon URL contains secret-bearing route material %q", secretBearing)
			}
		}
	}
}

func TestInstallableWebControllerIconsAreExactAndPassive(t *testing.T) {
	for _, test := range []struct {
		path        string
		width, high int
	}{
		{path: "static/openfield-pwa-192.png", width: 192, high: 192},
		{path: "static/openfield-pwa-512.png", width: 512, high: 512},
	} {
		payload, err := assets.ReadFile(test.path)
		if err != nil {
			t.Fatal(err)
		}
		config, format, err := image.DecodeConfig(bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		if format != "png" || config.Width != test.width || config.Height != test.high {
			t.Fatalf("%s is %s %dx%d", test.path, format, config.Width, config.Height)
		}
	}
	svgPayload, err := assets.ReadFile("static/openfield-pwa.svg")
	if err != nil {
		t.Fatal(err)
	}
	svg := strings.ToLower(string(svgPayload))
	for _, forbidden := range []string{"<script", "foreignobject", "javascript:", "xlink", "url(http", "url(https", "url(//"} {
		if strings.Contains(svg, forbidden) {
			t.Errorf("PWA SVG contains active or external primitive %q", forbidden)
		}
	}
	for _, required := range []string{`viewbox="0 0 512 512"`, `data:image/png;base64,`} {
		if !strings.Contains(svg, required) {
			t.Errorf("PWA SVG is missing %q", required)
		}
	}
}

func TestInstallableWebControllerAssetsHaveExactMediaTypesAndNoServiceWorker(t *testing.T) {
	handler := Handler()
	for _, test := range []struct {
		path, contentType, cacheControl string
	}{
		{path: "/app.webmanifest", contentType: "application/manifest+json; charset=utf-8", cacheControl: "no-cache"},
		{path: "/openfield-pwa.svg", contentType: "image/svg+xml", cacheControl: "public, max-age=3600"},
		{path: "/openfield-pwa-192.png", contentType: "image/png", cacheControl: "public, max-age=3600"},
		{path: "/openfield-pwa-512.png", contentType: "image/png", cacheControl: "public, max-age=3600"},
	} {
		request := httptest.NewRequest(http.MethodGet, "https://openfield.invalid"+test.path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Header().Get("Content-Type") != test.contentType || response.Header().Get("Cache-Control") != test.cacheControl {
			t.Errorf("%s returned %d type=%q cache=%q", test.path, response.Code, response.Header().Get("Content-Type"), response.Header().Get("Cache-Control"))
		}
	}
	request := httptest.NewRequest(http.MethodGet, "https://openfield.invalid/service-worker.js", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("service worker path must remain absent, got %d", response.Code)
	}
}

func TestWebInstallPolicyIsPureExactAndExecutable(t *testing.T) {
	payload, err := assets.ReadFile("static/web_install.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(payload)
	for _, forbidden := range []string{"document.", "window.", "navigator.", "fetch(", "XMLHttpRequest", "WebSocket", "localStorage", "sessionStorage", "indexedDB", "serviceWorker", "caches.", ".click(", ".prompt("} {
		if strings.Contains(module, forbidden) {
			t.Errorf("web install policy contains forbidden authority %q", forbidden)
		}
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the web install policy contract")
	}
	script := `
const assert = require("node:assert/strict");
require("./static/web_install.js");
const api = globalThis.OpenFieldWebInstall;
assert.ok(Object.isFrozen(api));
function check(input, state, enabled) {
  const value = api.resolve(input);
  assert.ok(Object.isFrozen(value));
  assert.deepEqual(Object.keys(value).sort(), ["action", "detail", "enabled", "label", "state"]);
  assert.equal(value.state, state);
  assert.equal(value.enabled, enabled);
}
check({ installed: true, promptAvailable: true, secureContext: true }, "installed", false);
check({ installed: false, promptAvailable: false, secureContext: false }, "insecure", false);
check({ installed: false, promptAvailable: true, secureContext: true }, "ready", true);
check({ installed: false, promptAvailable: false, secureContext: true }, "browser", false);
assert.equal(api.resolve({ installed: false, promptAvailable: true, secureContext: true, username: "secret" }), null);
assert.equal(api.resolve({ installed: "false", promptAvailable: true, secureContext: true }), null);
assert.equal(api.resolve(null), null);
`
	command := exec.Command(node, "-e", script)
	command.Dir = "."
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("web install policy contract failed: %v\n%s", err, output)
	}
}

func TestWebInstallDOMIsUserInitiatedOnlineOnlyAndNonPersistent(t *testing.T) {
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
		`<link rel="manifest" href="/app.webmanifest">`, `<link rel="icon" href="/openfield-pwa.svg" type="image/svg+xml">`,
		`id="web-install-card" data-settings-category="instance"`, `id="web-install-status"`, `id="web-install-detail"`,
		`id="web-install-button" type="button" disabled`, `没有 Service Worker、离线缓存、推送或后台远控`,
		`<script src="/web_install.js" defer></script>`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("web install markup is missing %q", contract)
		}
	}
	if strings.Index(index, `/web_install.js`) > strings.Index(index, `/app.js`) {
		t.Error("pure web install policy must load before the DOM adapter")
	}
	for _, contract := range []string{
		`window.addEventListener("beforeinstallprompt"`, `event.preventDefault()`, `deferredWebInstallPrompt = event`,
		`elements.webInstallButton.addEventListener("click", () => { void installWebController(); })`,
		`await installPrompt.prompt()`, `await installPrompt.userChoice`, `window.addEventListener("appinstalled"`,
		`window.matchMedia?.("(display-mode: standalone)")`, `window.isSecureContext === true`,
		`浏览器已接受安装请求；完成状态以系统安装事件为准`, `远程连接仍需在线并通过原有授权`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("web install adapter is missing %q", contract)
		}
	}
	if strings.Count(app, "installPrompt.prompt()") != 1 {
		t.Fatal("browser install prompt must have one user-action call site")
	}
	start := strings.Index(app, "const webInstall = globalThis.OpenFieldWebInstall;")
	end := strings.Index(app[start:], "\n\tclass AccountClientError")
	if start < 0 || end < 0 {
		t.Fatal("cannot isolate web install adapter")
	}
	adapter := app[start : start+end]
	for _, forbidden := range []string{"localStorage", "sessionStorage", "indexedDB", "fetch(", "XMLHttpRequest", "WebSocket", "serviceWorker", "caches."} {
		if strings.Contains(adapter, forbidden) {
			t.Errorf("web install adapter contains persistence, network, or offline authority %q", forbidden)
		}
	}
	entries, err := fs.ReadDir(assets, "static")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || (!strings.HasSuffix(entry.Name(), ".js") && !strings.HasSuffix(entry.Name(), ".html")) {
			continue
		}
		payload, err := assets.ReadFile("static/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		source := string(payload)
		for _, forbidden := range []string{"navigator.serviceWorker", "serviceWorker.register", `addEventListener("fetch"`, "caches.open("} {
			if strings.Contains(source, forbidden) {
				t.Errorf("%s introduces forbidden offline/background primitive %q", entry.Name(), forbidden)
			}
		}
	}
}
