package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestViewerSecureRuntimePreflightIsFailClosedAndActionable(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	modulePayload, err := assets.ReadFile("static/secure_runtime.js")
	if err != nil {
		t.Fatal(err)
	}
	stylesPayload, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	index, app, module, styles := string(indexPayload), string(appPayload), string(modulePayload), string(stylesPayload)
	for _, contract := range []string{
		`id="secure-runtime-status" role="status" aria-live="polite" aria-atomic="true" tabindex="-1"`,
		`aria-describedby="secure-runtime-detail secure-runtime-code"`, `id="secure-runtime-retry" type="button" hidden`,
		`id="connect-button" type="submit" disabled`, `<script src="/secure_runtime.js" defer></script>`,
		`id="access-code" name="accessCode" type="password" inputmode="numeric" autocomplete="one-time-code" placeholder="通常为 6 位，使用或到期后刷新" required minlength="4" maxlength="32" disabled`,
		`尚未读取协助码、创建控制身份或发起网络连接`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("secure runtime markup is missing %q", contract)
		}
	}
	if strings.Index(index, `<script src="/secure_runtime.js" defer></script>`) > strings.Index(index, `<script src="/app.js" defer></script>`) {
		t.Error("secure runtime module must load before the application")
	}
	for _, contract := range []string{
		`secureRuntimeStatus: "checking"`, `function secureRuntimeReadiness()`, `async function inspectSecureRuntime(focusBlocked = false)`,
		`await inspectSecureRuntime(false)`, `!secureRuntimeHasCryptography() ? null : await readAssistanceShareFragment()`,
		`if (!secureRuntimeReadiness().ready)`, `elements.code.value = ""`, `elements.code.disabled = true`,
		`elements.connectButton.disabled = true`, `window.OpenFieldSecureRuntime.checkViewerRuntime(window)`,
		`elements.secureRuntimeRetry.addEventListener("click"`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("secure runtime application behavior is missing %q", contract)
		}
	}
	connectStart := strings.Index(app, "async function connect(event)")
	intentStart := strings.Index(app[connectStart:], "const intent = connectionIntentFromForm(invitation)")
	runtimeGuard := strings.Index(app[connectStart:], "if (!secureRuntimeReadiness().ready)")
	if connectStart < 0 || runtimeGuard < 0 || intentStart < 0 || runtimeGuard > intentStart {
		t.Error("connection form can be read before secure runtime readiness is enforced")
	}
	for _, contract := range []string{
		`OF-VIEWER-RUNTIME-001`, `OF-VIEWER-RUNTIME-002`, `OF-VIEWER-RUNTIME-003`, `OF-VIEWER-RUNTIME-004`, `OF-VIEWER-RUNTIME-005`,
		`subtleMethods`, `"Ed25519"`, `namedCurve: "P-256"`, `name: "HKDF"`, `"SHA-256"`, `"AES-GCM"`,
		`privateKey: keyPair.privateKey`, `result.privateKey?.extractable !== false`, `deleteProbeDatabase`,
		`connectionReadiness(report, requirePersistentStorage = true)`,
	} {
		if !strings.Contains(module, contract) {
			t.Errorf("secure runtime module contract is missing %q", contract)
		}
	}
	for _, forbidden := range []string{"fetch(", "new WebSocket(", "localStorage.", "sessionStorage.", "document.cookie", "navigator.credentials"} {
		if strings.Contains(module, forbidden) {
			t.Errorf("secure runtime probe unexpectedly has authority %q", forbidden)
		}
	}
	for _, contract := range []string{".secure-runtime-status", ".secure-runtime-status.is-checking", ".secure-runtime-status.is-blocked", ".secure-runtime-status button"} {
		if !strings.Contains(styles, contract) {
			t.Errorf("secure runtime styling is missing %q", contract)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the secure runtime executable contract")
	}
	script := `
const api = require("./static/secure_runtime.js");
function check(condition, message) { if (!condition) throw new Error(message); }
(async () => {
  const insecure = await api.checkViewerRuntime({ isSecureContext: false });
  check(api.connectionReadiness(insecure, true).code === "OF-VIEWER-RUNTIME-001", "insecure context returned the wrong fixed problem");
  const noCrypto = await api.checkViewerRuntime({ isSecureContext: true, crypto: {}, indexedDB: null });
  check(api.connectionReadiness(noCrypto, true).code === "OF-VIEWER-RUNTIME-002", "missing WebCrypto returned the wrong fixed problem");
  const cryptoOnlyRoot = { isSecureContext: true, crypto: globalThis.crypto, indexedDB: null, setTimeout, clearTimeout };
  const cryptoOnly = await api.checkViewerRuntime(cryptoOnlyRoot);
  check(cryptoOnly.cryptography === "ready" && cryptoOnly.persistentKeyStorage === "unavailable", "real cryptographic primitive probe did not finish before storage classification");
  check(api.connectionReadiness(cryptoOnly, true).code === "OF-VIEWER-RUNTIME-004", "persistent identity mode accepted missing IndexedDB");
  check(api.connectionReadiness(cryptoOnly, false) === null, "ephemeral guest mode incorrectly required persistent key storage");
  const blockedStorageRoot = { isSecureContext: true, crypto: globalThis.crypto, setTimeout, clearTimeout, get indexedDB() { throw new Error("blocked"); } };
  const blockedStorage = await api.checkViewerRuntime(blockedStorageRoot);
  check(api.connectionReadiness(blockedStorage, true).code === "OF-VIEWER-RUNTIME-005", "throwing storage access escaped the fixed local problem catalog");
  const blockedCryptoRoot = { isSecureContext: true, get crypto() { throw new Error("blocked"); }, indexedDB: null };
  const blockedCrypto = await api.checkViewerRuntime(blockedCryptoRoot);
  check(api.connectionReadiness(blockedCrypto, true).code === "OF-VIEWER-RUNTIME-002", "throwing crypto access escaped the fixed local problem catalog");
  const ready = Object.freeze({ secureContext: true, cryptography: "ready", persistentKeyStorage: "ready", issue: null });
  check(api.connectionReadiness(ready, true) === null, "valid exact readiness report was rejected");
  check(api.connectionReadiness({ ...ready, cryptography: "maybe" }, true).code === "OF-VIEWER-RUNTIME-003", "unknown readiness enum did not fail closed");
  const codes = Object.values(api.contract.issues).map(issue => issue.code);
  check(new Set(codes).size === 5 && codes.every(code => /^OF-VIEWER-RUNTIME-00[1-5]$/.test(code)), "problem catalog is not fixed and unique");
})().catch(error => { console.error(error); process.exit(1); });
`
	command := exec.Command(node, "-e", script)
	command.Dir = "."
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("secure runtime executable contract failed: %v\n%s", err, output)
	}
}
