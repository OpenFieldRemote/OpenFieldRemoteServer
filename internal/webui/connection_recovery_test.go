package webui

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestConnectionRecoveryPlanIsSecretFreeExplicitAndNonAuthoritative(t *testing.T) {
	modulePayload, err := assets.ReadFile("static/connection_recovery.js")
	if err != nil {
		t.Fatal(err)
	}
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
	module, index, app, styles := string(modulePayload), string(indexPayload), string(appPayload), string(stylesPayload)

	for _, contract := range []string{
		`id="connection-recovery-plan" hidden`,
		`id="connection-recovery-request"`,
		`id="connection-recovery-material"`,
		`id="connection-recovery-next-step"`,
		`id="connection-recovery-restore" type="button" hidden>恢复非秘密设置`,
		`<script src="/connection_recovery.js" defer></script>`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("connection recovery markup is missing %q", contract)
		}
	}
	if strings.Index(index, `<script src="/connection_recovery.js" defer></script>`) > strings.Index(index, `<script src="/app.js" defer></script>`) {
		t.Fatal("connection recovery validator must load before the application")
	}
	for _, contract := range []string{
		`.connection-recovery-plan[hidden] { display: none; }`,
		`.connection-guidance-actions {`,
		`.connection-guidance-actions button { width: 100%; min-height: 44px; }`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("connection recovery styling is missing %q", contract)
		}
	}
	for _, forbidden := range []string{
		"fetch(", "WebSocket", "localStorage", "sessionStorage", "indexedDB", "document.", "location.", "navigator.",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("connection recovery validator contains authority or persistence primitive %q", forbidden)
		}
	}

	for _, contract := range []string{
		`connectionRecoveryPlan: null`,
		`function createConnectionRecoveryPlan(intent, hadSignedSession)`,
		`function renderConnectionRecoveryPlan(plan)`,
		`recoveryPlan: createConnectionRecoveryPlan(state.connectionIntent, hadSignedSession)`,
		`failure.invalidateCode || context.hadSignedSession || context.recoveryPlan`,
		`function restoreConnectionRecoverySettings()`,
		`elements.code.value = ""`,
		`尚未连接，也未恢复任何旧授权`,
		`elements.connectionRecoveryRestore.addEventListener("click", restoreConnectionRecoverySettings)`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("connection recovery integration is missing %q", contract)
		}
	}
	handleStart := strings.Index(app, "function handleTerminalConnectionFailure(")
	handleEnd := strings.Index(app[handleStart:], "\n\n\tfunction restoreConnectionRecoverySettings()")
	if handleStart < 0 || handleEnd < 0 {
		t.Fatal("cannot isolate terminal failure recovery capture")
	}
	handle := app[handleStart : handleStart+handleEnd]
	captureAt := strings.Index(handle, "createConnectionRecoveryPlan(state.connectionIntent, hadSignedSession)")
	shareClearAt := strings.Index(handle, `if (sharedInvitation && state.assistanceShare) state.assistanceShare.code = ""`)
	disconnectAt := strings.Index(handle, "disconnect(false)")
	if captureAt < 0 || shareClearAt <= captureAt || disconnectAt <= shareClearAt {
		t.Fatal("public recovery plan is not captured before share invalidation and disconnect clear secret state")
	}
	restoreStart := strings.Index(app, "function restoreConnectionRecoverySettings()")
	restoreEnd := strings.Index(app[restoreStart:], "\n\n\tfunction activateConnectionFailureAction()")
	if restoreStart < 0 || restoreEnd < 0 {
		t.Fatal("cannot isolate explicit recovery action")
	}
	restore := app[restoreStart : restoreStart+restoreEnd]
	for _, forbidden := range []string{
		"fetch(", "new WebSocket", "requestSubmit", ".submit(", "state.socket", "state.sessionID", "state.secure",
		"state.pendingViewerHello", "state.assistanceShare", "localStorage", "indexedDB",
	} {
		if strings.Contains(restore, forbidden) {
			t.Errorf("explicit recovery action contains forbidden authority, secret, or persistence primitive %q", forbidden)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the connection recovery executable contract")
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	modulePath := filepath.Join(filepath.Dir(source), "static", "connection_recovery.js")
	script := `
const api = require(process.argv[1]);
function check(value, message) { if (!value) throw new Error(message); }
function base(overrides = {}) {
  return {
    deviceID: "studio-mac", authorization: "device_trust", mode: "control",
    capabilities: ["screen", "control", "clipboard"], transport: "auto", guest: false,
    directoryIdentityKey: "A".repeat(43), directoryOnline: true, directoryStatus: "active", directoryAccess: "control",
    ...overrides,
  };
}
const signed = api.createPlan(base(), true);
check(api.validPlan(signed), "valid signed-session recovery plan was rejected");
check(Object.isFrozen(signed) && Object.isFrozen(signed.capabilities), "recovery plan is mutable");
check(signed.sessionMaterial === "discarded" && signed.credentialRequirement === "fresh_device_trust", "signed-session truth is wrong");
check(signed.requiresExplicitSubmit === true && signed.canRestoreSettings === true, "explicit restore contract is wrong");
check(JSON.stringify(signed) === JSON.stringify(api.createPlan(base(), true)), "same public intent did not produce a deterministic plan");
check(!JSON.stringify(signed).includes("A".repeat(43)), "directory identity key leaked into recovery plan");
const restored = api.restoreValues(signed);
check(Object.keys(restored).sort().join(",") === "authorization,capabilities,deviceID,transport", "restore output carries unexpected fields");
check(Object.isFrozen(restored) && Object.isFrozen(restored.capabilities), "restore output is mutable");

const unsignedAssistance = api.createPlan(base({authorization: "assistance", mode: "watch", capabilities: ["screen"], directoryIdentityKey: "", directoryOnline: null, directoryStatus: "", directoryAccess: ""}), false);
check(api.validPlan(unsignedAssistance) && unsignedAssistance.credentialRequirement === "reenter_assistance_code", "pre-Grant assistance failure did not require explicit credential entry");
const signedAssistance = api.createPlan(base({authorization: "assistance", mode: "watch", capabilities: ["screen"]}), true);
check(signedAssistance.credentialRequirement === "new_assistance_code", "post-Grant assistance failure did not require a new code");

const filesOnly = api.createPlan(base({mode: "watch", capabilities: ["files"]}), true);
check(api.validPlan(filesOnly) && filesOnly.capabilities.join(",") === "files", "screen-free files recovery was rejected");
const terminalOnly = api.createPlan(base({mode: "watch", capabilities: ["terminal"]}), true);
check(api.validPlan(terminalOnly) && terminalOnly.capabilities.join(",") === "terminal", "screen-free terminal recovery was rejected");
check(api.createPlan(base({mode: "watch", capabilities: ["clipboard"]}), true) === null, "screen-free clipboard recovery was accepted");
check(api.createPlan(base({mode: "watch", capabilities: ["audio"]}), true) === null, "screen-free audio recovery was accepted");

const guest = api.createPlan(base({authorization: "assistance", mode: "watch", capabilities: ["screen"], guest: true}), true);
check(api.validPlan(guest) && guest.credentialRequirement === "new_share" && !guest.canRestoreSettings, "signed share was made restorable");
check(api.restoreValues(guest) === null, "signed share produced restore values");

check(api.createPlan({...base(), code: "482193"}, true) === null, "secret-bearing intent was accepted");
check(api.createPlan({...base(), share: {token: "secret"}}, true) === null, "share-bearing intent was accepted");
check(api.createPlan(base({capabilities: ["control", "screen"]}), true) === null, "noncanonical capabilities were accepted");
check(api.createPlan(base({mode: "watch"}), true) === null, "mode/capability mismatch was accepted");
check(api.createPlan(base(), "true") === null, "non-boolean signed-session state was accepted");
check(!api.validPlan({...signed, requiresExplicitSubmit: false}), "automatic submission plan was accepted");
check(!api.validPlan({...signed, credentialRequirement: "reuse_grant"}), "Grant reuse plan was accepted");
check(!api.validPlan({...filesOnly, capabilities: ["control"]}), "mutated screen-free control plan was accepted");
check(api.restoreValues({...signed, token: "secret"}) === null, "unknown restore field was accepted");
`
	command := exec.Command(node, "-e", script, modulePath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("connection recovery executable contract failed: %v\n%s", err, output)
	}
}
