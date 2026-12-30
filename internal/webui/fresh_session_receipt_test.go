package webui

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFreshSessionReceiptIsSecretFreeVerifiedAndSessionLocal(t *testing.T) {
	modulePayload, err := assets.ReadFile("static/fresh_session_receipt.js")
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
		`id="fresh-session-receipt" role="status" aria-live="polite" aria-atomic="true" hidden`,
		`id="fresh-session-receipt-old"`, `id="fresh-session-receipt-submit"`,
		`id="fresh-session-receipt-grant"`, `id="fresh-session-receipt-e2ee"`,
		`<script src="/fresh_session_receipt.js" defer></script>`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("fresh-session receipt markup is missing %q", contract)
		}
	}
	moduleAt := strings.Index(index, `<script src="/fresh_session_receipt.js" defer></script>`)
	appAt := strings.Index(index, `<script src="/app.js" defer></script>`)
	if moduleAt < 0 || appAt < 0 || moduleAt > appAt {
		t.Fatal("fresh-session receipt module must load before the application")
	}
	for _, contract := range []string{
		`.fresh-session-receipt {`, `.fresh-session-receipt[hidden] { display: none; }`,
		`.connection-recovery-plan div,.fresh-session-receipt dl div,.session-data-boundary dl div { grid-template-columns: 1fr; gap: 2px; }`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("fresh-session receipt styling is missing %q", contract)
		}
	}
	for _, forbidden := range []string{
		"fetch(", "WebSocket", "localStorage", "sessionStorage", "indexedDB", "document.", "location.", "navigator.",
		"Date.", "Math.random", "crypto.",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("fresh-session receipt state machine contains authority, identity, time, or persistence primitive %q", forbidden)
		}
	}
	for _, contract := range []string{
		`freshSessionAttempt: null`, `freshSessionReceipt: null`, `function createFreshSessionAttempt(plan)`,
		`function bindFreshSessionExplicitSubmit(intent)`, `function markFreshSessionGrantVerified()`,
		`function markFreshSessionE2EEVerified()`, `function renderFreshSessionReceipt(receipt)`,
		`const freshAttempt = createFreshSessionAttempt(recoveryPlan)`, `state.freshSessionAttempt = freshAttempt`,
		`bindFreshSessionExplicitSubmit(intent)`, `markFreshSessionGrantVerified()`, `markFreshSessionE2EEVerified()`,
		`clearFreshSessionReceipt()`, `旧 session、Grant 与加密上下文已清除，未被本次连接恢复`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("fresh-session receipt integration is missing %q", contract)
		}
	}

	connectStart := strings.Index(app, "async function connect(event)")
	connectEnd := strings.Index(app[connectStart:], "\n\tasync function handleViewerSocketClose(")
	if connectStart < 0 || connectEnd < 0 {
		t.Fatal("cannot isolate connect flow")
	}
	connectFlow := app[connectStart : connectStart+connectEnd]
	finishPreparationAt := strings.Index(connectFlow, "finishConnectionPreparation(attempt)")
	bindAt := strings.Index(connectFlow, "bindFreshSessionExplicitSubmit(intent)")
	socketAt := strings.Index(connectFlow, "new WebSocket(")
	if finishPreparationAt < 0 || bindAt <= finishPreparationAt || socketAt <= bindAt {
		t.Fatal("fresh-session submit marker is not bound after preparation and before opening the new socket")
	}

	grantStart := strings.Index(app, "async function acceptViewerReady(message)")
	grantEnd := strings.Index(app[grantStart:], "\n\tfunction screenAAD(")
	if grantStart < 0 || grantEnd < 0 {
		t.Fatal("cannot isolate Agent Grant verification")
	}
	grantFlow := app[grantStart : grantStart+grantEnd]
	grantVerifyAt := strings.Index(grantFlow, `crypto.subtle.verify("Ed25519", identityKey, signature, sessionGrantPayload`)
	grantMarkAt := strings.Index(grantFlow, "markFreshSessionGrantVerified()")
	if grantVerifyAt < 0 || grantMarkAt <= grantVerifyAt {
		t.Fatal("fresh-session Grant milestone can advance before Agent signature verification")
	}

	secureStart := strings.Index(app, "async function finishSecureSession(message)")
	secureEnd := strings.Index(app[secureStart:], "\n\tasync function decryptScreenPayload(")
	if secureStart < 0 || secureEnd < 0 {
		t.Fatal("cannot isolate E2EE verification")
	}
	secureFlow := app[secureStart : secureStart+secureEnd]
	proofVerifyAt := strings.Index(secureFlow, `crypto.subtle.verify("Ed25519", identityKey, signature, proof)`)
	keysAt := strings.Index(secureFlow, "Object.assign(context, { ready: true")
	e2eeMarkAt := strings.Index(secureFlow, "markFreshSessionE2EEVerified()")
	if proofVerifyAt < 0 || keysAt <= proofVerifyAt || e2eeMarkAt <= keysAt {
		t.Fatal("fresh-session E2EE milestone can advance before proof verification and key adoption")
	}

	disconnectStart := strings.Index(app, "function disconnect(showNotice = true)")
	disconnectEnd := strings.Index(app[disconnectStart:], "\n\tfunction setMode(")
	if disconnectStart < 0 || disconnectEnd < 0 || !strings.Contains(app[disconnectStart:disconnectStart+disconnectEnd], "clearFreshSessionReceipt()") {
		t.Fatal("disconnect does not clear the current-page freshness receipt")
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the fresh-session receipt executable contract")
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	modulePath := filepath.Join(filepath.Dir(source), "static", "fresh_session_receipt.js")
	script := `
const api = require(process.argv[1]);
function check(value, message) { if (!value) throw new Error(message); }
function plan(overrides = {}) {
  return {
    schemaVersion: 1, deviceID: "studio-mac", authorization: "device_trust",
    capabilities: ["screen", "control", "clipboard"], transport: "auto", guest: false,
    hadSignedSession: true, sessionMaterial: "discarded", credentialRequirement: "fresh_device_trust",
    canRestoreSettings: true, requiresExplicitSubmit: true, ...overrides,
  };
}
function intent(overrides = {}) {
  return {
    deviceID: "studio-mac", authorization: "device_trust",
    capabilities: ["screen", "control", "clipboard"], transport: "auto", guest: false, ...overrides,
  };
}
const created = api.createAttempt(plan());
check(api.validAttempt(created), "valid recovery attempt was rejected");
check(Object.isFrozen(created) && Object.isFrozen(created.expectedIntent) && Object.isFrozen(created.expectedIntent.capabilities) && Object.isFrozen(created.milestones), "attempt is mutable");
check(created.phase === "awaiting_submit" && created.milestones.oldAuthority === "discarded", "initial phase is wrong");
check(api.receipt(created) === null && api.acceptVerifiedGrant(created) === null && api.acceptVerifiedE2EE(created) === null, "milestone order was bypassed");
check(api.bindExplicitSubmit(created, intent({deviceID: "other-host"})) === null, "changed target inherited recovery proof");
check(api.bindExplicitSubmit(created, {...intent(), code: "482193"}) === null, "secret-bearing submit was accepted");
const submitted = api.bindExplicitSubmit(created, intent());
check(api.validAttempt(submitted) && submitted.phase === "awaiting_grant" && submitted.milestones.explicitSubmit, "explicit submit did not advance");
const granted = api.acceptVerifiedGrant(submitted);
check(api.validAttempt(granted) && granted.phase === "awaiting_e2ee" && granted.milestones.grant, "verified Grant did not advance");
const complete = api.acceptVerifiedE2EE(granted);
check(api.validAttempt(complete) && complete.phase === "complete" && complete.milestones.e2ee, "verified E2EE did not complete");
const receipt = api.receipt(complete);
check(api.validReceipt(receipt), "complete receipt was rejected");
check(Object.isFrozen(receipt), "receipt is mutable");
check(Object.keys(receipt).sort().join(",") === "agentGrant,e2eeContext,explicitSubmit,kind,oldAuthority,persisted,schemaVersion", "receipt carries unexpected fields");
check(!JSON.stringify(receipt).includes("studio-mac") && !JSON.stringify(receipt).includes("screen"), "receipt leaked target or capability data");
check(receipt.persisted === false && receipt.agentGrant === "verified_new_request" && receipt.e2eeContext === "established_new_context", "receipt overstates or persists evidence");

const unsigned = api.createAttempt(plan({authorization: "assistance", hadSignedSession: false, sessionMaterial: "not_established", credentialRequirement: "reenter_assistance_code"}));
check(api.validAttempt(unsigned) && unsigned.milestones.oldAuthority === "not_established", "pre-Grant recovery truth was rejected");
check(api.createAttempt({...plan(), token: "secret"}) === null, "unknown plan field was accepted");
check(api.createAttempt(plan({guest: true, canRestoreSettings: false, credentialRequirement: "new_share"})) === null, "guest share produced a receipt attempt");
check(api.createAttempt(plan({requiresExplicitSubmit: false})) === null, "automatic recovery plan was accepted");
check(api.createAttempt(plan({credentialRequirement: "reuse_grant"})) === null, "Grant reuse plan was accepted");
check(!api.validAttempt({...created, sessionID: "session-secret"}), "identifier-bearing attempt was accepted");
check(!api.validReceipt({...receipt, deviceID: "studio-mac"}), "identifier-bearing receipt was accepted");
`
	command := exec.Command(node, "-e", script, modulePath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("fresh-session receipt executable contract failed: %v\n%s", err, output)
	}
}
