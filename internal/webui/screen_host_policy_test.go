package webui

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestScreenHostPolicyStateMachineHasNoAmbientAuthority(t *testing.T) {
	payload, err := assets.ReadFile("static/screen_host_policy.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(payload)
	for _, forbidden := range []string{
		"document", "window", "fetch(", "WebSocket", "localStorage", "sessionStorage", "indexedDB", "crypto", "setTimeout", "eval(", "Function(",
	} {
		if strings.Contains(source, forbidden) {
			t.Errorf("screen Host policy state machine unexpectedly contains %q", forbidden)
		}
	}
	for _, contract := range []string{
		"Number.isSafeInteger", "Object.freeze", "revision < state.revision", "revision === state.revision",
		"recovering: !paused && viewerAcceptsFrames", "captureId <= state.resumeAfterCaptureId", "state.paused || state.recovering",
	} {
		if !strings.Contains(source, contract) {
			t.Errorf("screen Host policy state machine is missing %q", contract)
		}
	}
}

func TestScreenHostPolicyStateMachineExecutableContract(t *testing.T) {
	if runtime.GOOS == "js" {
		t.Skip("Node is not available under js")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is not available")
	}
	modulePath, err := filepath.Abs("static/screen_host_policy.js")
	if err != nil {
		t.Fatal(err)
	}
	script := `
const assert = require("node:assert/strict");
const policy = require(process.argv[1]);

let state = policy.initial();
assert.equal(Object.isFrozen(policy), true);
assert.equal(Object.isFrozen(state), true);
assert.deepEqual([state.paused, state.recovering, state.revision, state.resumeAfterCaptureId], [false, false, 0, 0]);
assert.equal(policy.acceptsFrames(state), true);
assert.equal(policy.blocksInput(state), false);

state = policy.accept(state, true, 1, 41, true);
assert.deepEqual([state.paused, state.recovering, state.revision, state.resumeAfterCaptureId], [true, false, 1, 41]);
assert.equal(policy.acceptsFrames(state), false);
assert.equal(policy.blocksInput(state), true);
assert.equal(policy.accept(state, true, 1, 41, true), state);
assert.equal(policy.accept(state, false, 1, 41, true), null);
assert.equal(policy.accept(state, false, 0, 0, true), null);

const stale = policy.accept(state, false, 1 - 0, 41, true);
assert.equal(stale, null);
state = policy.accept(state, false, 2, 41, true);
assert.deepEqual([state.paused, state.recovering, state.revision], [false, true, 2]);
assert.equal(policy.acceptsFrames(state), true);
assert.equal(policy.blocksInput(state), true);
assert.equal(policy.displayedKeyFrame(state, 42, false), state);
assert.equal(policy.displayedKeyFrame(state, 41, true), state);
state = policy.displayedKeyFrame(state, 42, true);
assert.equal(state.recovering, false);
assert.equal(policy.blocksInput(state), false);

state = policy.accept(state, true, 3, 55, true);
state = policy.accept(state, false, 4, 55, false);
assert.equal(state.recovering, false);
assert.equal(policy.blocksInput(state), false);
assert.equal(policy.accept(state, false, 3, 55, true), state);

assert.equal(policy.accept(state, "false", 5, 55, true), null);
assert.equal(policy.accept(state, false, Number.MAX_SAFE_INTEGER + 1, 55, true), null);
assert.equal(policy.accept(state, false, 5, -1, true), null);
assert.equal(policy.displayedKeyFrame(state, 0, true), null);
assert.equal(policy.valid({}), false);
assert.equal(policy.blocksInput({}), true);
`
	command := exec.Command(node, "-e", script, modulePath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("screen Host policy executable contract failed: %v\n%s", err, output)
	}
}

func TestScreenHostPolicyLoadsBeforeViewerApplication(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	index := string(indexPayload)
	policyIndex := strings.Index(index, `<script src="/screen_host_policy.js" defer></script>`)
	appIndex := strings.Index(index, `<script src="/app.js" defer></script>`)
	if policyIndex < 0 || appIndex < 0 || policyIndex > appIndex {
		t.Fatal("screen Host policy module is not loaded before app.js")
	}
}

func TestScreenHostPolicyIsIntegratedWithEncryptedViewerRecovery(t *testing.T) {
	payload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(payload)
	for _, contract := range []string{
		`payload?.type !== "screen_host_policy"`, `const expectedKeys = "paused,resumeAfterCaptureId,revision,sessionId,type"`,
		`typeof payload.paused !== "boolean"`, `api.accept(previous, payload.paused, payload.revision, payload.resumeAfterCaptureId, viewerAcceptsFrames)`,
		`releaseRemoteInputs()`, `if (next.paused) closePictureInPicture()`, `invalidateScreenDisplayLease(context, "被控端逐 Viewer 画面策略已变化")`,
		`context.screenDemandResumeAfterCaptureID = Math.max`, `requestScreenKeyFrame(context, "host-resume")`,
		`OpenFieldScreenHostPolicy.displayedKeyFrame`, `OpenFieldScreenHostPolicy?.blocksInput`,
		`elements.loadingTitle.textContent = "被控端已暂停发送画面"`, `等待暂停水位之后的新认证关键帧`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("screen Host policy Viewer integration is missing %q", contract)
		}
	}
	start, end := strings.Index(app, "function acceptScreenHostPolicy"), strings.Index(app, "function validWakeTargetID")
	if start < 0 || end <= start {
		t.Fatal("screen Host policy acceptance section is missing")
	}
	section := app[start:end]
	for _, order := range [][2]string{
		{`state.screenHostPolicy = next;`, `releaseRemoteInputs();`},
		{`releaseRemoteInputs();`, `invalidateScreenDisplayLease(context, "被控端逐 Viewer 画面策略已变化")`},
		{`context.screenDemandResumeAfterCaptureID = Math.max`, `requestScreenKeyFrame(context, "host-resume")`},
	} {
		first, second := strings.Index(section, order[0]), strings.Index(section, order[1])
		if first < 0 || second < 0 || first >= second {
			t.Errorf("screen Host policy ordering %q before %q is missing", order[0], order[1])
		}
	}
}
