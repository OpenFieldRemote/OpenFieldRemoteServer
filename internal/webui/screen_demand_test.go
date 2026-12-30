package webui

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestScreenDemandStateMachineHasNoAmbientAuthority(t *testing.T) {
	payload, err := assets.ReadFile("static/screen_demand.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(payload)
	for _, forbidden := range []string{
		"document", "window", "fetch(", "WebSocket", "localStorage", "sessionStorage", "indexedDB", "crypto", "setTimeout", "eval(", "Function(",
	} {
		if strings.Contains(source, forbidden) {
			t.Errorf("screen demand state machine unexpectedly contains %q", forbidden)
		}
	}
	for _, contract := range []string{
		"probeTimeoutMilliseconds = 2000", `demands = Object.freeze(["active", "suspended"])`,
		`support: "probing"`, "Number.MAX_SAFE_INTEGER", `state.desired === "suspended"`,
		`options.userSuspended || (options.pageHidden && !options.pictureInPictureActive)`, "Object.freeze",
	} {
		if !strings.Contains(source, contract) {
			t.Errorf("screen demand state machine is missing %q", contract)
		}
	}
}

func TestScreenDemandStateMachineExecutableContract(t *testing.T) {
	if runtime.GOOS == "js" {
		t.Skip("Node is not available under js")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is not available")
	}
	modulePath, err := filepath.Abs("static/screen_demand.js")
	if err != nil {
		t.Fatal(err)
	}
	script := `
const assert = require("node:assert/strict");
const demand = require(process.argv[1]);

let state = demand.initial();
assert.equal(Object.isFrozen(demand), true);
assert.equal(Object.isFrozen(state), true);
assert.equal(demand.probeTimeoutMilliseconds, 2000);
assert.deepEqual([state.desired, state.support, state.revision, state.blocked], ["unknown", "probing", 0, false]);

state = demand.request(state, "active");
assert.deepEqual([state.desired, state.revision, state.blocked], ["active", 1, false]);
assert.equal(demand.request(state, "active"), state);
assert.equal(demand.acceptsFrames(state), true);

state = demand.request(state, "suspended");
assert.deepEqual([state.desired, state.revision, state.blocked], ["suspended", 2, true]);
assert.equal(demand.acceptsFrames(state), false);

let staleAck = demand.acknowledge(state, 1, "active");
assert.equal(staleAck.support, "supported");
assert.equal(staleAck.blocked, true);
state = demand.acknowledge(staleAck, 2, "suspended");
assert.deepEqual([state.support, state.acknowledgedRevision, state.acknowledgedDemand, state.blocked], ["supported", 2, "suspended", true]);

state = demand.request(state, "active");
assert.deepEqual([state.revision, state.blocked], [3, true]);
assert.equal(demand.acceptsFrames(state), false);
state = demand.acknowledge(state, 3, "active");
assert.deepEqual([state.acknowledgedRevision, state.acknowledgedDemand, state.blocked], [3, "active", false]);
assert.equal(demand.acceptsFrames(state), true);

let unsupported = demand.request(demand.initial(), "suspended");
unsupported = demand.probeExpired(unsupported);
assert.deepEqual([unsupported.support, unsupported.blocked], ["unsupported", true]);
unsupported = demand.request(unsupported, "active");
assert.deepEqual([unsupported.revision, unsupported.blocked], [2, false]);
assert.equal(demand.acknowledge(unsupported, 2, "active"), unsupported);

assert.equal(demand.desired({ userSuspended: false, pageHidden: false, pictureInPictureActive: false }), "active");
assert.equal(demand.desired({ userSuspended: false, pageHidden: true, pictureInPictureActive: false }), "suspended");
assert.equal(demand.desired({ userSuspended: false, pageHidden: true, pictureInPictureActive: true }), "active");
assert.equal(demand.desired({ userSuspended: true, pageHidden: false, pictureInPictureActive: true }), "suspended");
assert.equal(demand.desired({ userSuspended: true, pageHidden: true, pictureInPictureActive: true }), "suspended");
assert.equal(demand.desired({ userSuspended: 1, pageHidden: false, pictureInPictureActive: false }), null);
assert.equal(demand.desired(null), null);

assert.equal(demand.request(state, "invalid"), null);
assert.equal(demand.acknowledge(state, 0, "active"), null);
assert.equal(demand.acknowledge(state, 4, "invalid"), null);
assert.equal(demand.valid({}), false);
`
	command := exec.Command(node, "-e", script, modulePath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("screen demand executable contract failed: %v\n%s", err, output)
	}
}

func TestScreenDemandModuleLoadsBeforeViewerApplication(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	index := string(indexPayload)
	demandIndex := strings.Index(index, `<script src="/screen_demand.js" defer></script>`)
	appIndex := strings.Index(index, `<script src="/app.js" defer></script>`)
	if demandIndex < 0 || appIndex < 0 || demandIndex > appIndex {
		t.Fatal("screen demand module is not loaded before app.js")
	}
}

func TestScreenDemandIsIntegratedWithEncryptedViewerDisplayLease(t *testing.T) {
	payload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(payload)
	for _, contract := range []string{
		`type: "screen_demand"`, `payload?.type === "screen_demand_status"`,
		`payload?.type === "screen_demand_failed"`, `payload.errorCode !== "screen_demand_busy"`,
		`Object.keys(payload).sort().join(",") !== expectedKeys`, `resumeAfterCaptureId`,
		`pageHidden: document.visibilityState === "hidden"`, `pictureInPictureActive: document.pictureInPictureElement === elements.pictureInPictureVideo`,
		`userSuspended: state.screenDemandUserSuspended`, `elements.screenDemandControlButton.addEventListener("click", toggleExplicitScreenDemand)`,
		`if (next.blocked) releaseRemoteInputs()`, `closePictureInPicture();`,
		`invalidateScreenDisplayLease(context, "本地画面需求已变化")`,
		`if (!screenDemandAcceptsFrames()) return`, `screenDemandResumeAfterCaptureID`,
		`requestScreenKeyFrame(context, "viewer-resume")`, `failSecureSession("screen_demand_failed")`,
		`state.screenDemandState?.blocked !== true`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("screen demand viewer integration is missing %q", contract)
		}
	}
	for _, check := range []struct {
		start, end string
		ordered    [2]string
	}{
		{"function syncScreenDemand", "function acceptScreenDemandStatus", [2]string{`applyScreenDemandState(previous, next, context);`, `queueMetadataPayload(context, {`}},
		{"async function applyScreenFrame", "function resetScreenBase", [2]string{`frame.captureID <= resumeAfterCaptureID`, `decodeJPEGFrame(frame, context, transportEpoch)`}},
	} {
		start, end := strings.Index(app, check.start), strings.Index(app, check.end)
		if start < 0 || end <= start {
			t.Fatalf("screen demand integration section %q is missing", check.start)
		}
		section := app[start:end]
		first, second := strings.Index(section, check.ordered[0]), strings.Index(section, check.ordered[1])
		if first < 0 || second < 0 || first >= second {
			t.Errorf("screen demand ordering %q before %q is missing", check.ordered[0], check.ordered[1])
		}
	}
}

func TestExplicitViewerScreenPauseIsTruthfulAndAccessible(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	index := string(indexPayload)
	for _, contract := range []string{
		`id="screen-demand-control-card"`, `id="screen-demand-control-status" role="status" aria-live="polite" aria-atomic="true"`,
		`id="screen-demand-control-button" type="button" aria-pressed="false" disabled`,
		`只暂停当前 Viewer 的画面采集和远端输入`, `系统声音、文件、终端等已授权工具保持`,
		`其他 Viewer 不受影响`, `这不是被控端隐私屏或授权开关`,
		`id="screen-loading-title"`, `id="screen-loading-detail"`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("explicit Viewer screen pause UI is missing %q", contract)
		}
	}

	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appPayload)
	for _, contract := range []string{
		`state.screenDemandUserSuspended = suspend`, `elements.screenDemandControlButton.setAttribute("aria-pressed", String(explicit))`,
		`elements.loadingTitle.textContent = "当前 Viewer 已暂停画面"`,
		`elements.loadingTitle.textContent = "正在恢复远端画面"`,
		`elements.screenDemandControlStatus.textContent = "等待新的认证关键帧"`,
		`!state.screenDemandUserSuspended && !state.sessionDocked`,
		`elements.pictureInPictureStatus.textContent = "当前 Viewer 已暂停画面"`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("explicit Viewer screen pause integration is missing %q", contract)
		}
	}
	toggleStart := strings.Index(app, "function toggleExplicitScreenDemand")
	toggleEnd := strings.Index(app, "function scheduleScreenDemandConfirmation")
	if toggleStart < 0 || toggleEnd <= toggleStart {
		t.Fatal("explicit Viewer screen pause toggle section is missing")
	}
	toggle := app[toggleStart:toggleEnd]
	ordered := []string{
		`state.screenDemandUserSuspended = suspend`, `releaseRemoteInputs();`, `closePictureInPicture();`, `syncScreenDemand();`,
	}
	position := -1
	for _, contract := range ordered {
		next := strings.Index(toggle, contract)
		if next <= position {
			t.Fatalf("explicit Viewer screen pause ordering is missing at %q", contract)
		}
		position = next
	}
}
