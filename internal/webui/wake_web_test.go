package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestWakeOnLANWebFlowIsGrantBoundEncryptedAndPrivacyBounded(t *testing.T) {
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
		`id="detail-wake" type="button" data-roles="owner admin member"`,
		`id="wake-card" hidden`, `id="wake-status" role="status" aria-live="polite"`,
		`id="wake-targets" class="wake-targets" aria-live="polite"`,
		`MAC、广播地址、端口、网卡和重复次数不会进入账号云，也不能由浏览器指定`,
		`“已接受”不代表目标已经开机或可连接`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("Wake-on-LAN web markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`wakeTargets: []`, `wakeRequestPending: false`, `wakeNextRequestAt: 0`,
		`function validWakeTargetID(value)`, `function acceptWakeTargets(payload)`, `function acceptWakeResult(payload)`,
		`function requestWakeTarget(targetID)`, `type: "wake_request", sessionId: state.sessionID, targetId: targetID, requestId: requestID`,
		`Object.keys(target).sort().join(",") !== "id,label"`, `Object.keys(payload).sort().join(",") !== "sessionId,targets,type"`,
		`if (input.guest && capabilities.some(capability => capability === "wake" || capability === "power"))`, `!capabilities || capabilities.includes("wake")`,
		`if (newlyRevoked.includes("wake")) clearWakeState()`, `助手网络栈已接受唤醒包；尚未确认目标开机`,
		`if (state.sessionCapabilities.includes("screen")) {`, `无画面、未分配 WebRTC/TURN`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("Wake-on-LAN web behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`.session.is-tool-only .screen-stage`, `.session.is-tool-only .session-panel { width: min(620px,100%);`,
		`.wake-targets:empty::before`, `.wake-target { display: grid;`, `.wake-target button:disabled`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("Wake-on-LAN web styling is missing %q", contract)
		}
	}

	requestStart := strings.Index(app, "function requestWakeTarget(targetID)")
	requestEndRelative := strings.Index(app[requestStart:], "\n\n\tasync function decryptMetadataPayload(message)")
	if requestStart < 0 || requestEndRelative <= 0 {
		t.Fatal("cannot isolate Wake-on-LAN request writer")
	}
	requestWriter := strings.ToLower(app[requestStart : requestStart+requestEndRelative])
	for _, forbidden := range []string{"mac", "broadcast", "address", "port", "interface", "packet", "fetch(", "localstorage", "location.", "new url("} {
		if strings.Contains(requestWriter, forbidden) {
			t.Errorf("Wake-on-LAN request writer contains forbidden network or persistence field %q", forbidden)
		}
	}

	start := strings.Index(app, "function validWakeTargetID(value)")
	end := strings.Index(app, "\n\n\tasync function decryptMetadataPayload(message)")
	if start < 0 || end <= start {
		t.Fatal("cannot isolate executable Wake-on-LAN browser flow")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the Wake-on-LAN browser contract test")
	}
	script := `
"use strict";
const crypto = require("node:crypto").webcrypto;
function fromBase64URL(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/u.test(value)) throw new Error("invalid base64url");
  return new Uint8Array(Buffer.from(value, "base64url"));
}
function toBase64URL(value) { return Buffer.from(value).toString("base64url"); }
let timerID = 0;
function setTimeout() { return ++timerID; }
function clearTimeout() {}
class Element {
  constructor() { this.children = []; this.attributes = {}; this.hidden = false; this.textContent = ""; this.disabled = false; }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  setAttribute(name, value) { this.attributes[name] = value; }
  addEventListener(name, callback) { this.listener = callback; }
}
const document = { createElement() { return new Element(); } };
const context = { ready: true };
const state = {
  sessionID: "session-one", sessionCapabilities: ["wake"], shareMode: false, secure: context,
  wakeTargets: [], wakeTargetsLoaded: false, wakeRequestPending: false, wakeRequestID: "", wakeRequestTargetID: "",
  wakeResultStatus: "waiting", wakeNextRequestAt: 0, wakeRequestTimer: 0, wakeCooldownTimer: 0,
};
const elements = { wakeCard: new Element(), wakeStatus: new Element(), wakeTargets: new Element() };
let sent = null;
function queueMetadataPayload(receivedContext, payload, outerType) {
  if (receivedContext !== context || outerType !== undefined) throw new Error("wrong secure metadata channel");
  sent = JSON.parse(JSON.stringify(payload));
  return Promise.resolve();
}
` + app[start:end] + `
function check(condition, message) { if (!condition) throw new Error(message); }
const targetID = "AAAAAAAAAAAAAAAAAAAAAA";
acceptWakeTargets({ type: "wake_targets", sessionId: "session-one", targets: [{ id: targetID, label: "工作室电脑" }] });
check(state.wakeTargetsLoaded && state.wakeTargets.length === 1, "valid E2EE target projection was not adopted");
check(elements.wakeTargets.children[0].children[0].children[0].textContent === "工作室电脑", "target label was not rendered through textContent");
let rejected = 0;
for (const payload of [
  { type: "wake_targets", sessionId: "session-one", targets: [{ id: targetID, label: "工作室电脑", mac: "02:11:22:33:44:55" }] },
  { type: "wake_targets", sessionId: "session-one", targets: [{ id: targetID, label: " 工作室电脑" }] },
  { type: "wake_targets", sessionId: "session-one", targets: [{ id: targetID, label: "工作室电脑" }, { id: targetID, label: "重复" }] },
]) {
  try { acceptWakeTargets(payload); } catch { rejected += 1; }
}
check(rejected === 3, "malicious or ambiguous target metadata was accepted");
requestWakeTarget(targetID);
check(state.wakeRequestPending && Object.keys(sent).sort().join(",") === "requestId,sessionId,targetId,type", "wake request fields are not exact");
check(sent.type === "wake_request" && sent.targetId === targetID && validWakeTargetID(sent.requestId), "wake request values are invalid");
check(!JSON.stringify(sent).toLowerCase().includes("mac") && !JSON.stringify(sent).toLowerCase().includes("address"), "network target detail escaped into the request");
const requestID = sent.requestId;
acceptWakeResult({ type: "wake_result", sessionId: "session-one", requestId: requestID, status: "accepted" });
check(!state.wakeRequestPending && state.wakeResultStatus === "accepted" && elements.wakeStatus.textContent.includes("尚未确认目标开机"), "accepted result overclaimed device power state");
acceptWakeResult({ type: "wake_result", sessionId: "session-one", requestId: requestID, status: "failed" });
check(state.wakeResultStatus === "accepted", "late replay changed completed request state");
try { acceptWakeResult({ type: "wake_result", sessionId: "session-one", requestId: requestID, status: "failed", error: "secret" }); } catch { rejected += 1; }
check(rejected === 4, "remote error detail was accepted");
state.sessionCapabilities = [];
clearWakeState();
check(state.wakeTargets.length === 0 && state.wakeRequestID === "" && elements.wakeCard.hidden, "revocation retained target or request state");
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Wake-on-LAN browser contract failed: %v\n%s", err, output)
	}
}
