package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestRemotePowerWebFlowIsExplicitGrantBoundAndStrict(t *testing.T) {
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
		`data-connection-preset="power" aria-pressed="false"`, `id="power-on-connect" type="checkbox"`,
		`id="detail-power" type="button" data-roles="owner admin member"`, `id="power-card" hidden`,
		`id="power-status" role="status" aria-live="assertive"`, `id="power-shutdown" type="button"`, `id="power-restart" type="button"`,
		`不能指定命令、延时、强制标志、用户或系统凭据`, `“系统已接受请求”不等于设备已经完成关机或重启`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("remote power web markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`powerRequestPending: false`, `powerNextRequestAt: 0`, `function acceptPowerResult(payload)`,
		`function requestPowerAction(action)`, `type: "power_request", sessionId: state.sessionID, requestId: requestID, action`,
		`Object.keys(payload).sort().join(",") !== "expiresAt,requestId,sessionId,status,type"`,
		`if (input.guest && capabilities.some(capability => capability === "wake" || capability === "power"))`,
		`input.directoryAccess === "view" && capabilities.some(capability => capability === "control" || capability === "power")`,
		`capabilities.includes("power")`, `if (newlyRevoked.includes("power")) clearPowerState()`,
		`state.powerNextRequestAt = Date.now() + 60000`, `无画面、未分配 WebRTC/TURN`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("remote power web behavior is missing %q", contract)
		}
	}

	requestStart := strings.Index(app, "function requestPowerAction(action)")
	requestEndRelative := strings.Index(app[requestStart:], "\n\n\tasync function decryptMetadataPayload(message)")
	if requestStart < 0 || requestEndRelative <= 0 {
		t.Fatal("cannot isolate remote power request writer")
	}
	requestWriter := strings.ToLower(app[requestStart : requestStart+requestEndRelative])
	for _, forbidden := range []string{"command:", "delay:", "force:", "credential:", "password:", "user:", "platform:", "fetch(", "localstorage", "location."} {
		if strings.Contains(requestWriter, forbidden) {
			t.Errorf("remote power request writer contains forbidden field or side effect %q", forbidden)
		}
	}

	validatorStart := strings.Index(app, "function validWakeTargetID(value)")
	validatorEnd := strings.Index(app, "\n\n\tfunction clearWakeState()")
	start := strings.Index(app, "function clearPowerState()")
	end := strings.Index(app, "\n\n\tasync function decryptMetadataPayload(message)")
	if validatorStart < 0 || validatorEnd <= validatorStart || start < 0 || end <= start {
		t.Fatal("cannot isolate executable remote power browser flow")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the remote power browser contract test")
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
const window = { confirm() { return true; } };
class Element { constructor() { this.hidden = false; this.textContent = ""; this.disabled = false; } }
const context = { ready: true };
const state = {
  sessionID: "session-one", sessionCapabilities: ["power"], shareMode: false, secure: context,
  powerRequestPending: false, powerRequestID: "", powerRequestAction: "", powerResultStatus: "waiting",
  powerResultExpiresAt: 0, powerNextRequestAt: 0, powerRequestTimer: 0, powerCooldownTimer: 0,
};
const elements = { powerCard: new Element(), powerStatus: new Element(), powerShutdown: new Element(), powerRestart: new Element() };
let sent = null;
function queueMetadataPayload(receivedContext, payload, outerType) {
  if (receivedContext !== context || outerType !== undefined) throw new Error("wrong secure metadata channel");
  sent = JSON.parse(JSON.stringify(payload));
  return Promise.resolve();
}
` + app[validatorStart:validatorEnd] + app[start:end] + `
function check(condition, message) { if (!condition) throw new Error(message); }
requestPowerAction("shutdown");
check(state.powerRequestPending && Object.keys(sent).sort().join(",") === "action,requestId,sessionId,type", "power request fields are not exact");
check(sent.type === "power_request" && sent.action === "shutdown" && sent.sessionId === "session-one" && validWakeTargetID(sent.requestId), "power request values are invalid");
const encoded = JSON.stringify(sent).toLowerCase();
for (const forbidden of ["command", "delay", "force", "credential", "password", "platform"]) check(!encoded.includes(forbidden), "forbidden request parameter escaped");
const requestID = sent.requestId;
const deadline = Math.floor(Date.now() / 1000) + 20;
acceptPowerResult({ type: "power_result", sessionId: "session-one", requestId: requestID, status: "pending_local", expiresAt: deadline });
check(state.powerRequestPending && state.powerResultStatus === "pending_local" && elements.powerStatus.textContent.includes("本机确认"), "local confirmation state was not adopted");
acceptPowerResult({ type: "power_result", sessionId: "session-one", requestId: requestID, status: "scheduled", expiresAt: deadline });
check(state.powerRequestPending && elements.powerStatus.textContent.includes("取消窗口"), "scheduled state omitted the local cancel truth");
acceptPowerResult({ type: "power_result", sessionId: "session-one", requestId: requestID, status: "requested", expiresAt: 0 });
check(!state.powerRequestPending && state.powerResultStatus === "requested" && elements.powerStatus.textContent.includes("尚未证明设备已完成"), "accepted OS request overclaimed shutdown completion");
acceptPowerResult({ type: "power_result", sessionId: "session-one", requestId: requestID, status: "failed", expiresAt: 0 });
check(state.powerResultStatus === "requested", "late result changed a completed request");
let rejected = 0;
for (const payload of [
  { type: "power_result", sessionId: "session-one", requestId: requestID, status: "requested", expiresAt: 0, error: "secret" },
  { type: "power_result", sessionId: "session-one", requestId: requestID, status: "scheduled", expiresAt: 0 },
  { type: "power_result", sessionId: "session-one", requestId: requestID, status: "executed", expiresAt: 0 },
]) { try { acceptPowerResult(payload); } catch { rejected += 1; } }
check(rejected === 3, "unknown, ambiguous, or remote error detail was accepted");
state.sessionCapabilities = [];
clearPowerState();
check(state.powerRequestID === "" && state.powerRequestAction === "" && elements.powerCard.hidden, "revocation retained destructive action state");
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("remote power browser contract failed: %v\n%s", err, output)
	}
}
