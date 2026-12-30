package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestRelayRuntimeStatusModuleIsPureAndExecutable(t *testing.T) {
	payload, err := assets.ReadFile("static/relay_runtime_status.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(payload)
	for _, forbidden := range []string{
		"fetch(", "XMLHttpRequest", "WebSocket", "localStorage", "sessionStorage", "indexedDB",
		"location.", "history.", "document.", ".click(", ".submit(", "Date(", "Math.random", "innerHTML",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("relay runtime status module contains forbidden authority %q", forbidden)
		}
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for relay runtime status contract")
	}
	script := `
const assert = require("node:assert/strict");
require("./static/relay_runtime_status.js");
const api = globalThis.OpenFieldRelayRuntimeStatus;
assert.ok(Object.isFrozen(api));
const op = (state, failureStreak = 0, retryAfterSeconds = 0) => Object.freeze({state, failureStreak, retryAfterSeconds});
const status = (configured, agentDefaults, issue) => Object.freeze({schemaVersion: 1, configured, agentDefaults, issue});
const disabled = status(false, op("disabled"), op("disabled"));
const ready = status(true, op("closed"), op("closed"));
const partial = status(true, op("closed", 1), op("closed", 2));
const open = status(true, op("closed"), op("open", 3, 17));
const probe = status(true, op("half_open", 3), op("open", 3, 0));
for (const value of [disabled, ready, partial, open, probe]) assert.equal(api.validStatus(value), true);
assert.deepEqual(api.resolve({role: "owner", status: disabled}), {
  mode: "disabled", label: "未配置动态 Relay Provider",
  boundary: "静态 ICE 或未配置中继不会产生此运行状态；公开接入清单仍独立表示是否配置中继。",
});
const healthy = api.resolve({role: "admin", status: ready});
assert.ok(Object.isFrozen(healthy));
assert.equal(healthy.mode, "ready");
assert.match(healthy.label, /默认项：运行保护待命｜短期凭据：运行保护待命/);
assert.equal(api.resolve({role: "owner", status: partial}).mode, "attention");
assert.match(api.resolve({role: "owner", status: partial}).label, /1\/3.*2\/3/);
assert.match(api.resolve({role: "owner", status: open}).label, /冷却 17 秒/);
assert.match(api.resolve({role: "owner", status: probe}).label, /正在单次探测.*等待单次探测/);
assert.equal(api.resolve({role: "member", status: ready}), null);
assert.equal(api.resolve({role: "auditor", status: ready}), null);
assert.equal(api.resolve({role: "owner", status: {...ready, endpoint: "turn:secret"}}), null);
assert.equal(api.resolve({role: "owner", status: {...ready, issue: {...ready.issue, error: "secret"}}}), null);
assert.equal(api.validStatus(status(true, op("closed", 3), op("closed"))), false);
assert.equal(api.validStatus(status(true, op("open", 2, 10), op("closed"))), false);
assert.equal(api.validStatus(status(true, op("half_open", 3, 1), op("closed"))), false);
assert.equal(api.validStatus(status(true, op("open", 3, 31), op("closed"))), false);
assert.equal(api.validStatus(status(false, op("closed"), op("disabled"))), false);
assert.equal(api.validStatus({...ready, schemaVersion: 2}), false);
const probeResponse = (agentDefaults, issue, runtimeStatus = ready) => Object.freeze({
  schemaVersion: 1,
  probe: Object.freeze({schemaVersion: 1, agentDefaults, issue}),
  runtimeStatus,
});
for (const outcome of ["passed", "rejected", "failed", "suppressed"]) {
  assert.equal(api.validProbeResponse(probeResponse(outcome, "passed")), true);
}
const passedProbe = api.resolveProbe({role: "owner", response: probeResponse("passed", "rejected")});
assert.ok(Object.isFrozen(passedProbe));
assert.equal(passedProbe.mode, "verified");
assert.match(passedProbe.label, /默认项：检查通过｜短期凭据：Provider 已响应并拒绝合成请求/);
assert.match(passedProbe.boundary, /不会.*TURN allocation|不创建 TURN allocation/);
assert.equal(api.resolveProbe({role: "admin", response: probeResponse("failed", "suppressed")}).mode, "attention");
assert.equal(api.resolveProbe({role: "member", response: probeResponse("passed", "passed")}), null);
assert.equal(api.resolveProbe({role: "auditor", response: probeResponse("passed", "passed")}), null);
assert.equal(api.validProbeResponse(probeResponse("private-error", "passed")), false);
assert.equal(api.validProbeResponse(probeResponse("passed", "passed", disabled)), false);
assert.equal(api.validProbeResponse({...probeResponse("passed", "passed"), endpoint: "turn:secret"}), false);
assert.equal(api.validProbeResponse({...probeResponse("passed", "passed"), probe: {...probeResponse("passed", "passed").probe, error: "secret"}}), false);
assert.equal(api.validProbeResponse({...probeResponse("passed", "passed"), schemaVersion: 2}), false);
const dataPlaneResponse = (outcome, stage, runtimeStatus = ready) => Object.freeze({
  schemaVersion: 1,
  probe: Object.freeze({schemaVersion: 1, outcome, stage}),
  runtimeStatus,
});
for (const [outcome, stage] of [["passed", "complete"], ["suppressed", "credentials"], ["failed", "credentials"], ["failed", "allocation"], ["failed", "echo"]]) {
  assert.equal(api.validDataPlaneProbeResponse(dataPlaneResponse(outcome, stage)), true);
}
const dataPassed = api.resolveDataPlaneProbe({role: "owner", response: dataPlaneResponse("passed", "complete")});
assert.ok(Object.isFrozen(dataPassed));
assert.equal(dataPassed.mode, "verified");
assert.equal(dataPassed.label, "TURN 数据面检查通过");
assert.match(dataPassed.boundary, /当前 Server 网络位置.*不代表用户网络/);
assert.equal(api.resolveDataPlaneProbe({role: "admin", response: dataPlaneResponse("failed", "allocation")}).label, "TURN 分配或 relay-only 建链失败");
assert.equal(api.resolveDataPlaneProbe({role: "admin", response: dataPlaneResponse("failed", "echo")}).label, "Relay 数据回显未通过");
assert.equal(api.resolveDataPlaneProbe({role: "member", response: dataPlaneResponse("passed", "complete")}), null);
assert.equal(api.validDataPlaneProbeResponse(dataPlaneResponse("passed", "allocation")), false);
assert.equal(api.validDataPlaneProbeResponse(dataPlaneResponse("suppressed", "echo")), false);
assert.equal(api.validDataPlaneProbeResponse(dataPlaneResponse("failed", "private")), false);
assert.equal(api.validDataPlaneProbeResponse(dataPlaneResponse("passed", "complete", disabled)), false);
assert.equal(api.validDataPlaneProbeResponse({...dataPlaneResponse("passed", "complete"), endpoint: "turn:secret"}), false);
assert.equal(api.validDataPlaneProbeResponse({...dataPlaneResponse("passed", "complete"), probe: {...dataPlaneResponse("passed", "complete").probe, error: "secret"}}), false);
const counts = (samples, passed, suppressed, failed) => Object.freeze({samples, passed, suppressed, failed});
const history = Object.freeze({
  schemaVersion: 1,
  windows: Object.freeze([
    Object.freeze({days: 7, interface: counts(2, 1, 0, 1), dataPlane: counts(1, 1, 0, 0)}),
    Object.freeze({days: 30, interface: counts(4, 2, 1, 1), dataPlane: counts(2, 1, 0, 1)}),
  ]),
  events: Object.freeze([
    Object.freeze({kind: "data_plane", outcome: "passed", stage: "complete", occurredAt: "2026-07-29T12:34:00Z"}),
    Object.freeze({kind: "interface", outcome: "failed", stage: "credentials", occurredAt: "2026-07-28T09:10:00Z"}),
  ]),
});
assert.equal(api.validHistoryResponse(history), true);
const historySummary = api.resolveHistory({role: "owner", response: history});
assert.ok(Object.isFrozen(historySummary));
assert.ok(Object.isFrozen(historySummary.events));
assert.ok(Object.isFrozen(historySummary.events[0]));
assert.equal(historySummary.mode, "attention");
assert.equal(historySummary.label, "30 天人工样本：数据面1/2 通过｜接口2/4 通过");
assert.match(historySummary.boundary, /不是.*SLO/);
assert.deepEqual(historySummary.events[0], {label: "TURN 数据面 · 通过", time: "2026-07-29 12:34 UTC", mode: "verified"});
assert.deepEqual(historySummary.events[1], {label: "Provider 接口 · 短期凭据失败", time: "2026-07-28 09:10 UTC", mode: "attention"});
assert.equal(api.resolveHistory({role: "admin", response: {...history, windows: [
  {days: 7, interface: counts(0, 0, 0, 0), dataPlane: counts(0, 0, 0, 0)},
  {days: 30, interface: counts(0, 0, 0, 0), dataPlane: counts(0, 0, 0, 0)},
], events: []}}).mode, "empty");
assert.equal(api.resolveHistory({role: "member", response: history}), null);
assert.equal(api.validHistoryResponse({...history, endpoint: "turn:secret"}), false);
assert.equal(api.validHistoryResponse({...history, windows: [{...history.windows[0], interface: counts(2, 2, 0, 1)}, history.windows[1]]}), false);
assert.equal(api.validHistoryResponse({...history, windows: [{...history.windows[0], days: 1}, history.windows[1]]}), false);
assert.equal(api.validHistoryResponse({...history, events: [{...history.events[0], occurredAt: "2026-07-29T12:34:12Z"}]}), false);
assert.equal(api.validHistoryResponse({...history, events: [history.events[1], history.events[0]]}), false);
assert.equal(api.validHistoryResponse({...history, events: [{...history.events[0], stage: "private"}]}), false);
const monitorWindow = (hours, expectedSlots, reservations, pending, passed, failed, suppressed, availabilityBps, coverageBps, sloState) => Object.freeze({
  hours, expectedSlots, reservations, pending, passed, failed, suppressed, conclusive: passed + failed, availabilityBps, coverageBps, sloState,
});
const monitor = Object.freeze({
  schemaVersion: 1, configured: true, vantage: "server", intervalSeconds: 300, dailyBudget: 24, sloTargetBps: 9600,
  sourceRevision: 17, budgetUsed24h: 21,
  windows: Object.freeze([
    monitorWindow(24, 24, 21, 0, 19, 1, 1, 9500, 8750, "missing"),
    monitorWindow(168, 168, 21, 0, 19, 1, 1, 9500, 1250, "insufficient"),
    monitorWindow(720, 720, 21, 0, 19, 1, 1, 9500, 291, "insufficient"),
  ]),
  events: Object.freeze([
    Object.freeze({outcome: "passed", stage: "complete", occurredAt: "2026-07-29T12:30:00Z"}),
    Object.freeze({outcome: "suppressed", stage: "busy", occurredAt: "2026-07-29T12:25:00Z"}),
    Object.freeze({outcome: "failed", stage: "echo", occurredAt: "2026-07-29T12:20:00Z"}),
  ]),
});
assert.equal(api.validMonitorResponse(monitor), true);
const monitorSummary = api.resolveMonitor({role: "owner", response: monitor});
assert.ok(Object.isFrozen(monitorSummary));
assert.ok(Object.isFrozen(monitorSummary.windows));
assert.ok(Object.isFrozen(monitorSummary.events));
assert.equal(monitorSummary.mode, "attention");
assert.match(monitorSummary.label, /24 小时：未达到 SLO.*95\.00%.*87\.50%/);
assert.deepEqual(monitorSummary.windows[0], {mode: "attention", label: "24 小时 · 未达到 SLO", detail: "可用率 95.00% · 覆盖率 87.50% · 20/24 个结论/预期槽位 · 1 次抑制"});
assert.deepEqual(monitorSummary.events[1], {mode: "empty", label: "已抑制 · 共享检查正忙", time: "2026-07-29 12:25 UTC"});
assert.match(monitorSummary.boundary, /Server 网络位置.*revision 17.*不会触发自动切换/);
const meetingMonitor = {...monitor, windows: [
  monitorWindow(24, 24, 20, 0, 20, 0, 0, 10000, 8333, "meeting"), monitor.windows[1], monitor.windows[2],
]};
assert.equal(api.validMonitorResponse(meetingMonitor), true);
assert.equal(api.resolveMonitor({role: "admin", response: meetingMonitor}).mode, "verified");
const disabledMonitor = Object.freeze({
  schemaVersion: 1, configured: false, vantage: "server", intervalSeconds: 0, dailyBudget: 0, sloTargetBps: 0,
  sourceRevision: 0, budgetUsed24h: 0, windows: Object.freeze([]), events: Object.freeze([]),
});
assert.equal(api.validMonitorResponse(disabledMonitor), true);
assert.equal(api.resolveMonitor({role: "owner", response: disabledMonitor}).mode, "disabled");
assert.match(api.resolveMonitor({role: "owner", response: disabledMonitor}).boundary, /默认关闭/);
assert.equal(api.resolveMonitor({role: "member", response: monitor}), null);
assert.equal(api.validMonitorResponse({...monitor, providerId: "private"}), false);
assert.equal(api.validMonitorResponse({...monitor, windows: [{...monitor.windows[0], availabilityBps: 9501}, ...monitor.windows.slice(1)]}), false);
assert.equal(api.validMonitorResponse({...monitor, windows: [{...monitor.windows[0], sloState: "meeting"}, ...monitor.windows.slice(1)]}), false);
assert.equal(api.validMonitorResponse({...monitor, events: [monitor.events[1], monitor.events[0]]}), false);
assert.equal(api.validMonitorResponse({...monitor, events: [{...monitor.events[0], stage: "private"}]}), false);
const agentWindow=(hours,expectedSlots,reservations,pending,passed,failed,suppressed,availabilityBps,coverageBps,evidenceState)=>Object.freeze({hours,expectedSlots,reservations,pending,passed,failed,suppressed,conclusive:passed+failed,availabilityBps,coverageBps,evidenceState});
const agentMonitor=Object.freeze({schemaVersion:1,configured:true,vantage:"agent",intervalSeconds:3600,dailyBudget:24,sourceRevision:17,eligibleAgents:2,budgetUsed24h:21,windows:Object.freeze([
  agentWindow(24,24,21,0,19,1,1,9500,8750,"available"),agentWindow(168,168,21,0,19,1,1,9500,1250,"insufficient"),agentWindow(720,720,21,0,19,1,1,9500,291,"insufficient")]),
  events:Object.freeze([{outcome:"passed",stage:"complete",occurredAt:"2026-07-29T12:30:00Z"},{outcome:"suppressed",stage:"local_budget",occurredAt:"2026-07-29T11:30:00Z"}])});
assert.equal(api.validAgentMonitorResponse(agentMonitor),true);
const agentSummary=api.resolveAgentMonitor({role:"owner",response:agentMonitor});
assert.equal(agentSummary.mode,"verified"); assert.match(agentSummary.label,/2 台 Host 已同意.*87\.50%/); assert.match(agentSummary.boundary,/不显示设备列表.*不与 Server SLO 混算/);
assert.deepEqual(agentSummary.events[1],{mode:"empty",label:"已抑制 · 本机预算",time:"2026-07-29 11:30 UTC"});
assert.equal(api.resolveAgentMonitor({role:"member",response:agentMonitor}),null);
assert.equal(api.validAgentMonitorResponse({...agentMonitor,deviceIds:["private-host"]}),false);
assert.equal(api.validAgentMonitorResponse({...agentMonitor,windows:[{...agentMonitor.windows[0],coverageBps:8751},...agentMonitor.windows.slice(1)]}),false);
assert.equal(api.validAgentMonitorResponse({...agentMonitor,events:[{...agentMonitor.events[0],stage:"private"}]}),false);
const viewerMonitor=Object.freeze({schemaVersion:1,configured:true,vantage:"viewer",intervalSeconds:3600,dailyBudget:24,sourceRevision:17,budgetUsed24h:21,windows:Object.freeze([
  agentWindow(24,24,21,0,19,1,1,9500,8750,"available"),agentWindow(168,168,21,0,19,1,1,9500,1250,"insufficient"),agentWindow(720,720,21,0,19,1,1,9500,291,"insufficient")]),
  events:Object.freeze([{outcome:"passed",stage:"complete",occurredAt:"2026-07-29T12:30:00Z"},{outcome:"suppressed",stage:"visibility",occurredAt:"2026-07-29T11:30:00Z"}])});
assert.equal(api.validViewerMonitorResponse(viewerMonitor),true);
const viewerSummary=api.resolveViewerMonitor({role:"admin",response:viewerMonitor});
assert.equal(viewerSummary.mode,"verified"); assert.match(viewerSummary.label,/匿名 Viewer 视角.*87\.50%/); assert.match(viewerSummary.boundary,/不保存账号\/浏览器身份.*不与 Server SLO 混算/);
assert.deepEqual(viewerSummary.events[1],{mode:"empty",label:"已抑制 · 页面不可见",time:"2026-07-29 11:30 UTC"});
assert.equal(api.resolveViewerMonitor({role:"member",response:viewerMonitor}),null);
assert.equal(api.validViewerMonitorResponse({...viewerMonitor,browserIds:["private"]}),false);
assert.equal(api.validViewerMonitorResponse({...viewerMonitor,windows:[{...viewerMonitor.windows[0],coverageBps:8751},...viewerMonitor.windows.slice(1)]}),false);
assert.equal(api.validViewerMonitorResponse({...viewerMonitor,events:[{...viewerMonitor.events[0],stage:"private"}]}),false);
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("relay runtime status executable contract failed: %v\n%s", err, output)
	}
}

func TestRelayRuntimeStatusAccountCenterContract(t *testing.T) {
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
		`id="account-center-relay-runtime" aria-live="polite"`,
		`id="account-center-relay-runtime-boundary" data-roles="owner admin"`,
		`data-roles="owner admin"><dt>中继运行保护</dt>`,
		`data-roles="owner admin"><dt>周期健康证据</dt>`,
		`id="account-center-relay-monitor-title" aria-live="polite"`,
		`id="account-center-relay-monitor-windows" data-roles="owner admin"`,
		`id="account-center-relay-monitor-events" data-roles="owner admin"`,
		`id="account-center-relay-monitor-boundary" data-roles="owner admin"`,
		`data-roles="owner admin"><dt>Agent 视角证据</dt>`,
		`id="account-center-relay-agent-monitor-title" aria-live="polite"`,
		`id="account-center-relay-agent-monitor-windows" data-roles="owner admin"`,
		`id="account-center-relay-agent-monitor-events" data-roles="owner admin"`,
		`id="account-center-relay-agent-monitor-boundary" data-roles="owner admin"`,
		`data-roles="owner admin"><dt>Viewer 视角证据</dt>`,
		`id="account-center-relay-viewer-monitor-title" aria-live="polite"`,
		`id="account-center-relay-viewer-monitor-windows" data-roles="owner admin"`,
		`id="account-center-relay-viewer-monitor-events" data-roles="owner admin"`,
		`id="account-center-relay-viewer-monitor-policy"`,
		`id="account-center-relay-viewer-monitor-apply" type="button"`,
		`id="account-center-relay-viewer-monitor-boundary" data-roles="owner admin"`,
		`data-roles="owner admin"><dt>三视角证据核对</dt>`,
		`id="account-center-relay-evidence-matrix-title" aria-live="polite"`,
		`id="account-center-relay-evidence-matrix" data-roles="owner admin"`,
		`id="account-center-relay-evidence-matrix-boundary" data-roles="owner admin"`,
		`不合并分母、不创建新 SLO，也不建议或执行 Provider 切换`,
		`只生成当前 Server 网络位置的持久证据，不会自动切换 Provider`,
		`id="account-center-relay-probe" type="button"`,
		`id="account-center-relay-probe-title" aria-live="polite"`,
		`id="account-center-relay-probe-boundary" data-roles="owner admin"`,
		`需要近期身份确认；会实际调用 Provider`,
		`id="account-center-relay-data-plane-probe" type="button"`,
		`id="account-center-relay-data-plane-probe-title" aria-live="polite"`,
		`id="account-center-relay-data-plane-probe-boundary" data-roles="owner admin"`,
		`创建两个 TURN allocation 并回显随机数据`,
		`data-roles="owner admin"><dt>人工检查样本</dt>`,
		`id="account-center-relay-probe-history-title" aria-live="polite"`,
		`id="account-center-relay-probe-history" data-roles="owner admin"`,
		`id="account-center-relay-probe-history-boundary" data-roles="owner admin"`,
		`不是定时监控、真实用户会话或可用性 SLO`,
		`<script src="/relay_runtime_status.js" defer></script>`,
		`<script src="/relay_evidence_matrix.js" defer></script>`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("relay runtime account center markup is missing %q", contract)
		}
	}
	if strings.Index(index, `/relay_runtime_status.js`) < 0 || strings.Index(index, `/relay_runtime_status.js`) > strings.Index(index, `/app.js`) {
		t.Fatal("relay runtime status module must load before the application")
	}
	if strings.Index(index, `/relay_evidence_matrix.js`) < strings.Index(index, `/relay_runtime_status.js`) || strings.Index(index, `/relay_evidence_matrix.js`) > strings.Index(index, `/app.js`) {
		t.Fatal("relay evidence matrix must load after its validator and before the application")
	}
	for _, contract := range []string{
		`const relayRuntimeStatus = globalThis.OpenFieldRelayRuntimeStatus;`,
		`function renderRelayRuntimeStatus()`, `function loadRelayRuntimeStatus()`,
		`if (!roleAllowed("owner", "admin")) return;`,
		`fetch("/api/v1/auth/providers/relay-runtime", {cache: "no-store"})`,
		`relayRuntimeStatus.validStatus(payload)`, `accountWorkspaceReadIsCurrent(read)`,
		`elements.accountCenterRelayRuntime.textContent = summary.label`,
		`elements.accountCenterRelayRuntimeBoundary.textContent = summary.boundary`,
		`void loadRelayRuntimeStatus();`,
		`function renderRelayRuntimeProbe()`, `function runRelayRuntimeProbe()`,
		`fetch("/api/v1/auth/providers/relay-runtime/probes", {`, `method: "POST", cache: "no-store"`,
		`relayRuntimeStatus.validProbeResponse(payload)`, `state.relayRuntimeStatus = payload.runtimeStatus`,
		`reportManagementFailure(error, "relay_runtime_probe"`,
		`elements.accountCenterRelayProbe.addEventListener("click"`,
		`function renderRelayRuntimeDataPlaneProbe()`, `function runRelayRuntimeDataPlaneProbe()`,
		`fetch("/api/v1/auth/providers/relay-runtime/data-plane-probes", {`,
		`relayRuntimeStatus.validDataPlaneProbeResponse(payload)`,
		`reportManagementFailure(error, "relay_runtime_data_plane_probe"`,
		`elements.accountCenterRelayDataPlaneProbe.addEventListener("click"`,
		`function renderRelayRuntimeProbeHistory()`, `function loadRelayRuntimeProbeHistory()`,
		`fetch("/api/v1/auth/providers/relay-runtime/probe-history", {cache: "no-store"})`,
		`relayRuntimeStatus.validHistoryResponse(payload)`, `relayRuntimeStatus.resolveHistory({role: currentRole(), response: state.relayRuntimeProbeHistory})`,
		`loadGeneration !== state.relayRuntimeProbeHistoryLoadGeneration`,
		`elements.accountCenterRelayProbeHistoryTitle.textContent = summary.label`,
		`if (roleAllowed("owner", "admin")) {`, `void loadRelayRuntimeProbeHistory();`,
		`function renderRelayRuntimeMonitor()`, `function loadRelayRuntimeMonitor()`,
		`fetch("/api/v1/auth/providers/relay-runtime/monitoring", {cache: "no-store"})`,
		`relayRuntimeStatus.validMonitorResponse(payload)`, `relayRuntimeStatus.resolveMonitor({role: currentRole(), response: state.relayRuntimeMonitor})`,
		`loadGeneration !== state.relayRuntimeMonitorLoadGeneration`,
		`elements.accountCenterRelayMonitorTitle.textContent = summary.label`,
		`void loadRelayRuntimeMonitor();`,
		`function renderRelayRuntimeAgentMonitor()`, `function loadRelayRuntimeAgentMonitor()`,
		`fetch("/api/v1/auth/providers/relay-runtime/agent-monitoring",{cache:"no-store"})`,
		`relayRuntimeStatus.validAgentMonitorResponse(payload)`, `relayRuntimeStatus.resolveAgentMonitor({role: currentRole(), response: state.relayRuntimeAgentMonitor})`,
		`void loadRelayRuntimeAgentMonitor();`,
		`function renderRelayRuntimeViewerMonitor()`, `async function loadRelayRuntimeViewerMonitor()`,
		`fetch("/api/v1/auth/providers/relay-runtime/viewer-monitoring",{cache:"no-store"})`,
		`relayRuntimeStatus.validViewerMonitorResponse(payload)`, `relayRuntimeStatus.resolveViewerMonitor({role: currentRole(), response: state.relayRuntimeViewerMonitor})`,
		`async function runRelayRuntimeViewerMonitorSample(consent, control)`,
		`async function applyRelayRuntimeViewerMonitorPolicy()`,
		`viewerMonitorController.setPolicy(policy,consent,state.relayRuntimeViewerMonitor.intervalSeconds*1000)`, `void loadRelayRuntimeViewerMonitor();`,
		`const relayEvidenceMatrix = globalThis.OpenFieldRelayEvidenceMatrix;`,
		`function renderRelayEvidenceMatrix()`,
		`relayEvidenceMatrix.resolve({`,
		`role: currentRole(), server: state.relayRuntimeMonitor, agent: state.relayRuntimeAgentMonitor, viewer: state.relayRuntimeViewerMonitor`,
		`elements.accountCenterRelayEvidenceMatrixTitle.textContent = summary.label`,
		`elements.accountCenterRelayEvidenceMatrixBoundary.textContent = summary.boundary`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("relay runtime account center behavior is missing %q", contract)
		}
	}
	if strings.Count(app, "runRelayRuntimeProbe()") != 2 || strings.Count(app, "runRelayRuntimeDataPlaneProbe()") != 2 {
		t.Fatalf("Relay probes must only have a function declaration and one explicit click call")
	}
	start := strings.Index(app, "function renderRelayRuntimeStatus")
	if start < 0 {
		t.Fatal("cannot isolate relay runtime status renderer")
	}
	end := strings.Index(app[start:], "\n\tasync function loadRelayRuntimeStatus")
	if end < 0 {
		t.Fatal("cannot isolate relay runtime status renderer")
	}
	renderer := app[start : start+end]
	for _, forbidden := range []string{"innerHTML", "fetch(", ".click(", ".submit(", "request("} {
		if strings.Contains(renderer, forbidden) {
			t.Errorf("relay runtime renderer contains authority %q", forbidden)
		}
	}
	probeStart := strings.Index(app, "function renderRelayRuntimeProbe")
	if probeStart < 0 {
		t.Fatal("cannot isolate relay runtime probe renderer")
	}
	probeEnd := strings.Index(app[probeStart:], "\n\tasync function runRelayRuntimeProbe")
	if probeEnd < 0 {
		t.Fatal("cannot isolate relay runtime probe renderer")
	}
	probeRenderer := app[probeStart : probeStart+probeEnd]
	for _, forbidden := range []string{"innerHTML", "fetch(", ".click(", ".submit(", "request("} {
		if strings.Contains(probeRenderer, forbidden) {
			t.Errorf("relay runtime probe renderer contains authority %q", forbidden)
		}
	}
	dataPlaneStart := strings.Index(app, "function renderRelayRuntimeDataPlaneProbe")
	if dataPlaneStart < 0 {
		t.Fatal("cannot isolate relay runtime data-plane probe renderer")
	}
	dataPlaneEnd := strings.Index(app[dataPlaneStart:], "\n\tasync function runRelayRuntimeDataPlaneProbe")
	if dataPlaneEnd < 0 {
		t.Fatal("cannot isolate relay runtime data-plane probe renderer")
	}
	dataPlaneRenderer := app[dataPlaneStart : dataPlaneStart+dataPlaneEnd]
	for _, forbidden := range []string{"innerHTML", "fetch(", ".click(", ".submit(", "request("} {
		if strings.Contains(dataPlaneRenderer, forbidden) {
			t.Errorf("relay runtime data-plane probe renderer contains authority %q", forbidden)
		}
	}
	historyStart := strings.Index(app, "function renderRelayRuntimeProbeHistory")
	if historyStart < 0 {
		t.Fatal("cannot isolate Relay probe history renderer")
	}
	historyEnd := strings.Index(app[historyStart:], "\n\tasync function loadRelayRuntimeProbeHistory")
	if historyEnd < 0 {
		t.Fatal("cannot isolate Relay probe history renderer")
	}
	historyRenderer := app[historyStart : historyStart+historyEnd]
	for _, forbidden := range []string{"innerHTML", "fetch(", ".click(", ".submit(", "request("} {
		if strings.Contains(historyRenderer, forbidden) {
			t.Errorf("Relay probe history renderer contains authority %q", forbidden)
		}
	}
	monitorStart := strings.Index(app, "function renderRelayRuntimeMonitor")
	if monitorStart < 0 {
		t.Fatal("cannot isolate Relay runtime monitor renderer")
	}
	monitorEnd := strings.Index(app[monitorStart:], "\n\tasync function loadRelayRuntimeMonitor")
	if monitorEnd < 0 {
		t.Fatal("cannot isolate Relay runtime monitor renderer")
	}
	monitorRenderer := app[monitorStart : monitorStart+monitorEnd]
	for _, forbidden := range []string{"innerHTML", "fetch(", ".click(", ".submit(", "request("} {
		if strings.Contains(monitorRenderer, forbidden) {
			t.Errorf("Relay runtime monitor renderer contains authority %q", forbidden)
		}
	}
	matrixStart := strings.Index(app, "function renderRelayEvidenceMatrix")
	if matrixStart < 0 {
		t.Fatal("cannot isolate Relay evidence matrix renderer")
	}
	matrixEnd := strings.Index(app[matrixStart:], "\n\tasync function loadRelayRuntimeViewerMonitor")
	if matrixEnd < 0 {
		t.Fatal("cannot isolate Relay evidence matrix renderer")
	}
	matrixRenderer := app[matrixStart : matrixStart+matrixEnd]
	for _, forbidden := range []string{"innerHTML", "fetch(", ".click(", ".submit(", "request("} {
		if strings.Contains(matrixRenderer, forbidden) {
			t.Errorf("Relay evidence matrix renderer contains authority %q", forbidden)
		}
	}
}
