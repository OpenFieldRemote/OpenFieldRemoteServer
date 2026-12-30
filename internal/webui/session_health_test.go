package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestSessionHealthAdvisorContractAndRules(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	modulePayload, err := assets.ReadFile("static/session_health.js")
	if err != nil {
		t.Fatal(err)
	}
	index, app, module := string(indexPayload), string(appPayload), string(modulePayload)
	for _, contract := range []string{
		`id="session-health-card"`, `id="session-health-title"`, `id="session-health-status"`,
		`id="session-health-summary"`, `id="session-health-evidence"`, `id="session-health-action"`,
		`<script src="/session_health.js" defer></script>`, `不会自动修改画质或启动采集`, `没有提醒不等于可用性承诺`,
		`当前路径最近 16 个已认证显示帧`, `Canvas 提交不代表 GPU 已呈现`, `内部解码不可拆分`, `不会进入性能凭据、审计或上传`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("session health markup is missing %q", contract)
		}
	}
	if strings.Index(index, `<script src="/session_health.js" defer></script>`) > strings.Index(index, `<script src="/app.js" defer></script>`) {
		t.Error("session health module must load before the application")
	}
	for _, id := range []string{"session-health-card", "session-health-title", "session-health-status", "session-health-summary", "session-health-evidence", "session-health-action"} {
		if strings.Count(index, `id="`+id+`"`) != 1 {
			t.Errorf("session health id %q must be unique", id)
		}
	}
	for _, contract := range []string{
		`window.OpenFieldSessionHealth.evaluate({`, `function renderSessionHealth()`, `function activateSessionHealthAction()`,
		`elements.streamPreference.focus()`, `elements.performanceProfileStart.focus()`, `renderSessionHealth();`,
		`rtpVideoReady: Boolean(rtpVideo?.ready)`, `rtpVideoPressureLevel: rtpVideo?.ready ? rtpVideo.pressureLevel : 0`,
		`rtpVideoPressureReason: rtpVideo?.ready ? rtpVideo.pressureReason : ""`,
		`browserPipelineReady: Boolean(browserPipeline?.ready)`, `browserPipelinePressureLevel: browserPipeline?.ready ? browserPipeline.pressureLevel : 0`,
		`browserPipelineReason: browserPipeline?.ready ? browserPipeline.pressureReason : ""`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("session health application integration is missing %q", contract)
		}
	}
	for _, forbidden := range []string{
		`elements.performanceProfileStart.click()`, `elements.streamPreference.click()`, `fetch(`, `localStorage`, `sessionStorage`,
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("session health pure rules contain forbidden side effect %q", forbidden)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the session health rule test")
	}
	script := `
const api = require("./static/session_health.js");
function check(condition, message) { if (!condition) throw new Error(message); }
function sample(overrides = {}) {
  return {
    ready: true, rttMs: null, networkFeedback: false, networkPressureLevel: 0,
		senderTransportFeedback: false, senderTransportPressureLevel: 0, senderTransportRttMs: 0,
		senderBufferedBytes: 0, pressureLevel: null, pressureReason: "", codecFallbackReason: "",
		rtpVideoReady: false, rtpVideoPressureLevel: 0, rtpVideoPressureReason: "",
		browserPipelineReady: false, browserPipelinePressureLevel: 0, browserPipelineReason: "", ...overrides,
  };
}
const cases = [
  [sample({ ready: false }), "waiting", "none", "等待安全画面"],
  [sample(), "waiting", "none", "等待更多样本"],
  [sample({ rttMs: 35 }), "healthy", "none", "当前未见明显压力"],
	[sample({ browserPipelineReady: true }), "healthy", "none", "当前未见明显压力"],
  [sample({ networkFeedback: true, pressureLevel: 0, pressureReason: "configured" }), "healthy", "none", "当前未见明显压力"],
  [sample({ rttMs: 120 }), "notice", "performance", "当前交互延迟上升"],
  [sample({ rttMs: 250 }), "degraded", "display", "当前交互延迟较高"],
  [sample({ networkFeedback: true, networkPressureLevel: 1, pressureLevel: 1, pressureReason: "network_congestion" }), "notice", "display", "网络交付有轻度压力"],
  [sample({ networkFeedback: true, networkPressureLevel: 2, pressureLevel: 2, pressureReason: "network_congestion" }), "degraded", "display", "网络交付明显受压"],
  [sample({ pressureLevel: 1, pressureReason: "host_resource_guard", rttMs: 300 }), "degraded", "performance", "主机画面处理受压"],
	[sample({ browserPipelineReady: true, browserPipelinePressureLevel: 1, browserPipelineReason: "draw" }), "notice", "performance", "浏览器画面处理有压力"],
	[sample({ browserPipelineReady: true, browserPipelinePressureLevel: 2, browserPipelineReason: "decode" }), "degraded", "performance", "浏览器画面处理受压"],
	[sample({ rtpVideoReady: true, rtpVideoPressureLevel: 2, rtpVideoPressureReason: "network" }), "degraded", "display", "RTP 视频接收明显受压"],
	[sample({ rtpVideoReady: true, rtpVideoPressureLevel: 2, rtpVideoPressureReason: "decode" }), "degraded", "performance", "浏览器 RTP 播放受压"],
	[sample({ rtpVideoReady: true, rtpVideoPressureLevel: 1, rtpVideoPressureReason: "playout" }), "notice", "performance", "浏览器 RTP 播放有轻度压力"],
	[sample({ networkFeedback: true, networkPressureLevel: 2, pressureLevel: 2, pressureReason: "network_congestion", rtpVideoReady: true, rtpVideoPressureLevel: 3, rtpVideoPressureReason: "decode" }), "degraded", "display", "网络交付明显受压"],
	[sample({ networkFeedback: true, networkPressureLevel: 2, pressureLevel: 2, pressureReason: "network_congestion", browserPipelineReady: true, browserPipelinePressureLevel: 3, browserPipelineReason: "draw" }), "degraded", "display", "网络交付明显受压"],
  [sample({ rttMs: 30, codecFallbackReason: "decoder_timeout" }), "notice", "performance", "画面编码发生回退"],
];
for (const [input, status, action, title] of cases) {
  const result = api.evaluate(input);
  check(result.status === status && result.action === action && result.title === title, "wrong rule result for " + title);
  check(Object.isFrozen(result) && Object.isFrozen(result.evidence), "rule output must be immutable");
  const serialized = JSON.stringify(result);
  for (const forbidden of ["account", "device", "sessionId", "candidate", "clipboard", "fileName", "127.0.0.1"]) {
    check(!serialized.includes(forbidden), "rule output leaked forbidden field " + forbidden);
  }
}
const sender = api.evaluate(sample({ senderTransportFeedback: true, senderTransportPressureLevel: 2, senderTransportRttMs: 88, senderBufferedBytes: 262144, pressureLevel: 2, pressureReason: "sender_transport_pressure" }));
check(sender.status === "degraded" && sender.evidence.includes("发送队列 256 KiB"), "sender queue evidence is wrong");
const browser = api.evaluate(sample({ browserPipelineReady: true, browserPipelinePressureLevel: 2, browserPipelineReason: "decode" }));
check(browser.evidence[0] === "浏览器处理压力 2/3" && browser.summary.includes("本地解码"), "browser pipeline evidence is wrong");
const rtp = api.evaluate(sample({ rtpVideoReady: true, rtpVideoPressureLevel: 2, rtpVideoPressureReason: "playout" }));
check(rtp.evidence[0] === "RTP 视频压力 2/3" && rtp.summary.includes("抖动缓冲"), "RTP video evidence is wrong");
try { api.evaluate({ ...sample(), deviceId: "forbidden" }); throw new Error("unknown key accepted"); }
catch (error) { check(error.code === "invalid_input", "unknown key returned the wrong error"); }
try { api.evaluate(sample({ networkPressureLevel: 1 })); throw new Error("disabled feedback accepted values"); }
catch (error) { check(error.code === "invalid_feedback", "disabled feedback returned the wrong error"); }
try { api.evaluate(sample({ pressureLevel: 1, pressureReason: "" })); throw new Error("unbound pressure accepted"); }
catch (error) { check(error.code === "invalid_feedback", "unbound pressure returned the wrong error"); }
try { api.evaluate(sample({ browserPipelinePressureLevel: 1, browserPipelineReason: "draw" })); throw new Error("disabled browser pipeline accepted values"); }
catch (error) { check(error.code === "invalid_feedback", "disabled browser pipeline returned the wrong error"); }
try { api.evaluate(sample({ browserPipelineReady: true, browserPipelineReason: "draw" })); throw new Error("zero browser pressure accepted a reason"); }
catch (error) { check(error.code === "invalid_feedback", "zero browser pressure returned the wrong error"); }
try { api.evaluate(sample({ rtpVideoPressureLevel: 1, rtpVideoPressureReason: "network" })); throw new Error("disabled RTP video pressure accepted values"); }
catch (error) { check(error.code === "invalid_feedback", "disabled RTP video pressure returned the wrong error"); }
try { api.evaluate(sample({ rtpVideoReady: true, rtpVideoPressureReason: "decode" })); throw new Error("zero RTP video pressure accepted a reason"); }
catch (error) { check(error.code === "invalid_feedback", "zero RTP video pressure returned the wrong error"); }
`
	command := exec.Command(node, "-e", script)
	command.Dir = "."
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("session health rules failed: %v\n%s", err, output)
	}
}
