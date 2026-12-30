package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestWebVideoTransportTelemetryIsBoundToSelectedRTPPath(t *testing.T) {
	payload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(payload)
	resetStart := strings.Index(app, "\tfunction resetScreenRTPMedia(context)")
	resetEnd := strings.Index(app[resetStart:], "\n\tfunction disconnectRTPAudio()")
	acceptStart := strings.Index(app, "\tfunction acceptScreenMediaTransportStatus(payload, context)")
	acceptEnd := strings.Index(app[acceptStart:], "\n\tfunction acceptScreenRTPFrame(payload, context)")
	if resetStart < 0 || resetEnd < 0 || acceptStart < 0 || acceptEnd < 0 {
		t.Fatal("cannot isolate browser video transport telemetry implementation")
	}
	implementation := app[resetStart:resetStart+resetEnd] + "\n" + app[acceptStart:acceptStart+acceptEnd]
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the browser video transport behavior test")
	}
	script := `
const metadata = [];
const context = {
  ready: true, fingerprint: "fingerprint", rtpSelected: false, rtpDescriptors: new Map(),
  videoTransportSubscribedNegotiationID: "", videoTransportReceiverReports: 0,
  videoTransportNacksReceived: 0, videoTransportPLIsReceived: 0,
  videoTransportFIRsReceived: 0, videoTransportPacketsSent: 0,
};
const state = {
  secure: context, sessionID: "session-one", rtcNegotiationID: "neg_1234567890abcdef",
  diagnostics: { screenCodec: "", videoTransportFeedback: false, videoLossPercent: 0, videoJitterMs: 0,
    videoReceiverReports: 0, videoNacksReceived: 0, videoPLIsReceived: 0, videoFIRsReceived: 0,
    videoPacketsSent: 0, videoTargetBitrateKbps: 0 },
};
const elements = { panelTransport: { textContent: "" }, sessionSecurity: { textContent: "" } };
const screenCodecH264 = "h264_annexb";
function validNegotiationID(value) { return /^neg_[A-Za-z0-9]{16}$/.test(value); }
async function queueMetadataPayload(active, value) { if (active !== state.secure) throw new Error("stale"); metadata.push(value); }
function resetRTPVideoStats() {}
function requestScreenKeyFrame() {}
function renderDiagnostics() {}
` + implementation + `
function check(condition, message) { if (!condition) throw new Error(message); }

(async () => {
  acceptScreenMediaTransportStatus({
    type: "screen_media_transport_status", sessionId: "session-one", negotiationId: state.rtcNegotiationID,
    requested: "rtp_h264", selected: "rtp_h264", reason: "selected",
  }, context);
  await Promise.resolve();
  check(context.rtpSelected && metadata.length === 1 && metadata[0].type === "video_transport_subscribe" &&
    metadata[0].telemetryVersion === 1 && metadata[0].negotiationId === state.rtcNegotiationID,
    "selected authenticated video path did not subscribe to bounded telemetry");
  acceptVideoTransportStatus({
    type: "video_transport", sessionId: "session-one", negotiationId: state.rtcNegotiationID, telemetryVersion: 1,
    receiverReports: 2, lossPercent: 7, jitterMs: 14, nacksReceived: 3, plisReceived: 4,
    firsReceived: 1, packetsSent: 100, targetBitrateKbps: 8000,
  }, context);
  check(state.diagnostics.videoTransportFeedback && state.diagnostics.videoLossPercent === 7 &&
    state.diagnostics.videoJitterMs === 14 && state.diagnostics.videoPLIsReceived === 4 &&
    state.diagnostics.videoTargetBitrateKbps === 8000, "bounded RTCP telemetry was not projected");
  try {
    acceptVideoTransportStatus({
      type: "video_transport", sessionId: "session-one", negotiationId: state.rtcNegotiationID, telemetryVersion: 1,
      receiverReports: 1, lossPercent: 1, jitterMs: 1, nacksReceived: 2, plisReceived: 3,
      firsReceived: 0, packetsSent: 99, targetBitrateKbps: 7000,
    }, context);
    throw new Error("counter regression accepted");
  } catch (error) { check(error.message.includes("计数回退"), "counter regression failed for the wrong reason"); }
  acceptScreenMediaTransportStatus({
    type: "screen_media_transport_status", sessionId: "session-one", negotiationId: state.rtcNegotiationID,
    requested: "rtp_h264", selected: "data_channel", reason: "rtp_write_failed",
  }, context);
  check(!context.rtpSelected && !state.diagnostics.videoTransportFeedback &&
    context.videoTransportSubscribedNegotiationID === "", "fallback retained video RTCP telemetry");
})().catch(error => { console.error(error); process.exitCode = 1; });
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("browser video transport telemetry contract failed: %v\n%s", err, output)
	}
}

func TestVideoTransportTelemetryDoesNotEnterExportContracts(t *testing.T) {
	payload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(payload)
	for _, required := range []string{
		`type: "video_transport_subscribe"`, `payload?.type === "video_transport"`,
		`Object.keys(payload).sort().join(",") !== exactKeys`, `id="panel-video-transport"`,
	} {
		if required == `id="panel-video-transport"` {
			html, readErr := assets.ReadFile("static/index.html")
			if readErr != nil || !strings.Contains(string(html), required) {
				t.Fatalf("video transport UI contract missing %q", required)
			}
			continue
		}
		if !strings.Contains(source, required) {
			t.Fatalf("video transport telemetry contract missing %q", required)
		}
	}
	copyStart := strings.Index(source, "\tasync function copyDiagnosticsSummary()")
	if copyStart < 0 {
		t.Fatal("cannot isolate copied diagnostics contract")
	}
	copyEnd := strings.Index(source[copyStart:], "\n\tfunction ")
	if copyEnd < 0 {
		t.Fatal("cannot find copied diagnostics contract boundary")
	}
	if strings.Contains(source[copyStart:copyStart+copyEnd], "videoTransport") {
		t.Fatal("video transport telemetry entered the copied diagnostics contract")
	}
}
