package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestWebAudioRTPSelectionAndFallback(t *testing.T) {
	payload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(payload)
	start := strings.Index(app, "\tfunction supportsStandardOpusRTP()")
	end := strings.Index(app[start:], "\n\tasync function requestScreenMediaTransport(")
	if start < 0 || end < 0 {
		t.Fatal("cannot isolate browser Opus RTP implementation")
	}
	implementation := app[start : start+end]
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the browser Opus RTP behavior test")
	}
	script := `
const audioCodecOpus = "opus";
const metadata = [];
let connected = 0;
let disconnected = 0;
let decoderConfigured = 0;
const receiver = { getCapabilities(kind) { return kind === "audio" ? { codecs: [
  { mimeType: "audio/opus", clockRate: 48000, channels: 2 },
] } : { codecs: [] }; } };
const window = { RTCRtpReceiver: receiver };
globalThis.RTCRtpReceiver = receiver;
const source = { connect() { connected += 1; }, disconnect() { disconnected += 1; } };
const context = {
  ready: true, audioCodec: "opus", audioRTPSelected: false, audioRTPRequestedNegotiationID: "",
  audioTransportSubscribedNegotiationID: "", audioTransportReceiverReports: 0,
  audioTransportNacksReceived: 0, audioTransportPacketsSent: 0,
};
const pc = { connectionState: "connected" };
const state = {
  rtc: pc, secure: context, rtcSDPVerified: true, rtcNegotiationID: "neg_1234567890abcdef",
  sessionID: "session-one", sessionCapabilities: ["screen", "audio"], rtcAudioStreamSource: null,
  audioContext: { state: "running", createMediaStreamSource() { return source; } }, audioGain: {},
  audioProtocol: "waiting", audioRemoteState: "waiting", diagnostics: {
    audioCodec: "opus", audioCodecFallbackReason: "", audioTransportFeedback: false,
    audioLossPercent: 0, audioJitterMs: 0, audioReceiverReports: 0, audioNacksReceived: 0, audioPacketsSent: 0,
  },
};
const elements = { rtpAudio: { srcObject: {} } };
function validNegotiationID(value) { return /^neg_[A-Za-z0-9]{16}$/.test(value); }
async function queueMetadataPayload(active, value) { if (active !== state.secure) throw new Error("stale"); metadata.push(value); }
function closeAudioDecoder() {}
function resetAudioJitterBuffer() {}
function updateAudioUI() {}
function configureAudioDecoder() { decoderConfigured += 1; return true; }
async function requestPCMCodecFallback() { throw new Error("unexpected PCM fallback"); }
` + implementation + `
function check(condition, message) { if (!condition) throw new Error(message); }

(async () => {
  check(supportsStandardOpusRTP(), "standard stereo Opus capability was not recognized");
  await requestAudioMediaTransport(pc, context);
  check(metadata.length === 1 && metadata[0].type === "audio_media_transport" && metadata[0].requested === "rtp_opus" &&
    metadata[0].negotiationId === state.rtcNegotiationID, "authenticated RTP selection was not requested");
  acceptAudioMediaTransportStatus({
    type: "audio_media_transport_status", sessionId: "session-one", negotiationId: state.rtcNegotiationID,
    requested: "rtp_opus", selected: "rtp_opus", reason: "selected",
  }, context);
  check(context.audioRTPSelected && connected === 1 && state.audioProtocol === "rtp-opus" && state.audioRemoteState === "receiving",
    "selected RTP audio was not connected through the existing gain node");
  check(metadata.length === 2 && metadata[1].type === "audio_transport_subscribe" && metadata[1].telemetryVersion === 1 &&
    metadata[1].negotiationId === state.rtcNegotiationID, "authenticated RTCP telemetry was not subscribed");
  acceptAudioTransportStatus({
    type: "audio_transport", sessionId: "session-one", negotiationId: state.rtcNegotiationID, telemetryVersion: 1,
    receiverReports: 2, lossPercent: 7, jitterMs: 14, nacksReceived: 3, packetsSent: 100,
  }, context);
  check(state.diagnostics.audioTransportFeedback && state.diagnostics.audioLossPercent === 7 &&
    state.diagnostics.audioJitterMs === 14 && state.diagnostics.audioNacksReceived === 3,
    "bounded RTCP telemetry was not projected");
  try {
    acceptAudioTransportStatus({
      type: "audio_transport", sessionId: "session-one", negotiationId: state.rtcNegotiationID, telemetryVersion: 1,
      receiverReports: 1, lossPercent: 1, jitterMs: 1, nacksReceived: 2, packetsSent: 99,
    }, context);
    throw new Error("counter regression accepted");
  } catch (error) { check(error.message.includes("计数回退"), "counter regression failed for the wrong reason"); }

  acceptAudioMediaTransportStatus({
    type: "audio_media_transport_status", sessionId: "session-one", negotiationId: state.rtcNegotiationID,
    requested: "rtp_opus", selected: "data_channel", reason: "rtp_write_failed",
  }, context);
  check(!context.audioRTPSelected && disconnected === 1 && decoderConfigured === 1 &&
    state.diagnostics.audioCodecFallbackReason === "rtp_write_failed" && !state.diagnostics.audioTransportFeedback,
    "RTP failure did not select bounded OAP3 fallback and clear RTCP telemetry");
  acceptAudioMediaTransportStatus({
    type: "audio_media_transport_status", sessionId: "session-one", negotiationId: state.rtcNegotiationID,
    requested: "rtp_opus", selected: "data_channel", reason: "rtp_sender_stalled",
  }, context);
  check(state.diagnostics.audioCodecFallbackReason === "rtp_sender_stalled",
    "RTP sender deadline did not select the explicit bounded fallback reason");
  acceptAudioMediaTransportStatus({
    type: "audio_media_transport_status", sessionId: "session-one", negotiationId: state.rtcNegotiationID,
    requested: "rtp_opus", selected: "data_channel", reason: "rtp_writer_budget_exhausted",
  }, context);
  check(state.diagnostics.audioCodecFallbackReason === "rtp_writer_budget_exhausted",
    "occupied RTP writer budget did not select the explicit bounded fallback reason");
  try {
    acceptAudioMediaTransportStatus({
      type: "audio_media_transport_status", sessionId: "session-one", negotiationId: state.rtcNegotiationID,
      requested: "rtp_opus", selected: "data_channel", reason: "rtp_write_failed", nativeError: "secret",
    }, context);
    throw new Error("unknown field accepted");
  } catch (error) { check(error.message.includes("状态无效"), "unknown field failed for the wrong reason"); }
})().catch(error => { console.error(error); process.exitCode = 1; });
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("browser Opus RTP behavior contract failed: %v\n%s", err, output)
	}
}
