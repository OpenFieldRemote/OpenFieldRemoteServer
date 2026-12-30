package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestWebAudioOpusNegotiationDecodeAndFallback(t *testing.T) {
	payload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(payload)
	codecStart := strings.Index(app, "\tconst audioCodecPCM16 = \"pcm16\";")
	codecEnd := strings.Index(app[codecStart:], "\n\tfunction requestScreenKeyFrame(")
	statusStart := strings.Index(app, "\tfunction acceptAudioCodecStatus(")
	statusEnd := strings.Index(app[statusStart:], "\n\tfunction streamModeLabel(")
	audioStart := strings.Index(app, "\tconst audioSampleRate = 48000;")
	audioEnd := strings.Index(app[audioStart:], "\n\tasync function decryptAudioPayload(")
	if codecStart < 0 || codecEnd < 0 || statusStart < 0 || statusEnd < 0 || audioStart < 0 || audioEnd < 0 {
		t.Fatal("cannot isolate browser Opus codec implementation")
	}
	codecs := app[codecStart : codecStart+codecEnd]
	status := app[statusStart : statusStart+statusEnd]
	audio := app[audioStart : audioStart+audioEnd]
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the browser Opus behavior test")
	}
	script := `
const starts = [];
const metadata = [];
const decodedChunks = [];
const window = { isSecureContext: true };
const state = {
  sessionID: "session-one", sessionCapabilities: ["screen", "audio"], secure: null,
  audioContext: {
    state: "running", currentTime: 1,
    createBuffer(channels, frames) {
      const values = Array.from({ length: channels }, () => new Float32Array(frames));
      return { frames, values, getChannelData(channel) { return values[channel]; } };
    },
    createBufferSource() {
      return { buffer: null, connect() {}, start(at) { starts.push({ at, left: this.buffer.values[0][0], right: this.buffer.values[1][0] }); } };
    },
  },
  audioGain: {}, audioNextAt: 0, audioQueue: [], audioQueueFrames: 0, audioQueueTimer: 0,
  audioCaptureNextFrame: null, audioProtocol: "waiting", audioFramesPlayed: 0, audioFramesDropped: 0,
  audioFramesMissing: 0, audioBufferResyncs: 0, audioRemoteState: "waiting", sessionOperationIssue: null,
  avVideoCaptureFrame: null, avAudioCaptureFrame: null, avVideoClocked: null, avAudioClocked: null,
  avReceiveFrontierSkewMS: null, avMediaClockStatus: "waiting",
  avPlaybackAnchorCaptureFrame: null, avPlaybackAnchorAudioTime: 0, avPlaybackStatus: "waiting",
  avPlaybackSkewMS: null, avPlaybackVideoWaits: 0, avPlaybackBoundedFrames: 0, avPlaybackResyncs: 0,
  diagnostics: { audioCodec: "pcm16", audioCodecFallbackReason: "", audioBitrateProfile: "full", audioBitrateKbps: 128, audioBitrateReason: "selected", audioFECMode: "disabled", audioFECPacketLossPercent: 0 },
};
class FakeAudioData {
  constructor(timestamp) { this.timestamp = timestamp; this.sampleRate = 48000; this.numberOfChannels = 2; this.numberOfFrames = 960; this.closed = false; }
  copyTo(destination, options) { destination.fill(options.planeIndex === 0 ? .25 : .5); }
  close() { this.closed = true; }
}
class FakeAudioDecoder {
  static async isConfigSupported(config) { return { supported: config.codec === "opus" }; }
  constructor(callbacks) { this.callbacks = callbacks; this.state = "unconfigured"; this.decodeQueueSize = 0; this.closed = false; }
  configure(config) { if (config.codec !== "opus") throw new Error("wrong codec"); this.state = "configured"; }
  decode(chunk) { decodedChunks.push(chunk); this.callbacks.output(new FakeAudioData(chunk.timestamp)); }
  close() { this.closed = true; this.state = "closed"; }
}
class FakeEncodedAudioChunk { constructor(input) { Object.assign(this, input); } }
globalThis.AudioDecoder = window.AudioDecoder = FakeAudioDecoder;
globalThis.EncodedAudioChunk = window.EncodedAudioChunk = FakeEncodedAudioChunk;
function updateAudioUI() {}
function renderDiagnostics() {}
function showSessionOperationFailure() {}
function clearSessionOperationFailure() {}
function failSecureSession() {}
function supportsStandardOpusRTP() { return false; }
function resetAudioRTPMedia() {}
async function queueMetadataPayload(context, payload) { if (state.secure !== context) throw new Error("stale"); metadata.push(payload); }
` + codecs + status + audio + `
function check(condition, message) { if (!condition) throw new Error(message); }
function opusPacket(captureFrame, codec = 2) {
  const bytes = new Uint8Array(22);
  bytes.set(Buffer.from("OAP3"), 0);
  const view = new DataView(bytes.buffer);
  view.setUint32(4, 48000); bytes[8] = 2; bytes[9] = codec; view.setUint16(10, 960);
  const frame = BigInt(captureFrame); view.setUint32(12, Number(frame >> 32n)); view.setUint32(16, Number(frame & 0xffffffffn));
  bytes[20] = 0xf8; bytes[21] = 0xff;
  return bytes;
}

(async () => {
  const secure = {
    ready: true, audioCodec: "pcm16", requestedAudioCodec: "pcm16", audioCodecFallbackPending: false,
    audioDecoder: null, audioDecoderPending: new Map(), audioDecoderTimestamp: 0,
  };
  state.secure = secure;
  await negotiateAudioCodec(secure);
  check(metadata.length === 1 && metadata[0].type === "audio_codec" && metadata[0].codec === "opus", "supported Opus was not requested authentically");
  acceptAudioCodecStatus({ type: "audio_codec", sessionId: "session-one", requestedCodec: "opus", codec: "opus", codecReason: "selected" }, secure);
  check(secure.audioDecoder?.state === "configured" && state.diagnostics.audioCodec === "opus", "selected Opus did not configure WebCodecs");
  acceptAudioBitrateStatus({ type: "audio_bitrate", sessionId: "session-one", profile: "constrained", bitrateKbps: 64, reason: "network_loss", fecMode: "enabled", packetLossPercent: 15 }, secure);
  check(state.diagnostics.audioBitrateProfile === "constrained" && state.diagnostics.audioBitrateKbps === 64 &&
    state.diagnostics.audioFECMode === "enabled" && state.diagnostics.audioFECPacketLossPercent === 15,
    "authenticated adaptive bitrate status was not projected");
  try {
    acceptAudioBitrateStatus({ type: "audio_bitrate", sessionId: "session-one", profile: "constrained", bitrateKbps: 96, reason: "network_loss", fecMode: "enabled", packetLossPercent: 15 }, secure);
    throw new Error("mismatched bitrate status accepted");
  } catch (error) { check(error.message.includes("码率状态无效"), "mismatched bitrate status failed for the wrong reason"); }
  try {
    acceptAudioBitrateStatus({ type: "audio_bitrate", sessionId: "session-one", profile: "full", bitrateKbps: 128, reason: "selected", fecMode: "enabled", packetLossPercent: 5 }, secure);
    throw new Error("impossible FEC status accepted");
  } catch (error) { check(error.message.includes("码率状态无效"), "impossible FEC status failed for the wrong reason"); }

  handleAudioPlaintext(opusPacket(48000));
  clearTimeout(state.audioQueueTimer); flushAudioQueue();
  check(decodedChunks.length === 1 && decodedChunks[0].timestamp === 20000 && decodedChunks[0].duration === 20000,
    "Opus WebCodecs timestamps did not advance in 20 ms microsecond units");
  check(starts.length === 1 && starts[0].at === 1.04 && starts[0].left === .25 && starts[0].right === .5, "decoded Opus was not scheduled through the bounded WebAudio queue");
  check(state.audioProtocol === "oap3-opus" && state.audioFramesPlayed === 960, "OAP3 Opus protocol or frame accounting was not retained");

  secure.audioDecoder.decodeQueueSize = 9;
  handleAudioPlaintext(opusPacket(48960));
  await Promise.resolve(); await Promise.resolve();
  check(metadata.at(-1).codec === "pcm16" && secure.audioCodec === "pcm16" && secure.audioDecoder === null,
    "decoder backpressure did not request authenticated PCM fallback and release WebCodecs");
  check(state.diagnostics.audioCodecFallbackReason === "decoder_backpressure", "local decoder fallback reason was lost");

  acceptAudioCodecStatus({ type: "audio_codec", sessionId: "session-one", requestedCodec: "opus", codec: "pcm16", codecReason: "encoder_failed" }, secure);
  check(state.diagnostics.audioCodec === "pcm16" && state.diagnostics.audioCodecFallbackReason === "encoder_failed" &&
    state.diagnostics.audioBitrateKbps === 128, "Agent encoder fallback status was not projected");
  acceptAudioCodecStatus({ type: "audio_codec", sessionId: "session-one", requestedCodec: "opus", codec: "pcm16", codecReason: "encoder_overloaded" }, secure);
  check(state.diagnostics.audioCodecFallbackReason === "encoder_overloaded", "Agent realtime-budget fallback status was not projected");
  handleAudioPlaintext(opusPacket(49920));
  check(state.diagnostics.audioCodec === "pcm16", "an in-flight Opus packet overwrote the authenticated PCM fallback status");
  try {
    acceptAudioCodecStatus({ type: "audio_codec", sessionId: "session-one", requestedCodec: "opus", codec: "pcm16", codecReason: "selected" }, secure);
    throw new Error("invalid codec status accepted");
  } catch (error) { check(error.message.includes("状态无效"), "invalid status failed for the wrong reason"); }
  try { decodeAudioPCM(opusPacket(1, 7)); throw new Error("unknown OAP3 codec accepted"); }
  catch (error) { check(error.message.includes("参数无效"), "unknown OAP3 codec failed for the wrong reason"); }

  metadata.splice(0);
  FakeAudioDecoder.isConfigSupported = () => new Promise(() => {});
  const timeoutSecure = {
    ready: true, audioCodec: "pcm16", requestedAudioCodec: "pcm16", audioCodecFallbackPending: false,
    audioDecoder: null, audioDecoderPending: new Map(), audioDecoderTimestamp: 0,
  };
  state.secure = timeoutSecure;
  state.diagnostics.audioCodecFallbackReason = "";
  await negotiateAudioCodec(timeoutSecure);
  check(metadata.length === 1 && metadata[0].codec === "pcm16",
    "a hanging WebCodecs support probe did not explicitly select mandatory PCM");
  check(state.diagnostics.audioCodecFallbackReason === "decoder_probe_timeout",
    "a hanging WebCodecs support probe did not expose its fixed fallback reason");
})().catch(error => { console.error(error); process.exitCode = 1; });
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("browser Opus behavior contract failed: %v\n%s", err, output)
	}
}
