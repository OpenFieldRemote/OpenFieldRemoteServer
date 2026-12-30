package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestWebAudioOAP2JitterBuffer(t *testing.T) {
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appPayload)
	sequenceStart := strings.Index(app, "\tfunction acceptAudioSequence(")
	sequenceEnd := strings.Index(app[sequenceStart:], "\n\tfunction pinnedDeviceKey(")
	audioStart := strings.Index(app, "\tconst audioSampleRate = 48000;")
	audioEnd := strings.Index(app[audioStart:], "\n\tasync function decryptAudioPayload(")
	if sequenceStart < 0 || sequenceEnd < 0 || audioStart < 0 || audioEnd < 0 {
		t.Fatal("cannot isolate browser OAP2 jitter coordinator")
	}
	sequence := app[sequenceStart : sequenceStart+sequenceEnd]
	audio := app[audioStart : audioStart+audioEnd]
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the browser OAP2 jitter test")
	}
	script := `
const screenWindowMask = (1n << 64n) - 1n;
const audioCodecPCM16 = "pcm16";
const audioCodecOpus = "opus";
const starts = [];
const state = {
  audioContext: {
    state: "running", currentTime: 1,
    createBuffer(channels, frames) {
      const values = Array.from({ length: channels }, () => new Float32Array(frames));
      return { frames, getChannelData(channel) { return values[channel]; }, values };
    },
    createBufferSource() {
      return { buffer: null, connect() {}, start(at) { starts.push({ at, first: this.buffer.values[0][0], frames: this.buffer.frames }); } };
    },
  },
  audioGain: {}, audioNextAt: 0, audioQueue: [], audioQueueFrames: 0, audioQueueTimer: 0,
  audioCaptureNextFrame: null, audioProtocol: "waiting", audioFramesPlayed: 0, audioFramesDropped: 0,
  audioFramesMissing: 0, audioBufferResyncs: 0, audioRemoteState: "waiting", sessionOperationIssue: null,
  avVideoCaptureFrame: null, avAudioCaptureFrame: null, avVideoClocked: null, avAudioClocked: null,
  avReceiveFrontierSkewMS: null, avMediaClockStatus: "waiting",
  avPlaybackAnchorCaptureFrame: null, avPlaybackAnchorAudioTime: 0, avPlaybackStatus: "waiting",
  avPlaybackSkewMS: null, avPlaybackVideoWaits: 0, avPlaybackBoundedFrames: 0, avPlaybackResyncs: 0,
};
function updateAudioUI() {}
function decodeAudioStatus() { return "audio_unknown"; }
function showSessionOperationFailure() {}
function clearSessionOperationFailure() {}
function configureAudioDecoder() { return false; }
async function requestPCMCodecFallback() {}
` + sequence + audio + `
function check(condition, message) { if (!condition) throw new Error(message); }
function packet(magic, captureFrame, frames, sample) {
  const header = 20;
  const bytes = new Uint8Array(header + frames * 4);
  bytes.set(Buffer.from(magic), 0);
  const view = new DataView(bytes.buffer);
  view.setUint32(4, 48000); bytes[8] = 2; bytes[9] = 2; view.setUint16(10, frames);
  const value = BigInt(captureFrame);
  view.setUint32(12, Number(value >> 32n)); view.setUint32(16, Number(value & 0xffffffffn));
  for (let index = 0; index < frames; index += 1) {
    view.setInt16(header + index * 4, sample, true); view.setInt16(header + index * 4 + 2, sample, true);
  }
  return bytes;
}
function flushNow() { clearTimeout(state.audioQueueTimer); flushAudioQueue(); }

const replay = { audioHighest: 0, audioSeen: 0n };
check(acceptAudioSequence(replay, 10), "highest sequence rejected");
check(acceptAudioSequence(replay, 8), "bounded out-of-order sequence rejected");
check(!acceptAudioSequence(replay, 8), "duplicate sequence accepted");
check(!acceptAudioSequence(replay, -54), "sequence outside replay window accepted");

const later = packet("OAP2", 1960, 960, 200);
const earlier = packet("OAP2", 1000, 960, 100);
playAudioPCM(later); playAudioPCM(earlier); flushNow();
check(starts.length === 2 && starts[0].first < starts[1].first, "capture-frame sorting failed");
check(starts[0].at === 1.04 && starts[1].at === 1.06, "target lead or contiguous scheduling changed");
check(state.audioFramesMissing === 0 && state.audioFramesDropped === 0, "contiguous reorder reported loss");
check(state.avPlaybackAnchorCaptureFrame === 1000n && state.avPlaybackAnchorAudioTime === 1.04, "audio playback anchor did not retain source time");

const alignedVideo = planAVVideoPlayback(1960n, 1.04);
check(alignedVideo && Math.abs(alignedVideo.waitMilliseconds - 20) < .000001 && !alignedVideo.bounded, "video was not aligned to the audio-master clock");
completeAVVideoPlayback(alignedVideo, 1.06);
check(state.avPlaybackStatus === "active" && state.avPlaybackSkewMS === 0, "aligned video did not report zero playback skew");
const boundedVideo = planAVVideoPlayback(6760n, 1.06);
check(boundedVideo && boundedVideo.waitMilliseconds === 80 && boundedVideo.bounded, "future video wait was not bounded at 80 ms");
completeAVVideoPlayback(boundedVideo, 1.14);
check(state.avPlaybackStatus === "bounded" && state.avPlaybackSkewMS === -20 && state.avPlaybackBoundedFrames === 1, "bounded early release was not explicit");
const lateVideo = planAVVideoPlayback(1000n, 1.2);
completeAVVideoPlayback(lateVideo, 1.2);
check(state.avPlaybackStatus === "late" && state.avPlaybackSkewMS === 160 && state.avPlaybackBoundedFrames === 2, "late video was presented as synchronized");

playAudioPCM(packet("OAP2", 3880, 960, 300)); flushNow();
check(state.audioFramesMissing === 960, "exact capture-frame gap was not measured");
check(Math.abs(starts[2].at - 1.1) < .000001, "small gap did not preserve clock silence");

playAudioPCM(packet("OAP2", 3880, 960, 300)); flushNow();
check(state.audioFramesDropped === 960 && starts.length === 3, "late duplicate was not dropped");

state.audioContext.currentTime = 2;
playAudioPCM(packet("OAP2", 480000, 960, 400)); flushNow();
check(state.audioBufferResyncs >= 1 && starts.at(-1).at === 2.04, "large discontinuity did not rebase the bounded buffer");

state.audioContext.currentTime = 2.5;
const resyncsBeforeRegression = state.audioBufferResyncs;
playAudioPCM(packet("OAP2", 100, 960, 450)); flushNow();
check(state.audioBufferResyncs > resyncsBeforeRegression && starts.at(-1).at === 2.54, "capture-clock epoch regression did not rebase the bounded buffer");

observeAVMediaClock("video", 1000n); observeAVMediaClock("audio", 1960n);
check(state.avMediaClockStatus === "ready" && state.avReceiveFrontierSkewMS === 20, "common A/V frontier offset was not measured");
check(avMediaClockLabel().includes("+20 ms") && avMediaClockLabel().includes("音频较新"), "A/V offset label lost sign or direction");
observeAVMediaClock("audio", 1000000n);
check(state.avMediaClockStatus === "discontinuity" && state.avReceiveFrontierSkewMS === null, "large A/V clock discontinuity was presented as normal skew");
observeAVMediaClock("video", null);
check(state.avMediaClockStatus === "unclocked", "unclocked screen was presented as a shared clock");
resetAVMediaClock();
check(state.avMediaClockStatus === "waiting" && state.avVideoCaptureFrame === null && state.avAudioCaptureFrame === null, "A/V clock reset retained session state");

try { decodeAudioPCM(packet("OAP1", 0, 2, 500)); throw new Error("OAP1 accepted"); }
catch (error) { check(error.message.includes("格式无效"), "OAP1 returned the wrong error"); }

resetAudioJitterBuffer(true); observeAVMediaClock("video", 1000n);
const heldAudio = synchronizeAudioPlayback(10216n, 4.04, 4);
check(Math.abs(heldAudio - 4.12) < .000001, "initial audio hold did not cap at 80 ms while video caught up");
check(state.avPlaybackVideoWaits === 0 && state.avPlaybackBoundedFrames === 0 && state.avPlaybackResyncs === 0, "playback counters survived a full reset");
planAVVideoPlayback(1000000n, 4);
check(state.avPlaybackStatus === "discontinuity" && state.avPlaybackSkewMS === null, "playback clock discontinuity was not rejected");
planAVVideoPlayback(null, 4);
check(state.avPlaybackStatus === "unclocked" && state.avPlaybackAnchorCaptureFrame === null, "unclocked video retained a playback anchor");

const malformed = packet("OAP2", 1, 2, 1).slice(0, -1);
try { decodeAudioPCM(malformed); throw new Error("malformed OAP2 accepted"); }
catch (error) { check(error.message.includes("参数无效"), "malformed OAP2 returned the wrong error"); }
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("browser OAP2 jitter contract failed: %v\n%s", err, output)
	}
}
