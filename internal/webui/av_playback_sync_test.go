package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestWebAVPlaybackCoordinatorWaitsAndRejectsStaleSession(t *testing.T) {
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appPayload)
	start := strings.Index(app, "\tconst audioSampleRate = 48000;")
	if start < 0 {
		t.Fatal("cannot find browser A/V playback coordinator")
	}
	end := strings.Index(app[start:], "\n\tfunction addAudioFrames(")
	resetStart := strings.Index(app, "\tfunction resetAudioJitterBuffer(")
	if resetStart < 0 {
		t.Fatal("cannot find browser audio buffer reset")
	}
	resetEnd := strings.Index(app[resetStart:], "\n\tfunction decodeAudioPCM(")
	stopStart := strings.Index(app, "\tfunction stopAudioPlayback()")
	if stopStart < 0 {
		t.Fatal("cannot find browser audio stop")
	}
	stopEnd := strings.Index(app[stopStart:], "\n\tfunction updateAudioUI()")
	if end < 0 || resetEnd < 0 || stopEnd < 0 {
		t.Fatal("cannot isolate browser A/V playback coordinator")
	}
	coordinator := app[start : start+end]
	reset := app[resetStart : resetStart+resetEnd]
	stop := app[stopStart : stopStart+stopEnd]
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the browser A/V playback test")
	}
	script := `
const state = {
  audioContext: { state: "running", currentTime: 10 }, secure: null,
  avVideoCaptureFrame: null, avAudioCaptureFrame: null, avVideoClocked: null, avAudioClocked: null,
  avReceiveFrontierSkewMS: null, avMediaClockStatus: "waiting",
  avPlaybackAnchorCaptureFrame: null, avPlaybackAnchorAudioTime: 0, avPlaybackStatus: "waiting",
  avPlaybackSkewMS: null, avPlaybackVideoWaits: 0, avPlaybackBoundedFrames: 0, avPlaybackResyncs: 0,
  audioGain: {}, audioQueueTimer: 0, audioQueue: [], audioQueueFrames: 0, audioCaptureNextFrame: null,
  audioNextAt: 0, audioProtocol: "oap2", audioFramesPlayed: 1, audioFramesDropped: 2,
  audioFramesMissing: 3, audioBufferResyncs: 4, audioRemoteState: "receiving",
};
function closeAudioDecoder() {}
function disconnectRTPAudio() {}
` + coordinator + reset + stop + `
function check(condition, message) { if (!condition) throw new Error(message); }

(async () => {
  const session = {};
  state.secure = session;
  const startAt = synchronizeAudioPlayback(480000n, 10.04, 10);
  check(startAt === 10.04, "audio-master anchor changed the normal target lead");
  const waits = [];
  globalThis.setTimeout = (callback, milliseconds) => {
    waits.push(milliseconds);
    state.audioContext.currentTime += milliseconds / 1000;
    callback();
    return waits.length;
  };
  const aligned = await alignAVVideoPlayback(480000n, session);
  check(aligned, "current session frame was rejected");
  check(waits.length === 1 && waits[0] === 40, "video did not wait for its mapped audio presentation time");
  completeAVVideoPlayback(aligned.plan, aligned.audioContext.currentTime);
  check(state.avPlaybackStatus === "active" && state.avPlaybackSkewMS === 0, "post-wait playback skew was not measured");

  const bounded = await alignAVVideoPlayback(528000n, session);
  check(bounded, "bounded future frame was rejected");
  completeAVVideoPlayback(bounded.plan, bounded.audioContext.currentTime);
  check(waits.at(-1) === 80 && state.avPlaybackStatus === "bounded" && state.avPlaybackSkewMS === -920,
    "future frame was not released by the 80 ms latency bound");

  state.audioContext.state = "suspended";
  check(planAVVideoPlayback(480000n, state.audioContext.currentTime) === null && state.avPlaybackStatus === "inactive",
    "suspended audio incorrectly delayed the remote screen");
  state.audioContext.state = "running";

  const staleSession = {};
  state.audioContext.currentTime = 10;
  globalThis.setTimeout = (callback, milliseconds) => {
    state.audioContext.currentTime += milliseconds / 1000;
    state.secure = staleSession;
    callback();
    return 99;
  };
  check(!await alignAVVideoPlayback(480000n, session), "frame from a replaced session survived the playback wait");

  let closes = 0;
  state.audioContext = { state: "running", close() { closes += 1; return Promise.resolve(); } };
  state.audioGain = {}; state.audioQueue = [{}]; state.audioQueueFrames = 960; state.audioQueueTimer = 7;
  state.avVideoCaptureFrame = 1n; state.avAudioCaptureFrame = 2n; state.avPlaybackAnchorCaptureFrame = 1n;
  stopAudioPlayback();
  await Promise.resolve();
  check(closes === 1 && state.audioContext === null && state.audioGain === null, "audio revocation did not close and detach WebAudio");
  check(state.audioQueue.length === 0 && state.audioQueueFrames === 0 && state.audioProtocol === "waiting" && state.audioRemoteState === "waiting",
    "audio revocation retained queued media state");
  check(state.avVideoCaptureFrame === null && state.avAudioCaptureFrame === null && state.avPlaybackAnchorCaptureFrame === null &&
    state.avPlaybackVideoWaits === 0 && state.avPlaybackBoundedFrames === 0 && state.avPlaybackResyncs === 0,
    "audio revocation retained A/V clock or playback state");
})().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("browser A/V playback coordinator failed: %v\n%s", err, output)
	}
}
