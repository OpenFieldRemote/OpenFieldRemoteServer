package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestRTPVideoStatsObserverContract(t *testing.T) {
	modulePayload, err := assets.ReadFile("static/rtp_video_stats.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(modulePayload)
	for _, forbidden := range []string{
		"document", "performance.now", "Date", "fetch(", "WebSocket", "localStorage", "sessionStorage", "indexedDB",
		"trackIdentifier", "decoderImplementation", "ssrc", "candidate", "address", "deviceId", "sessionId",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("RTP video stats pure observer contains forbidden capability or identifier %q", forbidden)
		}
	}
	for _, contract := range []string{
		"const capacity = 8", `"network", "decode", "playout"`, "samples.length < 3",
		"samples.filter(sample => sample.pressureLevel >= threshold).length >= 3", "Object.freeze",
		"[2, 5, 10]", "[20000, 50000, 100000]", "[50000, 100000, 150000]",
	} {
		if !strings.Contains(module, contract) {
			t.Errorf("RTP video stats observer is missing %q", contract)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the RTP video stats observer test")
	}
	script := `
const api = require("./static/rtp_video_stats.js");
const assert = require("node:assert/strict");
function snapshot(overrides = {}) {
  return {
    sampledAtMilliseconds: 1000, effectiveFps: 10, packetsReceived: 100, packetsLost: 0, jitterMicroseconds: 1000,
    framesDecoded: 10, framesDropped: 0, totalDecodeMicroseconds: 10000,
    jitterBufferDelayMicroseconds: 20000, jitterBufferEmittedCount: 10,
    nackCount: 0, pliCount: 0, firCount: 0, powerEfficientDecoder: null, ...overrides,
  };
}
let state = api.initial();
assert.equal(api.capacity, 8);
assert.equal(Object.isFrozen(state) && Object.isFrozen(state.samples), true);
state = api.observe(state, snapshot());
assert.equal(api.summary(state).ready, false);
for (let index = 1; index <= 3; index++) {
  state = api.observe(state, snapshot({
    sampledAtMilliseconds: 1000 + index * 1000, packetsReceived: 100 + index * 90, packetsLost: index * 10,
    jitterMicroseconds: 110000, framesDecoded: 10 + index * 8, framesDropped: index * 2,
    totalDecodeMicroseconds: 10000 + index * 8000, jitterBufferDelayMicroseconds: 20000 + index * 1200000,
    jitterBufferEmittedCount: 10 + index * 8, nackCount: index, powerEfficientDecoder: true,
  }));
}
let result = api.summary(state);
assert.equal(result.ready, true);
assert.equal(result.pressureLevel, 3);
assert.equal(result.pressureReason, "network");
assert.equal(result.sampleCount, 3);
assert.equal(result.powerEfficientDecoder, true);
assert.equal(result.nackCount, 3);
let decode = api.initial();
decode = api.observe(decode, snapshot());
for (let index = 1; index <= 3; index++) decode = api.observe(decode, snapshot({
  sampledAtMilliseconds: 1000 + index * 1000, packetsReceived: 100 + index * 100,
  framesDecoded: 10 + index * 10, totalDecodeMicroseconds: 10000 + index * 1000000,
  jitterBufferDelayMicroseconds: 20000 + index * 20000, jitterBufferEmittedCount: 10 + index * 10,
}));
result = api.summary(decode);
assert.equal(result.pressureLevel, 2);
assert.equal(result.pressureReason, "decode");
let playout = api.initial();
playout = api.observe(playout, snapshot());
for (let index = 1; index <= 3; index++) playout = api.observe(playout, snapshot({
  sampledAtMilliseconds: 1000 + index * 1000, packetsReceived: 100 + index * 100,
  framesDecoded: 10 + index * 19, framesDropped: index, totalDecodeMicroseconds: 10000 + index * 19000,
  jitterBufferDelayMicroseconds: 20000 + index * 1900000, jitterBufferEmittedCount: 10 + index * 19,
}));
result = api.summary(playout);
assert.equal(result.pressureLevel, 2);
assert.equal(result.pressureReason, "playout");
for (let index = 4; index <= 12; index++) state = api.observe(state, snapshot({
  sampledAtMilliseconds: 1000 + index * 1000, packetsReceived: 100 + index * 90, packetsLost: index * 10,
  jitterMicroseconds: 110000, framesDecoded: 10 + index * 8, framesDropped: index * 2,
  totalDecodeMicroseconds: 10000 + index * 8000, jitterBufferDelayMicroseconds: 20000 + index * 1200000,
  jitterBufferEmittedCount: 10 + index * 8, nackCount: index,
}));
assert.equal(state.samples.length, 8);
state = api.observe(state, snapshot({ sampledAtMilliseconds: 14000, packetsReceived: 1, framesDecoded: 1, totalDecodeMicroseconds: 1, jitterBufferDelayMicroseconds: 1, jitterBufferEmittedCount: 1 }));
assert.equal(state.samples.length, 0);
assert.equal(api.summary(state).pressureLevel, 0);
state = api.observe(state, snapshot({ sampledAtMilliseconds: 15000, packetsReceived: 1, framesDecoded: 1, totalDecodeMicroseconds: 1, jitterBufferDelayMicroseconds: 1, jitterBufferEmittedCount: 1 }));
assert.equal(state.samples.length, 0);
assert.throws(() => api.observe(state, { ...snapshot(), ssrc: 7 }), error => error.code === "invalid_snapshot");
assert.throws(() => api.observe(state, snapshot({ jitterMicroseconds: -1 })), error => error.code === "invalid_snapshot");
assert.doesNotThrow(() => api.observe(state, snapshot({ totalDecodeMicroseconds: null })));
assert.throws(() => api.observe(state, snapshot({ framesDecoded: null, totalDecodeMicroseconds: 1 })), error => error.code === "invalid_snapshot");
`
	command := exec.Command(node, "-e", script)
	command.Dir = "."
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("RTP video stats observer failed: %v\n%s", err, output)
	}
}
