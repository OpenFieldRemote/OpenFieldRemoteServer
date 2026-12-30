package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestBrowserPipelineObserverContract(t *testing.T) {
	modulePayload, err := assets.ReadFile("static/browser_pipeline.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(modulePayload)
	for _, forbidden := range []string{
		"document", "performance.now", "Date", "fetch(", "WebSocket", "localStorage", "sessionStorage", "indexedDB", "crypto", "setTimeout",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("browser pipeline pure observer contains forbidden ambient capability %q", forbidden)
		}
	}
	for _, contract := range []string{
		"const capacity = 16", `"jpeg", "h264_webcodecs", "h264_rtp"`, "recent.length < 3", "levels.filter(level => level >= threshold).length >= 3",
		"sample.totalMicroseconds < sample.avWaitMicroseconds + sample.drawMicroseconds", `sample.path === "h264_rtp"`, "Object.freeze",
	} {
		if !strings.Contains(module, contract) {
			t.Errorf("browser pipeline observer is missing %q", contract)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the browser pipeline observer test")
	}
	script := `
const api = require("./static/browser_pipeline.js");
const assert = require("node:assert/strict");
function sample(overrides = {}) {
  return { path: "jpeg", effectiveFps: 10, decodeMicroseconds: 10000, avWaitMicroseconds: 0, drawMicroseconds: 1000, totalMicroseconds: 12000, ...overrides };
}
let state = api.initial();
assert.equal(api.capacity, 16);
assert.equal(Object.isFrozen(state) && Object.isFrozen(state.samples), true);
assert.deepEqual(api.summary(state), {
  ready: false, path: "", sampleCount: 0, decodeSampleCount: 0,
  averageDecodeMicroseconds: null, peakDecodeMicroseconds: null,
  averageAVWaitMicroseconds: null, peakAVWaitMicroseconds: null,
  averageDrawMicroseconds: null, peakDrawMicroseconds: null,
  averageTotalMicroseconds: null, peakTotalMicroseconds: null,
  pressureLevel: 0, pressureReason: "",
});
for (let index = 0; index < 2; index++) state = api.observe(state, sample({ decodeMicroseconds: 80000, totalMicroseconds: 82000 }));
assert.equal(api.summary(state).ready, false);
assert.equal(api.summary(state).pressureLevel, 0);
state = api.observe(state, sample({ decodeMicroseconds: 80000, totalMicroseconds: 82000 }));
let result = api.summary(state);
assert.equal(result.ready, true);
assert.equal(result.pressureLevel, 1);
assert.equal(result.pressureReason, "decode");
for (let index = 0; index < 20; index++) state = api.observe(state, sample({ decodeMicroseconds: 160000, totalMicroseconds: 162000 }));
result = api.summary(state);
assert.equal(state.samples.length, 16);
assert.equal(result.pressureLevel, 3);
assert.equal(result.averageDecodeMicroseconds, 160000);
let levelTwo = api.initial();
for (let index = 0; index < 3; index++) levelTwo = api.observe(levelTwo, sample({ decodeMicroseconds: 99000, totalMicroseconds: 101000 }));
assert.equal(api.summary(levelTwo).pressureLevel, 2);
state = api.observe(state, sample({ path: "h264_webcodecs", decodeMicroseconds: 5000, drawMicroseconds: 80000, totalMicroseconds: 86000 }));
assert.equal(state.path, "h264_webcodecs");
assert.equal(state.samples.length, 1);
for (let index = 0; index < 2; index++) state = api.observe(state, sample({ path: "h264_webcodecs", decodeMicroseconds: 5000, drawMicroseconds: 80000, totalMicroseconds: 86000 }));
result = api.summary(state);
assert.equal(result.pressureLevel, 1);
assert.equal(result.pressureReason, "draw");
state = api.observe(state, sample({ path: "h264_rtp", decodeMicroseconds: null, drawMicroseconds: 1000, totalMicroseconds: 2000 }));
result = api.summary(state);
assert.equal(result.path, "h264_rtp");
assert.equal(result.decodeSampleCount, 0);
assert.equal(result.averageDecodeMicroseconds, null);
assert.equal(Object.isFrozen(result), true);
assert.throws(() => api.observe(state, { ...sample({ path: "h264_rtp", decodeMicroseconds: null }), sessionId: "forbidden" }), error => error.code === "invalid_sample");
assert.throws(() => api.observe(state, sample({ totalMicroseconds: 1 })), error => error.code === "invalid_sample");
assert.throws(() => api.observe(state, sample({ path: "h264_rtp", decodeMicroseconds: 1 })), error => error.code === "invalid_sample");
`
	command := exec.Command(node, "-e", script)
	command.Dir = "."
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("browser pipeline observer failed: %v\n%s", err, output)
	}
}
