package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestWebScreenPipelineTelemetryIsStrictAndContentFree(t *testing.T) {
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
		`id="panel-pipeline-stages"`, `id="panel-native-flow"`, `id="panel-source-pacing"`, "端点流水线", "原生流状态", "源端媒体节奏",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("screen pipeline markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`if (payload?.type === "screen_pipeline")`, `function normalizeScreenPipelineStatus(payload, diagnostics, sessionID)`,
		`function subscribeScreenPipeline(context)`, `type: "screen_pipeline_subscribe", sessionId: state.sessionID, telemetryVersion: 3`,
		`Object.keys(payload).sort().join(",") !== expectedKeys`, `payload.sampleCount <= diagnostics.pipelineSampleCount`,
		`payload.sourceEncodedFrames <= diagnostics.sourceEncodedFrames`, `sourcePacingActive: false`, `sourceObservedKbps: 0`,
		`payload.nativeDroppedFrames < diagnostics.pipelineNativeDroppedFrames`, `pipelineStageModel: ""`, `pipelineCaptureBackend: ""`,
		`schema: "openfield-diagnostics-v19"`, `captureBackend:`, `pipelineProcessingMs:`, `nativeDroppedFrames:`, `streamRestarts:`,
		`sourceEncodedBytes:`, `sourceObservedKbps:`, `sourcePaceDelayMs:`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("screen pipeline browser contract is missing %q", contract)
		}
	}

	start := strings.Index(app, "\tfunction normalizeScreenPipelineStatus(payload, diagnostics, sessionID)")
	endRelative := strings.Index(app[start:], "\n\n\tfunction acceptScreenPipelineStatus(payload)")
	if start < 0 || endRelative <= 0 {
		t.Fatal("cannot isolate screen pipeline status validator")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the screen pipeline browser contract test")
	}
	script := `
"use strict";
` + app[start:start+endRelative] + `
function check(condition, message) { if (!condition) throw new Error(message); }
const empty = {
  pipelineStageModel: "", pipelineCaptureBackend: "", pipelineSampleCount: 0, pipelineNativeDroppedFrames: 0, pipelineStreamRestarts: 0,
	sourceEncodedFrames: 0, sourceEncodedBytes: 0, sourcePacedFrames: 0,
};
const split = {
  type: "screen_pipeline", sessionId: "session-one", stageModel: "native_split", captureBackend: "windows_desktop_duplication", sampleCount: 1,
  captureMicroseconds: 2100, transformMicroseconds: 4300, encodeMicroseconds: 8700, pipelineMicroseconds: 22000,
  nativeDroppedFrames: 3, streamRestarts: 1,
	sourcePacingActive: true, sourceTargetKbps: 1000, sourceEncodedFrames: 10, sourceEncodedBytes: 250000,
	sourceObservedKbps: 980, sourceRateReady: true, sourcePacedFrames: 2, sourceDelayMicroseconds: 20000,
};
const adopted = normalizeScreenPipelineStatus(split, empty, "session-one");
check(adopted.pipelineStageModel === "native_split" && adopted.pipelineCaptureBackend === "windows_desktop_duplication" && adopted.pipelineCaptureMicroseconds === 2100 &&
  adopted.pipelineNativeDroppedFrames === 3 && adopted.sourceEncodedBytes === 250000 && adopted.sourceObservedKbps === 980,
	"valid split pipeline status was not adopted");
const previous = { ...empty, ...adopted };
const next = { ...split, sampleCount: 5, nativeDroppedFrames: 4, streamRestarts: 2, sourceEncodedFrames: 14, sourceEncodedBytes: 350000, sourcePacedFrames: 3 };
check(normalizeScreenPipelineStatus(next, previous, "session-one").pipelineSampleCount === 5, "monotonic pipeline update failed");
let rejected = 0;
for (const payload of [
  { ...next, sampleCount: 1 },
  { ...next, nativeDroppedFrames: 2 },
	{ ...next, sampleCount: 6, captureBackend: "windows_gdi", streamRestarts: 1 },
	{ ...next, stageModel: "aggregate_only", captureMicroseconds: 0, transformMicroseconds: 0, encodeMicroseconds: 0, nativeDroppedFrames: 0, streamRestarts: 0 },
  { ...next, encodeMicroseconds: 30000001 },
	{ ...next, sourceEncodedFrames: 9 },
	{ ...next, sourcePacingActive: false, sourceTargetKbps: 1000 },
	{ ...next, sourceRateReady: false, sourceObservedKbps: 1 },
  { ...next, frameName: "forbidden" },
  { ...next, sessionId: "session-two" },
]) { try { normalizeScreenPipelineStatus(payload, previous, "session-one"); } catch { rejected += 1; } }
check(rejected === 10, "stale, malformed, cross-session, backend, or source pacing status was accepted");
const switched = { ...next, sampleCount: 6, captureBackend: "windows_gdi", streamRestarts: 3 };
check(normalizeScreenPipelineStatus(switched, previous, "session-one").pipelineCaptureBackend === "windows_gdi",
  "capture backend transition with a restart was rejected");
const aggregate = {
	type: "screen_pipeline", sessionId: "session-one", stageModel: "aggregate_only", captureBackend: "linux_external", sampleCount: 1,
  captureMicroseconds: 0, transformMicroseconds: 0, encodeMicroseconds: 0, pipelineMicroseconds: 1000,
  nativeDroppedFrames: 0, streamRestarts: 0,
	sourcePacingActive: false, sourceTargetKbps: 0, sourceEncodedFrames: 1, sourceEncodedBytes: 1000,
	sourceObservedKbps: 0, sourceRateReady: false, sourcePacedFrames: 0, sourceDelayMicroseconds: 0,
};
check(normalizeScreenPipelineStatus(aggregate, empty, "session-one").pipelineTotalMicroseconds === 1000,
  "aggregate-only backend was not represented honestly");
try { normalizeScreenPipelineStatus({ ...aggregate, captureMicroseconds: 1 }, empty, "session-one"); }
catch { rejected += 1; }
check(rejected === 11, "aggregate-only status smuggled a split stage");
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("screen pipeline browser contract failed: %v\n%s", err, output)
	}
}
