package webui

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRTCFrameWindowIsBoundedAndExecutable(t *testing.T) {
	payload, err := assets.ReadFile("static/rtc_frame_window.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(payload)
	for _, forbidden := range []string{
		"fetch(", "WebSocket", "XMLHttpRequest", "EventSource", "localStorage", "sessionStorage", "indexedDB",
		"document.", "location.", "navigator.", "crypto.", "innerHTML", "outerHTML", "eval(", "Function(",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("RTC frame window contains network, storage, DOM, crypto, or execution primitive %q", forbidden)
		}
	}
	for _, contract := range []string{
		"maxIncompleteFrames = 8", "maxReservedBytes = 32 * 1024 * 1024", "frameTimeoutMilliseconds = 1500",
		"maxPendingPayloads = 8", "maxPendingPayloadBytes = 32 * 1024 * 1024", "createPayloadQueue",
		"chunkPayloadBytes = 16 * 1024", "maxFrameBytes = 16 * 1024 * 1024", "uint32HalfRange = 0x80000000",
		"isNewerFrameID", "exactChunkLength", "markApplied", "superseded", "pressure",
	} {
		if !strings.Contains(module, contract) {
			t.Errorf("RTC frame window contract is missing %q", contract)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the RTC frame window executable contract")
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	modulePath := filepath.Join(filepath.Dir(source), "static", "rtc_frame_window.js")
	script := `
const api = require(process.argv[1]);
function check(value, message) { if (!value) throw new Error(message); }
check(Object.isFrozen(api), "module API is mutable");
check(api.maxIncompleteFrames === 8 && api.maxReservedBytes === 32 * 1024 * 1024, "public bounds changed");
check(api.frameTimeoutMilliseconds === 1500 && api.maxFrameBytes === 16 * 1024 * 1024, "time/frame bounds changed");
check(api.exactChunkLength(0, 2, 16385) === 16384 && api.exactChunkLength(1, 2, 16385) === 1, "exact chunk geometry failed");
check(api.exactChunkLength(0, 2, 1) === 0, "impossible chunk count accepted");
check(api.isNewerFrameID(0, 0xffffffff) && !api.isNewerFrameID(0xffffffff, 0), "uint32 wrap ordering failed");
check(!api.isNewerFrameID(0x80000000, 0), "ambiguous half-range ordering accepted");

let nextTimer = 1;
const timers = new Map();
const drops = [];
const window = api.create({
  setTimeout(fn, milliseconds) { check(milliseconds === 1500, "wrong timeout"); const id = nextTimer++; timers.set(id, fn); return id; },
  clearTimeout(id) { timers.delete(id); },
  onDrop(drop) { check(Object.isFrozen(drop), "drop event is mutable"); drops.push(drop); },
});
check(window && Object.isFrozen(window), "frame window API is invalid");

const first = new Uint8Array(16384); first.fill(0x41);
const last = new Uint8Array([0x42]);
check(window.push({frameID:10,index:1,count:2,total:16385,payload:last}).status === "pending", "out-of-order tail rejected");
check(window.push({frameID:10,index:1,count:2,total:16385,payload:last}).status === "duplicate", "duplicate chunk accepted twice");
const complete = window.push({frameID:10,index:0,count:2,total:16385,payload:first});
check(complete.status === "complete" && complete.ciphertext.length === 16385 && complete.ciphertext[0] === 0x41 && complete.ciphertext[16384] === 0x42, "frame assembly failed");
check(window.snapshot().incompleteFrames === 0 && window.snapshot().reservedBytes === 0, "completed reservation leaked");

for (let id = 20; id < 29; id += 1) window.push({frameID:id,index:0,count:2,total:16385,payload:first});
check(window.snapshot().incompleteFrames === 8, "frame-count bound failed");
check(drops.filter(drop => drop.reason === "pressure").length === 1 && drops.some(drop => drop.frameID === 20), "oldest frame was not evicted at count pressure");
window.clear();

const hugeTotal = 16 * 1024 * 1024;
window.push({frameID:40,index:0,count:1024,total:hugeTotal,payload:first});
window.push({frameID:41,index:0,count:1024,total:hugeTotal,payload:first});
window.push({frameID:42,index:0,count:1024,total:hugeTotal,payload:first});
check(window.snapshot().reservedBytes === 32 * 1024 * 1024 && window.snapshot().incompleteFrames === 2, "aggregate reservation bound failed");
check(drops.some(drop => drop.reason === "pressure" && drop.frameID === 40), "aggregate pressure did not evict oldest frame");
window.clear();

window.push({frameID:50,index:0,count:2,total:16385,payload:first});
window.push({frameID:52,index:0,count:2,total:16385,payload:first});
check(window.markApplied(51), "applied watermark rejected");
check(window.snapshot().incompleteFrames === 1 && window.snapshot().latestApplied === 51, "applied watermark did not supersede only older work");
check(window.push({frameID:50,index:0,count:2,total:16385,payload:first}).status === "stale", "stale frame was reallocated");
check(!window.markApplied(49), "applied watermark moved backwards");
window.clear();
check(window.markApplied(0xffffffff) && window.markApplied(0), "applied watermark did not cross uint32 wrap");
window.clear();

window.push({frameID:60,index:0,count:2,total:16385,payload:first});
check(timers.size === 1, "timeout was not scheduled");
[...timers.values()][0]();
check(window.snapshot().incompleteFrames === 0 && drops.some(drop => drop.reason === "timeout" && drop.frameID === 60), "timeout did not release reservation");
window.push({frameID:70,index:0,count:2,total:16385,payload:first});
check(window.push({frameID:70,index:0,count:3,total:32769,payload:first}).status === "invalid", "inconsistent frame metadata survived");
check(drops.some(drop => drop.reason === "inconsistent" && drop.frameID === 70), "inconsistent frame was not reported");
check(window.push({frameID:80,index:0,count:1,total:1,payload:new Uint8Array(2)}).status === "invalid", "invalid chunk length was accepted");
window.clear();
check(window.snapshot().incompleteFrames === 0 && window.snapshot().reservedBytes === 0 && window.snapshot().latestApplied === null && timers.size === 0, "clear did not erase state");

(async () => {
  let releaseFirst;
  const firstGate = new Promise(resolve => { releaseFirst = resolve; });
  const consumed = [];
  const pressures = [];
  const payloadQueue = api.createPayloadQueue({
    async consume(value, metadata) { consumed.push(metadata.id); if (metadata.id === 0) await firstGate; check(value instanceof Uint8Array, "payload identity changed"); },
    onPressure(event) { check(Object.isFrozen(event), "pressure event is mutable"); pressures.push(event); },
  });
  check(payloadQueue && Object.isFrozen(payloadQueue), "payload queue API is invalid");
  check(payloadQueue.push(new Uint8Array(1), 0, {id:-1}).status === "invalid", "zero-size payload accepted");
  payloadQueue.push(new Uint8Array(1), 1, {id:0});
  for (let id = 1; id <= 8; id += 1) payloadQueue.push(new Uint8Array(1), 1, {id});
  check(payloadQueue.snapshot().active && payloadQueue.snapshot().pendingPayloads === 8, "pending payload count was not bounded behind active consumer");
  const pressureResult = payloadQueue.push(new Uint8Array(1), 1, {id:9});
  check(pressureResult.dropped === 8 && payloadQueue.snapshot().pendingPayloads === 1, "payload count pressure did not retain only newest work");
  check(pressures.length === 1 && pressures[0].dropped === 8, "payload count pressure was not reported");
  releaseFirst();
  await new Promise(resolve => setImmediate(resolve));
  await new Promise(resolve => setImmediate(resolve));
  check(consumed.join(",") === "0,9" && !payloadQueue.snapshot().active, "payload queue did not preserve sequential active/newest processing");

  let releaseBytes;
  const byteGate = new Promise(resolve => { releaseBytes = resolve; });
  const byteConsumed = [];
  const bytePressures = [];
  const byteQueue = api.createPayloadQueue({
    async consume(_value, metadata) { byteConsumed.push(metadata.id); if (metadata.id === 0) await byteGate; },
    onPressure(event) { bytePressures.push(event); },
  });
  const declared = 16 * 1024 * 1024;
  byteQueue.push(new Uint8Array(1), declared, {id:0});
  byteQueue.push(new Uint8Array(1), declared, {id:1});
  byteQueue.push(new Uint8Array(1), declared, {id:2});
  const bytePressure = byteQueue.push(new Uint8Array(1), declared, {id:3});
  check(bytePressure.dropped === 2 && byteQueue.snapshot().pendingBytes === declared, "payload byte pressure did not retain only newest work");
  check(bytePressures.length === 1 && bytePressures[0].dropped === 2, "payload byte pressure was not reported");
  check(byteQueue.clear() === 1 && byteQueue.snapshot().pendingBytes === 0, "payload clear did not release pending bytes");
  releaseBytes();
  await new Promise(resolve => setImmediate(resolve));
  check(byteConsumed.join(",") === "0", "cleared payload was consumed");
})().catch(error => { console.error(error); process.exitCode = 1; });
`
	command := exec.Command(node, "-e", script, modulePath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("RTC frame window executable contract failed: %v\n%s", err, output)
	}
}

func TestRTCFrameWindowIsIntegratedBeforeViewerApplication(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	index, app := string(indexPayload), string(appPayload)
	moduleIndex := strings.Index(index, `<script src="/rtc_frame_window.js" defer></script>`)
	appIndex := strings.Index(index, `<script src="/app.js" defer></script>`)
	if moduleIndex < 0 || appIndex < 0 || moduleIndex > appIndex {
		t.Fatal("RTC frame window is not loaded before app.js")
	}
	for _, contract := range []string{
		"rtcFrameWindow: null", "createRTCFrameWindow", "window.OpenFieldRTCFrameWindow?.create",
		`result?.status === "complete"`, "enqueueScreenPayload(result.ciphertext, result.frameID)",
		"item.frameWindow?.markApplied(item.rtcFrameID)", `"webrtc-reassembly-pressure"`, "state.rtcFrameWindow?.clear()",
		"createPayloadQueue", "screenTransportEpoch: 0", "state.screenTransportEpoch !== item.transportEpoch",
		"state.screenPayloadQueue?.clear()", `"screen-decode-pressure"`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("RTC frame window integration contract is missing %q", contract)
		}
	}
	if strings.Contains(app, "rtcFrames: new Map()") || strings.Contains(app, "state.rtcFrames") || strings.Contains(app, "screenQueue: Promise.resolve()") {
		t.Fatal("legacy unbounded RTC frame map remains in Viewer")
	}
}
