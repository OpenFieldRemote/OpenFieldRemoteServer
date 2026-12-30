package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestWebScreenOFS2MediaClock(t *testing.T) {
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appPayload)
	start := strings.Index(app, "\tconst screenFrameHeaderSize = 64;")
	end := strings.Index(app[start:], "\n\tasync function decodeJPEG(")
	if start < 0 || end < 0 {
		t.Fatal("cannot isolate browser OFS2 decoder")
	}
	decoder := app[start : start+end]
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the browser OFS2 media-clock test")
	}
	script := `
const sequenceBase = 0x100000000;
` + decoder + `
function check(condition, message) { if (!condition) throw new Error(message); }
function frame(version, clocked, captureFrame = 0n) {
  const header = 64;
  const bytes = new Uint8Array(header + 4);
  bytes.set([79, 70, 83, 50], 0); bytes[4] = version; bytes[5] = 1;
  bytes[6] = 1; bytes[7] = clocked ? 1 : 0;
  const view = new DataView(bytes.buffer);
  view.setUint32(12, 1); view.setUint32(20, 1); view.setUint32(24, 0);
  [100, 80, 0, 0, 100, 80].forEach((value, index) => view.setUint32(32 + index * 4, value));
  view.setUint32(56, Number(captureFrame >> 32n));
  view.setUint32(60, Number(captureFrame & 0xffffffffn));
  bytes.set([0xff, 0xd8, 0xff, 0xd9], header);
  return bytes;
}

const mediaFrame = (1n << 60n) + 7n;
const current = decodeScreenFrame(frame(6, true, mediaFrame));
check(current.clocked && current.captureFrame === mediaFrame, "OFS2 v6 lost its 64-bit media clock");
check(current.data.length === 4 && current.codec === "jpeg", "OFS2 v6 shifted the codec payload");

const unclocked = decodeScreenFrame(frame(6, false));
check(!unclocked.clocked && unclocked.captureFrame === 0n, "OFS2 v6 unclocked frame changed");

for (const version of [3, 4, 5, 7]) {
  try { decodeScreenFrame(frame(version, false)); throw new Error("OFS2 v" + version + " accepted"); }
  catch (error) { check(error.message.includes("格式无效"), "OFS2 v" + version + " returned the wrong error"); }
}

const unknownFlag = frame(6, true, 1n); unknownFlag[7] = 0x80;
try { decodeScreenFrame(unknownFlag); throw new Error("unknown v6 flag accepted"); }
catch (error) { check(error.message.includes("格式无效"), "unknown v6 flag returned the wrong error"); }

const unflaggedClock = frame(6, true, 1n); unflaggedClock[7] = 0;
try { decodeScreenFrame(unflaggedClock); throw new Error("unflagged v6 media clock accepted"); }
catch (error) { check(error.message.includes("媒体时钟无效"), "unflagged v6 clock returned the wrong error"); }

function multiFrame() {
  const first = new Uint8Array([0xff, 0xd8, 0xff, 0xd9]);
  const second = new Uint8Array([0xff, 0xd8, 0x01, 0xff, 0xd9]);
  const bytes = new Uint8Array(64 + 4 + 20 + first.length + 20 + second.length);
  bytes.set([79, 70, 83, 50], 0); bytes[4] = 6; bytes[6] = 3;
  const view = new DataView(bytes.buffer);
  view.setUint32(12, 2); view.setUint32(20, 1);
  [100, 80, 1, 2, 89, 68].forEach((value, index) => view.setUint32(32 + index * 4, value));
  let offset = 64; view.setUint32(offset, 2); offset += 4;
  for (const [patch, jpeg] of [
    [[1, 2, 10, 10], first],
    [[70, 50, 20, 20], second],
  ]) {
    patch.forEach((value, index) => view.setUint32(offset + index * 4, value));
    view.setUint32(offset + 16, jpeg.length); offset += 20;
    bytes.set(jpeg, offset); offset += jpeg.length;
  }
  return bytes;
}
const multi = decodeScreenFrame(multiFrame());
check(multi.codec === "jpeg" && multi.data === null && multi.patches.length === 2, "OFS2 v6 multi-patch bundle was not decoded atomically");
check(multi.patches[1].x === 70 && multi.patches[1].data.length === 5, "OFS2 v6 patch metadata shifted");
const trailingBundle = new Uint8Array(multiFrame().length + 1); trailingBundle.set(multiFrame());
try { decodeScreenFrame(trailingBundle); throw new Error("multi-patch trailing byte accepted"); }
catch (error) { check(error.message.includes("并集无效"), "multi-patch trailing byte returned the wrong error"); }
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("browser OFS2 media-clock contract failed: %v\n%s", err, output)
	}
}
