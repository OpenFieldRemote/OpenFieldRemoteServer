package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestScreenSnapshotStaysLocalAndRequiresCurrentAuthenticatedFrame(t *testing.T) {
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
		`id="screen-snapshot-status"`, `id="screen-snapshot-download"`, `id="screen-snapshot-copy"`,
		`不会把图片、文件名或时间上传到 Server、Relay、审计或诊断`, `页面内不缓存图片`, `已经下载或复制到操作系统的内容仍由你管理`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("screen snapshot markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`function screenSnapshotContextIsCurrent(sessionID, secureContext)`,
		`state.secure === secureContext && secureContext?.ready`,
		`elements.screen.classList.contains("is-visible")`,
		`elements.screen.toBlob(blob =>`, `blob.type !== "image/png"`, `blob.size > 64 * 1024 * 1024`,
		`navigator.clipboard.write([new window.ClipboardItem({ "image/png": blob })])`,
		`anchor.download = screenSnapshotFilename()`, `state.screenSnapshotOperation = null`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("screen snapshot behavior is missing %q", contract)
		}
	}
	start := strings.Index(app, "async function captureScreenSnapshot(destination)")
	end := strings.Index(app[start:], "\n\tfunction pictureInPictureContextIsCurrent(")
	if start < 0 || end < 0 {
		t.Fatal("cannot isolate screen snapshot implementation")
	}
	implementation := app[start : start+end]
	for _, forbidden := range []string{"fetch(", "state.socket.send", "queueMetadataPayload", "sendBeacon", "localStorage", "indexedDB"} {
		if strings.Contains(implementation, forbidden) {
			t.Errorf("screen snapshot must remain local, found %q", forbidden)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the screen snapshot behavior test")
	}
	behaviorStart := strings.Index(app, "function screenSnapshotContextIsCurrent(sessionID, secureContext)")
	behaviorEnd := strings.Index(app[behaviorStart:], "\n\tfunction pictureInPictureContextIsCurrent(")
	if behaviorStart < 0 || behaviorEnd < 0 {
		t.Fatal("cannot isolate complete screen snapshot behavior")
	}
	behavior := app[behaviorStart : behaviorStart+behaviorEnd]
	script := `
const secureContext = { ready: true };
const state = { sessionID: "session-a", secure: secureContext, sessionCapabilities: ["screen"], screenSnapshotOperation: null, screenSnapshotResult: "" };
const visible = new Set(["is-open", "is-visible"]);
const classList = { contains(value) { return visible.has(value); } };
let encoded = { size: 4096, type: "image/png" };
let delayedEncoder = null;
let downloaded = 0;
let copied = 0;
let revoked = 0;
const elements = {
  session: { classList },
  screen: { width: 1280, height: 720, classList, toBlob(callback, type) { if (type !== "image/png") throw new Error("wrong type"); if (delayedEncoder) delayedEncoder = callback; else callback(encoded); } },
  screenSnapshotDownload: { disabled: true }, screenSnapshotCopy: { disabled: true }, screenSnapshotStatus: { textContent: "" },
};
const window = { ClipboardItem: class { constructor(items) { this.items = items; } } };
const navigator = { clipboard: { async write(items) { if (items.length !== 1 || items[0].items["image/png"] !== encoded) throw new Error("wrong clipboard payload"); copied += 1; } } };
const URL = { createObjectURL(blob) { if (blob !== encoded) throw new Error("wrong download payload"); return "blob:local"; }, revokeObjectURL(url) { if (url !== "blob:local") throw new Error("wrong URL"); revoked += 1; } };
const document = { body: { append() {} }, createElement(kind) { if (kind !== "a") throw new Error("unexpected element"); return { href: "", download: "", hidden: false, click() { downloaded += 1; }, remove() {} }; } };
function toast() {}
` + behavior + `
function check(condition, message) { if (!condition) throw new Error(message); }
(async () => {
  renderScreenSnapshot();
  check(!elements.screenSnapshotDownload.disabled && !elements.screenSnapshotCopy.disabled, "authenticated frame did not enable both explicit actions");
  await captureScreenSnapshot("download");
  await new Promise(resolve => setTimeout(resolve, 0));
  check(downloaded === 1 && revoked === 1 && state.screenSnapshotOperation === null && state.screenSnapshotResult === "PNG 已交给浏览器下载", "local download did not complete and release its object URL");
  await captureScreenSnapshot("clipboard");
  check(copied === 1 && state.screenSnapshotResult === "已复制图像到本机剪贴板", "local image clipboard did not receive the exact PNG");

  delayedEncoder = true;
  const late = captureScreenSnapshot("clipboard");
  await Promise.resolve();
  const finishLate = delayedEncoder;
  state.sessionID = "session-b";
  visible.delete("is-visible");
  finishLate(encoded);
  await late;
  check(copied === 1 && state.screenSnapshotOperation === null, "late encoder crossed the session boundary");

  state.sessionID = "session-a";
  visible.add("is-visible");
  navigator.clipboard = {};
  renderScreenSnapshot();
  check(!elements.screenSnapshotDownload.disabled && elements.screenSnapshotCopy.disabled && elements.screenSnapshotStatus.textContent.includes("下载可用"), "unsupported image clipboard did not preserve the explicit download fallback");
})().catch(error => { console.error(error); process.exit(1); });
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("screen snapshot browser behavior failed: %v\n%s", err, output)
	}
}
