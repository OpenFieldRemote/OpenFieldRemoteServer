package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestWebFileTransferQueueContractsAreEmbedded(t *testing.T) {
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	stylesPayload, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	app, index, styles := string(appPayload), string(indexPayload), string(stylesPayload)
	for _, contract := range []string{
		`id="file-upload" type="file" multiple`, `id="files-download-all"`, `id="file-transfer-queue"`,
		`id="file-queue-clear"`, `id="file-queue-resume"`, `最多显式排入 16 项`, `单项失败会暂停后续`,
		`每项仍独立使用自己的摘要、身份绑定续传、确认与提交`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("web transfer queue markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`const maxFileTransferQueueTasks = 16`, `function enqueueFileTransferTasks(`, `function startNextFileTransferTask(`,
		`state.fileTransferQueuePaused = true`, `queueMicrotask(() => { void startNextFileTransferTask(); })`,
		`function clearWaitingFileTransfers(`, `function resumeFileTransferQueue(`, `function resetFileTransferQueue(`,
		`queue_full: { title: "文件队列已满"`, `queue_duplicate: { title: "文件任务已在队列中"`,
		`elements.fileUpload.addEventListener("change", event => enqueueSelectedFiles(event.target.files))`,
		`elements.directoryUpload.addEventListener("click", chooseDirectoryUpload)`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("web transfer queue behavior is missing %q", contract)
		}
	}
	if strings.Contains(index, `id="file-upload" type="file" hidden`) {
		t.Error("file picker regressed to a single-file input")
	}
	for _, contract := range []string{
		`.clipboard-actions button,`, `.clipboard-actions label {`, `min-height: 44px;`,
		`.file-list .file-row button {`, `.file-transfer-task {`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("mobile transfer queue styling is missing %q", contract)
		}
	}

	start := strings.Index(app, "function fileTransferTaskKey(")
	end := strings.Index(app[start:], "\n\tfunction renderRemoteFiles(")
	if start < 0 || end < 0 {
		t.Fatal("cannot isolate the browser transfer queue coordinator")
	}
	segment := app[start : start+end]
	cancelStart := strings.Index(app, "async function cancelFileTransfer(")
	cancelEnd := strings.Index(app[cancelStart:], "\n\tfunction failSecureSession(")
	if cancelStart < 0 || cancelEnd < 0 {
		t.Fatal("cannot isolate browser transfer queue cancellation")
	}
	cancellation := app[cancelStart : cancelStart+cancelEnd]
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the browser transfer queue test")
	}
	script := `
const maxTransferFileSize = 64 * 1024 * 1024;
const maxFileTransferQueueTasks = 16;
const maxFileTransferQueueResults = 8;
const events = [];
const issues = [];
const elements = { fileTransferQueue: null, fileUpload: { value: "selected" } };
const state = {
  sessionCapabilities: ["files"], secure: { ready: true }, fileTransfer: null,
  fileTransferQueue: [], fileTransferQueueActive: null, fileTransferQueueResults: [],
  fileTransferQueuePaused: false, fileTransferQueueSequence: 0,
  remoteFiles: [], remoteDirectories: [],
};
function validTransferFileName(value) { return typeof value === "string" && /^[A-Za-z0-9_.-]{1,180}$/u.test(value); }
function formatFileSize(value) { return String(value); }
function updateFilesUI() { events.push({ update: true }); }
function renderRemoteFiles() { events.push({ render: true }); }
function clearSessionOperationFailure(scope) { events.push({ clear: scope }); }
function showSessionOperationFailure(scope, code) { issues.push([scope, code]); }
function updateFileProgress(label, value, size) { events.push({ progress: [label, value, size] }); }
function toast(message) { events.push({ toast: message }); }
async function sendFileControl(payload) { events.push({ sent: payload }); }
function clearFileTransfer() { state.fileTransfer = null; finishFileTransferQueueTask("failed"); }
function currentFileResumeContext() { return { deviceID: "device", fingerprint: "fingerprint" }; }
async function beginFileUpload(source, task) { events.push({ begin: task.name }); state.fileTransfer = { source, task }; }
async function beginDirectoryUpload(source, task) { events.push({ begin: task.name }); state.fileTransfer = { source, task }; }
async function beginFileDownload(source, task) { events.push({ begin: task.name }); state.fileTransfer = { source, task }; }
async function beginDirectoryDownload(source, task) { events.push({ begin: task.name }); state.fileTransfer = { source, task }; }
` + segment + cancellation + `
function file(name, size = 7) { return { name, size, async arrayBuffer() { return new ArrayBuffer(size); } }; }
function upload(name, size = 7) { const source = file(name, size); return { kind: "upload-file", name, size, source }; }
function check(value, message) { if (!value) throw new Error(message); }
async function tick() { await new Promise(resolve => setTimeout(resolve, 0)); }
function finish(outcome) { state.fileTransfer = null; finishFileTransferQueueTask(outcome); }
(async () => {
  check(enqueueFileTransferTasks([upload("a.bin"), upload("b.bin")]), "valid batch was rejected");
  await tick();
  check(state.fileTransferQueueActive?.name === "a.bin" && state.fileTransferQueue.length === 1, "first task was not the sole active task");
  check(events.filter(event => event.begin).map(event => event.begin).join(",") === "a.bin", "more than one task started concurrently");

  finish("completed");
  await tick();
  check(state.fileTransferQueueActive?.name === "b.bin" && state.fileTransferQueue.length === 0, "success did not advance exactly one task");
  check(events.filter(event => event.begin).map(event => event.begin).join(",") === "a.bin,b.bin", "second task start order changed");
  check(state.fileTransferQueueResults[0].outcome === "completed" && !("source" in state.fileTransferQueueResults[0]), "result retained source content/handle");

  finish("failed");
  check(state.fileTransferQueuePaused && !state.fileTransferQueueActive, "failure did not pause the queue");
  check(enqueueFileTransferTasks([upload("c.bin")]), "enqueue while paused was rejected");
  await tick();
  check(!state.fileTransferQueueActive && state.fileTransferQueue[0]?.name === "c.bin", "paused queue started implicitly");
  resumeFileTransferQueue();
  await tick();
  check(state.fileTransferQueueActive?.name === "c.bin", "explicit resume did not start the next task");

  const beforeDuplicate = state.fileTransferQueue.length;
	const sequenceBeforeDuplicate = state.fileTransferQueueSequence;
  check(!enqueueFileTransferTasks([upload("d.bin"), upload("d.bin")]), "duplicate batch was accepted");
	check(state.fileTransferQueue.length === beforeDuplicate && state.fileTransferQueueSequence === sequenceBeforeDuplicate && issues.at(-1)?.[1] === "queue_duplicate", "duplicate batch partially committed");
  finish("cancelled");
  await tick();

  const invalid = [upload("ok.bin"), upload("huge.bin", maxTransferFileSize + 1)];
	const sequenceBeforeInvalid = state.fileTransferQueueSequence;
  check(!enqueueFileTransferTasks(invalid), "oversized batch was accepted");
	check(state.fileTransferQueue.length === 0 && !state.fileTransferQueueActive && state.fileTransferQueueSequence === sequenceBeforeInvalid && issues.at(-1)?.[1] === "file_too_large", "invalid batch partially committed");

  const tooMany = Array.from({ length: 17 }, (_, index) => upload("q" + index + ".bin"));
  check(!enqueueFileTransferTasks(tooMany), "queue limit was bypassed");
  check(state.fileTransferQueue.length === 0 && issues.at(-1)?.[1] === "queue_full", "queue limit partially committed tasks");

  const localTask = { ...upload("local.bin"), id: 901, cancelRequested: false };
  state.fileTransferQueueActive = localTask;
  state.fileTransferQueue = [
    { ...upload("later-a.bin"), id: 902, cancelRequested: false },
    { ...upload("later-b.bin"), id: 903, cancelRequested: false },
  ];
  clearWaitingFileTransfers();
  check(state.fileTransferQueueActive === localTask && state.fileTransferQueue.length === 0, "clearing waiting tasks cancelled the active task");
  check(state.fileTransferQueueResults.filter(result => result.outcome === "removed").length === 2, "waiting task removal was not explicit");
  await cancelFileTransfer();
  check(!state.fileTransferQueueActive && state.fileTransferQueueResults[0].outcome === "cancelled", "local preprocessing cancellation did not finish only the active task");

  const networkTask = { ...upload("network.bin"), id: 904, cancelRequested: false };
  state.fileTransferQueueActive = networkTask;
  state.fileTransfer = { direction: "upload", transferID: "transfer-network", name: networkTask.name, size: 7, offset: 0, cancelRequested: false };
  await cancelFileTransfer();
  check(state.fileTransfer.cancelRequested && events.at(-1)?.sent?.type === "file_cancel", "active network task did not request exact cancellation");
  state.fileTransfer = null;
  state.fileTransferQueueActive = null;

  const secretSource = file("secret.bin");
  check(enqueueFileTransferTasks([{ kind: "upload-file", name: secretSource.name, size: secretSource.size, source: secretSource }]), "final task rejected");
  await tick();
  resetFileTransferQueue();
  check(state.fileTransferQueue.length === 0 && !state.fileTransferQueueActive && state.fileTransferQueueResults.length === 0, "session reset retained queue state");
})().catch(error => { console.error(error); process.exit(1); });
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("browser transfer queue contract failed: %v\n%s", err, output)
	}
}
