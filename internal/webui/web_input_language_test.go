package webui

import (
	"os/exec"
	"testing"
)

func TestHostedInputLanguage(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	script := `
const fs = require("node:fs");
const assert = require("node:assert/strict");
const source = fs.readFileSync("./static/app.js", "utf8");
function block(start, end) {
  const i = source.indexOf(start), j = source.indexOf(end, i);
  assert(i >= 0 && j > i);
  return source.slice(i, j);
}
global.window = globalThis;
require("./static/web_language.js");
const elements = {clipboardStatus:{}};
const state = {mode:"control",remoteInputPauseKnown:true,remoteInputPaused:true};
const labels = new Function("hosted", "elements", "state",
  block("function keyChordPresets(", "function updateKeyChordUI(") +
  block("function reportClipboardError(", "async function decryptClipboardPayload(") +
  "return {keyChordPresets, inputUnavailableLabel, reportClipboardError, reportLocalClipboardError};"
)(true, elements, state);
const mac = labels.keyChordPresets("darwin");
assert(mac.some(p => p.codes.join() === "MetaLeft,KeyQ" && p.label.includes("Q")));
for (const platform of ["darwin","windows","linux",""]) {
  const chords = labels.keyChordPresets(platform);
  assert(!chords.some(p => p.codes.join() === "ControlLeft,AltLeft,KeyT"));
  assert(!chords.some(p => /[\u4e00-\u9fff]/.test(p.label)));
}
const translations = new Set();
for (const lang of ["zh-CN","zh-TW","en","ja","ko","de","es","fr"]) {
  openFieldLanguage.set(lang);
  assert.equal(labels.inputUnavailableLabel(true),openFieldLanguage.t("被控端已暂停输入","Input paused"));
  labels.reportLocalClipboardError();
  translations.add(elements.clipboardStatus.textContent);
}
assert.equal(translations.size,8);
openFieldLanguage.set("en");
labels.reportClipboardError("clipboard_invalid_text");
assert.match(elements.clipboardStatus.textContent,/32 KiB/);
labels.reportClipboardError("clipboard_host_unavailable");
assert.equal(elements.clipboardStatus.textContent,"Remote clipboard unavailable");
labels.reportClipboardError("clipboard_local_unavailable");
assert.equal(elements.clipboardStatus.textContent,"Clipboard action failed");
`
	if output, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("hosted input language: %v\n%s", err, output)
	}
}
