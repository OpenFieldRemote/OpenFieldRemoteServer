package webui

import (
	"os/exec"
	"testing"
)

func TestHostedFileLanguages(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	script := `
const fs = require("node:fs");
const assert = require("node:assert/strict");
global.window = globalThis;
require("./static/web_language.js");
const {set, t} = openFieldLanguage;
const source = fs.readFileSync("./static/app.js", "utf8");
const block = (a,b) => {
  const start = source.indexOf("function " + a + "(");
  const end = source.indexOf("function " + b + "(", start);
  assert(start >= 0 && end > start);
  return source.slice(start,end);
};
const state = {fileTransferQueueActive:{name:"report.bin"}};
const elements = {fileProgressLabel:{},fileProgressBar:{}};
const ui = new Function("hosted","state","elements",
  block("formatFileSize","validQueuedFileTransferTask") +
  block("updateFileProgress","clearFileTransfer") +
  "return {fileFailureLabel,fileTransferTaskLabel,updateFileProgress};"
)(true,state,elements);
const nodes = new Map();
const card = {querySelector(selector) {
  if (!nodes.has(selector)) nodes.set(selector, {firstChild:{}});
  return nodes.get(selector);
}};
const label = card.querySelector("label[for=file-upload]");
const labelText = label.firstChild;
const labels = new Set(), limits = new Set(), errors = new Set();
for (const locale of ["zh-CN","zh-TW","en","ja","ko","de","es","fr"]) {
  set(locale,false);
  localizeWebFiles(t,card);
  assert.equal(label.firstChild,labelText);
  assert.match(labelText.nodeValue,/\S/);
  assert.match(card.querySelector("p").textContent,/Inbox.*Outbox.*64/);
  assert.match(card.querySelector("#files-refresh").textContent,/Outbox/);
  labels.add(card.querySelector("#files-download-all").textContent);
  for (const key of ["files","filesDirect","filesConnecting","filesRelay","filesTurn","filesNoLimit","filesQuota"]) {
    assert.match(t(key),/\S/);
    assert.notEqual(t(key),key);
  }
  assert.match(t("filesTurn"),/TURN/);
  limits.add(t("filesRelay"));
  errors.add(ui.fileFailureLabel("queue_duplicate"));
  assert.equal(ui.fileFailureLabel("raw response"),ui.fileFailureLabel("files_unavailable"));
  assert.match(ui.fileTransferTaskLabel("download-directory"),/ZIP/);
  ui.updateFileProgress("正在下载 report.bin",1024,4096,"Downloading…");
  assert.match(elements.fileProgressLabel.textContent,/report\.bin/);
  if (locale !== "zh-CN") assert.match(elements.fileProgressLabel.textContent,/1\.0 KiB \/ 4\.0 KiB/);
  assert.equal(elements.fileProgressBar.value,1024);
  assert.equal(elements.fileProgressBar.max,4096);
}
for (const strings of [labels,limits,errors]) assert.equal(strings.size,8);
set("en",false);
assert.equal(t("filesRelay"),"Relay · File rate limit");
assert.equal(t("filesNoLimit"),"Relay · No file rate cap");
assert.equal(ui.fileFailureLabel("file_too_large"),"File exceeds 64 MiB");
`
	if output, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("hosted file localization: %v\n%s", err, output)
	}
}
