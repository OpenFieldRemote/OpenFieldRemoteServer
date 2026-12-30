package webui

import (
	"os/exec"
	"testing"
)

func TestHostedLanguages(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	script := `
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const navigator = {languages:["it", "zh-HK", "en"]};
const saved = new Map();
const storage = {
  getItem: key => saved.get(key),
  setItem: (key, value) => saved.set(key, value),
  removeItem: key => saved.delete(key)
};
function load(localStorage) {
  const window = {};
  vm.runInNewContext(fs.readFileSync("./static/web_language.js", "utf8"), {window, navigator, localStorage});
  return window.openFieldLanguage;
}
const api = load(storage);
assert.equal(api.choice(),"system");
assert.equal(api.locale(),"zh-TW");
assert.equal(api.mailLocale(),"zh-CN");
for (const [tag, locale] of [["zh-Hant","zh-TW"],["zh-Hans-HK","zh-CN"],["zh_MO","zh-TW"],["zh-SG","zh-CN"],["en-GB","en"],["ko-KR","ko"],["it-IT","en"]]) {
  navigator.languages=[tag];
  assert.equal(api.locale(),locale);
}
const choices = [...api.options().matchAll(/value="([^"]+)"/g)].map(match => match[1]);
assert.deepEqual(choices, ["system","zh-CN","zh-TW","en","ja","ko","de","es","fr"]);
const languages = new Set();
for (const tag of choices.slice(1)) {
  api.set(tag);
  assert.equal(load(storage).locale(), tag);
  assert.equal(api.mailLocale(), tag.startsWith("zh") ? "zh-CN" : "en-US");
  languages.add(api.t("语言","Language"));
  assert.match(api.t("已发送到 {1}","Sent to {1}","$&{2}"),/\$&\{2\}/);
  assert.match(api.t("在线 {1} · 离线 {2}", "{1} online · {2} offline", 15, 41),/15.*41/);
}
assert.equal(languages.size, 8);
api.set("system");
assert.equal(saved.size,0);
api.set("de",false);
assert.equal(api.locale(),"de");
assert.equal(saved.size,0);
api.set("constructor");
assert.equal(api.choice(),"system");
const blocked = load();
blocked.set("ja");
assert.equal(blocked.t("语言","Language"),"言語");
assert.equal(blocked.t("未翻译","Missing"),"Missing");
blocked.set("zh-TW");
assert.equal(blocked.t("未翻译","Missing"),"未翻译");
`
	if output, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("hosted language selection: %v\n%s", err, output)
	}
}
