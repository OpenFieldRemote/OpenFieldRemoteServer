package webui

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/nativeauthscope"
)

func TestNativeHandoffIntentModuleIsPureClosedAndLoadedBeforeApplication(t *testing.T) {
	payload, err := assets.ReadFile("static/native_handoff_intent.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(payload)
	for _, forbidden := range []string{
		"fetch(", "XMLHttpRequest", "WebSocket", "document.", "navigator.", "location.", "history.",
		"localStorage", "sessionStorage", "indexedDB", "pollToken", "Cookie", "Authorization",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("native handoff intent module contains forbidden authority %q", forbidden)
		}
	}
	for _, contract := range []string{
		`"account-status", "devices", "port-forward", "terminal", "wake-targets", "wake"`,
		`const intentKeys = "deviceId,name,port,targetId,version"`,
		`openfield-native-intent-v1\n${operation}\n${JSON.stringify(canonicalIntent)}`,
		`subtle.digest("SHA-256", payload)`, `canonicalBase64URL(expected, 32)`,
		`value: Object.freeze({ valid, digest, verify })`,
	} {
		if !strings.Contains(module, contract) {
			t.Errorf("native handoff intent module is missing %q", contract)
		}
	}
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	index := string(indexPayload)
	moduleAt := strings.Index(index, `<script src="/native_handoff_intent.js" defer></script>`)
	applicationAt := strings.Index(index, `<script src="/app.js" defer></script>`)
	if moduleAt < 0 || applicationAt < 0 || moduleAt > applicationAt {
		t.Fatal("native handoff intent verifier must load before app.js")
	}
}

func TestNativeHandoffIntentDigestMatchesGoForEveryOperation(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the native handoff intent executable contract")
	}
	targetID := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 16))
	operations := []string{
		"account-status", "devices", "port-forward", "terminal", "wake-targets", "wake",
		"power-shutdown", "power-restart", "files-list", "file-get", "file-put",
		"directories-list", "directory-get", "directory-put",
	}
	type fixture struct {
		Operation string                 `json:"operation"`
		Intent    nativeauthscope.Intent `json:"intent"`
		Digest    string                 `json:"digest"`
	}
	fixtures := make([]fixture, 0, len(operations))
	for _, operation := range operations {
		intent := nativeauthscope.Intent{Version: nativeauthscope.IntentVersion}
		if operation != "account-status" && operation != "devices" {
			intent.DeviceID = "studio-mac"
		}
		switch operation {
		case "port-forward":
			intent.Port = 22
		case "wake":
			intent.TargetID = targetID
		case "file-get", "file-put", "directory-get", "directory-put":
			intent.Name = "季度报告-最终版.txt"
		}
		digest, err := nativeauthscope.DigestIntent(operation, intent)
		if err != nil {
			t.Fatalf("digest %s: %v", operation, err)
		}
		fixtures = append(fixtures, fixture{Operation: operation, Intent: intent, Digest: digest})
	}
	payload, err := json.Marshal(fixtures)
	if err != nil {
		t.Fatal(err)
	}
	fixturePath := filepath.Join(t.TempDir(), "fixtures.json")
	if err := os.WriteFile(fixturePath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	script := `
"use strict";
const assert = require("node:assert/strict");
const {webcrypto} = require("node:crypto");
const fs = require("node:fs");
require("./static/native_handoff_intent.js");
const api = globalThis.OpenFieldNativeHandoffIntent;
assert.ok(Object.isFrozen(api));
(async () => {
  const fixtures = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  for (const fixture of fixtures) {
    assert.equal(api.valid(fixture.operation, fixture.intent), true, fixture.operation);
    assert.equal(await api.digest(fixture.operation, fixture.intent, webcrypto.subtle), fixture.digest, fixture.operation);
    assert.equal(await api.verify(fixture.operation, fixture.intent, fixture.digest, webcrypto.subtle), true, fixture.operation);
    const changed = fixture.digest.slice(0, -1) + (fixture.digest.endsWith("A") ? "B" : "A");
    assert.equal(await api.verify(fixture.operation, fixture.intent, changed, webcrypto.subtle), false, fixture.operation);
    assert.equal(await api.verify(fixture.operation, fixture.intent, fixture.digest, null), false, fixture.operation);
  }
  assert.equal(api.valid("file-get", {version:1,deviceId:"studio-mac",port:0,name:".openfield-upload-private",targetId:""}), false);
  assert.equal(api.valid("file-get", {version:1,deviceId:"studio-mac",port:0,name:"../private",targetId:""}), false);
  assert.equal(api.valid("file-get", {version:1,deviceId:"studio-mac",port:0,name:"ok",targetId:"",localPath:"/private"}), false);
  assert.equal(api.valid("wake", {version:1,deviceId:"studio-mac",port:0,name:"",targetId:"QkJCQkJCQkJCQkJCQkJCQn"}), false);
  assert.equal(await api.verify("file-get", fixtures[9].intent, fixtures[9].digest, {digest: async () => { throw new Error("unavailable"); }}), false);
})().catch(error => { console.error(error); process.exitCode = 1; });
`
	command := exec.Command(node, "-e", script, fixturePath)
	command.Dir = "."
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("native handoff intent executable contract failed: %v\n%s", err, output)
	}
}
