package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestNativePortHandoffModuleIsPureAndExact(t *testing.T) {
	payload, err := assets.ReadFile("static/native_port_handoff.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(payload)
	for _, forbidden := range []string{
		"fetch(", "XMLHttpRequest", "WebSocket", "document.", "navigator.", "location.", "history.",
		"localStorage", "sessionStorage", "indexedDB", "openfield://", "secure_ports", "Date(", "Math.random",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("native port handoff module contains forbidden authority %q", forbidden)
		}
	}
	for _, contract := range []string{
		`const devicePattern = /^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$/u`,
		`const expectedKeys = Object.freeze(["deviceId", "localPort", "remotePort"])`,
		`const expectedPlanKeys = Object.freeze(["deviceId", "localPort", "remotePort", "serverOrigin"])`,
		`const planFormat = "openfield-native-port-plan"`,
		`Number.isSafeInteger(value) && value >= 1 && value <= 65535`,
		`Object.freeze(["-device", input.deviceId, "-listen", listener, "-remote-port", String(input.remotePort)])`,
		`value: Object.freeze({ plan, portPlan })`,
	} {
		if !strings.Contains(module, contract) {
			t.Errorf("native port handoff module is missing %q", contract)
		}
	}
}

func TestNativePortHandoffExecutableContract(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the native port handoff executable contract")
	}
	script := `
"use strict";
const assert = require("node:assert/strict");
require("./static/native_port_handoff.js");
const api = globalThis.OpenFieldNativePortHandoff;
assert.ok(Object.isFrozen(api));
const plan = api.plan({deviceId:"host-01",localPort:2222,remotePort:22});
assert.ok(Object.isFrozen(plan));
assert.ok(Object.isFrozen(plan.arguments));
assert.deepEqual(Object.keys(plan).sort(), ["arguments","deviceId","fragment","listener","localPort","remotePort","target"]);
assert.deepEqual(plan.arguments, ["-device","host-01","-listen","127.0.0.1:2222","-remote-port","22"]);
assert.equal(plan.fragment, "-device host-01 -listen 127.0.0.1:2222 -remote-port 22");
assert.equal(plan.listener, "127.0.0.1:2222");
assert.equal(plan.target, "127.0.0.1:22");
const artifact = api.portPlan({serverOrigin:"https://remote.example",deviceId:"host-01",localPort:2222,remotePort:22});
assert.ok(Object.isFrozen(artifact));
assert.ok(Object.isFrozen(artifact.payload));
assert.deepEqual(Object.keys(artifact).sort(), ["fileName","json","mediaType","payload"]);
assert.equal(artifact.fileName, "openfield-port-plan.json");
assert.equal(artifact.mediaType, "application/vnd.openfield.native-port-plan+json");
assert.equal(artifact.json, '{"format":"openfield-native-port-plan","version":1,"serverOrigin":"https://remote.example","deviceId":"host-01","localPort":2222,"remotePort":22}\n');

for (const input of [
  null, {}, [],
  {deviceId:"host-01",localPort:2222,remotePort:22,token:"secret"},
  {deviceId:"x",localPort:2222,remotePort:22},
  {deviceId:"host 01",localPort:2222,remotePort:22},
  {deviceId:"host-01;calc",localPort:2222,remotePort:22},
  {deviceId:"host-01",localPort:"2222",remotePort:22},
  {deviceId:"host-01",localPort:0,remotePort:22},
  {deviceId:"host-01",localPort:65536,remotePort:22},
  {deviceId:"host-01",localPort:1.5,remotePort:22},
  {deviceId:"host-01",localPort:2222,remotePort:NaN},
]) assert.equal(api.plan(input), null);

for (const input of [
  null, {}, [],
  {serverOrigin:"https://remote.example",deviceId:"host-01",localPort:2222,remotePort:22,token:"secret"},
  {serverOrigin:"http://remote.example",deviceId:"host-01",localPort:2222,remotePort:22},
  {serverOrigin:"https://user@remote.example",deviceId:"host-01",localPort:2222,remotePort:22},
  {serverOrigin:"https://remote.example/path",deviceId:"host-01",localPort:2222,remotePort:22},
  {serverOrigin:"https://remote.example",deviceId:"host 01",localPort:2222,remotePort:22},
  {serverOrigin:"https://remote.example",deviceId:"host-01",localPort:0,remotePort:22},
]) assert.equal(api.portPlan(input), null);
assert.ok(api.portPlan({serverOrigin:"http://127.0.0.1:8787",deviceId:"host-01",localPort:2222,remotePort:22}));

for (const forbidden of ["password","totp","token","grant","identity","pin","https://","openfield://"]) {
  assert.equal(plan.fragment.toLowerCase().includes(forbidden), false, forbidden);
}
for (const forbidden of ["password","totp","token","grant","identity","pin","openfield://"]) {
  assert.equal(artifact.json.toLowerCase().includes(forbidden), false, forbidden);
}
`
	command := exec.Command(node, "-e", script)
	command.Dir = "."
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("native port handoff executable contract failed: %v\n%s", err, output)
	}
}

func TestNativePortHandoffLoadsBeforeApplication(t *testing.T) {
	payload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	index := string(payload)
	module := strings.Index(index, `<script src="/native_port_handoff.js" defer></script>`)
	application := strings.Index(index, `<script src="/app.js" defer></script>`)
	if module < 0 || application < 0 || module > application {
		t.Fatal("native port handoff module must load before app.js")
	}
}
