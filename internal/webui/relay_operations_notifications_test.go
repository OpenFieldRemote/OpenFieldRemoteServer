package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestRelayOperationsNotificationsModuleIsPureAndEmbedded(t *testing.T) {
	payload, err := assets.ReadFile("static/relay_operations_notifications.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(payload)
	for _, forbidden := range []string{"fetch(", "XMLHttpRequest", "WebSocket", "localStorage", "sessionStorage", "indexedDB", "document.", "location.", "history.", "Math.random"} {
		if strings.Contains(module, forbidden) {
			t.Errorf("Relay operations notification module contains forbidden authority %q", forbidden)
		}
	}
	for _, contract := range []string{
		`function validResponse(value)`, `function resolve(input)`, `Object.keys(value).sort().join(",")`,
		`privacy-minimum-relay-operations-https-webhook`, `privacy-minimum-provider-sidecar`,
		`globalThis.OpenFieldRelayOperationsNotifications = Object.freeze({resolve, validResponse})`,
	} {
		if !strings.Contains(module, contract) {
			t.Errorf("Relay operations notification module is missing %q", contract)
		}
	}
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	index := string(indexPayload)
	for _, contract := range []string{
		`id="account-center-relay-operations-notification-title"`, `id="account-center-relay-operations-notification-boundary"`,
		`<script src="/relay_operations_notifications.js" defer></script>`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("Relay operations notification UI is missing %q", contract)
		}
	}
	if strings.Index(index, `/relay_operations_notifications.js`) > strings.Index(index, `/app.js`) {
		t.Error("Relay operations notification validator must load before the application")
	}
}

func TestRelayOperationsNotificationsExecutableExactContract(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available")
	}
	script := `
const assert = require("node:assert/strict");
require("./static/relay_operations_notifications.js");
const api = globalThis.OpenFieldRelayOperationsNotifications;
const disabled = Object.freeze({schemaVersion:1,configured:false,mode:"",state:"disabled",endpointReady:false,pending:0,delivered:0,dead:0,lastSuccessAt:null,nextAttemptAt:null,lastOutcome:"idle"});
const ready = Object.freeze({schemaVersion:1,configured:true,mode:"privacy-minimum-relay-operations-https-webhook",state:"ready",endpointReady:true,pending:0,delivered:2,dead:0,lastSuccessAt:"2026-07-29T10:17:00Z",nextAttemptAt:null,lastOutcome:"delivered"});
const retrying = Object.freeze({schemaVersion:1,configured:true,mode:"privacy-minimum-provider-sidecar",state:"retrying",endpointReady:true,pending:1,delivered:0,dead:0,lastSuccessAt:null,nextAttemptAt:"2026-07-29T10:18:00Z",lastOutcome:"retrying"});
const dead = Object.freeze({...retrying,state:"dead",dead:1});
for (const value of [disabled, ready, retrying, dead]) assert.equal(api.validResponse(value), true);
assert.match(api.resolve({role:"owner",response:disabled}).label, /未配置/);
assert.match(api.resolve({role:"admin",response:ready}).detail, /已交付 2/);
assert.match(api.resolve({role:"owner",response:retrying}).label, /持久重试/);
assert.match(api.resolve({role:"owner",response:dead}).label, /死信/);
assert.equal(api.resolve({role:"member",response:ready}), null);
for (const key of Object.keys(ready)) {
  const changed = {...ready};
  changed[key] = key === "schemaVersion" ? 2 : key === "configured" || key === "endpointReady" ? "true" : "attacker";
  assert.equal(api.validResponse(changed), false, "accepted changed key " + key);
}
assert.equal(api.validResponse({...ready, endpointId:"secret"}), false);
assert.equal(api.validResponse({...retrying,nextAttemptAt:null}), false);
assert.equal(api.validResponse({...ready,mode:"security"}), false);
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Relay operations notification executable contract failed: %v\n%s", err, output)
	}
}
