package webui

import (
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
)

func TestHostedEntryPointsLoadSameOriginViewerOnDemand(t *testing.T) {
	serve := Handler()
	for _, route := range []string{"/", "/login", "/login/code", "/devices", "/devices/test-mac", "/assist",
		"/session/current", "/account", "/account/email", "/account/sessions", "/history", "/download"} {
		rec := httptest.NewRecorder()
		serve.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, route, nil))
		html := rec.Body.String()
		language := strings.Index(html, `src="/web_language.js`)
		shell := strings.Index(html, `src="/web.js`)
		template := strings.Index(html, `<template id="viewer-scripts">`)
		touch := strings.Index(html, `src="/web_touch.js`)
		input := strings.Index(html, `src="/web_input.js`)
		viewer := strings.Index(html, `src="/web_session.js`)
		app := strings.Index(html, `src="/app.js`)
		if rec.Code != http.StatusOK || language < 0 || language > shell || shell > template ||
			template > touch || touch > input || input > viewer ||
			viewer > app || app > strings.LastIndex(html, "</template>") || strings.Contains(html, "<script>") {
			t.Errorf("%s returned %d without the hosted shell and deferred viewer", route, rec.Code)
		}
	}
	for _, path := range []string{"/web.js", "/web.css", "/web_session.js", "/web_language.js",
		"/web_touch.js", "/web_input.js", "/web_account.js"} {
		rec := httptest.NewRecorder()
		serve.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 || strings.Contains(rec.Header().Get("Content-Type"), "html") {
			t.Fatalf("missing hosted resource %s", path)
		}
	}
}

func TestHostedSnapshotIsDisplayOnly(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	script, err := assets.ReadFile("static/web.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(script)
	start, end := strings.Index(source, "function cache()"), strings.Index(source, "function clearSnapshot()")
	if start < 0 || end <= start {
		t.Fatal("missing cache implementation")
	}
	run := `
const assert = require("node:assert/strict");
let snapshot;
const storage={read:()=>true, put:(_,s)=>snapshot=JSON.parse(s)};
const snapshotKey = "test";
const user = {userId:"test",role:"member",displayName:"User",username:"private",sessionId:"private"};
const devices = [{id:"synthetic",name:"Lab",identityKey:"private",notes:"private",controllerName:"private",online:true}];
` + source[start:end] + `
cache();
assert.deepEqual(snapshot, {
  user:{userId:"test",displayName:"User",role:"member"},
  devices:[{id:"synthetic",name:"Lab",online:true}]
});
`
	if output, err := exec.Command(node, "-e", run).CombinedOutput(); err != nil {
		t.Fatalf("directory cache includes unexpected fields: %v %s", err, output)
	}
}

func TestHostedViewerMetadataPacing(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	// The relay allows a startup burst of four, then one send per second.
	// Use a deterministic clock so a dropped SDP exchange cannot regress.
	run := `
const assert = require("node:assert/strict");
global.window = {};
let now = 0;
global.performance = {now:()=>now};
global.setTimeout = (fn,ms)=>{now+=ms;queueMicrotask(fn)};
require("./static/web_session.js");
(async () => {
  const sent=[];
  let active=true;
  const enqueue=window.createViewerScheduler(()=>active);
  const schedule=type=>enqueue({type},()=>{
    if (sent.length >= 3) assert(now - sent.at(-1).at >= 1000);
    sent.push({type,at:now});
  });
  await Promise.all([
    schedule("screen_pipeline_subscribe"),
    schedule("screen_quality"),
    schedule("transport_policy_request"),
    schedule("webrtc_sdp_commitment"),
    schedule("webrtc_sdp_verified")
  ]);
  assert.deepEqual(sent.map(s=>s.type),["transport_policy_request","webrtc_sdp_commitment","webrtc_sdp_verified","screen_quality","screen_pipeline_subscribe"]);
  assert.equal(sent[2].at, 0);
  const obsolete = schedule("screen_demand");
  const current = schedule("screen_demand");
  await assert.rejects(obsolete);
  await current;
  active=false;
  await assert.rejects(schedule("screen_codec"));
  assert.equal(sent.length,6);
})().catch(e=>{console.error(e);process.exit(1)});
`
	if output, err := exec.Command(node, "-e", run).CombinedOutput(); err != nil {
		t.Fatalf("viewer scheduling failed: %v %s", err, output)
	}
}

func TestHostedDeviceNumberAndFixedShare(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	script, err := assets.ReadFile("static/web.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(script)
	start, end := strings.Index(source, "async function deviceNumber("), strings.Index(source, "function detail()")
	if start < 0 || end <= start {
		t.Fatal("device number helper missing")
	}
	run := `
const assert = require("node:assert/strict");
const crypto = require("node:crypto").webcrypto;
` + source[start:end] + `
(async () => {
  const share = {deviceId:"lab-mac",agentKey:"synthetic"};
  // Shared with internal/protocol/devicenumber_test.go.
  assert.equal(await deviceNumber(share.deviceId), "793767033");
  assert.equal(await deviceNumber("793767033"), "793767033");
  assert(await matchesDevice("793767033", share, share.agentKey));
  assert(await matchesDevice("lab-mac", share, share.agentKey));
  assert(!await matchesDevice("793767032", share, share.agentKey));
  assert(!await matchesDevice("793767033", share, "different"));
  assert(!await matchesDevice("793767033", null, null));
})().catch(() => process.exit(1));
`
	if err := exec.Command(node, "-e", run).Run(); err != nil {
		t.Fatalf("device number or share mismatch: %v", err)
	}
}

func TestHostedOptionalFileRequest(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	data, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(data)
	start := strings.LastIndex(source, "elements.screenOnConnect.checked = true;")
	stop := strings.Index(source, "sessionPage.begin(t, onEnd);")
	if start < 0 || stop <= start {
		t.Fatal("missing hosted connection options")
	}
	run := `
const assert = require("node:assert/strict");
const options = ["screen","control","clipboard","files","terminal","audio","wake","power"];
function request(control, granted) {
  const guest = granted && {share:{capabilities:granted}};
  const elements = Object.fromEntries(options.map(k=>[k+"OnConnect",{checked:true}]));
` + source[start:stop] + `
  return options.filter(k=>elements[k+"OnConnect"].checked);
}
assert.deepEqual(request(true),["screen","control","clipboard","files"]);
assert.deepEqual(request(false),["screen"]);
assert.deepEqual(request(true,["screen","files"]),["screen"]);
assert.deepEqual(request(true,["screen","control"]),["screen","control"]);
assert.deepEqual(request(true,["screen","control","files"]),["screen","control","files"]);
assert.deepEqual(request(false,["screen","control","files","clipboard"]),["screen"]);
`
	if output, err := exec.Command(node, "-e", run).CombinedOutput(); err != nil {
		t.Fatalf("hosted request options: %v %s", err, output)
	}
}
