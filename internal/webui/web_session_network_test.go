package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestHostedSessionNetwork(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	file, err := assets.ReadFile("static/web_session.js")
	if err != nil {
		t.Fatal(err)
	}
	s := string(file)
	a, b := strings.Index(s, "function measureStream("), strings.Index(s, "function update()")
	if a < 0 || b <= a {
		t.Fatal("missing session network display")
	}
	run := `
const assert = require("node:assert/strict");
const nodes = {};
const $ = id => nodes[id] ??= {classList:{toggle(key,value){ this[key] = value; }}};
const t = (zh,en)=>en || zh, document = {hidden:false};
let now=0, rtt=25;
const performance = {now:()=>now}, activeRTT=()=>rtt, formatRTT=n=>n+" ms";
const elements = {statResolution:{textContent:"1280×720"}};
let ready=true, sample, lastPath, problem, dotUntil, hadDirect, restored;
const state = {
  sessionCapabilities:["screen","files"],
  rtcFiles:{readyState:"open"},
  relayLimits:{fileBytesPerSecond:1048576, screenBitsPerSecond:4000000},
  secure:{ready:true, transportPolicy:"auto", screenCodec:"hevc-annexb"},
  transportMode:"webrtc",
  diagnostics:{path:"WebRTC 点对点", bytesReceived:0, displayedFrames:0}
};
` + s[a:b] + `
updateNetwork();
assert.equal($("#ws-route").classList.flash, true);
assert.equal($("#ws-path").textContent, "Direct · 25 ms");
assert.equal($("#ws-file-route").textContent,"filesDirect");
state.rtcFiles.readyState="connecting";
updateNetwork();
assert.equal($("#ws-file-route").textContent,"filesRelay 1 MiB/s");
state.secure.transportPolicy="p2p_only";
updateNetwork();
assert.equal($("#ws-file-route").textContent,"filesConnecting");
state.secure.transportPolicy="auto";
state.rtcFiles.readyState="open";
assert.match($("#ws-stream").textContent, /HEVC/);
now=1200;
state.diagnostics.displayedFrames=36;
state.diagnostics.bytesReceived=300000;
updateNetwork();
assert.equal($("#ws-rates").textContent,"30 FPS · 2.0 Mbps");
now=3300;
updateNetwork();
assert.equal($("#ws-route").classList.flash,false);
assert.equal($("#ws-rates").textContent,"0 FPS · 0 kbps");
rtt=260;
updateNetwork();
assert.equal($("#ws-route").classList.warn,true);
assert.equal($("#ws-route").classList.flash,true);
now=7200;
updateNetwork();
assert.equal($("#ws-route").classList.flash,false);
assert.equal($("#ws-rates").textContent,"");
state.diagnostics.path="WebRTC TURN 中继";
state.secure.screenCodec="h264-annexb";
state.secure.rtpSelected=true;
updateNetwork();
assert.match($("#ws-path").textContent,/TURN relay/);
assert.equal($("#ws-file-route").textContent,"filesTurn 4 Mbps");
assert.match($("#ws-stream").textContent,/H.264 · RTP/);
state.transportMode="relay";
state.secure.transportPolicy="relay_only";
updateNetwork();
assert.match($("#ws-reason").textContent,/host requires/);
assert.equal($("#ws-file-route").textContent,"filesRelay 1 MiB/s");
state.relayLimits = {fileBytesPerSecond:65536,quotaExceeded:true};
assert.equal(fileRoute("relay"),"filesRelay 64 KiB/s · filesQuota");
state.relayLimits = {};
assert.equal(fileRoute("relay"),"filesNoLimit");
for (const limits of [null, [], "bad", {fileBytesPerSecond:-1}, {fileBytesPerSecond:"32"}]) {
  state.relayLimits = limits;
  assert.equal(fileRoute("relay"),"Encrypted relay");
}
assert.doesNotMatch($("#ws-stream").textContent,/RTP/);
state.secure.transportPolicy="auto";
state.transportMode="webrtc";
state.diagnostics.path="WebRTC 点对点";
updateNetwork();
assert.match($("#ws-reason").textContent,/restored/);
document.hidden=true;
now+=1100;
updateNetwork();
assert.equal($("#ws-rates").textContent,"");
`
	if output, err := exec.Command(node, "-e", run).CombinedOutput(); err != nil {
		t.Fatalf("session network display: %v %s", err, output)
	}
}
