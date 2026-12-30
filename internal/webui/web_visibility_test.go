package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestHostedTabVisibility(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	data, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(data)
	section := func(from, until string) string {
		a := strings.Index(app, from)
		if a < 0 {
			t.Fatalf("missing %q", from)
		}
		n := strings.Index(app[a:], until)
		if n < 0 {
			t.Fatalf("missing %q after %q", until, from)
		}
		return app[a:a+n] + "\n"
	}
	run := `
const assert = require("node:assert/strict");
const demand = require("./static/screen_demand.js");
const lease = require("./static/screen_delivery_lease.js");
const window = {OpenFieldScreenDemand:demand, OpenFieldScreenDeliveryLease:lease};
const hosted = true;
let now=100, onVisibility, closes=0, draws=0;
const performance={now:()=>now}, timers=new Set();
const setTimeout=fn=>{timers.add(fn);return fn}, clearTimeout=fn=>timers.delete(fn);
const document = {hidden:false, visibilityState:"visible",addEventListener(type,fn){onVisibility=fn}};
const events=[], sent=[], requests=[];
const context={
  ready:true, screenCaptureID:20, screenDemandResumeAfterCaptureID:0, displayEpoch:1,
  rtpSelected:true, rtpDescriptors:new Map(), screenDeliveryLease:lease.initial(now)
};
const state={
  rtc:{}, secure:context, sessionCapabilities:["screen","control"], sessionID:"test",
  screenTransportEpoch:1, screenDemandUserSuspended:false, screenDemandState:demand.initial(),
  remotePressedKeys:new Map([["KeyA","a"]]),remotePressedButtons:new Set([0]),
  screenPayloadQueue:{clear(){events.push("clear")}}, diagnostics:{keyframeRecoveryRequests:0},
  socket:{readyState:1,send:s=>requests.push(JSON.parse(s).type)}
};
const WebSocket = {OPEN:1};
const elements = {
  screen:{getContext:()=>({drawImage(){draws++}})},
  rtpVideo:{videoWidth:640,videoHeight:360}, pictureInPictureVideo:{}
};
const noop=()=>{}, viewerMonitorController=null, sessionPage=null;
const updateTouchControlUI=noop,renderScreenDemand=noop,renderDiagnostics=noop,renderPictureInPicture=noop;
const pauseTeamHostPolicyRolloutRefresh=noop, ensureTeamHostPolicyRolloutRefresh=noop,probeAccountContext=noop;
const renderScreenDemandOverlay=noop, closeScreenDecoder=()=>closes++;
const sendInput=(e,forced)=>{assert.equal(forced,true);events.push(e.kind)};
const queueMetadataPayload=async(ctx,payload)=>{assert.equal(ctx,context);sent.push(payload)};
const failSecureSession=assert.fail, failViewerScreenDeliveryLease=assert.fail;
const alignAVVideoPlayback=async()=>null;
` + section("function releaseRemoteInputs()", "function toast(") +
		section("function screenDisplayLeaseIsCurrent(", "function disposeDecodedScreenFrame(") +
		section("function requestScreenKeyFrame(", "async function applyScreenFrame(") +
		section("function syncViewerScreenDeliveryLease(", "function acceptViewerScreenDeliveryFrame(") +
		section("function screenDemandAcceptsFrames()", "function renderScreenDemandControl(") +
		section("function invalidateScreenDisplayLease(", "function resetScreenDemand(") +
		section("function applyScreenDemandState(", "function toggleExplicitScreenDemand(") +
		section("function scheduleScreenDemandConfirmation(", "function acceptScreenDemandFailure(") +
		section("async function presentRTPVideoFrame(", "async function sendAuthenticatedWebRTCOffer(") +
		section(`document.addEventListener("visibilitychange",`, `window.addEventListener("focus",`) + `
const ack=(i,id)=>acceptScreenDemandStatus({...sent[i],type:"screen_demand_status",resumeAfterCaptureId:id},context);
function hide(hidden) {
  document.hidden=hidden;
  document.visibilityState=hidden?"hidden":"visible";
  onVisibility();
}
const rtp = {keyFrame:true,captureId:21,displayEpoch:1,displayIndex:0,canvasWidth:640,canvasHeight:360};
context.displayIndex=0;
(async()=>{
  syncScreenDemand();
  await Promise.resolve();
  ack(0,0);
  context.rtpDescriptors.set(1,rtp);
  context.rtpDescriptors.set(2,rtp);
  // A frame awaiting presentation when the tab disappears must not draw.
  const pending=presentRTPVideoFrame(state.rtc,context,{rtpTimestamp:1},state.screenTransportEpoch);
  hide(true);
  await pending;
  assert.deepEqual(events,["key","pointer_up","clear"]);
  assert.equal(context.rtpDescriptors.size,0);
  assert.equal(context.screenCaptureID,0);
  assert.equal(draws,0);
  assert.equal(screenDemandAcceptsFrames(),false);
  assert.equal(timers.size,0);
  now+=30000;
  assert.equal(lease.status(context.screenDeliveryLease,now),"suspended");
  hide(false);
  await Promise.resolve();
  ack(1,20);
  assert.equal(screenDemandAcceptsFrames(),false);
  assert.equal(requests.length,0);
  ack(2,22);
  assert.equal(screenDemandAcceptsFrames(),true);
  assert.equal(lease.status(context.screenDeliveryLease,now),"current");
  assert.equal(context.screenDemandResumeAfterCaptureID,22);
  assert.equal(context.screenNeedsKeyFrame,true);
  context.rtpDescriptors.set(1,rtp);
  await presentRTPVideoFrame(state.rtc,context,{rtpTimestamp:1},state.screenTransportEpoch);
  assert.equal(draws,0);
  assert.deepEqual(requests,["screen_keyframe"]);
  assert.deepEqual(sent.map(x=>x.demand),["active","suspended","active"]);
  assert.equal(closes,2);
  assert.equal(state.secure,context);
})().catch(e=>{console.error(e);process.exit(1)});
`
	if output, err := exec.Command(node, "-e", run).CombinedOutput(); err != nil {
		t.Fatalf("hosted tab visibility: %v %s", err, output)
	}
}

func TestHostedBackgroundPreference(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	run := `
const assert = require("node:assert/strict");
global.window = {};
global.document = {hidden:true};
require("./static/web_session.js");
let value, callback, delay, now = 1, ended = 0;
global.localStorage = { getItem:key=>key==="openfield.web.backgroundMinutes" ? value : null };
global.setTimeout = (fn, ms) => { callback=fn; delay=ms; return 42; };
global.clearTimeout = id => { if (id === 42) callback=null; };
Date.now = () => now;
function setPreference(minutes) {
  value = minutes;
  delete require.cache[require.resolve("./static/web_account.js")];
  require("./static/web_account.js");
}
const keeper = window.createWebBackground(local=>{assert.equal(local,true); ended++});
for (const stored of [null,"-1","42","invalid"]) {
  setPreference(stored);
  keeper.visibility();
  assert.equal(ended,0);
  assert(!callback);
}
setPreference("1");
keeper.visibility();
assert.equal(delay,60000);
now+=59000;
keeper.visibility();
document.hidden=false;
keeper.visibility();
assert(!callback);
assert.equal(ended,0);
document.hidden=true;
keeper.visibility();
now+=62000;
document.hidden=false;
keeper.visibility(); // frozen timers, resume past deadline
assert.equal(ended,1);
assert(!callback);
document.hidden=true;
setPreference("5");
keeper.visibility();
assert.equal(delay,300000);
keeper.clear(); // session ended before deadline
assert(!callback);
setPreference("30");
keeper.visibility();
assert.equal(delay,1800000);
now+=1800000;
callback();
assert.equal(ended,2);
setPreference("0");
keeper.visibility();
assert.equal(ended,3);
assert(!callback);
`
	if output, err := exec.Command(node, "-e", run).CombinedOutput(); err != nil {
		t.Fatalf("background preference: %v %s", err, output)
	}
}
