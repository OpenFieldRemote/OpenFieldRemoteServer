package webui

import (
	"os/exec"
	"testing"
)

func TestHostedTouchGestures(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	run := `
const assert = require("node:assert/strict");
global.window = {};
require("./static/web_touch.js");
const timers = new Set();
global.setTimeout = fn => { timers.add(fn); return fn; };
global.clearTimeout = fn => timers.delete(fn);
const advance = () => { for (const fn of timers) fn(); timers.clear(); };
const listeners = {};
function target() {
  const captures = new Set();
  return {
    setPointerCapture:id=>captures.add(id), hasPointerCapture:id=>captures.has(id),
    releasePointerCapture:id=>captures.delete(id), closest:()=>null
  };
}
const stage = {
  ...target(), getBoundingClientRect:()=>({width:400,height:400}),
  addEventListener(type,handler,options) {
    assert.ok(options.capture && !options.passive);
    listeners[type] = handler;
  }
};
const pad = target(), screen = {width:800,height:400,classList:{contains:()=>true}};
const state = {secure:{ready:true},lastRemotePoint:{x:.5,y:.5},remotePressedButtons:new Set()};
const sent = [], kinds = ()=>sent.splice(0).map(e=>e.kind);
let allowed = true;
const touch = window.createWebTouch({
  state, stage, screen, remoteInputReady:()=>allowed,
  move:p=>sent.push({kind:"pointer_move",...p}),
  remotePoint:e=>({x:e.clientX/400,y:(e.clientY-100)/200}),
  sendInput(event) { sent.push(event); return true; },
  releaseRemoteInputs() {
    touch.reset();
    for (const button of state.remotePressedButtons) sent.push({kind:"pointer_up",button});
    state.remotePressedButtons.clear();
  }
});
function fire(type,id=1,x=100,y=150,button) {
  const currentTarget = button == null ? stage : pad;
  const event={type,pointerType:"touch",pointerId:id,clientX:x,clientY:y,currentTarget,target:currentTarget,
    preventDefault(){this.prevented=true},stopPropagation(){this.stopped=true}};
  if (button == null) listeners[type](event); else touch.button(event,button);
  assert.ok(event.prevented && event.stopped);
}
const down = (...args)=>fire("pointerdown",...args);
const move = (...args)=>fire("pointermove",...args);
const up = (...args)=>fire("pointerup",...args);
down(); move(1,102,151); up();
assert.deepEqual(sent[0], {kind:"pointer_down",button:0,x:.5,y:.5});
assert.deepEqual(kinds(),["pointer_down","pointer_up"]);
down(); move(1,180,170); up(1,180,170);
assert.deepEqual(state.lastTouchRemotePoint,{x:.7,y:.6});
assert.deepEqual(kinds(),["pointer_move"]);
down(9,0,0,0); down(); move(1,400,0); up(1,400,0); up(9,0,0,0);
assert.deepEqual(state.lastTouchRemotePoint,{x:1,y:0});
assert.deepEqual(kinds(),["pointer_down","pointer_move","pointer_up"]);
down(); advance(); up();
assert.equal(sent[0].button,2);
assert.deepEqual(kinds(),["pointer_down","pointer_up"]);
down(); down(2,200,150); move(1,100,120); move(2,200,120); up(2,200,120); up(1,100,120);
assert.deepEqual(sent.splice(0),[{kind:"wheel",deltaX:0,deltaY:120}]);
touch.setMode("direct");
down(); up();
assert.deepEqual(sent[0],{kind:"pointer_down",button:0,x:.25,y:.25});
assert.deepEqual(kinds(),["pointer_down","pointer_up"]);
down(); move(1,200,250); up(1,200,250);
assert.deepEqual(sent[2],{kind:"pointer_up",button:0,x:.5,y:.75});
assert.deepEqual(kinds(),["pointer_down","pointer_move","pointer_up"]);
down(); advance(); up();
assert.equal(sent[0].button,2);
assert.deepEqual(kinds(),["pointer_down","pointer_up"]);
down(); move(1,180,180); fire("pointercancel"); up(); advance();
assert.deepEqual(kinds(),["pointer_down","pointer_move","pointer_up"]);
down(); move(1,180,180); touch.setMode("trackpad"); up();
assert.deepEqual(kinds(),["pointer_down","pointer_move","pointer_up"]);
down(4,0,0,2); fire("lostpointercapture",4,0,0,2); up(4,0,0,2);
assert.deepEqual(kinds(),["pointer_down","pointer_up"]);
down(); touch.reset(); up(); advance();
down(); allowed=false; advance(); allowed=true; up();
allowed=false; down(); allowed=true; up();
listeners.pointerdown({pointerType:"mouse"});
assert.deepEqual(sent,[]);
assert.equal(state.remotePressedButtons.size,0);
assert.equal(state.activeTouchPointerID,null);
`
	if output, err := exec.Command(node, "-e", run).CombinedOutput(); err != nil {
		t.Fatalf("hosted touch gestures: %v %s", err, output)
	}
}
