package webui

import (
	"os/exec"
	"testing"
)

func TestWebInputLocksAndRepeat(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	run := `
const assert=require("node:assert/strict");
class Element extends EventTarget {
  children=[];
  setPointerCapture(){}
  setAttribute(){}
  replaceChildren(){this.children=[];}
  append(node){this.children.push(node);}
  focus(){document.activeElement=this;}
  after(){}
}
const nodes={};
const $=key=>nodes[key]??=new Element();
const stage=$("stage"),session=$("session");
session.querySelector=$;
const screen={classList:{contains:()=>true},width:1280,height:720};
stage.getBoundingClientRect=()=>({width:640,height:480});
const elements={stage,session,screen,cloudKeyboardText:new Element()};
let locks=0, unlocks=0, exits=0, releases=0;
const fire=type=>document.dispatchEvent(new Event(type));
Object.defineProperty(global,"navigator",{value:{keyboard:{lock(){locks++},unlock(){unlocks++}}}});
global.document=new Element();
document.createElement=()=>new Element();
document.exitPointerLock=()=>{document.pointerLockElement=null;exits++};
stage.requestPointerLock=()=>{document.pointerLockElement=stage;fire("pointerlockchange")};
global.window={createWebTouch:()=>({setMode(){},reset(){}})};
const state={sessionCapabilities:["control"],secure:{ready:true},mode:"control",lastRemotePoint:null, remotePressedKeys:new Map()};
const sent=[];
let pending;
global.setTimeout=(fn,ms)=>pending={fn,ms};
global.clearTimeout=()=>pending=null;
require("./static/web_input.js");
const ui=window.createWebInput({
  state,elements,remoteInputReady:()=>state.mode==="control",sendInput:key=>!!sent.push(key),
  releaseRemoteInputs:()=>ui.reset(),move:point=>state.lastRemotePoint=point,
  setMode:mode=>state.mode=mode,close(){},release(){releases++;ui.reset();}
});
const t=(zh,en)=>en;
ui.build(t);ui.update(t);
$("#ws-lock").onclick();
assert(ui.locked());
assert.equal(locks,0);
fire("fullscreenchange");
document.fullscreenElement=session;
fire("fullscreenchange");
assert.equal(locks,1);
$("#ws-lock").onclick();
document.dispatchEvent(Object.assign(new Event("mousemove"),{movementX:64,movementY:-36}));
assert.deepEqual(state.lastRemotePoint,{x:.6,y:.4});
document.exitPointerLock();
fire("pointerlockchange");
assert.equal(releases,1);
assert.equal(unlocks,1);
const key=$("#ws-keyboard").children.find(b=>b.textContent==="⌫");
const e={pointerId:1,button:0,preventDefault(){}};
key.onpointerdown(e);
assert.equal(pending.ms,350);
pending.fn();assert.equal(pending.ms,50);pending.fn();
key.onpointerup(e);
assert.equal(pending,null);
assert.deepEqual(sent.map(e=>e.down),[true,false,true,false]);
key.onpointerdown(e);
ui.reset();
key.onpointerup(e);
assert.equal(sent.length,4);
key.onpointerdown(e);key.onpointerup(e);
assert.equal(sent.length,6);
state.sessionCapabilities=[];
ui.update(t);
key.onclick({detail:0});
assert.equal(sent.length,6);
assert($("#ws-keyboard").disabled);
assert($("#ws-input").hidden);
`
	if out, err := exec.Command(node, "-e", run).CombinedOutput(); err != nil {
		t.Fatalf("input locks and repeat: %v\n%s", err, out)
	}
}
