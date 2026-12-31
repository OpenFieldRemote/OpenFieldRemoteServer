package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestViewerHostTransportPolicyReceiptIsStrictAndFailClosed(t *testing.T) {
	payload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(payload)
	start := strings.Index(app, "\tfunction acceptTransportPolicy(payload, context)")
	end := strings.Index(app[start:], "\n\n\tfunction acceptInputPauseStatus(payload)")
	if start < 0 || end <= 0 {
		t.Fatal("cannot isolate Viewer Host transport policy validator")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is unavailable")
	}
	script := `
"use strict";
const assert=require("node:assert/strict");
const calls={close:0,start:0,prepare:0,relay:0,render:0,wake:0,power:0,toast:[],fail:[],metadata:[]};
const sent=[];
const WebSocket={OPEN:1};
const elements={sessionStatus:{textContent:""},sessionSecurity:{textContent:""},panelTransport:{textContent:""},transportPreference:{value:"auto"}};
const state={sessionID:"session-one",sessionCapabilities:["screen"],rtcNegotiationID:"neg_0123456789abcdef",connectionIntent:{transport:"auto"},config:{localDirect:false},transportMode:"relay",diagnostics:{path:"Relay",hostTransportPolicy:"unknown",fallbackReason:""},socket:{readyState:1,send:value=>sent.push(JSON.parse(value))},secure:null};
function closeRTC(){calls.close++}
function startWebRTC(){calls.start++;return Promise.resolve()}
function requestInitialWebRTCPreparation(){calls.prepare++}
function validNegotiationID(value){return typeof value==="string"&&value.startsWith("neg_")}
function setRelayStatus(){calls.relay++}
function renderDiagnostics(){calls.render++}
function updateWakeUI(){calls.wake++}
function updatePowerUI(){calls.power++}
function toast(value){calls.toast.push(value)}
function handleTerminalConnectionFailure(value){calls.fail.push(value)}
function queueMetadataPayload(_context,payload){calls.metadata.push(payload);return Promise.resolve()}
function setTimeout(){return 1}
function clearTimeout(){}
` + app[start:start+end] + `
const context={ready:true,transportPolicy:"unknown",transportPolicyReceived:false,transportPolicyCanStart:false};state.secure=context;
assert.throws(()=>acceptTransportPolicy({type:"transport_policy",sessionId:"session-one",policy:"auto",extra:true},context));
assert.throws(()=>acceptTransportPolicy({type:"transport_policy",sessionId:"session-one",policy:"direct_only"},context));
acceptTransportPolicy({type:"transport_policy",sessionId:"session-one",policy:"auto"},context);
assert.equal(context.transportPolicy,"auto");assert.equal(context.transportPolicyCanStart,true);assert.equal(calls.start,1);assert.equal(calls.close,0);
acceptTransportPolicy({type:"transport_policy",sessionId:"session-one",policy:"auto"},context);assert.equal(calls.start,1);
acceptTransportPolicy({type:"transport_policy",sessionId:"session-one",policy:"relay_only"},context);
assert.equal(context.transportPolicyCanStart,false);assert.equal(calls.close,1);assert.equal(calls.start,1);assert.equal(state.transportMode,"relay");assert.match(state.diagnostics.fallbackReason,/Host 强制/);assert.deepEqual(sent.at(-1),{type:"transport",transport:"relay",reason:"relay_only"});
acceptTransportPolicy({type:"transport_policy",sessionId:"session-one",policy:"auto"},context);
assert.equal(context.transportPolicyCanStart,false);assert.equal(calls.start,1);assert.match(state.diagnostics.fallbackReason,/重新连接/);assert.match(elements.panelTransport.textContent,/重新连接/);
const fresh={ready:true,transportPolicy:"unknown",transportPolicyReceived:false,transportPolicyCanStart:false};state.secure=fresh;acceptTransportPolicy({type:"transport_policy",sessionId:"session-one",policy:"relay_only"},fresh);assert.equal(fresh.transportPolicyCanStart,false);assert.equal(calls.start,1);
const direct={ready:true,transportPolicy:"unknown",transportPolicyReceived:false,transportPolicyCanStart:false};state.secure=direct;state.connectionIntent={transport:"auto"};acceptTransportPolicy({type:"transport_policy",sessionId:"session-one",policy:"p2p_only"},direct);assert.equal(direct.transportPolicyCanStart,true);assert.equal(calls.start,2);assert.equal(calls.fail.length,0);assert.match(state.diagnostics.fallbackReason,/禁止 TURN/);
const viewerDirect={ready:true,transportPolicy:"unknown",transportPolicyReceived:false,transportPolicyCanStart:false,webTransportRequested:false,webTransportAccepted:false};state.secure=viewerDirect;state.connectionIntent={transport:"p2p"};state.sessionCapabilities=["files","terminal"];acceptTransportPolicy({type:"transport_policy",sessionId:"session-one",policy:"auto"},viewerDirect);assert.equal(viewerDirect.transportPolicyCanStart,false);assert.equal(viewerDirect.webTransportRequested,true);assert.deepEqual(calls.metadata.at(-1),{type:"web_transport_request",sessionId:"session-one",preference:"p2p",capabilities:["files","terminal"]});
acceptWebTransportStatus({type:"web_transport_status",sessionId:"session-one",preference:"p2p",effective:"p2p",status:"accepted"},viewerDirect);assert.equal(viewerDirect.webTransportAccepted,true);assert.equal(viewerDirect.transportPolicyCanStart,true);assert.equal(calls.prepare,1);
const conflict={ready:true,transportPolicy:"unknown",transportPolicyReceived:false,transportPolicyCanStart:false};state.secure=conflict;state.connectionIntent={transport:"relay"};acceptTransportPolicy({type:"transport_policy",sessionId:"session-one",policy:"p2p_only"},conflict);assert.equal(conflict.transportPolicyCanStart,false);assert.equal(calls.fail.at(-1),"host_p2p_viewer_conflict");
const tools={ready:true,transportPolicy:"unknown",transportPolicyReceived:false,transportPolicyCanStart:false};state.secure=tools;state.connectionIntent={transport:"auto"};state.rtcNegotiationID="";state.sessionCapabilities=["files","terminal"];acceptTransportPolicy({type:"transport_policy",sessionId:"session-one",policy:"p2p_only"},tools);assert.equal(tools.transportPolicyCanStart,true);assert.equal(tools.transportPolicyControlOnly,false);assert.equal(calls.prepare,2);assert.equal(calls.fail.length,1);assert.match(elements.panelTransport.textContent,/工具数据通道/);
const metadata={ready:true,fingerprint:"ABCD",transportPolicy:"unknown",transportPolicyReceived:false,transportPolicyCanStart:false};state.secure=metadata;state.sessionCapabilities=["wake","power"];acceptTransportPolicy({type:"transport_policy",sessionId:"session-one",policy:"p2p_only"},metadata);assert.equal(metadata.transportPolicyCanStart,false);assert.equal(metadata.transportPolicyControlOnly,true);assert.equal(calls.prepare,2);assert.match(state.diagnostics.path,/控制元数据/);assert.match(elements.panelTransport.textContent,/无 Relay 应用数据/);assert.equal(calls.wake,1);assert.equal(calls.power,1);
const ports={ready:true,transportPolicy:"unknown",transportPolicyReceived:false,transportPolicyCanStart:false};state.secure=ports;state.connectionIntent={transport:"auto"};state.sessionCapabilities=["screen","ports"];acceptTransportPolicy({type:"transport_policy",sessionId:"session-one",policy:"p2p_only"},ports);assert.equal(calls.fail.at(-1),"host_p2p_ports_native_required");
const hostRelay={ready:true,transportPolicy:"unknown",transportPolicyReceived:false,transportPolicyCanStart:false};state.secure=hostRelay;state.connectionIntent={transport:"p2p"};state.sessionCapabilities=["screen"];acceptTransportPolicy({type:"transport_policy",sessionId:"session-one",policy:"relay_only"},hostRelay);assert.equal(calls.fail.at(-1),"host_relay_viewer_conflict");
`
	command := exec.Command(node, "--input-type=commonjs", "-")
	command.Stdin = strings.NewReader(script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Viewer Host transport policy contract failed: %v\n%s", err, output)
	}
}

func TestViewerP2POnlyFiltersTURNAndHasNoRelayFallback(t *testing.T) {
	payload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(payload)
	start := strings.Index(app, "\tfunction iceCandidateIsRelay(candidate)")
	endMarker := "\n\n\tfunction acceptRemoteICE(message, complete)"
	end := strings.Index(app[start:], endMarker)
	if start < 0 || end <= 0 {
		t.Fatal("cannot isolate Viewer direct-candidate validators")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is unavailable")
	}
	script := `
"use strict";
const assert=require("node:assert/strict");
` + app[start:start+end] + `
const relay="candidate:1 1 UDP 1 192.0.2.1 40000 typ relay raddr 0.0.0.0 rport 0";
const host="candidate:2 1 UDP 1 192.0.2.2 40001 typ host";
assert.equal(iceCandidateIsRelay(relay),true);
assert.equal(iceCandidateIsRelay({candidate:relay}),true);
assert.equal(iceCandidateIsRelay(host),false);
assert.equal(sdpContainsRelayICE("v=0\r\na="+relay+"\r\n"),true);
assert.equal(sdpContainsRelayICE("v=0\r\nA="+relay.toUpperCase()+"\r\n"),true);
assert.equal(sdpContainsRelayICE("v=0\r\na="+host+"\r\n"),false);
`
	command := exec.Command(node, "--input-type=commonjs", "-")
	command.Stdin = strings.NewReader(script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Viewer P2P-only candidate contract failed: %v\n%s", err, output)
	}
	for _, contract := range []string{
		`server?.urls`, `^stuns?:`, `iceTransportPolicy: "all"`, `host_p2p_required`,
		`Host 禁止 TURN 与 Relay 应用数据回退`, `applicationDataChannelReady(state.rtcControl)`,
		`applicationDataChannelReady(state.rtcClipboard)`, `applicationDataChannelReady(state.rtcFiles)`,
		`applicationDataChannelReady(state.rtcTerminal)`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("Viewer P2P-only contract %q is missing", contract)
		}
	}
}

func TestViewerScreenFreeP2PActivationUsesAuthorizedToolChannel(t *testing.T) {
	payload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(payload)
	start := strings.Index(app, "\tfunction webRTCActivationChannelReady()")
	end := strings.Index(app[start:], "\n\n\tfunction activateWebRTC(")
	if start < 0 || end <= 0 {
		t.Fatal("cannot isolate Viewer P2P activation channel selector")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is unavailable")
	}
	script := `
"use strict";
const assert=require("node:assert/strict");
const state={sessionCapabilities:["screen","files"],rtcScreen:null,rtcFiles:{readyState:"open"},rtcTerminal:null};
` + app[start:start+end] + `
assert.equal(webRTCActivationChannelReady(),false);
state.rtcScreen={readyState:"open"};assert.equal(webRTCActivationChannelReady(),true);
state.sessionCapabilities=["files"];state.rtcScreen=null;assert.equal(webRTCActivationChannelReady(),true);
state.sessionCapabilities=["terminal"];state.rtcFiles=null;state.rtcTerminal={readyState:"open"};assert.equal(webRTCActivationChannelReady(),true);
state.sessionCapabilities=["wake","power"];assert.equal(webRTCActivationChannelReady(),false);
`
	command := exec.Command(node, "--input-type=commonjs", "-")
	command.Stdin = strings.NewReader(script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Viewer screen-free P2P activation contract failed: %v\n%s", err, output)
	}
	for _, contract := range []string{
		`if (hasScreen && !createRTCFrameWindow())`,
		`if (state.sessionCapabilities.includes("files")) files = pc.createDataChannel("files")`,
		`if (state.sessionCapabilities.includes("terminal")) terminal = pc.createDataChannel("terminal")`,
		`files.addEventListener("open", () => { updateFilesUI(); activateWebRTC(pc, "webrtc-tool-open"); })`,
		`terminal.addEventListener("open", () => { updateTerminalUI(); activateWebRTC(pc, "webrtc-tool-open"); })`,
		`!strictDirectTransport()`,
		`state.socket.send(JSON.stringify({ type: "webrtc_prepare", transport: "p2p_only" }))`,
		`中心控制元数据 · 无 Relay 应用数据`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("Viewer screen-free P2P contract %q is missing", contract)
		}
	}
}
