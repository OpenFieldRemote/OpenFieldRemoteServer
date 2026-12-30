package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestWebVideoNegotiationAndRecovery(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	data, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	section := func(a, b string) string {
		s := string(data)
		left, right := strings.Index(s, a), strings.Index(s, b)
		if left < 0 || left >= right {
			t.Fatal("missing video section", a)
		}
		return s[left:right]
	}
	script := `
const assert = require("node:assert/strict");
const window = {isSecureContext:true};
const sequenceBase = 0x100000000;
const state = {sessionID:"lab",diagnostics:{},screenTransportEpoch:1,rtcSDPVerified:true,
  rtcNegotiationID:"test",transportMode:"webrtc",rtc:{connectionState:"connected"}};
const sent = [];
const queueMetadataPayload = async (_, msg) => { sent.push(msg); };
const supportsStandardH264RTP = () => true, validNegotiationID = () => true;
const requestScreenKeyFrame = () => {}, renderDiagnostics = () => {}, renderStreamProfile = () => {};
let support = "all", last, closed = 0;
class EncodedVideoChunk { constructor(data){Object.assign(this,data)} }
class VideoDecoder {
  static async isConfigSupported(config) {
    assert.equal(config.optimizeForLatency,true);
    assert.equal(config.hardwareAcceleration,"prefer-hardware");
    return {supported:support==="all" || config.codec.startsWith(support)};
  }
  constructor(callbacks) { this.callbacks=callbacks; last=this; }
  configure(config){this.config=config;this.state="configured";}
  decode(chunk){this.chunk=chunk;}
  close(){this.state="closed";}
}
` + section("const screenFrameHeaderSize =", "function disposeDecodedScreenFrame") +
		section("function closeScreenDecoder(", "const audioCodecPCM16") +
		section("function acceptScreenCodecStatus(", "function acceptAudioCodecStatus(") +
		section("async function requestScreenMediaTransport(", "function acceptScreenMediaTransportStatus(") + `
// Minimal VPS/SPS/PPS/IDR from screenframe.TestHEVCFrameRoundTripAndValidation.
function frame(key) {
  const nal=key?[0,0,0,1,64,1,12,1,0,0,0,1,66,1,1,1,96,0,0,3,0,144,0,0,0,0,0,93,160,0,0,0,1,68,1,193,114,0,0,1,38,1,175,6]
    :[0,0,0,1,2,1,208,16];
  const b=new Uint8Array(64+nal.length);
  b.set([79,70,83,50,6,Number(key),4,0]);
  b.set([1,0,93],28);
  const d=new DataView(b.buffer);
  for(const [at,n] of [[12,key?7:8],[20,1],[32,1920],[36,1080],[48,1920],[52,1080]])d.setUint32(at,n);
  b.set(nal,64);
  return b;
}
const key=decodeScreenFrame(frame(true)), delta=decodeScreenFrame(frame(false));
assert.equal(key.codec,"hevc-annexb");
assert(!delta.keyFrame);
for(const [at,value] of [[5,0],[6,99],[29,2],[30,94],[68,66],[76,194],[97,2]]) {
  const b=frame(true);b[at]=value;
  assert.throws(()=>decodeScreenFrame(b));
}
const tick=()=>new Promise(resolve=>setImmediate(resolve));
(async()=>{
  for(const mode of ["all","avc1","none"]){
    support=mode;
    const ctx=state.secure={ready:true,rtpDescriptors:new Map()};
    sent.length=0;
    await negotiateScreenCodec(ctx);
    await requestScreenMediaTransport(state.rtc,ctx);
    if(mode==="none"){
      assert.deepEqual(sent.map(m=>m.requested),["rtp_h264"]);
      stopRTPVideo(ctx,"decoder_rejected");
      await tick();
      assert(sent.some(m=>m.requested==="data_channel"));
      assert(sent.some(m=>m.codec==="jpeg"));
      continue;
    }
    assert.equal(sent[0].codec,"h264-annexb");
    assert.equal(sent[1].requested,"data_channel");
    if(mode==="avc1"){
      assert.equal(sent[0].codecs,undefined);
      await videoDecoderFailed(ctx,screenCodecH264,"decoder_rejected");
      assert.equal(sent.at(-1).requested,"rtp_h264");
      continue;
    }
    assert.deepEqual(sent[0].codecs,["hevc-annexb","h264-annexb"]);
    const status={sessionId:"lab",requestedCodec:key.codec,codec:key.codec,codecReason:"selected"};
    acceptScreenCodecStatus(status,ctx);
    assert.throws(()=>acceptScreenCodecStatus({...status,codec:"jpeg"},ctx));
    const decoded=decodeVideo(key,ctx,1);
    await tick();
    assert.equal(last.config.codec,"hev1.1.6.L93.B0");
    assert.equal(last.chunk.type,"key");
    last.callbacks.output({timestamp:7});
    assert.equal((await decoded).timestamp,7);
    const pending=decodeVideo(delta,ctx,1);
    await tick();
    assert.equal(last.chunk.type,"delta");
    last.callbacks.error();
    assert.equal(await pending,null);
    assert.equal(sent.at(-1).codec,screenCodecH264);
    assert(!sent.at(-1).codecs);
    last.callbacks.output({timestamp:8,close(){closed++}});
    assert.equal(closed,1);
    acceptScreenCodecStatus({...status,codec:screenCodecH264,codecReason:"encoder_unavailable"},ctx);
    acceptScreenCodecStatus({...status,codec:screenCodecH264,codecReason:"encoder_dropping"},ctx);
    assert.equal(state.diagnostics.codecFallbackReason,"encoder_dropping");
    assert.throws(()=>acceptScreenCodecStatus({...status,codec:screenCodecH264,codecReason:"invalid"},ctx));
    state.transportMode="relay";
    await videoDecoderFailed(ctx,screenCodecH264,"decoder_timeout");
    assert.equal(sent.at(-1).codec,"jpeg");
    state.transportMode="webrtc";
  }
})().catch(e=>{console.error(e);process.exit(1)});
`
	if out, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("video negotiation: %v\n%s", err, out)
	}
}
