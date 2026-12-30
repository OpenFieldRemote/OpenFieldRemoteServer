package webui

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRTCSDPAuthenticationContract(t *testing.T) {
	script, err := filepath.Abs(filepath.Join("static", "rtc_sdp_auth.js"))
	if err != nil {
		t.Fatal(err)
	}
	program := `
const fs=require("fs"),vm=require("vm"),webcrypto=require("crypto").webcrypto;
const sandbox={window:{},crypto:webcrypto,TextEncoder}; vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(process.argv[1],"utf8"),sandbox);
(async()=>{
 const api=sandbox.window.OpenFieldRTCSDPAuth, id="negotiation_123456", sdp="v=0\r\na=fingerprint:sha-256 AA\r\n";
 if(await api.digest("v=0\r\na=x-openfield:桌面\r\n")!=="72e7071e0c34a5953dad6a3eda000bcaabc0bee6c11a77253ad8e6d6d0a67ae9") throw new Error("UTF-8 digest mismatch");
 const offer=await api.commitment("session-one",id,"offer",sdp);
 if(!await api.matches(offer,sdp)||await api.matches(offer,sdp+"x")) throw new Error("digest mismatch");
 const answer=await api.commitment("session-one",id,"answer",sdp);
 const accepted=api.accept(answer,"session-one",id,"answer"), verified=api.verification(accepted);
 if(verified.type!=="webrtc_sdp_verified"||verified.sha256!==answer.sha256) throw new Error("verification mismatch");
 for(const invalid of [{...answer,extra:true},{...answer,sha256:answer.sha256.toUpperCase()},{...answer,sessionId:"other"}]) {
   try { api.accept(invalid,"session-one",id,"answer"); throw new Error("invalid accepted"); } catch(error) { if(error.message==="invalid accepted") throw error; }
 }
})().catch(error=>{console.error(error);process.exit(1)});`
	command := exec.Command("node", "-e", program, script)
	command.Env = append(os.Environ(), "NODE_NO_WARNINGS=1")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("node SDP authentication contract: %v\n%s", err, output)
	}
}

func TestAppOrdersSDPAuthenticationBeforeWebRTCAdoption(t *testing.T) {
	payload, err := os.ReadFile(filepath.Join("static", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	source := string(payload)
	ordered := func(parts ...string) {
		position := 0
		for _, part := range parts {
			index := strings.Index(source[position:], part)
			if index < 0 {
				t.Fatalf("missing ordered SDP authentication step %q", part)
			}
			position += index + len(part)
		}
	}
	ordered("async function sendAuthenticatedWebRTCOffer", "await queueMetadataPayload(context, commitment);", "state.socket.send(JSON.stringify(fields));")
	ordered("function applyCommittedWebRTCAnswer", "!await api.matches(commitment, message.sdp)", "await pc.setRemoteDescription", "await queueMetadataPayload(context, api.verification(commitment));", "state.rtcSDPVerified = true;")
	if !strings.Contains(source, "if (state.rtc !== pc || !state.rtcSDPVerified") {
		t.Fatal("WebRTC activation did not require authenticated SDP")
	}
}
