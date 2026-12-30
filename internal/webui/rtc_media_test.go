package webui

import (
	"os"
	"strings"
	"testing"
)

func TestAuthenticatedRTPMediaContract(t *testing.T) {
	payload, err := os.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(payload)
	for _, required := range []string{
		`pc.addTransceiver("video", { direction: "recvonly" })`,
		`type: "screen_media_transport"`,
		`payload?.type === "screen_media_transport_status"`,
		`payload?.type === "screen_rtp_frame"`,
		`Object.keys(payload).sort().join(",") !== exactKeys`,
		`metadata?.rtpTimestamp`,
		`context.rtpDescriptors.get(timestamp >>> 0)`,
		`acceptViewerScreenDeliveryFrame(context, { captureID: frame.captureId, displayEpoch: frame.displayEpoch })`,
		`state.diagnostics.bytesReceived += frame.payloadBytes`,
		`elements.rtpVideo.srcObject = null`,
		`pc.addTransceiver("audio", { direction: "recvonly" })`,
		`type: "audio_media_transport"`,
		`payload?.type === "audio_media_transport_status"`,
		`type: "audio_transport_subscribe"`,
		`payload?.type === "audio_transport"`,
		`context.audioRTPSelected = selectedRTP`,
		`state.audioContext.createMediaStreamSource(elements.rtpAudio.srcObject)`,
		`state.rtcAudioStreamSource.connect(state.audioGain)`,
		`if (state.secure?.audioRTPSelected) connectRTPAudio(state.secure)`,
	} {
		if !strings.Contains(source, required) {
			t.Fatalf("authenticated RTP media contract missing %q", required)
		}
	}
	commit := strings.Index(source, "function acceptScreenRTPFrame")
	lookup := strings.Index(source, "context.rtpDescriptors.get(timestamp >>> 0)")
	draw := strings.Index(source, "drawing.drawImage(video, 0, 0, frame.canvasWidth, frame.canvasHeight)")
	lease := strings.Index(source, "acceptViewerScreenDeliveryFrame(context, { captureID: frame.captureId")
	if commit < 0 || lookup <= commit || draw <= lookup || lease <= draw {
		t.Fatal("RTP descriptor validation, timestamp match, draw and delivery lease are not ordered")
	}
}

func TestRTPMediaElementIsNonPresentational(t *testing.T) {
	payload, err := os.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(payload)
	if !strings.Contains(html, `<video id="remote-rtp-video" autoplay muted playsinline hidden aria-hidden="true"></video>`) {
		t.Fatal("hidden muted RTP decode element missing")
	}
	if !strings.Contains(html, `<audio id="remote-rtp-audio" autoplay hidden aria-hidden="true"></audio>`) {
		t.Fatal("hidden RTP audio element missing")
	}
}
