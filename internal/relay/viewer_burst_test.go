package relay

import (
	"strings"
	"testing"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

func TestViewerControlBurst(t *testing.T) {
	newViewer := func() *viewerSession {
		return &viewerSession{controls: make(chan []byte, viewerControlSlots), done: make(chan struct{})}
	}
	v := newViewer()
	v.enqueueControl(protocol.Message{Type: "webrtc_answer", SDP: "answer"})
	for i := 0; i < maxTrickleICE; i++ {
		v.enqueueControl(protocol.Message{Type: "webrtc_ice_candidate", ICECandidate: &protocol.ICECandidate{Candidate: "candidate"}})
	}
	v.enqueueControl(protocol.Message{Type: "webrtc_ice_complete"})
	if len(v.controls) != maxTrickleICE+2 {
		t.Fatal("ICE burst unexpectedly truncated")
	}
	select {
	case <-v.done:
		t.Fatal("small burst disconnected viewer")
	default:
	}
	v = newViewer()
	for i := 0; i < 9; i++ {
		v.enqueueControl(protocol.Message{Type: "secure_control", Ciphertext: strings.Repeat("x", maxControlPayload-256)})
	}
	select {
	case <-v.done:
	default:
		t.Fatal("slow viewer exceeded control budget")
	}
	if len(v.controls) != 8 || v.queuedControlBytes.Load() > maxViewerControlBytes {
		t.Fatal("control byte budget not enforced")
	}
}
