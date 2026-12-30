package relay

import (
	"testing"
	"time"
)

func TestConsoleDisconnectSession(t *testing.T) {
	hub := New("")
	now := time.Now()
	device := &agentSession{id: "local", controls: make(chan []byte, 1), done: make(chan struct{}), viewers: map[*viewerSession]struct{}{}, codeIssued: now, codeExpires: now.Add(time.Hour)}
	hub.devices[device.id] = device
	viewer := &viewerSession{id: "test", controls: make(chan []byte, 1), done: make(chan struct{}), startedAt: now}
	device.viewers[viewer] = struct{}{}
	viewer.p2p.Store(true)
	hub.SetTimeCeilings(5*time.Minute, 8*time.Hour)
	if !hub.assistExpiryLocked(device).Equal(now.Add(5 * time.Minute)) {
		t.Fatal("expiry")
	}
	if result := hub.ActiveSessions(); len(result) != 1 || result[0].DeviceID != device.id || result[0].Transport != "webrtc" {
		t.Fatal("missing session")
	}
	if hub.DisconnectSession("wrong", viewer.id) || hub.DisconnectSession(device.id, "other") {
		t.Fatal("wrong target")
	}
	if !hub.DisconnectSession(device.id, viewer.id) || viewer.endReason() != "admin_disconnect" {
		t.Fatal("not disconnected")
	}
	select {
	case <-viewer.done:
		if len(device.controls) != 1 {
			t.Fatal("missing admin disconnect notice on agent")
		}
	default:
		t.Fatal("still open")
	}
}
