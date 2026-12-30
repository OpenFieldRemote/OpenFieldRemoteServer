package relay

import (
	"errors"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

func TestFixedAccessOptInAndLookupLimit(t *testing.T) {
	hub := New("")
	password := "temporary"
	client := startInviteTestAgent(t, hub, protocol.Message{Type: "agent_hello", DeviceID: "fixed-test", Name: "Fixed Test", Code: password, Capabilities: protocol.AssistanceCapabilities(true)})
	id := protocol.NewAssistInviteID([5]byte{1, 2, 3, 4, 5})
	share := client.publish(t, id, password, client.ready.ExpiresAt)
	waitInvite(t, hub, id, true)
	ip := "192.0.2.4:4000"
	if _, err := hub.PrepareFixedAccess(share.DeviceID, ip); !errors.Is(err, ErrAssistInviteNotFound) {
		t.Fatal("accepted unadvertised access")
	}
	invite := protocol.AssistInvite{ID: id, CodeDigest: protocol.AssistInviteCodeDigest(id, password), Share: share, FixedAccess: true}
	hub.mu.RLock()
	agent := hub.devices[share.DeviceID]
	hub.mu.RUnlock()
	hub.acceptAssistInvite(agent, protocol.Message{Type: "assist_invite", AssistInvite: &invite})
	for i := 1; i < assistInviteIPMaxFailures; i++ {
		result, err := hub.PrepareFixedAccess(share.DeviceID, ip)
		if err != nil || result.Share.Signature != share.Signature {
			t.Fatal("did not return advertised share")
		}
	}
	if _, err := hub.PrepareFixedAccess("other", "192.0.2.4:4100"); !errors.Is(err, ErrAssistInviteRateLimited) {
		t.Fatal("lookup limit bypassed by changing source port and device")
	}
	if _, err := hub.PrepareFixedAccess(share.DeviceID, "192.0.2.5"); err != nil {
		t.Fatal("other IP unable to fetch share")
	}
	number := protocol.DeviceNumber(share.DeviceID)
	if result, err := hub.PrepareFixedAccess(number, "192.0.2.6"); err != nil || result.DeviceID != share.DeviceID {
		t.Fatal("device number did not resolve to the host")
	}
	invite.FixedAccess = false
	hub.acceptAssistInvite(agent, protocol.Message{Type: "assist_invite", AssistInvite: &invite})
	if _, err := hub.PrepareFixedAccess(share.DeviceID, "192.0.2.5"); !errors.Is(err, ErrAssistInviteNotFound) {
		t.Fatal("revoked access remained discoverable")
	}
	if _, err := hub.PrepareFixedAccess(number, "192.0.2.6"); !errors.Is(err, ErrDeviceOffline) {
		t.Fatal("revoked access remained reachable by device number")
	}
}

func TestFixedAccessLookupLimitExpires(t *testing.T) {
	hub := New("")
	now := time.Now()
	hub.now = func() time.Time { return now }
	for i := 0; i < assistInviteIPMaxFailures; i++ {
		_, _ = hub.PrepareFixedAccess("offline", "127.0.0.1")
	}
	if _, err := hub.PrepareFixedAccess("offline", "127.0.0.1"); !errors.Is(err, ErrAssistInviteRateLimited) {
		t.Fatal("offline lookups not limited")
	}
	now = now.Add(assistInviteIPWindow)
	if _, err := hub.PrepareFixedAccess("offline", "127.0.0.1"); !errors.Is(err, ErrDeviceOffline) {
		t.Fatal("expired limit not released")
	}
}
