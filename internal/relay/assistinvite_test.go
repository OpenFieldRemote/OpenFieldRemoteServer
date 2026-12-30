package relay

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

type inviteTestAgent struct {
	hub     *Hub
	client  *protocol.Conn
	private ed25519.PrivateKey
	ready   protocol.Message
	done    chan error
}

func startInviteTestAgent(t *testing.T, hub *Hub, hello protocol.Message) *inviteTestAgent {
	t.Helper()
	server, client := websocketPair(t)
	agent := &inviteTestAgent{hub: hub, client: client, done: make(chan error, 1)}
	go func() { agent.done <- hub.ServeAgent(server) }()
	private, err := writeAgentHello(client, hello)
	if err != nil {
		t.Fatal(err)
	}
	agent.private = private
	if err := client.ReadJSON(&agent.ready); err != nil || agent.ready.Type != "agent_ready" {
		t.Fatalf("agent ready=%+v err=%v", agent.ready, err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		<-agent.done
	})
	return agent
}

// publish uploads an invite and waits until the Relay holds it.
func (a *inviteTestAgent) publish(t *testing.T, id, code string, expiresAt int64) protocol.AssistanceShare {
	t.Helper()
	share := signedAssistanceShare(t, a.private, a.ready.DeviceID, code, a.ready.Capabilities, expiresAt)
	invite := protocol.AssistInvite{ID: id, CodeDigest: protocol.AssistInviteCodeDigest(id, code), Share: share}
	if err := a.client.WriteJSON(protocol.Message{Type: "assist_invite", AssistInvite: &invite}); err != nil {
		t.Fatal(err)
	}
	return share
}

func (h *Hub) hasInvite(id string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.invites[id] != nil
}

func waitInvite(t *testing.T, h *Hub, id string, present bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for h.hasInvite(id) != present {
		if time.Now().After(deadline) {
			t.Fatalf("invite %s present=%v never reached", id, !present)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestAssistInviteRedeemRightWrongAndLockout(t *testing.T) {
	hub := New("")
	agent := startInviteTestAgent(t, hub, protocol.Message{Type: "agent_hello", DeviceID: "invite-host", Name: "Invite Host", Code: "482631", Capabilities: protocol.AssistanceCapabilities(true)})
	share := agent.publish(t, "ABCD2345", "482631", agent.ready.ExpiresAt)
	waitInvite(t, hub, "ABCD2345", true)

	if info, err := hub.LookupAssistInvite("abcd2345", "198.51.100.1:5000"); err != nil || info.DeviceName != "Invite Host" || info.ExpiresAt.Unix() != agent.ready.ExpiresAt {
		t.Fatalf("lookup=%+v err=%v", info, err)
	}
	if _, err := hub.LookupAssistInvite("ZZZZ0000", "198.51.100.1:5000"); !errors.Is(err, ErrAssistInviteNotFound) {
		t.Fatalf("unknown lookup: %v", err)
	}
	// Right code (typed loosely) returns the host's signed share.
	got, err := hub.RedeemAssistInvite("abcd-2345", "482 631", "198.51.100.1:5000")
	if err != nil || got.DeviceID != "invite-host" || got.Share.Signature != share.Signature || got.AgentKey != share.AgentKey {
		t.Fatalf("redeem=%+v err=%v", got, err)
	}
	// Wrong codes count down, the fifth one burns the invite and asks the
	// host for a new code.
	for left := 4; left >= 1; left-- {
		_, err := hub.RedeemAssistInvite("ABCD2345", "000000", "198.51.100.2:5000")
		var wrong *AssistInviteCodeError
		if !errors.As(err, &wrong) || wrong.AttemptsLeft != left {
			t.Fatalf("wrong code %d: %v", left, err)
		}
	}
	if _, err := hub.RedeemAssistInvite("ABCD2345", "000000", "198.51.100.2:5000"); !errors.Is(err, ErrAssistInviteLocked) {
		t.Fatalf("fifth wrong code: %v", err)
	}
	var rotate protocol.Message
	if err := agent.client.ReadJSON(&rotate); err != nil || rotate.Type != "assistance_rotate_required" {
		t.Fatalf("host was not asked to rotate: %+v %v", rotate, err)
	}
	if _, err := hub.RedeemAssistInvite("ABCD2345", "482631", "198.51.100.1:5000"); !errors.Is(err, ErrAssistInviteNotFound) {
		t.Fatalf("locked invite still redeemable: %v", err)
	}
}

func TestAssistInviteRefreshExpiryAndBinding(t *testing.T) {
	hub := New("")
	agent := startInviteTestAgent(t, hub, protocol.Message{Type: "agent_hello", DeviceID: "invite-host-2", Name: "Invite Host", Code: "482631", Capabilities: protocol.AssistanceCapabilities(true)})

	// An invite not bound to the current grant is ignored.
	agent.publish(t, "WRNG0000", "482631", agent.ready.ExpiresAt-60)
	agent.publish(t, "ABCD2345", "482631", agent.ready.ExpiresAt)
	waitInvite(t, hub, "ABCD2345", true)
	if hub.hasInvite("WRNG0000") {
		t.Fatal("invite for a stale grant was stored")
	}
	// A refreshed invite replaces the old ID: the old one stops working.
	agent.publish(t, "EFGH6789", "482631", agent.ready.ExpiresAt)
	waitInvite(t, hub, "EFGH6789", true)
	if _, err := hub.RedeemAssistInvite("ABCD2345", "482631", "198.51.100.3:5000"); !errors.Is(err, ErrAssistInviteNotFound) {
		t.Fatalf("old invite after refresh: %v", err)
	}
	if _, err := hub.RedeemAssistInvite("EFGH6789", "482631", "198.51.100.3:5000"); err != nil {
		t.Fatalf("new invite: %v", err)
	}
	// Expired.
	hub.now = func() time.Time { return time.Unix(agent.ready.ExpiresAt+1, 0) }
	if _, err := hub.RedeemAssistInvite("EFGH6789", "482631", "198.51.100.3:5000"); !errors.Is(err, ErrAssistInviteNotFound) {
		t.Fatalf("expired invite: %v", err)
	}
}

func TestAssistInviteIPRateLimit(t *testing.T) {
	hub := New("")
	agent := startInviteTestAgent(t, hub, protocol.Message{Type: "agent_hello", DeviceID: "invite-host-3", Name: "Invite Host", Code: "482631", Capabilities: protocol.AssistanceCapabilities(true)})
	agent.publish(t, "ABCD2345", "482631", agent.ready.ExpiresAt)
	waitInvite(t, hub, "ABCD2345", true)
	for i := 0; i < assistInviteIPMaxFailures; i++ {
		if _, err := hub.RedeemAssistInvite("ZZZZ0000", "123456", "203.0.113.9:1"); !errors.Is(err, ErrAssistInviteNotFound) {
			t.Fatalf("probe %d: %v", i, err)
		}
	}
	if _, err := hub.LookupAssistInvite("ABCD2345", "203.0.113.9:3"); !errors.Is(err, ErrAssistInviteRateLimited) {
		t.Fatalf("lookup not rate limited: %v", err)
	}
	if _, err := hub.RedeemAssistInvite("ABCD2345", "482631", "203.0.113.9:2"); !errors.Is(err, ErrAssistInviteRateLimited) {
		t.Fatalf("IP limit not applied: %v", err)
	}
	if _, err := hub.RedeemAssistInvite("ABCD2345", "482631", "203.0.113.10:1"); err != nil {
		t.Fatalf("other IP blocked: %v", err)
	}
}

func TestAccountAccessReachesHostOnlyFromAccountAuthorizer(t *testing.T) {
	hub := New("")
	hub.grantTimeout = 200 * time.Millisecond
	agent := startInviteTestAgent(t, hub, protocol.Message{Type: "agent_hello", DeviceID: "account-host", Name: "Account Host",
		TrustedAccessEnabled: true, Capabilities: protocol.DeviceToolCapabilities(true, false, false)})
	viewerServer, viewerClient := websocketPair(t)
	done := make(chan error, 1)
	go func() {
		done <- hub.ServeViewerAuthorized(viewerServer, "127.0.0.1:10010", func(_ context.Context, request AccountViewerRequest) (ViewerIdentity, error) {
			authorized := request.Viewer
			authorized.AccountAccess = "control"
			authorized.RegisteredAt = time.Unix(1700000000, 0)
			return authorized, nil
		})
	}()
	// A Viewer-supplied AccountAccess is not copied; only the authorizer's.
	writeViewerHello(t, viewerClient, protocol.Message{Type: "viewer_hello", DeviceID: "account-host", ViewerID: "ofr-account-viewer",
		Authorization: protocol.AuthorizationDeviceTrust, Mode: "watch", AccountAccess: "forged", ViewerSince: 1, Capabilities: protocol.DeviceToolCapabilities(true, false, false)})
	var request protocol.Message
	if err := agent.client.ReadJSON(&request); err != nil || request.Type != "session_request" || request.AccountAccess != "control" || request.ViewerSince != 1700000000 || request.Guest {
		t.Fatalf("request=%+v err=%v", request, err)
	}
	// The host stays silent: the Viewer learns that nobody answered.
	var answer protocol.Message
	if err := viewerClient.ReadJSON(&answer); err != nil || answer.ErrorCode != "host_confirmation_timeout" {
		t.Fatalf("answer=%+v err=%v", answer, err)
	}
	_ = viewerClient.Close()
	<-done
}

func TestNumericDeviceRedemptionUsesCurrentInvitation(t *testing.T) {
	hub := New("")
	const device, invite, code = "123456789", "ABCD2345", "482631"
	agent := startInviteTestAgent(t, hub, protocol.Message{Type: "agent_hello", DeviceID: device, Name: "Test", Code: code, Capabilities: protocol.AssistanceCapabilities(true)})
	share := agent.publish(t, invite, code, agent.ready.ExpiresAt)
	waitInvite(t, hub, invite, true)
	if result, err := hub.RedeemAssistInvite(device, code, "127.0.0.1"); err != nil || result.Share.Signature != share.Signature {
		t.Fatal("numeric redemption did not return the signed share")
	}
	for i, id := range []string{device, invite} {
		_, err := hub.RedeemAssistInvite(id, "000000", "127.0.0.1")
		var wrong *AssistInviteCodeError
		if !errors.As(err, &wrong) || wrong.AttemptsLeft != 4-i {
			t.Fatal("numeric and link attempts must share a lockout")
		}
	}
}

func TestDeviceNumberRedemption(t *testing.T) {
	hub := New("")
	const device, invite, code = "mac-0B5E1C9A-TEST", "ABCD2345", "482631"
	agent := startInviteTestAgent(t, hub, protocol.Message{Type: "agent_hello", DeviceID: device, Name: "Test", Code: code, Capabilities: protocol.AssistanceCapabilities(true)})
	number := protocol.DeviceNumber(device)
	if _, err := hub.RedeemAssistInvite(number, code, "127.0.0.1"); !errors.Is(err, ErrAssistInviteNotFound) {
		t.Fatal("resolved a host without an invitation")
	}
	share := agent.publish(t, invite, code, agent.ready.ExpiresAt)
	waitInvite(t, hub, invite, true)
	wrong := func(want int) {
		t.Helper()
		_, err := hub.RedeemAssistInvite(number, "000000", "127.0.0.1")
		var wrong *AssistInviteCodeError
		if !errors.As(err, &wrong) || wrong.AttemptsLeft != want {
			t.Fatalf("wrong code: %v", err)
		}
	}
	wrong(4)
	// A renewed grant with the same digits keeps the attempt counter.
	renewed := protocol.AssistInvite{ID: invite, CodeDigest: protocol.AssistInviteCodeDigest(invite, code), Share: share}
	hub.mu.RLock()
	host := hub.devices[device]
	hub.mu.RUnlock()
	hub.acceptAssistInvite(host, protocol.Message{Type: "assist_invite", AssistInvite: &renewed})
	wrong(3)
	result, err := hub.RedeemAssistInvite(number, code, "127.0.0.1")
	if err != nil || result.DeviceID != device || result.Name != "Test" || result.Share.Signature != share.Signature {
		t.Fatal("device number did not resolve to the host")
	}
	wrong(4)

	// Two hosts with the same number: nobody is guessed.
	hub.mu.Lock()
	defer hub.mu.Unlock()
	twin := &agentSession{id: number}
	hub.devices[number] = twin
	hub.invites["EFGH6789"] = &assistInvite{id: "EFGH6789", agent: twin}
	if hub.agentByNumberLocked(number, false) != nil {
		t.Fatal("ambiguous number resolved")
	}
}
