package relay

import (
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relaylimit"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turnserver"
)

func TestLocalTURNSessionAndDirectOnlyRedial(t *testing.T) {
	now := time.Now().UTC()
	stun := []protocol.ICEServer{{URLs: []string{"stun:127.0.0.1:23478"}}}
	node, err := turnserver.New(turnserver.Config{PublicIP: net.IPv4(127, 0, 0, 1), Listen: "127.0.0.1:23479", MinPort: 49420, MaxPort: 49440, TTL: 10 * time.Minute, UserAllocations: 4, UserBPS: 8000000, STUN: stun})
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	manager, err := relaylimit.Open("")
	if err != nil {
		t.Fatal(err)
	}
	h := New("")
	h.SetICEServers(stun)
	h.SetLocalTURN(node)
	h.SetRelayLimits(manager, func(string, bool) string { return "acct" })
	h.now = func() time.Time { return now }
	a := &agentSession{id: "host", viewers: make(map[*viewerSession]struct{}), controls: make(chan []byte, 8), done: make(chan struct{})}
	v := &viewerSession{agent: a, id: "session", viewerID: "viewer", controls: make(chan []byte, 8), done: make(chan struct{})}
	h.devices[a.id] = a
	a.viewers[v] = struct{}{}
	v.secure.Store(true)
	h.openRelayLimiter(v)
	defer v.closeTURN()
	direct, ok := h.prepareViewerWebRTC(v, true)
	if !ok || len(direct.ICEServers) != 1 || direct.ICEServers[0].Username != "" || direct.ICEExpiresAt != 0 || len(a.controls) != 0 {
		t.Fatal("TURN issued for direct-only redial")
	}
	now = now.Add(webRTCRedialGap)
	ready, ok := h.prepareViewerWebRTC(v, false)
	var agentICE protocol.Message
	if !ok || len(ready.ICEServers) != 2 || ready.ICERenewAt <= now.Unix() || len(a.controls) != 1 ||
		json.Unmarshal(<-a.controls, &agentICE) != nil || len(agentICE.ICEServers) != 2 || agentICE.ICEServers[1].Username == ready.ICEServers[1].Username {
		t.Fatal("missing paired TURN lease")
	}
	v.viewerOffered = true
	v.agentAnswered = true
	if _, ok := h.prepareViewerCredentialRenewal(v, ready.NegotiationID); ok {
		t.Fatal("early renewal")
	}
	now = time.Unix(ready.ICERenewAt, 0).UTC()
	next, ok := h.prepareViewerCredentialRenewal(v, ready.NegotiationID)
	if !ok || next.ICEExpiresAt <= ready.ICEExpiresAt || next.ICEServers[1].Credential != ready.ICEServers[1].Credential {
		t.Fatal("lease renewal did not preserve live credentials")
	}
}
