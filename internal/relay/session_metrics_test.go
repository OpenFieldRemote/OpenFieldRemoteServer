package relay

import (
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relaylimit"
)

func TestSessionRouteMetrics(t *testing.T) {
	h := New("")
	m, _ := relaylimit.Open("")
	h.SetRelayLimits(m, nil)
	start := time.Now()
	h.now = func() time.Time { return start.Add(7100 * time.Millisecond) }
	agent := &agentSession{id: "host", viewers: map[*viewerSession]struct{}{}}
	v := &viewerSession{startedAt: start, agent: agent, id: "local"}
	h.openRelayLimiter(v)
	agent.viewers[v] = struct{}{}
	h.devices[agent.id] = agent
	v.limiter.TakeScreen(103)
	v.limiter.AddP2P(72)
	for i, test := range []struct {
		peer        bool
		hint, route string
		changes     int
	}{
		{false, "turn", "relay", 0}, {true, "", "direct", 1}, {true, "direct", "direct", 1}, {true, "turn", "turn", 2}, {false, "", "relay", 3},
	} {
		v.selectRouteLocked(test.peer, test.hint)
		got := h.ActiveSessions()[0]
		if got.Route != test.route || got.RouteChanges != test.changes || got.Bytes != 175 || got.Duration != 7 || (got.Transport == "webrtc") != test.peer {
			t.Fatalf("step %d: %+v", i, got.SessionMetrics)
		}
	}
}
