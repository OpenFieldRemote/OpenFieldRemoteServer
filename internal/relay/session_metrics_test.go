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
		v.selectRouteLocked(h.now(), test.peer, test.hint, "")
		got := h.ActiveSessions()[0]
		if got.Route != test.route || got.RouteChanges != test.changes || got.Bytes != 175 || got.Duration != 7 || (got.Transport == "webrtc") != test.peer {
			t.Fatalf("step %d: %+v", i, got.SessionMetrics)
		}
	}
}

func TestSessionRouteTimesAndReason(t *testing.T) {
	type step struct {
		after        time.Duration
		peer         bool
		hint, reason string
	}
	for name, test := range map[string]struct {
		steps        []step
		ever         bool
		direct, turn int64
		reason       string
	}{
		"direct lost, later failures do not hide it": {[]step{{2, true, "direct", ""}, {10, false, "", "slow_direct"}, {3, false, "", "connect_failed"}}, true, 10, 0, "slow_direct"},
		"direct twice keeps the last loss":           {[]step{{1, true, "direct", ""}, {4, false, "", "stalled"}, {1, true, "direct", ""}, {5, false, "", "path_lost"}}, true, 9, 0, "path_lost"},
		"still direct":                               {[]step{{5, true, "direct", ""}}, true, 5, 0, ""},
		"never connected":                            {[]step{{8, false, "", "connect_failed"}}, false, 0, 0, "connect_failed"},
		"turn only":                                  {[]step{{8, true, "", ""}, {0, true, "turn", ""}, {20, false, "", ""}}, false, 0, 20, "connect_failed"},
		"unknown reason":                             {[]step{{1, true, "direct", ""}, {2, false, "", "<b>"}}, true, 2, 0, ""},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Now()
			v := &viewerSession{startedAt: now}
			for _, s := range test.steps {
				now = now.Add(s.after * time.Second)
				v.selectRouteLocked(now, s.peer, s.hint, s.reason)
			}
			got := v.metricsLocked(now.Add(5 * time.Second))
			direct, turn := test.direct, test.turn
			if got.Route == "direct" && len(test.steps) > 1 {
				direct += 5
			}
			if got.EverDirect != test.ever || got.DirectSeconds != direct || got.TURNSeconds != turn || got.RouteReason != test.reason {
				t.Fatalf("%+v", got)
			}
		})
	}
}
