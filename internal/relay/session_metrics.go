package relay

import (
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

// Called under Hub.mu. The optional route hint only distinguishes two
// already-negotiated WebRTC paths. It cannot switch off relay enforcement.
func (v *viewerSession) selectRouteLocked(peer bool, hint string) {
	v.p2p.Store(peer)
	next := "relay"
	if peer {
		next = "direct"
		if hint == "turn" {
			next = "turn"
		}
	}
	if v.route != "" && v.route != next {
		v.routeChanges++
	}
	v.route = next
}

func (v *viewerSession) metricsLocked(now time.Time) protocol.SessionMetrics {
	relay, direct := v.limiter.Bytes()
	route := v.route
	if route == "" {
		route = "relay"
	}
	return protocol.SessionMetrics{Route: route, RouteChanges: v.routeChanges, Duration: max(0, int64(now.Sub(v.startedAt)/time.Second)), Bytes: relay + direct}
}
