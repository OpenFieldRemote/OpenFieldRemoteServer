package relay

import (
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

// Called under Hub.mu. The optional route hint only distinguishes two
// already-negotiated WebRTC paths. It cannot switch off relay enforcement.
// The reason is a statistic reported by the controller and decides nothing.
func (v *viewerSession) selectRouteLocked(now time.Time, peer bool, hint, reason string) {
	v.p2p.Store(peer)
	next := "relay"
	if peer {
		next = "direct"
		if hint == "turn" {
			next = "turn"
		}
	}
	v.directTime, v.turnTime = v.routeTimesLocked(now)
	v.routeSince = now
	if v.route != "" && v.route != next {
		v.routeChanges++
	}
	// Browsers report the peer route before they know the selected pair. Only
	// an explicit hint proves that the session was direct.
	if next == "direct" && hint == "direct" {
		v.everDirect = true
	}
	if next == "turn" && !v.everDirect {
		reason = protocol.RouteReasonConnectFailed
	}
	// The last loss of a direct route is what matters. Failures while the
	// session is relayed anyway must not hide it.
	if next != "direct" && protocol.ValidRouteReason(reason) && (v.route == "direct" || v.routeReason == "") {
		v.routeReason = reason
	}
	v.route = next
}

func (v *viewerSession) routeTimesLocked(now time.Time) (direct, turn time.Duration) {
	direct, turn = v.directTime, v.turnTime
	elapsed := max(0, now.Sub(v.routeSince))
	switch v.route {
	case "direct":
		direct += elapsed
	case "turn":
		turn += elapsed
	}
	return direct, turn
}

func (v *viewerSession) metricsLocked(now time.Time) protocol.SessionMetrics {
	relay, direct := v.limiter.Bytes()
	route := v.route
	if route == "" {
		route = "relay"
	}
	directTime, turnTime := v.routeTimesLocked(now)
	return protocol.SessionMetrics{
		Route: route, RouteChanges: v.routeChanges, Duration: max(0, int64(now.Sub(v.startedAt)/time.Second)), Bytes: relay + direct,
		EverDirect: v.everDirect, DirectSeconds: int64(directTime / time.Second), TURNSeconds: int64(turnTime / time.Second), RouteReason: v.routeReason,
	}
}
