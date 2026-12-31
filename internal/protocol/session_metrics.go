package protocol

// SessionMetrics describes the selected path, independently of transport
// ("webrtc" can use either a direct candidate pair or TURN). Counters are
// informational only and must not be used for authorization.
type SessionMetrics struct {
	Route        string `json:"route,omitempty"`
	RouteChanges int    `json:"routeChanges"`
	Duration     int64  `json:"duration"` // seconds
	Bytes        int64  `json:"bytes"`
	// EverDirect is true once the controller confirmed a direct route, even if
	// the session ended on another one.
	EverDirect    bool   `json:"everDirect"`
	DirectSeconds int64  `json:"directSeconds"`
	TURNSeconds   int64  `json:"turnSeconds"`
	RouteReason   string `json:"routeReason,omitempty"`
}

// Reasons a controller may give for using the relay instead of a direct route.
// They are statistics only.
const (
	RouteReasonConnectFailed  = "connect_failed"
	RouteReasonPathLost       = "path_lost"
	RouteReasonStalled        = "stalled"
	RouteReasonSlowDirect     = "slow_direct"
	RouteReasonNetworkChanged = "network_changed"
	RouteReasonRelayOnly      = "relay_only"
)

func ValidRouteReason(reason string) bool {
	switch reason {
	case RouteReasonConnectFailed, RouteReasonPathLost, RouteReasonStalled,
		RouteReasonSlowDirect, RouteReasonNetworkChanged, RouteReasonRelayOnly:
		return true
	}
	return false
}
