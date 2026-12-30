package protocol

// SessionMetrics describes the selected path, independently of transport
// ("webrtc" can use either a direct candidate pair or TURN). Counters are
// informational only and must not be used for authorization.
type SessionMetrics struct {
	Route        string `json:"route,omitempty"`
	RouteChanges int    `json:"routeChanges"`
	Duration     int64  `json:"duration"` // seconds
	Bytes        int64  `json:"bytes"`
}
