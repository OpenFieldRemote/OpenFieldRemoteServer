package relay

import (
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relaylimit"
)

// SessionTURN binds credentials to an authorized viewer session and the
// account charged for both endpoints. Only the in-process TURN server gets the
// account reference. Third-party ICE providers still get opaque references.
type SessionTURN interface {
	OpenTURN(owner string, limiter *relaylimit.Session) (
		issue func(time.Time) (agent, viewer []protocol.ICEServer, expiresAt int64),
		revoke func(),
	)
}

func (h *Hub) SetLocalTURN(local SessionTURN) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.localTURN = local
}

// SetLogger enables operational diagnostics. A nil logger disables them.
func (h *Hub) SetLogger(logger *slog.Logger) { h.logger.Store(logger) }

var discardLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

func (h *Hub) log() *slog.Logger {
	if l := h.logger.Load(); l != nil {
		return l
	}
	return discardLogger
}

// iceCounts summarizes ICE URLs by scheme and transport. It never includes
// hosts, usernames or credentials.
func iceCounts(servers []protocol.ICEServer) (stun, turnUDP, turnTCP, turns int) {
	for _, server := range servers {
		for _, raw := range server.URLs {
			u := strings.ToLower(raw)
			switch {
			case strings.HasPrefix(u, "stun:"), strings.HasPrefix(u, "stuns:"):
				stun++
			case strings.HasPrefix(u, "turns:"):
				turns++
			case strings.HasPrefix(u, "turn:") && strings.Contains(u, "transport=tcp"):
				turnTCP++
			case strings.HasPrefix(u, "turn:"):
				turnUDP++
			}
		}
	}
	return
}

// logSessionICE records which ICE URL kinds each endpoint of a native or
// browser session received, so a missing TURN lease is visible in the field.
func (h *Hub) logSessionICE(event string, viewer *viewerSession, agentICE, viewerICE []protocol.ICEServer) {
	as, au, at, atls := iceCounts(agentICE)
	vs, vu, vt, vtls := iceCounts(viewerICE)
	h.log().Info("session ICE servers issued", "event", event, "session", viewer.id,
		"embedded_turn", viewer.issueTURN != nil, "direct_only", viewer.directOnly,
		"agent_stun", as, "agent_turn_udp", au, "agent_turn_tcp", at, "agent_turns", atls,
		"viewer_stun", vs, "viewer_turn_udp", vu, "viewer_turn_tcp", vt, "viewer_turns", vtls)
}

func (v *viewerSession) sessionICEPair(provider SessionICEProvider, agentEndpoint, viewerEndpoint string, now time.Time) (
	agent []protocol.ICEServer, agentExpiry int64, viewer []protocol.ICEServer, viewerExpiry int64,
) {
	if v.issueTURN != nil {
		agent, viewer, expires := v.issueTURN(now)
		return agent, expires, viewer, expires
	}
	return sessionICEPair(provider, agentEndpoint, viewerEndpoint, now)
}
