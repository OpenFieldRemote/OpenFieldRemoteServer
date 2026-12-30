package relay

import (
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relaylimit"
)

// ActiveSession is a snapshot of host-visible metadata. No media or grants.
type ActiveSession struct {
	DeviceID string `json:"deviceId"`
	protocol.SessionInfo
	protocol.SessionMetrics
}

func (h *Hub) ActiveSessions() []ActiveSession {
	h.mu.RLock()
	defer h.mu.RUnlock()
	sessions := []ActiveSession{}
	now := h.now()
	for _, agent := range h.devices {
		metrics := make(map[string]protocol.SessionMetrics, len(agent.viewers))
		for v := range agent.viewers {
			metrics[v.id] = v.metricsLocked(now)
		}
		for _, info := range sessionsForAgentLocked(agent) {
			info.NativeIntentDigest = ""
			info.ViewerFingerprint = ""
			sessions = append(sessions, ActiveSession{agent.id, info, metrics[info.ID]})
		}
	}
	return sessions
}

func (h *Hub) DisconnectSession(deviceID, sessionID string) bool {
	h.mu.RLock()
	var target *viewerSession
	agent := h.devices[deviceID]
	if agent != nil {
		for v := range agent.viewers {
			if v.id == sessionID && sessionID != "" {
				target = v
				break
			}
		}
	}
	h.mu.RUnlock()
	if target == nil {
		return false
	}
	notice := protocol.Message{Type: "error", SessionID: sessionID, ErrorCode: "admin_disconnect", Error: "会话已被管理员结束"}
	target.enqueueFinalControl(notice)
	agent.enqueueControl(notice)
	return true
}

// Time ceilings only narrow a host grant. Keep the actual signed expiry intact.
func (h *Hub) SetTimeCeilings(assist, session time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.assistLimit, h.sessionLimit = assist, session
}
func (h *Hub) assistExpiryLocked(agent *agentSession) time.Time {
	if h.assistLimit > 0 && !agent.codeIssued.IsZero() {
		if maxExpiry := agent.codeIssued.Add(h.assistLimit); maxExpiry.Before(agent.codeExpires) {
			return maxExpiry
		}
	}
	return agent.codeExpires
}
func (v *viewerSession) endReason() string {
	if reason := v.endedBy.Load(); reason != nil {
		return *reason
	}
	return "connection_closed"
}

func (h *Hub) Bandwidth() [24]relaylimit.BandwidthHour {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.limits.Bandwidth()
}

// The host and viewer still need encrypted session setup and liveness via
// signalling. In direct-only mode no relay media or user input is forwarded.
func (v *viewerSession) enforceDirect() {
	timer := time.NewTicker(15 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-v.done:
			return
		case <-timer.C:
			if !v.p2p.Load() {
				v.enqueueFinalControl(protocol.Message{Type: "error", ErrorCode: "p2p_required", Error: "服务器仅允许直连"})
				return
			}
		}
	}
}
