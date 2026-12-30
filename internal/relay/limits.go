package relay

import (
	"encoding/json"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relaylimit"
)

// Relay cost controls (docs/RELAY_NETWORK.md "中转限速").
//
// Channel types are already plaintext on the Relay: screen media arrives as a
// binary session envelope, file records as secure_file, input as
// secure_control. Only ciphertext sizes are used here; content stays opaque.
//
//   - Viewer -> Agent file records are paced in the Viewer's own read loop. A
//     Viewer that ignores the advertised rate only delays itself (TCP
//     backpressure), never other sessions on the same host.
//   - Agent -> Viewer file records and screen frames are paced in the
//     Viewer's write loop, so the shared Agent read loop never sleeps.
//   - Input and control messages are never delayed.

const (
	viewerFileSlots       = 16
	maxTrafficReportBytes = 1 << 30
)

// AccountResolver attributes a Viewer to an account for monthly quotas. It
// returns "" when the session cannot be attributed (temporary guests).
type AccountResolver func(viewerID string, guest bool) string

// SetRelayLimits enables per-session Relay limits for new sessions. A nil
// manager disables limiting. resolve may be nil.
func (h *Hub) SetRelayLimits(manager *relaylimit.Manager, resolve AccountResolver) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.limits, h.limitAccount = manager, resolve
}

func (h *Hub) openRelayLimiter(viewer *viewerSession) *protocol.RelayLimits {
	h.mu.RLock()
	manager, resolve, local := h.limits, h.limitAccount, h.localTURN
	h.mu.RUnlock()
	account := ""
	if resolve != nil {
		account = resolve(viewer.viewerID, viewer.guest)
	}
	limiter := manager.OpenSession(account)
	h.mu.Lock()
	viewer.limiter = limiter
	h.mu.Unlock()
	if local != nil {
		owner := "user/" + account
		if account == "" {
			// Anonymous assistance and unattributed sessions share a host budget.
			owner = "guest/" + viewer.agent.id
		}
		viewer.issueTURN, viewer.closeTURN = local.OpenTURN(owner, viewer.limiter)
	}
	if manager == nil {
		return nil
	}
	file, screen, exceeded := viewer.limiter.Limits()
	return &protocol.RelayLimits{
		FileBytesPerSecond: file, ScreenBitsPerSecond: screen, QuotaExceeded: exceeded,
		SlowDirectSwitch: manager.Config().SlowDirectSwitch,
	}
}

// waitViewerFile charges one Viewer->Agent file record and waits until the
// session's file bucket covers it. It returns false when the Viewer closed.
func (viewer *viewerSession) waitViewerFile(n int) bool {
	wait := viewer.limiter.ReserveFile(n)
	if wait <= 0 {
		return true
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-viewer.done:
		return false
	}
}

// acceptTrafficReport records Viewer-reported direct-route bytes at most once
// per second. The value is only used for cost reporting.
func (viewer *viewerSession) acceptTrafficReport(message protocol.Message, now time.Time, last *time.Time) {
	if message.P2PBytes <= 0 || message.P2PBytes > maxTrafficReportBytes || !last.IsZero() && now.Sub(*last) < time.Second {
		return
	}
	*last = now
	viewer.limiter.AddP2P(message.P2PBytes)
}

// enqueueFile keeps Agent->Viewer file records in their own ordered queue so
// the writer can pace them without delaying control messages. Records are
// never dropped: the file AEAD sequence is strict, so a full queue closes the
// session like a blocked control queue does.
func (viewer *viewerSession) enqueueFile(message protocol.Message) {
	if viewer.fileOut == nil {
		viewer.enqueueControl(message)
		return
	}
	payload, err := json.Marshal(message)
	if err != nil {
		return
	}
	select {
	case viewer.fileOut <- payload:
	case <-viewer.done:
	default:
		viewer.close()
	}
}

// sessionBudget lets policy, quality and SDP commitments travel back to back
// during startup while preserving the steady-state one-message/second limit.
// This is local to one authenticated viewer's read loop.
type sessionBudget struct {
	last   time.Time
	credit time.Duration
}

func (b *sessionBudget) allow(now time.Time) bool {
	const burst = 4 * time.Second
	if b.last.IsZero() {
		b.last, b.credit = now, burst
	} else if now.After(b.last) {
		b.credit += min(now.Sub(b.last), burst-b.credit)
		b.last = now
	}
	if b.credit < time.Second {
		return false
	}
	b.credit -= time.Second
	return true
}
