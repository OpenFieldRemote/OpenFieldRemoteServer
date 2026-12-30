package relay

import (
	"bytes"
	"context"
	"slices"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

func (viewer *viewerSession) modeLocked() protocol.Message {
	return protocol.Message{Type: "mode", Mode: modeName(viewer.control.Load()),
		ControlRequest: viewer.controlCheck != nil, Capabilities: slices.Clone(viewer.capabilities)}
}

// A guest's original signed invitation must have offered control. Accounts
// must still have control access when the operator clicks Allow. A one-off
// browser intent or offline lease cannot be broadened by a live session.
func controlAuthorizer(deviceID string, viewer ViewerIdentity, guest bool, authorize AccountViewerAuthorizer) func(context.Context) bool {
	if viewer.NativeOperation != "" || viewer.NativeIntentDigest != "" || !viewer.AuthorizedUntil.IsZero() {
		return nil
	}
	if guest {
		return func(context.Context) bool { return true }
	}
	if authorize == nil || viewer.AccountAccess != "control" {
		return nil
	}
	return func(ctx context.Context) bool {
		current, err := authorize(ctx, AccountViewerRequest{
			DeviceID: deviceID, Mode: "control", Authorization: protocol.AuthorizationDeviceTrust,
			Capabilities: protocol.SessionCapabilities(true, false), Viewer: viewer,
		})
		return err == nil && current.AccountAccess == "control" && current.ViewerID == viewer.ViewerID &&
			current.NativeOperation == "" && current.NativeIntentDigest == "" && current.AuthorizedUntil.IsZero() &&
			bytes.Equal(current.PublicKey, viewer.PublicKey)
	}
}

// Only the authenticated agent socket can grant control. The viewer gets
// its result directly from the host using the existing E2EE metadata keys.
func (h *Hub) acceptControlGrant(agent *agentSession, grant protocol.Message) {
	if !agent.controlRequest || !protocol.ValidInputRequestID(grant.GrantNonce) {
		return
	}
	// Keep reading frames while rechecking the account in SQLite. Bound
	// outstanding database work to one lookup per eligible session.
	h.mu.Lock()
	defer h.mu.Unlock()
	for viewer := range agent.viewers {
		if viewer.id == grant.SessionID && viewer.controlCheck != nil && !viewer.controlChecking {
			viewer.controlChecking = true
			go h.resolveControlGrant(viewer, grant.GrantNonce, viewer.controlCheck)
			return
		}
	}
}

func (h *Hub) resolveControlGrant(target *viewerSession, nonce string, check func(context.Context) bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	authorized := check(ctx) && ctx.Err() == nil
	cancel()
	agent := target.agent
	result := protocol.Message{Type: "control_result", SessionID: target.id, GrantNonce: nonce, Outcome: "denied"}
	h.mu.Lock()
	target.controlChecking = false
	_, active := agent.viewers[target]
	caps, valid := protocol.WithControl(target.capabilities)
	if authorized && valid && active && target.controlCheck != nil && target.secure.Load() && !target.control.Load() &&
		h.devices[agent.id] == agent && !agent.closed.Load() && target.endedBy.Load() == nil &&
		protocol.HasCapability(agent.capabilities, protocol.CapabilityControl) &&
		(target.guest && agent.assistanceEnabled || !target.guest && agent.trustedAccessEnabled) {
		target.controlCheck = nil
		target.capabilities = caps
		target.control.Store(true)
		result.Outcome = "approved"
	}
	agent.enqueueControl(result)
	h.mu.Unlock()
	outcome := "denied"
	if result.Outcome == "approved" {
		outcome = "success"
	}
	h.recordEvent(RelayEvent{
		Action: "session.control_request", DeviceID: agent.id, SessionID: target.id, ViewerID: target.viewerID,
		Authorization: target.authorization, Guest: target.guest, Outcome: outcome,
	})
}
