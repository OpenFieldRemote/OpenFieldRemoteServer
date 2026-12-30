package relay

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

// Short-link invites (flow B). An Agent publishes {ID, code digest, signed
// share} for its current one-time assistance grant. A helper redeems ID plus
// the 6-digit code here; the Relay checks the digest with per-invite and
// per-IP limits and only then hands out the signed share, which the helper
// uses on the existing guest path (the host re-verifies the sealed code and
// applies its confirmation setting). Invites live only in memory and die
// with the grant: when it is used, declined, refreshed or expires.

const (
	assistInviteMaxFailures   = 5
	assistInviteIPMaxFailures = 20
	assistInviteIPWindow      = 10 * time.Minute
)

var (
	ErrAssistInviteNotFound    = errors.New("assist invite not found or expired")
	ErrAssistInviteLocked      = errors.New("assist invite locked after too many wrong codes")
	ErrAssistInviteRateLimited = errors.New("too many assist invite attempts")
)

// AssistInviteCodeError reports a wrong code on a still-valid invite.
type AssistInviteCodeError struct{ AttemptsLeft int }

func (e *AssistInviteCodeError) Error() string { return "wrong assistance code" }

// AssistRedemption is what a helper needs to join as a guest.
type AssistRedemption struct {
	DeviceID string
	Name     string
	AgentKey string
	Share    protocol.AssistanceShare
}

type assistInvite struct {
	fixedAccess bool
	id          string
	digest      []byte
	share       protocol.AssistanceShare
	agent       *agentSession
	failures    int
}

// acceptAssistInvite stores the invite of the Agent's current grant. An
// invite that does not match the current grant is ignored.
func (h *Hub) acceptAssistInvite(agent *agentSession, message protocol.Message) {
	invite := message.AssistInvite
	if invite == nil || protocol.NormalizeAssistInviteID(invite.ID) != invite.ID {
		return
	}
	digest, err := base64.RawURLEncoding.DecodeString(invite.CodeDigest)
	if err != nil || len(digest) != 32 {
		return
	}
	share := invite.Share
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.devices[agent.id] != agent || agent.closed.Load() {
		return
	}
	if _, valid := h.verifyAssistanceShareLocked(agent, &protocol.Message{Authorization: protocol.AuthorizationAssistance, Share: &share}, now); !valid {
		return
	}
	if h.invites == nil {
		h.invites = make(map[string]*assistInvite)
	}
	failures := 0
	if prev := h.invites[invite.ID]; prev != nil && prev.agent == agent && subtle.ConstantTimeCompare(prev.digest, digest) == 1 {
		// Neither a fixed access policy nor a renewed grant with the same
		// digits resets the temporary credential's attempt counter.
		failures = prev.failures
	}
	for id, existing := range h.invites {
		if existing.agent == agent || existing.agent.id == agent.id && existing.agent.closed.Load() ||
			!time.Unix(existing.share.ExpiresAt, 0).After(now) {
			delete(h.invites, id)
		}
	}
	if existing := h.invites[invite.ID]; existing != nil {
		return // ID collision with another live device: the Agent rotates eventually.
	}
	agent.inviteID = invite.ID
	h.invites[invite.ID] = &assistInvite{id: invite.ID, digest: digest, share: share, agent: agent, fixedAccess: invite.FixedAccess, failures: failures}
}

// RedeemAssistInvite checks a typed code against an invite. It never logs or
// stores the code.
func (h *Hub) RedeemAssistInvite(id, code, remoteAddr string) (AssistRedemption, error) {
	ipKey := failureKey(remoteAddr, "assist-invite")
	now := h.now()
	h.mu.Lock()
	if h.inviteIPFailures == nil {
		h.inviteIPFailures = make(map[string]failureWindow)
	}
	window := h.inviteIPFailures[ipKey]
	if now.After(window.until) {
		window = failureWindow{until: now.Add(assistInviteIPWindow)}
		dropExpired(h.inviteIPFailures, now)
		h.inviteIPFailures[ipKey] = window
	}
	if window.count >= assistInviteIPMaxFailures {
		h.mu.Unlock()
		return AssistRedemption{}, ErrAssistInviteRateLimited
	}
	fail := func() {
		window.count++
		h.inviteIPFailures[ipKey] = window
	}
	// People type the nine-digit device number. Resolve it (or a device ID
	// that is itself nine digits) to the current invitation, so both forms
	// share the same attempt counter, expiry and digest bound to its ID.
	if len(id) == 9 && strings.Trim(id, "0123456789") == "" {
		device := h.devices[id]
		if device == nil {
			device = h.agentByNumberLocked(id, false)
		}
		id = ""
		if device != nil {
			if candidate := h.invites[device.inviteID]; candidate != nil && candidate.agent == device {
				id = device.inviteID
			}
		}
	} else {
		id = protocol.NormalizeAssistInviteID(id)
	}
	code = protocol.NormalizeAssistanceCodeInput(code)
	invite := h.invites[id]
	if id == "" || code == "" || invite == nil {
		fail()
		h.mu.Unlock()
		return AssistRedemption{}, ErrAssistInviteNotFound
	}
	agent := invite.agent
	expires := h.assistExpiryLocked(agent)
	if !expires.After(now) {
		delete(h.invites, id)
		h.mu.Unlock()
		return AssistRedemption{}, ErrAssistInviteNotFound
	}
	if agent.closed.Load() || h.devices[agent.id] != agent {
		h.mu.Unlock()
		return AssistRedemption{}, ErrDeviceOffline
	}
	if !agent.assistanceEnabled || agent.codeUsed || agent.codeExpires.Unix() != invite.share.ExpiresAt {
		delete(h.invites, id)
		h.mu.Unlock()
		return AssistRedemption{}, ErrAssistInviteNotFound
	}
	want := invite.digest
	got, _ := base64.RawURLEncoding.DecodeString(protocol.AssistInviteCodeDigest(id, code))
	if subtle.ConstantTimeCompare(want, got) != 1 {
		fail()
		invite.failures++
		left := assistInviteMaxFailures - invite.failures
		if left > 0 {
			h.mu.Unlock()
			h.recordEvent(RelayEvent{Action: "assist_invite.redeem", DeviceID: agent.id, Outcome: "denied", RemoteAddr: remoteAddr})
			return AssistRedemption{}, &AssistInviteCodeError{AttemptsLeft: left}
		}
		delete(h.invites, id)
		h.mu.Unlock()
		h.recordEvent(RelayEvent{Action: "assist_invite.lock", DeviceID: agent.id, Outcome: "denied", RemoteAddr: remoteAddr})
		h.requestAssistanceRotation(agent)
		return AssistRedemption{}, ErrAssistInviteLocked
	}
	// The host may keep the same digits for a day or longer, so mistyped codes
	// must not add up across correct ones.
	invite.failures = 0
	result := AssistRedemption{DeviceID: agent.id, Name: agent.name, AgentKey: base64.RawURLEncoding.EncodeToString(agent.publicKey), Share: invite.share}
	h.mu.Unlock()
	h.recordEvent(RelayEvent{Action: "assist_invite.redeem", DeviceID: agent.id, Outcome: "success", RemoteAddr: remoteAddr})
	return result, nil
}

// AssistInviteInfo is what the public /a/<ID> page may show before a code is
// entered: the host's display name and the expiry.
type AssistInviteInfo struct {
	DeviceName string
	ExpiresAt  time.Time
}

// LookupAssistInvite returns display information for a live invite. Unknown
// or dead IDs count as a failure against the caller's IP, so the page cannot
// be used to enumerate invites faster than redeeming them.
func (h *Hub) LookupAssistInvite(id, remoteAddr string) (AssistInviteInfo, error) {
	ipKey := failureKey(remoteAddr, "assist-invite")
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.inviteIPFailures == nil {
		h.inviteIPFailures = make(map[string]failureWindow)
	}
	window := h.inviteIPFailures[ipKey]
	if now.After(window.until) {
		window = failureWindow{until: now.Add(assistInviteIPWindow)}
		dropExpired(h.inviteIPFailures, now)
	}
	if window.count >= assistInviteIPMaxFailures {
		return AssistInviteInfo{}, ErrAssistInviteRateLimited
	}
	invite := h.invites[protocol.NormalizeAssistInviteID(id)]
	if invite == nil || !h.assistExpiryLocked(invite.agent).After(now) || invite.agent.codeUsed ||
		invite.agent.codeExpires.Unix() != invite.share.ExpiresAt || !invite.agent.assistanceEnabled {
		window.count++
		h.inviteIPFailures[ipKey] = window
		return AssistInviteInfo{}, ErrAssistInviteNotFound
	}
	if invite.agent.closed.Load() || h.devices[invite.agent.id] != invite.agent {
		return AssistInviteInfo{DeviceName: invite.agent.name, ExpiresAt: h.assistExpiryLocked(invite.agent)}, ErrDeviceOffline
	}
	return AssistInviteInfo{DeviceName: invite.agent.name, ExpiresAt: h.assistExpiryLocked(invite.agent)}, nil
}

// PrepareFixedAccess only discloses a short-lived signed guest share. The
// agent verifies the reusable password over the same sealed, nonce-bound
// exchange used by one-time guests. Issuing this share grants no access.
// Lookups are limited per IP; guest attempts are separately limited by the
// relay per IP/device, and by the agent across all IPs.
func (h *Hub) PrepareFixedAccess(deviceID, remoteAddr string) (AssistRedemption, error) {
	ipKey := failureKey(remoteAddr, "fixed-access")
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.inviteIPFailures == nil {
		h.inviteIPFailures = make(map[string]failureWindow)
	}
	window := h.inviteIPFailures[ipKey]
	if !now.Before(window.until) {
		window = failureWindow{until: now.Add(assistInviteIPWindow)}
		dropExpired(h.inviteIPFailures, now)
	}
	if window.count >= assistInviteIPMaxFailures {
		return AssistRedemption{}, ErrAssistInviteRateLimited
	}
	window.count++
	h.inviteIPFailures[ipKey] = window
	agent := h.devices[deviceID]
	if agent == nil && protocol.IsDeviceNumber(deviceID) {
		agent = h.agentByNumberLocked(deviceID, true)
	}
	if agent == nil || agent.closed.Load() {
		return AssistRedemption{}, ErrDeviceOffline
	}
	invite := h.invites[agent.inviteID]
	if invite == nil || invite.agent != agent || !invite.fixedAccess || h.verifyAssistanceLocked(agent) != nil || agent.codeExpires.Unix() != invite.share.ExpiresAt {
		return AssistRedemption{}, ErrAssistInviteNotFound
	}
	return AssistRedemption{DeviceID: agent.id, AgentKey: base64.RawURLEncoding.EncodeToString(agent.publicKey), Share: invite.share}, nil
}

// agentByNumberLocked resolves a nine-digit device number to the one online
// host with an invitation (fixedOnly: one that offers fixed access).
// Ambiguous numbers resolve to nothing.
func (h *Hub) agentByNumberLocked(number string, fixedOnly bool) *agentSession {
	var found *agentSession
	for _, invite := range h.invites {
		agent := invite.agent
		if fixedOnly && !invite.fixedAccess || agent == nil || agent.closed.Load() || h.devices[agent.id] != agent ||
			protocol.DeviceNumber(agent.id) != number {
			continue
		}
		if found != nil && found != agent {
			return nil
		}
		found = agent
	}
	return found
}
