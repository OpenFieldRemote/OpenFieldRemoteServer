package main

import (
	"errors"
	"net/http"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
)

// Short-link assistance (flow B). The helper presents the 8-character invite
// ID and the 6-digit code; the Relay checks the code digest with per-invite
// and per-IP limits and returns the host's signed share for the existing guest
// path. The typed code is never logged or stored here.

type assistRedeemer interface {
	RedeemAssistInvite(id, code, remoteAddr string) (relay.AssistRedemption, error)
	LookupAssistInvite(id, remoteAddr string) (relay.AssistInviteInfo, error)
}

// assistRedeemError maps a redeem failure to an HTTP status and a stable code.
func assistRedeemError(err error) (int, map[string]any) {
	var wrong *relay.AssistInviteCodeError
	switch {
	case errors.As(err, &wrong):
		return http.StatusUnauthorized, map[string]any{"error": "invalid_code", "attemptsLeft": wrong.AttemptsLeft}
	case errors.Is(err, relay.ErrDeviceOffline):
		return http.StatusConflict, map[string]any{"error": "device_offline"}
	case errors.Is(err, relay.ErrAssistInviteLocked):
		return http.StatusTooManyRequests, map[string]any{"error": "invite_locked"}
	case errors.Is(err, relay.ErrAssistInviteRateLimited):
		return http.StatusTooManyRequests, map[string]any{"error": "rate_limited"}
	default:
		return http.StatusGone, map[string]any{"error": "invite_expired"}
	}
}

func assistPreflight(w http.ResponseWriter, r *http.Request) bool {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return false
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for remote assistance"})
		return false
	}
	return true
}

// POST /api/v1/assist/redeem {"id","code"}
func assistRedeemHandler(hub assistRedeemer) http.HandlerFunc {
	return postOnly(func(w http.ResponseWriter, r *http.Request) {
		if !assistPreflight(w, r) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		var input struct {
			ID   string `json:"id"`
			Code string `json:"code"`
		}
		if decodeJSONBody(r, &input) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		result, err := hub.RedeemAssistInvite(input.ID, input.Code, requestRemoteIP(r))
		if err != nil {
			status, body := assistRedeemError(err)
			writeJSON(w, status, body)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deviceId": result.DeviceID, "name": result.Name, "agentKey": result.AgentKey, "share": result.Share})
	})
}

// POST /api/v1/assist/fixed {"deviceId"} obtains a signed guest share.
// Never accept a reusable password here. Only the host may receive it.
func fixedAccessHandler(hub *relay.Hub) http.HandlerFunc {
	return postOnly(func(w http.ResponseWriter, r *http.Request) {
		if !assistPreflight(w, r) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		var input struct {
			DeviceID string `json:"deviceId"`
		}
		if decodeJSONBody(r, &input) != nil || protocol.FixedDeviceID(input.DeviceID) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		result, err := hub.PrepareFixedAccess(protocol.FixedDeviceID(input.DeviceID), requestRemoteIP(r))
		if err != nil {
			status, body := assistRedeemError(err)
			writeJSON(w, status, body)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{"deviceId": result.DeviceID, "agentKey": result.AgentKey, "share": result.Share})
	})
}
