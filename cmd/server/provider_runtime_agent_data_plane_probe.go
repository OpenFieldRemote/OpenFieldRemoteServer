package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turncheck"
)

const (
	relayRuntimeAgentDataPlaneProbeSchemaVersion   = 1
	relayRuntimeAgentDataPlaneProbeMinimumInterval = 5 * time.Minute
	relayRuntimeAgentDataPlaneProbeTimeout         = turncheck.DefaultTimeout
)

type relayRuntimeAgentDataPlaneProvider interface {
	RuntimeStatus() providerbridge.RelayRuntimeStatus
	ForEndpoint(string, time.Time) ([]protocol.ICEServer, int64)
}

type relayRuntimeAgentDataPlaneExclusiveProvider interface {
	WithActiveEndpointIssuer(func(providerbridge.EndpointICEIssuer) error) error
}

type relayRuntimeAgentDataPlaneHub interface {
	AgentOnline(string) bool
	ProbeAgentRelayDataPlane(context.Context, string, protocol.RelayDataPlaneProbe) (protocol.RelayDataPlaneProbe, error)
}

type relayRuntimeAgentDataPlaneAudit func(r *http.Request, deviceID, outcome string, metadata map[string]any) error

type relayRuntimeAgentDataPlaneProbeResult struct {
	SchemaVersion int    `json:"schemaVersion"`
	Vantage       string `json:"vantage"`
	Outcome       string `json:"outcome"`
	Stage         string `json:"stage"`
}

func relayRuntimeAgentDataPlaneProbeHandler(manager consoleIdentity, runtime relayRuntimeAgentDataPlaneProvider,
	hub relayRuntimeAgentDataPlaneHub, audit relayRuntimeAgentDataPlaneAudit, gate *relayRuntimeProbeGate,
) http.HandlerFunc {
	if gate == nil {
		gate = &relayRuntimeProbeGate{}
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		_, allowed := requireConsoleRole(manager, w, r, "owner", "admin")
		if !allowed {
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if strings.TrimSpace(r.Header.Get("Origin")) == "" || !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed", "code": "relay_runtime_agent_data_plane_probe_origin"})
			return
		}
		if !secureRequest(r) && !localRequest(r) {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS required", "code": "relay_runtime_agent_data_plane_probe_tls_required"})
			return
		}
		if manager.Enabled() && !requireRecentAuthentication(manager, w, r) {
			return
		}
		if r.URL.RawQuery != "" || len(r.TransferEncoding) != 0 || r.ContentLength <= 0 || r.ContentLength > 256 ||
			r.Header.Get("Content-Type") != "application/json" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Agent data-plane probe request", "code": "relay_runtime_agent_data_plane_probe_request_invalid"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 256)
		deviceID, err := decodeAgentDataPlaneProbeRequest(r)
		if err != nil || !publicIdentityIDPattern.MatchString(deviceID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Agent data-plane probe request", "code": "relay_runtime_agent_data_plane_probe_request_invalid"})
			return
		}
		if runtime == nil || hub == nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "Agent data-plane probe is not configured", "code": "relay_runtime_agent_data_plane_probe_not_configured"})
			return
		}
		status := runtime.RuntimeStatus()
		if providerbridge.ValidateRelayRuntimeStatus(status) != nil || !status.Configured {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to validate Agent data-plane probe", "code": "relay_runtime_agent_data_plane_probe_unavailable"})
			return
		}
		finish, retryAfter, accepted := gate.beginKind("agent_data_plane:"+deviceID, relayRuntimeAgentDataPlaneProbeMinimumInterval)
		if !accepted {
			w.Header().Set("Retry-After", strconv.FormatInt(retryAfter, 10))
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Agent data-plane probe is rate limited", "code": "relay_runtime_agent_data_plane_probe_rate_limited"})
			return
		}
		defer finish()
		if !hub.AgentOnline(deviceID) {
			handleAgentDataPlaneDeliveryError(w, r, audit, deviceID, relay.ErrDeviceOffline)
			return
		}

		requestID, err := newRelayDataPlaneProbeID()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to prepare Agent data-plane probe", "code": "relay_runtime_agent_data_plane_probe_unavailable"})
			return
		}
		var offerer, answerer turncheck.CredentialSnapshot
		issue := func(issuer providerbridge.EndpointICEIssuer) error {
			var issueErr error
			offerer, answerer, issueErr = turncheck.IssuePair(turncheck.EndpointIssuer(issuer), relayRuntimeAgentDataPlaneProbeTimeout)
			return issueErr
		}
		if exclusive, ok := runtime.(relayRuntimeAgentDataPlaneExclusiveProvider); ok {
			err = exclusive.WithActiveEndpointIssuer(issue)
		} else {
			err = issue(runtime.ForEndpoint)
		}
		result := relayRuntimeAgentDataPlaneProbeResult{
			SchemaVersion: relayRuntimeAgentDataPlaneProbeSchemaVersion, Vantage: "agent", Outcome: "failed", Stage: turncheck.FailureStageCredentials,
		}
		if err == nil {
			now := time.Now().UTC()
			probe := protocol.RelayDataPlaneProbe{
				Version: protocol.RelayDataPlaneProbeVersion, RequestID: requestID, Purpose: "manual",
				OffererServers: offerer.Servers, OffererExpiresAt: offerer.ExpiresAt,
				AnswererServers: answerer.Servers, AnswererExpiresAt: answerer.ExpiresAt,
				Deadline: now.Add(relayRuntimeAgentDataPlaneProbeTimeout).Unix(), TimeoutSeconds: int(relayRuntimeAgentDataPlaneProbeTimeout / time.Second),
			}
			ctx, cancel := context.WithTimeout(r.Context(), relayRuntimeAgentDataPlaneProbeTimeout+5*time.Second)
			response, probeErr := hub.ProbeAgentRelayDataPlane(ctx, deviceID, probe)
			cancel()
			if probeErr != nil {
				handleAgentDataPlaneDeliveryError(w, r, audit, deviceID, probeErr)
				return
			}
			if !protocol.ValidRelayDataPlaneProbeResponse(&response) || response.RequestID != requestID {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to validate Agent data-plane probe response", "code": "relay_runtime_agent_data_plane_probe_unavailable"})
				return
			}
			result.Outcome, result.Stage = response.Outcome, response.Stage
		}
		auditOutcome := "failed"
		if result.Outcome == "passed" {
			auditOutcome = "success"
		} else if result.Outcome == "suppressed" {
			auditOutcome = "suppressed"
		}
		if audit != nil {
			if err := audit(r, deviceID, auditOutcome, map[string]any{"outcome": result.Outcome, "stage": result.Stage, "vantage": result.Vantage}); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to persist Agent data-plane probe result", "code": "relay_runtime_agent_data_plane_probe_audit_unavailable"})
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"schemaVersion": relayRuntimeAgentDataPlaneProbeSchemaVersion, "probe": result})
	}
}

func decodeAgentDataPlaneProbeRequest(r *http.Request) (string, error) {
	decoder := json.NewDecoder(r.Body)
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return "", errors.New("Agent data-plane probe body must be an object")
	}
	deviceID := ""
	seen := false
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return "", err
		}
		key, ok := token.(string)
		if !ok || key != "deviceId" || seen {
			return "", errors.New("Agent data-plane probe field is invalid")
		}
		seen = true
		if err := decoder.Decode(&deviceID); err != nil {
			return "", err
		}
	}
	last, err := decoder.Token()
	if err != nil || last != json.Delim('}') || !seen {
		return "", errors.New("Agent data-plane probe body is incomplete")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return "", errors.New("Agent data-plane probe body contains trailing data")
	}
	return deviceID, nil
}

func newRelayDataPlaneProbeID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func handleAgentDataPlaneDeliveryError(w http.ResponseWriter, r *http.Request, audit relayRuntimeAgentDataPlaneAudit, deviceID string, err error) {
	status, code, message, stage := http.StatusGatewayTimeout, "relay_runtime_agent_data_plane_probe_timeout", "Agent data-plane probe timed out", "delivery"
	if errors.Is(err, relay.ErrDeviceOffline) {
		status, code, message, stage = http.StatusConflict, "relay_runtime_agent_data_plane_probe_offline", "device must be online for an Agent data-plane probe", "offline"
	} else if errors.Is(err, relay.ErrAgentProbeBusy) {
		status, code, message, stage = http.StatusTooManyRequests, "relay_runtime_agent_data_plane_probe_busy", "Agent data-plane probe is already running", "busy"
	} else if errors.Is(err, relay.ErrAgentProbeNotAllowed) {
		status, code, message, stage = http.StatusConflict, "relay_runtime_agent_data_plane_probe_host_disabled", "Host has disabled Relay data-plane probes", "local_policy"
	}
	if audit != nil {
		if auditErr := audit(r, deviceID, "denied", map[string]any{"outcome": "failed", "stage": stage, "vantage": "agent"}); auditErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to persist Agent data-plane probe result", "code": "relay_runtime_agent_data_plane_probe_audit_unavailable"})
			return
		}
	}
	writeJSON(w, status, map[string]string{"error": message, "code": code})
}
