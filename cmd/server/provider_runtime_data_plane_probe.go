package main

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turncheck"
)

const (
	relayRuntimeDataPlaneProbeSchemaVersion   = 1
	relayRuntimeDataPlaneProbeMinimumInterval = 5 * time.Minute
	relayRuntimeDataPlaneProbeTimeout         = turncheck.DefaultTimeout
)

type relayRuntimeDataPlaneProbeProvider interface {
	ForEndpoint(endpoint string, now time.Time) ([]protocol.ICEServer, int64)
	RuntimeStatus() providerbridge.RelayRuntimeStatus
}

type relayRuntimeDataPlaneExclusiveProvider interface {
	WithActiveEndpointIssuer(func(providerbridge.EndpointICEIssuer) error) error
}

type relayRuntimeDataPlaneCheck func(context.Context, turncheck.EndpointIssuer, time.Duration) (turncheck.Result, error)

type relayRuntimeDataPlaneProbeAudit func(r *http.Request, outcome string, metadata map[string]any) error

type relayRuntimeDataPlaneProbeResult struct {
	SchemaVersion int    `json:"schemaVersion"`
	Outcome       string `json:"outcome"`
	Stage         string `json:"stage"`
}

type relayRuntimeDataPlaneProbeResponse struct {
	SchemaVersion int                               `json:"schemaVersion"`
	Probe         relayRuntimeDataPlaneProbeResult  `json:"probe"`
	RuntimeStatus providerbridge.RelayRuntimeStatus `json:"runtimeStatus"`
}

func validateRelayRuntimeDataPlaneProbeResult(result relayRuntimeDataPlaneProbeResult) error {
	if result.SchemaVersion != relayRuntimeDataPlaneProbeSchemaVersion {
		return errors.New("relay runtime data-plane probe schema is invalid")
	}
	switch result.Outcome {
	case "passed":
		if result.Stage == "complete" {
			return nil
		}
	case "suppressed":
		if result.Stage == turncheck.FailureStageCredentials {
			return nil
		}
	case "failed":
		if result.Stage == turncheck.FailureStageCredentials || result.Stage == turncheck.FailureStageAllocation || result.Stage == turncheck.FailureStageEcho {
			return nil
		}
	}
	return errors.New("relay runtime data-plane probe result is invalid")
}

func relayRuntimeDataPlaneProbeHandler(manager consoleIdentity, runtime relayRuntimeDataPlaneProbeProvider,
	check relayRuntimeDataPlaneCheck, audit relayRuntimeDataPlaneProbeAudit, gate *relayRuntimeProbeGate,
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
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "origin not allowed", "code": "relay_runtime_data_plane_probe_origin",
			})
			return
		}
		if !secureRequest(r) && !localRequest(r) {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{
				"error": "TLS required", "code": "relay_runtime_data_plane_probe_tls_required",
			})
			return
		}
		if manager.Enabled() && !requireRecentAuthentication(manager, w, r) {
			return
		}
		if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid Relay Provider data-plane probe request", "code": "relay_runtime_data_plane_probe_request_invalid",
			})
			return
		}
		if runtime == nil || check == nil {
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": "dynamic Relay Provider is not configured", "code": "relay_runtime_data_plane_probe_not_configured",
			})
			return
		}
		statusBefore := runtime.RuntimeStatus()
		if providerbridge.ValidateRelayRuntimeStatus(statusBefore) != nil || !statusBefore.Configured {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "unable to validate Relay Provider data-plane probe", "code": "relay_runtime_data_plane_probe_unavailable",
			})
			return
		}
		finish, retryAfter, accepted := gate.beginKind("data_plane", relayRuntimeDataPlaneProbeMinimumInterval)
		if !accepted {
			w.Header().Set("Retry-After", strconv.FormatInt(retryAfter, 10))
			writeJSON(w, http.StatusTooManyRequests, map[string]string{
				"error": "Relay Provider data-plane probe is rate limited", "code": "relay_runtime_data_plane_probe_rate_limited",
			})
			return
		}
		defer finish()

		var checkResult turncheck.Result
		var checkErr error
		if exclusive, ok := runtime.(relayRuntimeDataPlaneExclusiveProvider); ok {
			checkErr = exclusive.WithActiveEndpointIssuer(func(issuer providerbridge.EndpointICEIssuer) error {
				checkResult, checkErr = check(r.Context(), turncheck.EndpointIssuer(issuer), relayRuntimeDataPlaneProbeTimeout)
				return checkErr
			})
		} else {
			checkResult, checkErr = check(r.Context(), turncheck.EndpointIssuer(runtime.ForEndpoint), relayRuntimeDataPlaneProbeTimeout)
		}
		if checkErr == nil && (checkResult.Status != "passed" || checkResult.Path != "turn-relay" || checkResult.Transport != "relay" || checkResult.ElapsedMillis < 0) {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "unable to validate Relay Provider data-plane probe", "code": "relay_runtime_data_plane_probe_unavailable",
			})
			return
		}
		probe := relayRuntimeDataPlaneProbeResult{SchemaVersion: relayRuntimeDataPlaneProbeSchemaVersion, Outcome: "passed", Stage: "complete"}
		if checkErr != nil {
			probe.Outcome = "failed"
			probe.Stage = turncheck.FailureStage(checkErr)
			if probe.Stage == turncheck.FailureStageCredentials &&
				(statusBefore.Issue.State == providerbridge.RelayCircuitOpen || statusBefore.Issue.State == providerbridge.RelayCircuitHalfOpen) {
				probe.Outcome = "suppressed"
			}
		}
		statusAfter := runtime.RuntimeStatus()
		if validateRelayRuntimeDataPlaneProbeResult(probe) != nil || providerbridge.ValidateRelayRuntimeStatus(statusAfter) != nil || !statusAfter.Configured {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "unable to validate Relay Provider data-plane probe", "code": "relay_runtime_data_plane_probe_unavailable",
			})
			return
		}
		auditOutcome := "success"
		if probe.Outcome == "suppressed" {
			auditOutcome = "suppressed"
		} else if probe.Outcome != "passed" {
			auditOutcome = "failed"
		}
		if audit != nil {
			if err := audit(r, auditOutcome, map[string]any{"outcome": probe.Outcome, "stage": probe.Stage}); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{
					"error": "unable to persist Relay Provider data-plane probe result", "code": "relay_runtime_data_plane_probe_audit_unavailable",
				})
				return
			}
		}
		writeJSON(w, http.StatusOK, relayRuntimeDataPlaneProbeResponse{
			SchemaVersion: relayRuntimeDataPlaneProbeSchemaVersion,
			Probe:         probe,
			RuntimeStatus: statusAfter,
		})
	}
}
