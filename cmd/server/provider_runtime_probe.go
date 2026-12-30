package main

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
)

const (
	relayRuntimeProbeResponseSchemaVersion = 1
	relayRuntimeProbeMinimumInterval       = 30 * time.Second
)

type relayRuntimeProbeProvider interface {
	RuntimeProbe() providerbridge.RelayRuntimeProbeResult
	RuntimeStatus() providerbridge.RelayRuntimeStatus
}

type relayRuntimeProbeAudit func(r *http.Request, outcome string, metadata map[string]any) error

type relayRuntimeProbeResponse struct {
	SchemaVersion int                                    `json:"schemaVersion"`
	Probe         providerbridge.RelayRuntimeProbeResult `json:"probe"`
	RuntimeStatus providerbridge.RelayRuntimeStatus      `json:"runtimeStatus"`
}

type relayRuntimeProbeGate struct {
	mu          sync.Mutex
	clock       func() time.Time
	running     bool
	nextAllowed map[string]time.Time
}

func (gate *relayRuntimeProbeGate) begin() (finish func(), retryAfterSeconds int64, allowed bool) {
	return gate.beginKind("interface", relayRuntimeProbeMinimumInterval)
}

func (gate *relayRuntimeProbeGate) beginKind(kind string, interval time.Duration) (finish func(), retryAfterSeconds int64, allowed bool) {
	gate.mu.Lock()
	now := time.Now()
	if gate.clock != nil {
		now = gate.clock()
	}
	nextAllowed := gate.nextAllowed[kind]
	if gate.running || now.Before(nextAllowed) {
		remaining := nextAllowed.Sub(now)
		if remaining <= 0 {
			remaining = time.Second
		}
		if remaining > interval {
			remaining = interval
		}
		retry := int64((remaining + time.Second - 1) / time.Second)
		gate.mu.Unlock()
		return nil, retry, false
	}
	gate.running = true
	if gate.nextAllowed == nil {
		gate.nextAllowed = make(map[string]time.Time)
	}
	gate.nextAllowed[kind] = now.Add(interval)
	gate.mu.Unlock()
	return func() {
		gate.mu.Lock()
		gate.running = false
		gate.mu.Unlock()
	}, 0, true
}

func relayRuntimeProbeHandler(manager consoleIdentity, runtime relayRuntimeProbeProvider, audit relayRuntimeProbeAudit) http.HandlerFunc {
	return relayRuntimeProbeHandlerWithGate(manager, runtime, audit, &relayRuntimeProbeGate{})
}

func relayRuntimeProbeHandlerWithGate(manager consoleIdentity, runtime relayRuntimeProbeProvider, audit relayRuntimeProbeAudit, gate *relayRuntimeProbeGate) http.HandlerFunc {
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
				"error": "origin not allowed", "code": "relay_runtime_probe_origin",
			})
			return
		}
		if !secureRequest(r) && !localRequest(r) {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{
				"error": "TLS required", "code": "relay_runtime_probe_tls_required",
			})
			return
		}
		if manager.Enabled() && !requireRecentAuthentication(manager, w, r) {
			return
		}
		if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid Relay Provider probe request", "code": "relay_runtime_probe_request_invalid",
			})
			return
		}
		if runtime == nil {
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": "dynamic Relay Provider is not configured", "code": "relay_runtime_probe_not_configured",
			})
			return
		}
		finish, retryAfter, accepted := gate.begin()
		if !accepted {
			w.Header().Set("Retry-After", strconv.FormatInt(retryAfter, 10))
			writeJSON(w, http.StatusTooManyRequests, map[string]string{
				"error": "Relay Provider probe is rate limited", "code": "relay_runtime_probe_rate_limited",
			})
			return
		}
		defer finish()

		probe := runtime.RuntimeProbe()
		status := runtime.RuntimeStatus()
		if providerbridge.ValidateRelayRuntimeProbeResult(probe) != nil || providerbridge.ValidateRelayRuntimeStatus(status) != nil || !status.Configured {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "unable to validate Relay Provider probe", "code": "relay_runtime_probe_unavailable",
			})
			return
		}
		outcome := relayRuntimeProbeAuditOutcome(probe)
		if audit != nil {
			if err := audit(r, outcome, map[string]any{
				"agentDefaults": string(probe.AgentDefaults), "issue": string(probe.Issue),
			}); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{
					"error": "unable to persist Relay Provider probe result", "code": "relay_runtime_probe_audit_unavailable",
				})
				return
			}
		}
		writeJSON(w, http.StatusOK, relayRuntimeProbeResponse{
			SchemaVersion: relayRuntimeProbeResponseSchemaVersion,
			Probe:         probe,
			RuntimeStatus: status,
		})
	}
}

func relayRuntimeProbeAuditOutcome(result providerbridge.RelayRuntimeProbeResult) string {
	if result.AgentDefaults == providerbridge.RelayRuntimeProbeFailed || result.Issue == providerbridge.RelayRuntimeProbeFailed {
		return "failed"
	}
	if result.AgentDefaults == providerbridge.RelayRuntimeProbeSuppressed || result.Issue == providerbridge.RelayRuntimeProbeSuppressed {
		return "suppressed"
	}
	return "success"
}
