package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turncheck"
)

const relayRuntimeAgentMonitorSchemaVersion = 1

type relayRuntimeAgentMonitorStore interface {
	ReserveRelayAgentMonitorSample(context.Context, int64, store.RelayMonitorConfig) (string, error)
	CompleteRelayAgentMonitorSample(context.Context, string, string, string) error
	RelayAgentMonitorSnapshot(context.Context, int64, store.RelayMonitorConfig, int) (store.RelayAgentMonitorSnapshot, error)
}

type relayRuntimeAgentMonitorHub interface {
	RelayMonitoringCandidates() []string
	ProbeAgentRelayDataPlane(context.Context, string, protocol.RelayDataPlaneProbe) (protocol.RelayDataPlaneProbe, error)
}

type relayRuntimeAgentMonitorResponse struct {
	SchemaVersion   int                             `json:"schemaVersion"`
	Configured      bool                            `json:"configured"`
	Vantage         string                          `json:"vantage"`
	IntervalSeconds int64                           `json:"intervalSeconds"`
	DailyBudget     int64                           `json:"dailyBudget"`
	SourceRevision  int64                           `json:"sourceRevision"`
	EligibleAgents  int                             `json:"eligibleAgents"`
	BudgetUsed24H   int64                           `json:"budgetUsed24h"`
	Windows         []store.RelayAgentMonitorWindow `json:"windows"`
	Events          []store.RelayMonitorEvent       `json:"events"`
}

func relayRuntimeAgentMonitorHandler(manager consoleIdentity, runtime relayRuntimeSource, hub relayRuntimeAgentMonitorHub,
	database relayRuntimeAgentMonitorStore, config store.RelayMonitorConfig, configured bool,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		_, allowed := requireConsoleRole(manager, w, r, "owner", "admin")
		if !allowed {
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Agent Relay monitoring request", "code": "relay_runtime_agent_monitor_request_invalid"})
			return
		}
		response := relayRuntimeAgentMonitorResponse{SchemaVersion: relayRuntimeAgentMonitorSchemaVersion, Configured: configured,
			Vantage: "agent", Windows: []store.RelayAgentMonitorWindow{}, Events: []store.RelayMonitorEvent{}}
		if hub != nil {
			response.EligibleAgents = len(hub.RelayMonitoringCandidates())
		}
		if !configured {
			writeJSON(w, http.StatusOK, response)
			return
		}
		revision, ok := relayRuntimeMonitorSourceRevision(runtime)
		if !ok || database == nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Agent Relay monitoring is unavailable", "code": "relay_runtime_agent_monitor_unavailable"})
			return
		}
		snapshot, err := database.RelayAgentMonitorSnapshot(r.Context(), revision, config, store.RelayMonitorMaximumEvents)
		if err != nil || snapshot.SourceRevision != revision {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Agent Relay monitoring is unavailable", "code": "relay_runtime_agent_monitor_unavailable"})
			return
		}
		response.IntervalSeconds = int64(config.Interval / time.Second)
		response.DailyBudget = config.DailyBudget
		response.SourceRevision = revision
		response.BudgetUsed24H = snapshot.BudgetUsed24H
		response.Windows = snapshot.Windows
		response.Events = snapshot.Events
		writeJSON(w, http.StatusOK, response)
	}
}

type relayRuntimeAgentMonitor struct {
	runtime  relayRuntimeSource
	hub      relayRuntimeAgentMonitorHub
	database relayRuntimeAgentMonitorStore
	config   store.RelayMonitorConfig
	logger   *slog.Logger
	wait     func(context.Context, time.Duration) bool
	now      func() time.Time
}

func (monitor *relayRuntimeAgentMonitor) Run(ctx context.Context) {
	if monitor == nil || store.ValidateRelayMonitorConfig(monitor.config) != nil {
		return
	}
	wait := monitor.wait
	if wait == nil {
		wait = relayRuntimeMonitorWait
	}
	for wait(ctx, monitor.config.Interval) {
		monitor.runOnce(ctx)
	}
}

func (monitor *relayRuntimeAgentMonitor) runOnce(ctx context.Context) {
	if monitor == nil || monitor.runtime == nil || monitor.hub == nil || monitor.database == nil {
		return
	}
	revision, ok := relayRuntimeMonitorSourceRevision(monitor.runtime)
	if !ok {
		return
	}
	sampleID, err := monitor.database.ReserveRelayAgentMonitorSample(ctx, revision, monitor.config)
	if err != nil {
		if !errors.Is(err, store.ErrRelayMonitorBudgetExhausted) {
			monitor.logUnavailable("reserve")
		}
		return
	}
	complete := func(outcome, stage string) {
		completionContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := monitor.database.CompleteRelayAgentMonitorSample(completionContext, sampleID, outcome, stage); err != nil {
			monitor.logUnavailable("complete")
		}
	}
	candidates := monitor.hub.RelayMonitoringCandidates()
	if len(candidates) == 0 {
		complete("suppressed", "no_eligible")
		return
	}
	now := time.Now().UTC()
	if monitor.now != nil {
		now = monitor.now().UTC()
	}
	index := int((now.Unix() / int64(monitor.config.Interval/time.Second)) % int64(len(candidates)))
	deviceID := candidates[index]
	requestID, err := newRelayDataPlaneProbeID()
	if err != nil {
		complete("suppressed", "credentials")
		return
	}
	var offerer, answerer turncheck.CredentialSnapshot
	issue := func(issuer providerbridge.EndpointICEIssuer) error {
		var issueErr error
		offerer, answerer, issueErr = turncheck.IssuePair(turncheck.EndpointIssuer(issuer), relayRuntimeAgentDataPlaneProbeTimeout)
		return issueErr
	}
	if exclusive, exact := monitor.runtime.(relayRuntimeMonitorGenerationProvider); exact {
		err = exclusive.WithActiveEndpointIssuerAtGeneration(func(issuer providerbridge.EndpointICEIssuer, generation uint64, _ providerbridge.RelayRuntimeStatus) error {
			if int64(generation) != revision {
				return errors.New("Relay Provider revision changed")
			}
			return issue(issuer)
		})
	} else if provider, ok := monitor.runtime.(relayRuntimeAgentDataPlaneProvider); ok {
		err = issue(provider.ForEndpoint)
	} else {
		err = errors.New("Relay Provider issuer unavailable")
	}
	if err != nil {
		complete("suppressed", "credentials")
		return
	}
	probe := protocol.RelayDataPlaneProbe{Version: protocol.RelayDataPlaneProbeVersion, RequestID: requestID, Purpose: "periodic",
		OffererServers: offerer.Servers, OffererExpiresAt: offerer.ExpiresAt, AnswererServers: answerer.Servers, AnswererExpiresAt: answerer.ExpiresAt,
		Deadline: now.Add(relayRuntimeAgentDataPlaneProbeTimeout).Unix(), TimeoutSeconds: int(relayRuntimeAgentDataPlaneProbeTimeout / time.Second)}
	probeContext, cancel := context.WithTimeout(ctx, relayRuntimeAgentDataPlaneProbeTimeout+5*time.Second)
	response, err := monitor.hub.ProbeAgentRelayDataPlane(probeContext, deviceID, probe)
	cancel()
	if errors.Is(err, relay.ErrDeviceOffline) {
		complete("suppressed", "offline")
		return
	}
	if errors.Is(err, relay.ErrAgentProbeBusy) {
		complete("suppressed", "busy")
		return
	}
	if errors.Is(err, relay.ErrAgentProbeNotAllowed) {
		complete("suppressed", "local_policy")
		return
	}
	if err != nil {
		complete("suppressed", "delivery")
		return
	}
	if !protocol.ValidRelayDataPlaneProbeResponse(&response) || response.RequestID != requestID {
		complete("suppressed", "delivery")
		return
	}
	complete(response.Outcome, response.Stage)
}

func (monitor *relayRuntimeAgentMonitor) logUnavailable(operation string) {
	if monitor.logger != nil {
		monitor.logger.Error("Agent-vantage Relay monitoring persistence unavailable", "operation", operation)
	}
}
