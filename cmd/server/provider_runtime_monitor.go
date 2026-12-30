package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turncheck"
)

const relayRuntimeMonitorSchemaVersion = 1

type relayRuntimeMonitorStore interface {
	ReserveRelayMonitorSample(context.Context, int64, store.RelayMonitorConfig) (string, error)
	CompleteRelayMonitorSample(context.Context, string, string, string) error
	RelayMonitorSnapshot(context.Context, int64, store.RelayMonitorConfig, int) (store.RelayMonitorSnapshot, error)
	ReconcileRelayMonitorAlert(context.Context, int64, store.RelayMonitorConfig) (store.RelayMonitorAlertSnapshot, error)
	RelayMonitorAlerts(context.Context, int64, store.RelayMonitorConfig, int) (store.RelayMonitorAlertSnapshot, error)
}

type relayRuntimeMonitorGenerationProvider interface {
	WithActiveEndpointIssuerAtGeneration(func(providerbridge.EndpointICEIssuer, uint64, providerbridge.RelayRuntimeStatus) error) error
}

type relayRuntimeMonitorPoolSnapshotter interface {
	Snapshot() providerbridge.RelayProviderPoolSnapshot
}

type relayRuntimeMonitorCheck func(context.Context, turncheck.EndpointIssuer, time.Duration) (turncheck.Result, error)

type relayRuntimeMonitorResponse struct {
	SchemaVersion   int                        `json:"schemaVersion"`
	Configured      bool                       `json:"configured"`
	Vantage         string                     `json:"vantage"`
	IntervalSeconds int64                      `json:"intervalSeconds"`
	DailyBudget     int64                      `json:"dailyBudget"`
	SLOTargetBPS    int64                      `json:"sloTargetBps"`
	SourceRevision  int64                      `json:"sourceRevision"`
	BudgetUsed24H   int64                      `json:"budgetUsed24h"`
	Windows         []store.RelayMonitorWindow `json:"windows"`
	Events          []store.RelayMonitorEvent  `json:"events"`
}

func relayRuntimeMonitorConfigFromEnvironment() (store.RelayMonitorConfig, bool, error) {
	return parseRelayRuntimeMonitorConfig(os.Getenv)
}

func parseRelayRuntimeMonitorConfig(getenv func(string) string) (store.RelayMonitorConfig, bool, error) {
	if getenv == nil {
		return store.RelayMonitorConfig{}, false, errors.New("Relay monitor environment is unavailable")
	}
	intervalRaw := strings.TrimSpace(getenv("OPENFIELD_RELAY_MONITOR_INTERVAL"))
	budgetRaw := strings.TrimSpace(getenv("OPENFIELD_RELAY_MONITOR_DAILY_BUDGET"))
	targetRaw := strings.TrimSpace(getenv("OPENFIELD_RELAY_MONITOR_SLO_BPS"))
	configured := intervalRaw != "" || budgetRaw != "" || targetRaw != ""
	if !configured {
		return store.RelayMonitorConfig{}, false, nil
	}
	if intervalRaw == "" || budgetRaw == "" || targetRaw == "" {
		return store.RelayMonitorConfig{}, false, errors.New("Relay monitor configuration must set interval, daily budget, and SLO target")
	}
	interval, intervalErr := time.ParseDuration(intervalRaw)
	budget, budgetErr := strconv.ParseInt(budgetRaw, 10, 64)
	target, targetErr := strconv.ParseInt(targetRaw, 10, 64)
	config := store.RelayMonitorConfig{Interval: interval, DailyBudget: budget, SLOTargetBPS: target}
	if intervalErr != nil || budgetErr != nil || targetErr != nil || store.ValidateRelayMonitorConfig(config) != nil {
		return store.RelayMonitorConfig{}, false, errors.New("Relay monitor configuration is invalid")
	}
	return config, true, nil
}

func relayRuntimeMonitorSourceRevision(runtime relayRuntimeSource) (int64, bool) {
	if runtime == nil {
		return 0, false
	}
	if pool, ok := runtime.(relayRuntimeMonitorPoolSnapshotter); ok {
		snapshot := pool.Snapshot()
		if !snapshot.Available || snapshot.Generation < 1 || snapshot.Generation > providerbridge.RelayProviderPoolMaximumGeneration {
			return 0, false
		}
		return int64(snapshot.Generation), true
	}
	return 1, true
}

func relayRuntimeMonitorHandler(manager consoleIdentity, runtime relayRuntimeSource, database relayRuntimeMonitorStore,
	config store.RelayMonitorConfig, configured bool,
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
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid Relay Provider monitoring request", "code": "relay_runtime_monitor_request_invalid",
			})
			return
		}
		response := relayRuntimeMonitorResponse{
			SchemaVersion: relayRuntimeMonitorSchemaVersion, Configured: configured, Vantage: "server",
			Windows: make([]store.RelayMonitorWindow, 0), Events: make([]store.RelayMonitorEvent, 0),
		}
		if !configured {
			writeJSON(w, http.StatusOK, response)
			return
		}
		if database == nil || store.ValidateRelayMonitorConfig(config) != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "Relay Provider monitoring is unavailable", "code": "relay_runtime_monitor_unavailable",
			})
			return
		}
		revision, ok := relayRuntimeMonitorSourceRevision(runtime)
		if !ok {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "Relay Provider monitoring is unavailable", "code": "relay_runtime_monitor_unavailable",
			})
			return
		}
		snapshot, err := database.RelayMonitorSnapshot(r.Context(), revision, config, store.RelayMonitorMaximumEvents)
		if err != nil || snapshot.SourceRevision != revision {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "Relay Provider monitoring is unavailable", "code": "relay_runtime_monitor_unavailable",
			})
			return
		}
		response.IntervalSeconds = int64(config.Interval / time.Second)
		response.DailyBudget = config.DailyBudget
		response.SLOTargetBPS = config.SLOTargetBPS
		response.SourceRevision = snapshot.SourceRevision
		response.BudgetUsed24H = snapshot.BudgetUsed24H
		response.Windows = snapshot.Windows
		response.Events = snapshot.Events
		writeJSON(w, http.StatusOK, response)
	}
}

type relayRuntimeMonitor struct {
	runtime  relayRuntimeSource
	database relayRuntimeMonitorStore
	config   store.RelayMonitorConfig
	gate     *relayRuntimeProbeGate
	check    relayRuntimeMonitorCheck
	logger   *slog.Logger
	wait     func(context.Context, time.Duration) bool
}

func (monitor *relayRuntimeMonitor) Run(ctx context.Context) {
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

func relayRuntimeMonitorWait(ctx context.Context, interval time.Duration) bool {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (monitor *relayRuntimeMonitor) runOnce(ctx context.Context) {
	if monitor == nil || monitor.runtime == nil || monitor.database == nil || monitor.check == nil || monitor.gate == nil ||
		store.ValidateRelayMonitorConfig(monitor.config) != nil {
		return
	}
	revision, revisionOK := relayRuntimeMonitorSourceRevision(monitor.runtime)
	if !revisionOK {
		return
	}
	defer monitor.reconcileAlert()
	finish, _, accepted := monitor.gate.beginKind("monitor_data_plane", monitor.config.Interval)
	if !accepted {
		monitor.reserveAndComplete(ctx, revision, "suppressed", "busy")
		return
	}
	defer finish()

	status := monitor.runtime.RuntimeStatus()
	if providerbridge.ValidateRelayRuntimeStatus(status) != nil || !status.Configured {
		monitor.reserveAndComplete(ctx, revision, "suppressed", "credentials")
		return
	}
	var sampleID string
	var result turncheck.Result
	var checkErr error
	if exclusive, ok := monitor.runtime.(relayRuntimeMonitorGenerationProvider); ok {
		checkErr = exclusive.WithActiveEndpointIssuerAtGeneration(func(issuer providerbridge.EndpointICEIssuer, generation uint64, exactStatus providerbridge.RelayRuntimeStatus) error {
			if generation < 1 || generation > providerbridge.RelayProviderPoolMaximumGeneration {
				return errors.New("Relay monitor source revision is invalid")
			}
			status = exactStatus
			var reserveErr error
			sampleID, reserveErr = monitor.database.ReserveRelayMonitorSample(ctx, int64(generation), monitor.config)
			if reserveErr != nil {
				return reserveErr
			}
			result, checkErr = monitor.check(ctx, turncheck.EndpointIssuer(issuer), turncheck.DefaultTimeout)
			return checkErr
		})
	} else {
		sampleID, checkErr = monitor.database.ReserveRelayMonitorSample(ctx, revision, monitor.config)
		if checkErr == nil {
			result, checkErr = monitor.check(ctx, turncheck.EndpointIssuer(monitor.runtime.ForEndpoint), turncheck.DefaultTimeout)
		}
	}
	if sampleID == "" {
		if !errors.Is(checkErr, store.ErrRelayMonitorBudgetExhausted) {
			monitor.logPersistenceUnavailable("reserve")
		}
		return
	}
	outcome, stage := relayRuntimeMonitorTerminal(ctx, status, result, checkErr)
	monitor.complete(sampleID, outcome, stage)
}

func (monitor *relayRuntimeMonitor) reconcileAlert() {
	revision, ok := relayRuntimeMonitorSourceRevision(monitor.runtime)
	if !ok {
		monitor.logPersistenceUnavailable("reconcile_alert")
		return
	}
	reconcileContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := monitor.database.ReconcileRelayMonitorAlert(reconcileContext, revision, monitor.config); err != nil {
		monitor.logPersistenceUnavailable("reconcile_alert")
	}
}

func relayRuntimeMonitorTerminal(ctx context.Context, status providerbridge.RelayRuntimeStatus, result turncheck.Result, checkErr error) (string, string) {
	if ctx.Err() != nil {
		return "suppressed", "interrupted"
	}
	if checkErr == nil && result.Status == "passed" && result.Path == "turn-relay" && result.Transport == "relay" && result.ElapsedMillis >= 0 {
		return "passed", "complete"
	}
	stage := turncheck.FailureStage(checkErr)
	if checkErr == nil || (stage != turncheck.FailureStageCredentials && stage != turncheck.FailureStageAllocation && stage != turncheck.FailureStageEcho) {
		stage = turncheck.FailureStageEcho
	}
	if stage == turncheck.FailureStageCredentials &&
		(status.Issue.State == providerbridge.RelayCircuitOpen || status.Issue.State == providerbridge.RelayCircuitHalfOpen) {
		return "suppressed", "credentials"
	}
	return "failed", stage
}

func (monitor *relayRuntimeMonitor) reserveAndComplete(ctx context.Context, revision int64, outcome, stage string) {
	sampleID, err := monitor.database.ReserveRelayMonitorSample(ctx, revision, monitor.config)
	if errors.Is(err, store.ErrRelayMonitorBudgetExhausted) {
		return
	}
	if err != nil {
		monitor.logPersistenceUnavailable("reserve")
		return
	}
	monitor.complete(sampleID, outcome, stage)
}

func (monitor *relayRuntimeMonitor) complete(sampleID, outcome, stage string) {
	completeContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := monitor.database.CompleteRelayMonitorSample(completeContext, sampleID, outcome, stage); err != nil {
		monitor.logPersistenceUnavailable("complete")
		return
	}
	if monitor.logger != nil {
		monitor.logger.Info("Relay Provider monitor sample completed", "outcome", outcome, "stage", stage)
	}
}

func (monitor *relayRuntimeMonitor) logPersistenceUnavailable(operation string) {
	if monitor.logger != nil {
		monitor.logger.Warn("Relay Provider monitor persistence unavailable", "operation", operation)
	}
}
