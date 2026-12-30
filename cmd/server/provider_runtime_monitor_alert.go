package main

import (
	"net/http"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

const relayRuntimeMonitorAlertSchemaVersion = 1

type relayRuntimeMonitorAlertResponse struct {
	SchemaVersion   int                       `json:"schemaVersion"`
	Configured      bool                      `json:"configured"`
	Vantage         string                    `json:"vantage"`
	IntervalSeconds int64                     `json:"intervalSeconds"`
	DailyBudget     int64                     `json:"dailyBudget"`
	SLOTargetBPS    int64                     `json:"sloTargetBps"`
	SourceRevision  int64                     `json:"sourceRevision"`
	CurrentSLOState string                    `json:"currentSloState"`
	ActiveAlert     *store.RelayMonitorAlert  `json:"activeAlert"`
	Recent          []store.RelayMonitorAlert `json:"recent"`
}

func relayRuntimeMonitorAlertHandler(manager consoleIdentity, runtime relayRuntimeSource, database relayRuntimeMonitorStore,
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
				"error": "invalid Relay Provider monitor alert request", "code": "relay_runtime_monitor_alert_request_invalid",
			})
			return
		}
		response := relayRuntimeMonitorAlertResponse{
			SchemaVersion: relayRuntimeMonitorAlertSchemaVersion, Configured: configured, Vantage: "server",
			CurrentSLOState: "disabled", Recent: make([]store.RelayMonitorAlert, 0),
		}
		if !configured {
			writeJSON(w, http.StatusOK, response)
			return
		}
		if database == nil || store.ValidateRelayMonitorConfig(config) != nil {
			writeRelayRuntimeMonitorAlertUnavailable(w)
			return
		}
		revision, ok := relayRuntimeMonitorSourceRevision(runtime)
		if !ok {
			writeRelayRuntimeMonitorAlertUnavailable(w)
			return
		}
		snapshot, err := database.RelayMonitorAlerts(r.Context(), revision, config, store.RelayMonitorMaximumAlerts)
		if err != nil || snapshot.SourceRevision != revision ||
			(snapshot.CurrentSLOState != "pending" && !validRelayRuntimeMonitorAlertSLOState(snapshot.CurrentSLOState)) {
			writeRelayRuntimeMonitorAlertUnavailable(w)
			return
		}
		response.IntervalSeconds = int64(config.Interval / time.Second)
		response.DailyBudget = config.DailyBudget
		response.SLOTargetBPS = config.SLOTargetBPS
		response.SourceRevision = revision
		response.CurrentSLOState = snapshot.CurrentSLOState
		response.ActiveAlert = snapshot.Active
		response.Recent = snapshot.Recent
		writeJSON(w, http.StatusOK, response)
	}
}

func validRelayRuntimeMonitorAlertSLOState(state string) bool {
	return state == "insufficient" || state == "meeting" || state == "missing"
}

func writeRelayRuntimeMonitorAlertUnavailable(w http.ResponseWriter) {
	writeJSON(w, http.StatusInternalServerError, map[string]string{
		"error": "Relay Provider monitor alerts are unavailable", "code": "relay_runtime_monitor_alert_unavailable",
	})
}
