package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

const relayRuntimeProbeHistorySchemaVersion = 1
const relayRuntimeProbeHistoryMaximumSafeCount int64 = 1<<53 - 1

type relayRuntimeProbeHistoryStore interface {
	RelayProbeHistory(context.Context, int) (store.RelayProbeHistory, error)
}

type relayRuntimeProbeHistoryResponse struct {
	SchemaVersion int                             `json:"schemaVersion"`
	Windows       []store.RelayProbeHistoryWindow `json:"windows"`
	Events        []store.RelayProbeHistoryEvent  `json:"events"`
}

func validateRelayRuntimeProbeHistory(history store.RelayProbeHistory) error {
	if len(history.Windows) != 2 || history.Windows[0].Days != 7 || history.Windows[1].Days != 30 ||
		len(history.Events) > store.RelayProbeHistoryMaximumEvents {
		return errors.New("Relay probe history shape is invalid")
	}
	for _, window := range history.Windows {
		for _, counts := range []store.RelayProbeSampleCounts{window.Interface, window.DataPlane} {
			if counts.Samples < 0 || counts.Samples > relayRuntimeProbeHistoryMaximumSafeCount || counts.Passed < 0 ||
				counts.Passed > relayRuntimeProbeHistoryMaximumSafeCount || counts.Suppressed < 0 || counts.Suppressed > relayRuntimeProbeHistoryMaximumSafeCount ||
				counts.Failed < 0 || counts.Failed > relayRuntimeProbeHistoryMaximumSafeCount ||
				counts.Samples != counts.Passed+counts.Suppressed+counts.Failed {
				return errors.New("Relay probe history counts are invalid")
			}
		}
	}
	var previous time.Time
	for _, event := range history.Events {
		if event.OccurredAt.IsZero() || event.OccurredAt.Location() != time.UTC || event.OccurredAt.Second() != 0 || event.OccurredAt.Nanosecond() != 0 ||
			(!previous.IsZero() && event.OccurredAt.After(previous)) || !validRelayRuntimeProbeHistoryEvent(event) {
			return errors.New("Relay probe history event is invalid")
		}
		previous = event.OccurredAt
	}
	return nil
}

func validRelayRuntimeProbeHistoryEvent(event store.RelayProbeHistoryEvent) bool {
	switch event.Kind {
	case "interface":
		if event.Outcome == "passed" {
			return event.Stage == "complete"
		}
		if event.Outcome == "suppressed" || event.Outcome == "failed" {
			return event.Stage == "agent_defaults" || event.Stage == "credentials" || event.Stage == "multiple"
		}
	case "data_plane":
		if event.Outcome == "passed" {
			return event.Stage == "complete"
		}
		if event.Outcome == "suppressed" {
			return event.Stage == "credentials"
		}
		if event.Outcome == "failed" {
			return event.Stage == "credentials" || event.Stage == "allocation" || event.Stage == "echo"
		}
	}
	return false
}

func relayRuntimeProbeHistoryHandler(manager consoleIdentity, database relayRuntimeProbeHistoryStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if _, allowed := requireConsoleRole(manager, w, r, "owner", "admin"); !allowed {
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid Relay Provider probe history request", "code": "relay_runtime_probe_history_request_invalid",
			})
			return
		}
		if database == nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "unable to load Relay Provider probe history", "code": "relay_runtime_probe_history_unavailable",
			})
			return
		}
		history, err := database.RelayProbeHistory(r.Context(), store.RelayProbeHistoryMaximumEvents)
		if err != nil || validateRelayRuntimeProbeHistory(history) != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "unable to load Relay Provider probe history", "code": "relay_runtime_probe_history_unavailable",
			})
			return
		}
		writeJSON(w, http.StatusOK, relayRuntimeProbeHistoryResponse{
			SchemaVersion: relayRuntimeProbeHistorySchemaVersion,
			Windows:       history.Windows,
			Events:        history.Events,
		})
	}
}
