package main

import (
	"context"
	"net/http"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

const relayRuntimeOperationsNotificationSchemaVersion = 1

type relayOperationsDeliverySnapshotter interface {
	RelayOperationsDeliverySnapshot(context.Context, string) (store.RelayOperationsDeliverySnapshot, error)
}

type relayRuntimeOperationsNotificationResponse struct {
	SchemaVersion int        `json:"schemaVersion"`
	Configured    bool       `json:"configured"`
	Mode          string     `json:"mode"`
	State         string     `json:"state"`
	EndpointReady bool       `json:"endpointReady"`
	Pending       int64      `json:"pending"`
	Delivered     int64      `json:"delivered"`
	Dead          int64      `json:"dead"`
	LastSuccessAt *time.Time `json:"lastSuccessAt"`
	NextAttemptAt *time.Time `json:"nextAttemptAt"`
	LastOutcome   string     `json:"lastOutcome"`
}

func relayRuntimeOperationsNotificationSnapshot(ctx context.Context, database relayOperationsDeliverySnapshotter,
	endpointID, mode string,
) (relayRuntimeOperationsNotificationResponse, error) {
	response := relayRuntimeOperationsNotificationResponse{
		SchemaVersion: relayRuntimeOperationsNotificationSchemaVersion, Mode: mode,
		State: "disabled", LastOutcome: "idle",
	}
	if mode == "" {
		return response, nil
	}
	response.Configured = true
	response.State = "starting"
	if database == nil || endpointID == "" {
		return response, nil
	}
	snapshot, err := database.RelayOperationsDeliverySnapshot(ctx, endpointID)
	if err != nil {
		return relayRuntimeOperationsNotificationResponse{}, err
	}
	response.EndpointReady = true
	response.Pending = snapshot.Pending
	response.Delivered = snapshot.Delivered
	response.Dead = snapshot.Dead
	response.LastSuccessAt = snapshot.LastSuccessAt
	response.NextAttemptAt = snapshot.NextAttemptAt
	response.LastOutcome = snapshot.LastOutcome
	response.State = "ready"
	if response.Pending > 0 {
		response.State = "pending"
	}
	if response.LastOutcome == "retrying" {
		response.State = "retrying"
	}
	if response.Dead > 0 {
		response.State = "dead"
	}
	return response, nil
}

func operationsNotificationPublicStatus(ctx context.Context, database relayOperationsDeliverySnapshotter,
	endpointID, mode string,
) map[string]any {
	response, err := relayRuntimeOperationsNotificationSnapshot(ctx, database, endpointID, mode)
	if err != nil {
		return map[string]any{
			"schemaVersion": relayRuntimeOperationsNotificationSchemaVersion, "configured": mode != "", "mode": mode,
			"state": "starting", "endpointReady": false, "pending": int64(0), "delivered": int64(0), "dead": int64(0),
			"lastSuccessAt": nil, "nextAttemptAt": nil, "lastOutcome": "idle",
		}
	}
	return map[string]any{
		"schemaVersion": response.SchemaVersion, "configured": response.Configured, "mode": response.Mode,
		"state": response.State, "endpointReady": response.EndpointReady,
		"pending": response.Pending, "delivered": response.Delivered, "dead": response.Dead,
		"lastSuccessAt": response.LastSuccessAt, "nextAttemptAt": response.NextAttemptAt, "lastOutcome": response.LastOutcome,
	}
}

func relayRuntimeOperationsNotificationHandler(manager consoleIdentity, database relayOperationsDeliverySnapshotter,
	endpointID, mode string,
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
				"error": "invalid Relay operations notification request", "code": "relay_operations_notification_request_invalid",
			})
			return
		}
		response, err := relayRuntimeOperationsNotificationSnapshot(r.Context(), database, endpointID, mode)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "Relay operations notification state is unavailable", "code": "relay_operations_notification_unavailable",
			})
			return
		}
		writeJSON(w, http.StatusOK, response)
	}
}
