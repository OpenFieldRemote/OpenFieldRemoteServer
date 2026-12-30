package main

import (
	"net/http"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
)

type relayRuntimeStatusProvider interface {
	RuntimeStatus() providerbridge.RelayRuntimeStatus
}

func relayRuntimeStatusHandler(manager consoleIdentity, runtime relayRuntimeStatusProvider) http.HandlerFunc {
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
		status := providerbridge.DisabledRelayRuntimeStatus()
		if runtime != nil {
			status = runtime.RuntimeStatus()
		}
		if providerbridge.ValidateRelayRuntimeStatus(status) != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "unable to derive Relay Provider runtime status",
				"code":  "relay_runtime_status_unavailable",
			})
			return
		}
		writeJSON(w, http.StatusOK, status)
	}
}
