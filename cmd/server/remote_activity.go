package main

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/remoteactivity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

const defaultRemoteActivityLimit = 20

func remoteActivityHandler(manager consoleIdentity, database *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !manager.Enabled() {
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": "remote activity is not available when local authentication is disabled",
				"code":  "remote_activity_not_applicable",
			})
			return
		}
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor")
		if !allowed {
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		limit := defaultRemoteActivityLimit
		if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
			parsed, err := strconv.Atoi(rawLimit)
			if err != nil || parsed < 1 || parsed > remoteactivity.MaxEvents {
				writeJSON(w, http.StatusBadRequest, map[string]string{
					"error": "remote activity limit is invalid",
					"code":  "invalid_remote_activity_limit",
				})
				return
			}
			limit = parsed
		}
		raw, err := database.ListRemoteActivity(r.Context(), principal.UserID, limit+1)
		if err != nil {
			if errors.Is(err, store.ErrAccessDenied) {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error": "remote activity access denied",
					"code":  "remote_activity_denied",
				})
				return
			}
			writeRemoteActivityError(w)
			return
		}
		timeline, err := remoteactivity.Project(raw, limit)
		if err != nil {
			writeRemoteActivityError(w)
			return
		}
		writeJSON(w, http.StatusOK, timeline)
	}
}

func writeRemoteActivityError(w http.ResponseWriter) {
	writeJSON(w, http.StatusInternalServerError, map[string]string{
		"error": "unable to derive remote activity",
		"code":  "remote_activity_unavailable",
	})
}
