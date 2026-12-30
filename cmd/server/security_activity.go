package main

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountactivity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

const defaultAccountSecurityActivityLimit = 20

func accountSecurityActivityHandler(manager consoleIdentity, database *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !manager.Enabled() {
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": "account security activity is not available when local authentication is disabled",
				"code":  "account_security_activity_not_applicable",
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
		limit := defaultAccountSecurityActivityLimit
		if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
			parsed, err := strconv.Atoi(rawLimit)
			if err != nil || parsed < 1 || parsed > accountactivity.MaxEvents {
				writeJSON(w, http.StatusBadRequest, map[string]string{
					"error": "account security activity limit is invalid",
					"code":  "invalid_security_activity_limit",
				})
				return
			}
			limit = parsed
		}
		stored, err := database.ListAccountAuditActions(r.Context(), principal.UserID, accountactivity.ActorAuditActions(), accountactivity.TargetAuditActions(), limit+1)
		if err != nil {
			if errors.Is(err, store.ErrAccessDenied) {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error": "account security activity access denied",
					"code":  "account_security_activity_denied",
				})
				return
			}
			writeAccountSecurityActivityError(w)
			return
		}
		raw := make([]accountactivity.RawEvent, 0, len(stored))
		for _, item := range stored {
			raw = append(raw, accountactivity.RawEvent{
				OccurredAt: item.OccurredAt, Action: item.Action, Outcome: item.Outcome,
				NewSinceReview: item.NewSinceReview,
			})
		}
		timeline, err := accountactivity.Project(raw, limit)
		if err != nil {
			writeAccountSecurityActivityError(w)
			return
		}
		writeJSON(w, http.StatusOK, timeline)
	}
}

func writeAccountSecurityActivityError(w http.ResponseWriter) {
	writeJSON(w, http.StatusInternalServerError, map[string]string{
		"error": "unable to derive account security activity",
		"code":  "security_activity_unavailable",
	})
}
