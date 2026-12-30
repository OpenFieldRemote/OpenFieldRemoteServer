package main

import (
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func connectionHistoryHandler(directory *identity.Directory, db *store.Store, hub *relay.Hub) http.HandlerFunc {
	return getOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		p, ok := requireConsoleRole(directory, w, r, "owner", "admin", "member", "auditor")
		if !ok {
			return
		}
		q := r.URL.Query()
		days, before := 7, int64(math.MaxInt64)
		var err error
		if q.Has("days") {
			days, err = strconv.Atoi(q.Get("days"))
		}
		if err == nil && q.Has("before") {
			before, err = strconv.ParseInt(q.Get("before"), 10, 64)
		}
		filter := q.Get("filter")
		if err != nil || days < 1 || days > 365 || before < 1 || filter != "" && filter != "out" && filter != "in" && filter != "failed" {
			writeJSON(w, 400, map[string]string{"error": "invalid_filter"})
			return
		}
		records, cursor, err := db.ConnectionHistory(r.Context(), p.UserID, time.Now().AddDate(0, 0, -days), before, filter)
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": "history_unavailable"})
			return
		}
		if hub != nil {
			live := map[string]relay.ActiveSession{}
			for _, session := range hub.ActiveSessions() {
				live[session.ID] = session
			}
			for i := range records {
				if session, ok := live[records[i].SessionID]; ok && records[i].Result == "interrupted" {
					records[i].Transport, records[i].Result = session.Transport, "active"
					records[i].SessionMetrics = session.SessionMetrics
					records[i].Permissions = session.Capabilities
				}
			}
		}
		writeJSON(w, 200, map[string]any{"events": records, "before": cursor})
	})
}
