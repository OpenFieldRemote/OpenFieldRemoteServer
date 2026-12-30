package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relaylimit"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

const (
	relayAccountCacheTTL = 5 * time.Minute
	relayUsageFlushEvery = 30 * time.Second
)

// registerRelayLimitRoutes enables Relay limits on hub and serves the admin
// API of contract section 3:
//
//	GET/PUT /api/v1/admin/relay-limits
//	GET     /api/v1/admin/traffic
//
// Configuration is persisted to <data dir>/relay-limits.json and usage to
// <data dir>/relay-usage.json.
func registerRelayLimitRoutes(mux *http.ServeMux, logger *slog.Logger, manager consoleIdentity, database *store.Store, hub *relay.Hub) {
	limits, err := relaylimit.Open(envOr("OPENFIELD_DATA_DIR", "data"))
	if err != nil {
		logger.Error("load relay limits", "error", err)
		os.Exit(2)
	}
	hub.SetRelayLimits(limits, newRelayAccountResolver(database).resolve)
	go func() {
		ticker := time.NewTicker(relayUsageFlushEvery)
		defer ticker.Stop()
		for range ticker.C {
			if err := limits.Flush(); err != nil {
				logger.Warn("persist relay usage", "error", err)
			}
		}
	}()
	mux.HandleFunc("/api/v1/admin/relay-limits", relayLimitsHandler(logger, manager, database, limits))
	mux.HandleFunc("/api/v1/admin/traffic", getOnly(relayTrafficHandler(manager, limits)))
}

func relayLimitsHandler(logger *slog.Logger, manager consoleIdentity, database *store.Store, limits *relaylimit.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !manager.Enabled() {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "authentication required"})
			return
		}
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin")
		if !allowed {
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, limits.Config())
		case http.MethodPut:
			if !sameOrigin(r) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
			var next relaylimit.Config
			if err := decodeJSONBody(r, &next); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
				return
			}
			if err := next.Validate(); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_limits"})
				return
			}
			if err := limits.SetConfig(next); err != nil {
				logger.Error("persist relay limits", "error", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to save relay limits"})
				return
			}
			if database != nil {
				recordAudit(logger, database, r, store.AuditEvent{
					ActorType: "user", ActorID: principal.UserID, Action: "relay_limits.update", TargetType: "relay", TargetID: "limits", Outcome: "success",
					Metadata: map[string]any{
						"fileBytesPerSecond": next.FileBytesPerSecond, "screenBitsPerSecond": next.ScreenBitsPerSecond,
						"totalBitsPerSecond": next.TotalBitsPerSecond, "disableRelay": next.DisableRelay,
						"monthlyQuotaGB": next.MonthlyQuotaGB, "slowDirectSwitch": next.SlowDirectSwitch,
					},
				})
			}
			writeJSON(w, http.StatusOK, limits.Config())
		default:
			w.Header().Set("Allow", "GET, PUT")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}
}

func relayTrafficHandler(manager consoleIdentity, limits *relaylimit.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !manager.Enabled() {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "authentication required"})
			return
		}
		if _, allowed := requireConsoleRole(manager, w, r, "owner", "admin"); !allowed {
			return
		}
		writeJSON(w, http.StatusOK, limits.Traffic())
	}
}

// relayAccountResolver maps a registered Viewer identity to its owning
// account for monthly quotas. Guests are not attributed.
type relayAccountResolver struct {
	database *store.Store
	now      func() time.Time

	mu      sync.Mutex
	owners  map[string]string
	builtAt time.Time
}

func newRelayAccountResolver(database *store.Store) *relayAccountResolver {
	return &relayAccountResolver{database: database, now: time.Now}
}

func (r *relayAccountResolver) resolve(viewerID string, guest bool) string {
	if guest || viewerID == "" || r.database == nil {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if owner, ok := r.owners[viewerID]; ok && r.now().Sub(r.builtAt) < relayAccountCacheTTL {
		return owner
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	users, err := r.database.ListUsers(ctx)
	if err != nil {
		return ""
	}
	owners := make(map[string]string)
	for _, user := range users {
		viewers, err := r.database.ListViewerIdentitiesForUser(ctx, user.ID)
		if err != nil {
			continue
		}
		for _, viewer := range viewers {
			owners[viewer.ID] = user.ID
		}
	}
	r.owners, r.builtAt = owners, r.now()
	return owners[viewerID]
}
