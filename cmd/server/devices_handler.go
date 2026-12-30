package main

import (
	"net/http"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

// devicesHandler is the account's own device list ("my devices") for the apps
// and the web client, whatever the account's role.
func devicesHandler(identityManager consoleIdentity, database *store.Store, hub *relay.Hub) http.HandlerFunc {
	return getOnly(func(w http.ResponseWriter, r *http.Request) {
		principal, allowed := requireConsoleRole(identityManager, w, r, "owner", "admin", "member", "auditor")
		if !allowed {
			return
		}
		devices, err := persistentDeviceViewsForPrincipal(r.Context(), database, hub, principal)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list devices"})
			return
		}
		logins, err := accountLogins(r.Context(), database, identityManager.Sessions(consoleSessionToken(r)), principal.UserID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list devices"})
			return
		}
		markControlled(hub, devices)
		// Apps before 0.7.22 read only "devices" and treat each entry as a
		// computer, so phones and tablets stay in a list of their own.
		writeJSON(w, http.StatusOK, map[string]any{"devices": devices, "controllers": controllerViews(logins, time.Now())})
	})
}

// adminDevicesHandler lists every device on the server for the admin console.
func adminDevicesHandler(identityManager consoleIdentity, database *store.Store, hub *relay.Hub) http.HandlerFunc {
	return getOnly(func(w http.ResponseWriter, r *http.Request) {
		if _, allowed := requireConsoleRole(identityManager, w, r, "owner", "admin"); !allowed {
			return
		}
		devices, err := persistentDeviceViews(r.Context(), database, hub)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list devices"})
			return
		}
		markControlled(hub, devices)
		writeJSON(w, http.StatusOK, map[string]any{"devices": devices})
	})
}

// markControlled adds who is controlling each device and since when.
func markControlled(hub *relay.Hub, devices []persistentDeviceView) {
	if hub == nil {
		return
	}
	// Only expose the display name and start time to authorized devices.
	controlled := map[string]relay.ActiveSession{}
	for _, session := range hub.ActiveSessions() {
		if session.Mode == "control" {
			controlled[session.DeviceID] = session
		}
	}
	for i := range devices {
		if session, ok := controlled[devices[i].ID]; ok {
			at := time.Unix(session.StartedAt, 0).UTC()
			devices[i].ControlStartedAt = &at
			devices[i].ControllerName = session.ViewerName
		}
	}
}
