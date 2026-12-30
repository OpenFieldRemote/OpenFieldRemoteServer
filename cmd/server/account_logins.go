package main

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

// controllerPresence is how long a phone stays online after its last request.
// The apps refresh the device list every 10 to 15 seconds while in front.
const controllerPresence = 45 * time.Second

// accountLogin is one signed-in client: its saved sign-in, its live session,
// or both.
type accountLogin struct {
	store.LoginDevice
	connections int
}

// controllerView is a phone or tablet that is signed in to the account. It can
// control the account's computers but cannot be controlled, so it is kept apart
// from the devices that clients may connect to.
type controllerView struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Platform   string    `json:"platform"`
	Online     bool      `json:"online"`
	Current    bool      `json:"current"`
	LastSeenAt time.Time `json:"lastSeenAt"`
}

// accountLogins merges the saved sign-ins with the caller's visible sessions,
// the current one first and then the most recent.
func accountLogins(ctx context.Context, database *store.Store, sessions []identity.SessionInfo, userID string) ([]accountLogin, error) {
	saved, err := database.LoginDevices(ctx, userID)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]accountLogin)
	for _, item := range saved {
		byID[item.ID] = accountLogin{LoginDevice: item}
	}
	for _, session := range sessions {
		id := session.LoginDevice
		if id == "" {
			id = session.ID
		}
		item, known := byID[id]
		if !known || session.LastSeenAt.After(item.LastSeenAt) {
			item.ID, item.Name, item.LastSeenAt = id, session.Name, session.LastSeenAt
		}
		item.Current = item.Current || session.Current
		item.connections += session.RemoteConnections
		byID[id] = item
	}
	result := make([]accountLogin, 0, len(byID))
	for _, item := range byID {
		result = append(result, item)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Current != result[j].Current {
			return result[i].Current
		}
		if !result[i].LastSeenAt.Equal(result[j].LastSeenAt) {
			return result[i].LastSeenAt.After(result[j].LastSeenAt)
		}
		return result[i].ID < result[j].ID
	})
	return result, nil
}

// mobileClient splits the client name of a phone or tablet app, "model ·
// system". Computers and browsers return false.
func mobileClient(client string) (name, platform string, ok bool) {
	if client == "OpenFieldRemote Android" { // up to 0.7.21
		return "Android", "Android", true
	}
	at := strings.LastIndex(client, " · ")
	if at < 0 {
		return "", "", false
	}
	name, platform = strings.TrimSpace(client[:at]), client[at+len(" · "):]
	switch platform {
	case "Android", "iOS", "iPadOS":
	default:
		return "", "", false
	}
	if name == "" || name == "OpenFieldRemote" { // iOS up to 0.7.21
		name = platform
	}
	return name, platform, true
}

func controllerViews(logins []accountLogin, now time.Time) []controllerView {
	result := []controllerView{}
	for _, item := range logins {
		name, platform, ok := mobileClient(item.Name)
		if !ok {
			continue
		}
		result = append(result, controllerView{
			ID: item.ID, Name: name, Platform: platform, Current: item.Current, LastSeenAt: item.LastSeenAt.UTC().Truncate(time.Second),
			Online: item.Current || item.connections > 0 || now.Sub(item.LastSeenAt) < controllerPresence,
		})
	}
	return result
}
