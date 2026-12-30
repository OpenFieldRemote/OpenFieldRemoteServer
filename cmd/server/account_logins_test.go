package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestMobileClientNames(t *testing.T) {
	for client, want := range map[string][2]string{
		"OpenFieldRemote Android": {"Android", "Android"},
		"OpenFieldRemote · iOS":   {"iOS", "iOS"},
		"iPhone · iOS":            {"iPhone", "iOS"},
		"iPad · iPadOS":           {"iPad", "iPadOS"},
		"Pixel · 9 · Android":     {"Pixel · 9", "Android"},
		"OpenFieldRemote macOS":   {},
		"OpenFieldRemote · Linux": {},
		"Windows":                 {},
		"OpenFieldRemote Admin":   {},
		"Chrome on Android":       {},
		"":                        {},
	} {
		name, platform, ok := mobileClient(client)
		if name != want[0] || platform != want[1] || ok != (want[1] != "") {
			t.Errorf("%q: %q %q %v", client, name, platform, ok)
		}
	}
}

func TestControllerPresence(t *testing.T) {
	now := time.Now()
	login := func(age time.Duration, connections int) accountLogin {
		return accountLogin{LoginDevice: store.LoginDevice{ID: "x", Name: "iPhone · iOS", LastSeenAt: now.Add(-age)}, connections: connections}
	}
	views := controllerViews([]accountLogin{login(20*time.Second, 0), login(5*time.Minute, 0), login(5*time.Minute, 1)}, now)
	if len(views) != 3 || !views[0].Online || views[1].Online || !views[2].Online {
		t.Fatalf("presence %+v", views)
	}
}

func TestDevicesListSignedInPhones(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	handler := devicesHandler(env.auth.directory, env.database, relay.New(""))
	origin, _ := url.Parse(env.server.URL)
	phone, mac, other := env.client(t), env.client(t), env.client(t)
	login := func(client *http.Client, email, name string) {
		t.Helper()
		if status, _, _ := postJSON(t, client, env.server, "/api/v1/auth/email-code", map[string]any{"email": email}); status != 200 {
			t.Fatalf("send %d", status)
		}
		env.auth.mailQueue.active.Wait()
		if status, _, _ := postJSON(t, client, env.server, "/api/v1/auth/email-login", map[string]any{
			"email": email, "code": env.mail.last(t).Code, "remember": true, "clientName": name}); status != 200 {
			t.Fatalf("login %d", status)
		}
	}
	login(phone, "demo@example.org", "Pixel 9 · Android")
	login(mac, "demo@example.org", "OpenFieldRemote macOS")
	login(other, "other@example.org", "iPad · iPadOS")
	list := func(client *http.Client) []any {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/api/v1/devices", nil)
		for _, cookie := range client.Jar.Cookies(origin) {
			request.AddCookie(cookie)
		}
		reply := httptest.NewRecorder()
		handler(reply, request)
		var body map[string]any
		if err := json.Unmarshal(reply.Body.Bytes(), &body); err != nil || reply.Code != 200 || len(body["devices"].([]any)) != 0 {
			t.Fatalf("devices %d %v %v", reply.Code, body, err)
		}
		return body["controllers"].([]any)
	}
	for client, current := range map[*http.Client]bool{phone: true, mac: false} {
		items := list(client)
		if len(items) != 1 {
			t.Fatalf("controllers %v", items)
		}
		item := items[0].(map[string]any)
		if item["name"] != "Pixel 9" || item["platform"] != "Android" || item["online"] != true || item["current"] != current {
			t.Fatalf("controller %v", item)
		}
	}
	if items := list(other); len(items) != 1 || items[0].(map[string]any)["name"] != "iPad" {
		t.Fatalf("another account %v", items)
	}
	// Signing the phone out removes it from the list.
	if status, _, _ := postJSON(t, mac, env.server, "/api/v1/account/logins", map[string]any{"others": true}); status != 200 {
		t.Fatalf("sign out %d", status)
	}
	if items := list(mac); len(items) != 0 {
		t.Fatalf("signed out phone is still listed: %v", items)
	}
}
