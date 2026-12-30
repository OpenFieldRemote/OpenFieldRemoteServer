package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/entrydial"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

func TestNativeEntryAuthority(t *testing.T) {
	t.Setenv("OPENFIELD_ENTRY_ADDRESSES", " 9.8.7.6:28787,198.19.0.1:443,127.0.0.1:443,https://unexpected.test,9.8.7.6:28787,[2001:4860::1]:443")
	env := newEmailAuthTestServer(t, "")
	config, _, err := loadOrCreateSelfSignedTLS(t.TempDir(), "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	app := http.NewServeMux()
	app.HandleFunc("/api/v1/server-info", serverInfoHandler(env.auth, serverFingerprint(nil, config), func() string { return "fixture" }))
	socket := func(w http.ResponseWriter, r *http.Request) {
		c, err := protocol.Upgrade(w, r)
		if err != nil {
			t.Error(err)
			return
		}
		c.Close()
	}
	app.HandleFunc("/ws/agent", socket)
	app.HandleFunc("/ws/viewer", socket)
	server := httptest.NewUnstartedServer(nil)
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	host := net.JoinHostPort("localhost", port)
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.ServerName != "" || r.Host != host || r.Header.Get("Origin") != "https://"+host || !sameOrigin(r) {
			t.Error("expected a same-origin request over no-SNI TLS")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		foreign := r.Clone(r.Context())
		foreign.Header.Set("Origin", "https://another.test")
		if sameOrigin(foreign) {
			t.Error("foreign origin accepted")
		}
		app.ServeHTTP(w, r)
	})
	server.TLS = config
	server.StartTLS()
	defer server.Close()
	payload, _ := json.Marshal(map[string]any{"url": "https://" + host + "/api/v1/server-info", "pin": server.Certificate().Raw, "cacheDir": t.TempDir()})
	var reply struct {
		Status int
		Body   []byte
	}
	if json.Unmarshal(entrydial.Exchange(payload), &reply) != nil || reply.Status != 200 {
		t.Fatal("native HTTPS failed")
	}
	var info struct{ EntryAddresses []string }
	if json.Unmarshal(reply.Body, &info) != nil || !slices.Equal(info.EntryAddresses, []string{"9.8.7.6:28787", "[2001:4860::1]:443"}) {
		t.Fatal("incorrect public entry list")
	}
	for _, path := range []string{"/ws/agent", "/ws/viewer"} {
		c, err := protocol.DialWithRootCAs(context.Background(), "wss://"+host+path, http.Header{"Origin": {"https://" + host}}, entrydial.LeafPool(server.Certificate()))
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
}
