package main

import (
	"crypto/tls"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

func TestEmbeddedTURNConfiguration(t *testing.T) {
	for _, name := range []string{"PUBLIC_IP", "LISTEN", "TLS_LISTEN", "TLS_HOST", "RELAY_PORTS", "USER_ALLOCATIONS", "USER_BPS"} {
		t.Setenv("OPENFIELD_TURN_"+name, "")
	}
	t.Setenv("OPENFIELD_RELAY_PROVIDER_POOL_FILE", "")
	servers, err := withLocalSTUN([]protocol.ICEServer{{URLs: []string{"stun:test.example:3478"}}}, ":23478", "127.0.0.1:23478")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, local, err := configureTURN(servers, "", "", "", nil); err != nil || local != nil {
		t.Fatal("embedded TURN enabled by default")
	}
	t.Setenv("OPENFIELD_TURN_LISTEN", "127.0.0.1:23479")
	if _, _, _, err := configureTURN(servers, "", "", "", nil); err == nil {
		t.Fatal("partial TURN configuration accepted")
	}
	t.Setenv("OPENFIELD_TURN_PUBLIC_IP", "127.0.0.1")
	t.Setenv("OPENFIELD_TURN_TLS_LISTEN", "127.0.0.1:23480")
	t.Setenv("OPENFIELD_TURN_TLS_HOST", "localhost")
	if _, _, _, err := configureTURN(servers, "", "", "", nil); err == nil {
		t.Fatal("TLS listener without HTTPS configuration")
	}
	cert := &tls.Config{MinVersion: tls.VersionTLS12}
	provider, ttl, node, err := configureTURN(servers, "", "", "5m", cert)
	if err != nil || node == nil || provider != nil || ttl != 5*time.Minute {
		t.Fatal("embedded TURN config", err)
	}
	defer node.Close()
	issue, revoke := node.OpenTURN("test", nil)
	defer revoke()
	now := time.Now()
	a, v, expiry := issue(now)
	if len(a) != 3 || len(v) != 3 || a[0].URLs[0] != "stun:127.0.0.1:23478" || v[1].URLs[0] != "stun:test.example:3478" || expiry != now.Add(ttl).Unix() {
		t.Fatal("unexpected ICE order or expiry")
	}
	for i, want := range []string{"turn:127.0.0.1:23479?transport=udp", "turn:127.0.0.1:23479?transport=tcp", "turns:localhost:23480?transport=tcp"} {
		if a[2].URLs[i] != want || v[2].URLs[i] != want {
			t.Fatal("unexpected TURN URL")
		}
	}
	if _, _, _, err := configureTURN(servers, "not-allowed", "", "", cert); err == nil {
		t.Fatal("embedded TURN with shared secret")
	}
	if _, _, _, err := configureTURN([]protocol.ICEServer{{URLs: []string{"turn:external.example:3478"}}}, "", "", "", cert); err == nil {
		t.Fatal("external TURN mixed with local credentials")
	}
	for name, bad := range map[string]string{"PUBLIC_IP": "100.100.100.200", "RELAY_PORTS": "65536-70000", "USER_ALLOCATIONS": "0", "USER_BPS": "bad", "LISTEN": ":54321", "TLS_HOST": "host?foo"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("OPENFIELD_TURN_"+name, bad)
			if _, _, _, err := configureTURN(servers, "", "", "", cert); err == nil {
				t.Fatal("invalid setting accepted")
			}
		})
	}
}
