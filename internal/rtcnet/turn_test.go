package rtcnet

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/entrydial"
	"github.com/pion/webrtc/v4"
)

func TestTURNRouteRegistrationAndRefresh(t *testing.T) {
	d := NewTURN("", nil)
	d.Register([]webrtc.ICEServer{
		{URLs: []string{"turns:secure.test", "turns:dtls.test?transport=udp"}, Username: "one"},
		{URLs: []string{"turn:127.0.0.1:5000?transport=tcp"}, Username: "one"},
		{URLs: []string{"turn:198.18.0.4:5001?transport=udp"}, Username: "one"},
		{URLs: []string{"turn:127.0.0.2:5002?transport=udp"}, Username: "two"},
	})
	if r, ok := d.route("secure.test:5349"); !ok || !r.secure || r.hint != "127.0.0.1" {
		t.Fatal("missing sibling IP or wrong scheme")
	}
	if r, ok := d.route("127.0.0.1:5000"); !ok || r.secure {
		t.Fatal("plain TURN/TCP changed")
	}
	if _, ok := d.route("dtls.test:5349"); ok {
		t.Fatal("DTLS was registered as a stream")
	}
	if _, err := d.Dial("tcp4", "unregistered.test:5349"); err == nil {
		t.Fatal("unknown address must not default to plaintext")
	}
	d.Register([]webrtc.ICEServer{{URLs: []string{
		"turn:secure.test:5349?transport=tcp", "turns:new.test:12345?transport=tcp",
	}}})
	if r, _ := d.route("secure.test:5349"); !r.secure {
		t.Fatal("ICE refresh downgraded existing secure route")
	}
	if r, _ := d.route("new.test:12345"); !r.secure || r.hint != "" {
		t.Fatal("missing refreshed TLS route")
	}
}

func TestTURNHintRequiresTrustedHost(t *testing.T) {
	s := httptest.NewTLSServer(http.NotFoundHandler())
	defer s.Close()
	roots := entrydial.LeafPool(s.Certificate())
	for _, tc := range []struct {
		host  string
		roots *x509.CertPool
	}{
		{"wrong.test", roots},
		{"example.com", x509.NewCertPool()},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		c, err := dialTURNHint(ctx, s.Listener.Addr().String(), tc.host, tc.roots)
		cancel()
		if err == nil {
			c.Close()
			t.Fatal("TURN hint replaced certificate identity")
		}
	}
}

func TestTURNWithoutHintScopesOriginTrust(t *testing.T) {
	s := httptest.NewTLSServer(http.NotFoundHandler())
	defer s.Close()
	roots := entrydial.LeafPool(s.Certificate())
	address := s.Listener.Addr().String()
	for _, tc := range []struct {
		origin string
		allow  bool
	}{
		{"wss://127.0.0.1/ws/agent", true},
		{"https://other.invalid", false},
	} {
		d := NewTURN(tc.origin, roots)
		d.Register([]webrtc.ICEServer{{URLs: []string{"turns:" + address}}})
		conn, err := d.Dial("tcp4", address)
		if conn != nil {
			conn.Close()
		}
		if (err == nil) != tc.allow {
			t.Fatalf("unexpected trust result, expected success=%v", tc.allow)
		}
	}
}

func TestSTUNFakeAddressRejected(t *testing.T) {
	n := &liveNet{}
	if _, err := n.ResolveUDPAddr("udp4", "198.19.1.4:3478"); err == nil {
		t.Fatal("fake IPv4 STUN endpoint accepted")
	}
	if _, err := n.ResolveUDPAddr("udp6", "[2001:2::1]:3478"); err == nil {
		t.Fatal("fake IPv6 STUN endpoint accepted")
	}
	if _, err := n.ResolveUDPAddr("udp4", "127.0.0.1:3478"); err != nil {
		t.Fatal(err)
	}
}

func TestSTUNFakeHostnameFallsBackToPublicResolver(t *testing.T) {
	origLookup, origResolve := lookupUDPAddr, resolvePublicIP
	t.Cleanup(func() {
		lookupUDPAddr = origLookup
		resolvePublicIP = origResolve
	})
	lookupUDPAddr = func(network, address string) (*net.UDPAddr, error) {
		return &net.UDPAddr{IP: net.ParseIP("198.18.0.33"), Port: 23479}, nil
	}
	resolvePublicIP = func(ctx context.Context, host string, ipv6 bool) (netip.Addr, bool) {
		if host == "turn.example.com" && !ipv6 {
			return netip.MustParseAddr("192.0.2.17"), true
		}
		return netip.Addr{}, false
	}
	n := &liveNet{}
	got, err := n.ResolveUDPAddr("udp4", "turn.example.com:23479")
	if err != nil || !got.IP.Equal(net.ParseIP("192.0.2.17")) || got.Port != 23479 {
		t.Fatalf("expected DoH fallback IP, got %v (%v)", got, err)
	}
	if _, err := n.ResolveUDPAddr("udp4", "unresolved.example.com:23479"); err == nil {
		t.Fatal("expected error when fallback resolver returns no address")
	}
}
