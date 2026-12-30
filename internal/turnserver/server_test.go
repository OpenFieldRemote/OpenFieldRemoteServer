package turnserver

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relaylimit"
	"github.com/pion/logging"
	"github.com/pion/turn/v4"
)

func localAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func localConfig(t *testing.T) Config {
	return Config{
		Listen: localAddress(t), PublicIP: net.IPv4(127, 0, 0, 1),
		MinPort: 49320, MaxPort: 49419,
		TTL: 10 * time.Minute, UserAllocations: 6, UserBPS: 16_000_000,
		STUN: []protocol.ICEServer{{URLs: []string{"stun:127.0.0.1:3478"}}},
	}
}

func makeNode(t *testing.T, c Config) *Server {
	t.Helper()
	s, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func allocate(t *testing.T, addr string, network string, cert *tls.Config, ice protocol.ICEServer, wantOK bool) (*turn.Client, net.PacketConn) {
	t.Helper()
	var conn net.PacketConn
	var err error
	switch network {
	case "udp":
		conn, err = net.ListenPacket("udp4", "127.0.0.1:0")
	case "tcp", "tls":
		var c net.Conn
		if cert == nil {
			c, err = net.DialTimeout("tcp4", addr, 2*time.Second)
		} else {
			c, err = tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp4", addr, cert)
		}
		if err == nil {
			conn = turn.NewSTUNConn(c)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	client, err := turn.NewClient(&turn.ClientConfig{
		TURNServerAddr: addr, Conn: conn, Username: ice.Username, Password: ice.Credential, RTO: 25 * time.Millisecond,
		LoggerFactory: &logging.DefaultLoggerFactory{Writer: io.Discard, DefaultLogLevel: logging.LogLevelDisabled},
	})
	if err != nil {
		t.Fatal("client configuration")
	}
	t.Cleanup(client.Close)
	if client.Listen() != nil {
		t.Fatal("client listen")
	}
	relay, err := client.Allocate()
	if (err == nil) != wantOK {
		t.Fatalf("unexpected %s allocation outcome, wanted success=%t", network, wantOK)
	}
	if relay != nil {
		t.Cleanup(func() { relay.Close() })
	}
	return client, relay
}

func TestTURNTransportsAndAccounting(t *testing.T) {
	tlsFixture := httptest.NewTLSServer(http.NotFoundHandler())
	defer tlsFixture.Close()
	pool := x509.NewCertPool()
	pool.AddCert(tlsFixture.Certificate())
	config := localConfig(t)
	config.TLSListen = localAddress(t)
	config.TLSHost = "127.0.0.1"
	config.TLS = tlsFixture.TLS
	s := makeNode(t, config)
	manager, err := relaylimit.Open("")
	if err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"udp", "tcp", "tls"} {
		t.Run(network, func(t *testing.T) {
			issue, revoke := s.OpenTURN("user", manager.OpenSession("user"))
			defer revoke()
			a, v, expires := issue(time.Now())
			if len(a) != 2 || len(v) != 2 || len(v[1].URLs) != 3 || a[1].Username == v[1].Username || expires <= time.Now().Unix() {
				t.Fatal("bad session credentials")
			}
			addr := config.Listen
			var cert *tls.Config
			if network == "tls" {
				addr = config.TLSListen
				cert = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
			}
			ac, agent := allocate(t, addr, network, cert, a[1], true)
			vc, viewer := allocate(t, addr, network, cert, v[1], true)
			// A forbidden peer gets a no-op permission (so ICE does not
			// re-request it on every check), never relayed or billed data.
			private := &net.UDPAddr{IP: net.IPv4(10, 1, 2, 3), Port: 1234}
			if ac.CreatePermission(private) != nil {
				t.Fatal("private peer permission refused")
			}
			if ac.CreatePermission(viewer.LocalAddr()) != nil || vc.CreatePermission(agent.LocalAddr()) != nil {
				t.Fatal("pair permission denied")
			}
			before := manager.MonthUsage("user")
			if _, err := agent.WriteTo([]byte("must not leave the relay"), private); err != nil {
				t.Fatal("send to forbidden peer failed on the client")
			}
			time.Sleep(50 * time.Millisecond)
			s.mu.Lock()
			var forbidden, routable int
			for _, p := range s.ports {
				for _, allowed := range p.peers {
					if allowed {
						routable++
					} else {
						forbidden++
					}
				}
			}
			s.mu.Unlock()
			if forbidden != 1 || routable != 2 || manager.MonthUsage("user") != before {
				t.Fatal("forbidden peer was relayed, billed or recorded as routable")
			}
			for i := 0; i < 4; i++ {
				const msg = "local TURN data"
				if _, err := agent.WriteTo([]byte(msg), viewer.LocalAddr()); err != nil {
					t.Fatal("send failed")
				}
				if err := viewer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, 128)
				n, source, err := viewer.ReadFrom(b)
				if err != nil || string(b[:n]) != msg || source.String() != agent.LocalAddr().String() {
					t.Fatal("did not receive relayed data")
				}
				agent, viewer = viewer, agent
			}
			if manager.MonthUsage("user") <= before {
				t.Fatal("data missing from monthly quota")
			}
			revoke()
			s.mu.Lock()
			defer s.mu.Unlock()
			if len(s.ports) != 0 || len(s.credentials) != 0 || len(s.users) != 0 {
				t.Fatal("session cleanup incomplete")
			}
		})
	}
}

func TestTURNQuotaAuthenticationAndRenewal(t *testing.T) {
	config := localConfig(t)
	config.UserAllocations = 1
	s := makeNode(t, config)
	now := time.Now()
	issue, revoke := s.OpenTURN("user", nil)
	defer revoke()
	first, _, exp := issue(now)
	next, _, extended := issue(now.Add(time.Minute))
	if first[1].Username != next[1].Username || first[1].Credential != next[1].Credential || extended <= exp {
		t.Fatal("renewal must extend the same live lease")
	}
	bad := first[1]
	bad.Credential += "x"
	allocate(t, config.Listen, "udp", nil, bad, false)
	allocate(t, config.Listen, "udp", nil, first[1], true)
	second, end := s.OpenTURN("user", nil)
	defer end()
	_, v, _ := second(now)
	if first[1].Username == v[1].Username {
		t.Fatal("new session reused a username")
	}
	allocate(t, config.Listen, "tcp", nil, v[1], false)
	other, release := s.OpenTURN("other", nil)
	defer release()
	_, alternative, _ := other(now)
	allocate(t, config.Listen, "tcp", nil, alternative[1], true)
	revoke()
	allocate(t, config.Listen, "udp", nil, first[1], false)
	allocate(t, config.Listen, "udp", nil, v[1], true)
	if _, _, expiry := issue(now); expiry != 0 {
		t.Fatal("closed session renewed")
	}
	_, newViewer, _ := second(now.Add(2 * config.TTL))
	if newViewer[1].Username == v[1].Username {
		t.Fatal("expired credentials resurrected")
	}
	allocate(t, config.Listen, "udp", nil, v[1], false)
}

func TestTURNBudgetAndDestinations(t *testing.T) {
	var b budget
	now := time.Now()
	if !b.allow(now, 25000, 800000) || b.allow(now, 1, 800000) || !b.allow(now.Add(time.Millisecond), 100, 800000) || b.allow(now.Add(time.Millisecond), 1, 800000) {
		t.Fatal("unexpected token bucket behavior")
	}
	for _, ip := range []string{"127.0.0.1", "10.0.4.1", "172.20.0.4", "192.168.0.1", "100.100.100.200", "169.254.169.254", "198.19.3.1", "0.0.0.0", "255.255.255.255", "224.0.0.1", "::1", "fc00::1", "240.0.0.1"} {
		if publicIPv4(net.ParseIP(ip)) {
			t.Fatalf("forbidden address allowed: %s", ip)
		}
	}
	if !publicIPv4(net.IPv4(1, 2, 3, 4)) {
		t.Fatal("public target denied")
	}
	c := localConfig(t)
	c.Listen = ":23479"
	if _, err := New(c); err == nil {
		t.Fatal("loopback mode listening outside the lab")
	}
}

func TestStreamRejectsOversizedOrMalformedFrames(t *testing.T) {
	for _, raw := range [][]byte{{0, 1, 255, 252}, {0x40, 0, 255, 255}, {0xf0, 0, 0, 0}, {0, 0, 0, 1}} {
		a, b := net.Pipe()
		go func(buf []byte) { defer b.Close(); _, _ = b.Write(buf) }(raw)
		c := &stream{Conn: a}
		if _, err := c.readFrame(make([]byte, 2048)); err == nil {
			t.Fatal("accepted malformed frame")
		}
		a.Close()
	}
}

func TestTURNRespectsSessionScreenCeiling(t *testing.T) {
	manager, err := relaylimit.Open("")
	if err != nil {
		t.Fatal(err)
	}
	node := &Server{config: Config{UserBPS: 16_000_000}}
	shared := &budget{}
	allocate := func() *relayPort {
		l := &session{server: node, limiter: manager.OpenSession("user")}
		return &relayPort{cred: &credential{session: l}, budget: shared}
	}
	a, b := allocate(), allocate()
	if !a.charge(125000) || a.charge(125000) || !b.charge(125000) {
		t.Fatal("TURN stream evaded or shared the per-session 4 Mbps ceiling")
	}
}
