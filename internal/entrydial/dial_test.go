package entrydial

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	testHost   = "entry.unit.test"
	testOrigin = testHost + ":28787"
	testAlias  = "alias.unit.test"
	testIP     = "9.8.7.6"
)

func certificate(t *testing.T, host string, expiry time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: expiry,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func tlsFront(t *testing.T, cert tls.Certificate, handler http.Handler, resets *atomic.Int32) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if h.ServerName != "" && resets != nil {
			resets.Add(1)
			if tcp, ok := h.Conn.(*net.TCPConn); ok {
				_ = tcp.SetLinger(0)
			}
			_ = h.Conn.Close()
			return nil, errors.New("fixture reset on SNI")
		}
		return nil, nil
	}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func TestEntryRace(t *testing.T) {
	for _, tc := range []struct {
		name                                         string
		fake, doh, builtin, cache, alias, slowDirect bool
	}{
		{name: "system"},
		{name: "SNI-reset", fake: true, builtin: true},
		{name: "fake-IP-DoH", fake: true, doh: true},
		{name: "DoH-down-cache", fake: true, cache: true},
		{name: "DoH-down-slow-alias", fake: true, alias: true},
		{name: "direct-beats-slow-alias", slowDirect: true},
	} {
		tc := tc // losing attempts can exit after the next subtest starts
		t.Run(tc.name, func(t *testing.T) {
			var calls, resets, aliasStarts, queries atomic.Int32
			want := testOrigin
			if tc.alias {
				want = testAlias
			}
			check := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Host != want || r.Header.Get("Origin") != "https://"+want || r.Method != "POST" || r.URL.RequestURI() != "/api/v1/fixture?q=yes" {
					t.Error("wrong authority, origin, method or path")
				}
				b, _ := io.ReadAll(r.Body)
				if string(b) != "{}" || r.Header.Get("Cookie") != "fixture=ok" {
					t.Error("missing body or cookie")
				}
				fmt.Fprint(w, "ok")
			})
			primary := tlsFront(t, certificate(t, testHost, time.Now().Add(time.Hour)), check, &resets)
			alias := tlsFront(t, certificate(t, testAlias, time.Now().Add(time.Hour)), check, nil)
			roots := x509.NewCertPool()
			roots.AddCert(primary.Certificate())
			roots.AddCert(alias.Certificate())
			if tc.name == "SNI-reset" {
				// Control: the same front rejects a normal named handshake.
				if c, err := tls.Dial("tcp", primary.Listener.Addr().String(), &tls.Config{ServerName: testHost, RootCAs: roots}); err == nil {
					c.Close()
					t.Fatal("fixture failed to block SNI")
				}
				if resets.Load() != 1 {
					t.Fatal("missing SNI reset")
				}
				resets.Store(0)
			}
			resolver := localDoH(t)
			d := &dialer{primary: testOrigin, alias: testAlias}
			d.lookup = func(context.Context, string) []netip.Addr {
				if tc.fake {
					return []netip.Addr{netip.MustParseAddr("198.18.2.128"), netip.MustParseAddr("127.0.0.1")}
				}
				return []netip.Addr{netip.MustParseAddr(testIP)}
			}
			d.resolve = func(ctx context.Context, _, host string, typ dnsmessage.Type) []netip.Addr {
				queries.Add(1)
				if !tc.doh {
					<-ctx.Done()
					return nil
				}
				return query(ctx, resolver.Client().Transport, resolver.URL+"/dns-query", host, typ)
			}
			if tc.builtin {
				d.fallback = []string{testIP + ":28787"}
			}
			if tc.cache {
				dir := t.TempDir()
				var prev cache
				prev.attach(testOrigin, dir)
				prev.remember(testOrigin, testIP+":28787", false, nil)
				d.cache.attach(testOrigin, dir)
			}
			// Numeric "public" routing labels can reach loopback fixtures only.
			d.connect = func(ctx context.Context, network, addr string) (net.Conn, error) {
				target := primary
				var delay time.Duration
				switch addr {
				case testIP + ":28787":
					if tc.slowDirect {
						delay = 1600 * time.Millisecond
					}
				case testAlias + ":443":
					aliasStarts.Add(1)
					target = alias
					delay = 300 * time.Millisecond
				default:
					t.Errorf("unexpected dial: %s", addr)
					return nil, errors.New("invalid fixture path")
				}
				if delay > 0 {
					select {
					case <-ctx.Done():
						return nil, ctx.Err()
					case <-time.After(delay):
					}
				}
				return (&net.Dialer{}).DialContext(ctx, network, target.Listener.Addr().String())
			}
			tr := transport()
			defer tr.CloseIdleConnections()
			u, _ := url.Parse("https://" + testOrigin + "/api/v1/fixture?q=yes")
			post := func() time.Duration {
				start := time.Now()
				resp, err := d.request(context.Background(), tr, roots, u, "fixture=ok", []byte("{}"), web)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				b, err := io.ReadAll(resp.Body)
				if err != nil || string(b) != "ok" {
					t.Fatal("failed HTTP exchange")
				}
				return time.Since(start)
			}
			dur := post()
			t.Logf("first HTTP success %v via %s", dur.Round(time.Microsecond), want)
			if resets.Load() != 0 || calls.Load() != 1 || tc.doh && queries.Load() == 0 {
				t.Fatal("unexpected SNI, duplicate request or missed DoH")
			}
			if tc.alias || tc.slowDirect {
				if dur < aliasDelay || dur > 3*time.Second || aliasStarts.Load() != 1 {
					t.Fatalf("alias scheduling: %s", dur)
				}
			} else if dur > time.Second || aliasStarts.Load() > 0 {
				t.Fatalf("blocked on alias: %s", dur)
			}
			if tc.alias {
				tr.CloseIdleConnections()
				next := post()
				if next >= time.Second || calls.Load() != 2 || aliasStarts.Load() != 2 {
					t.Fatal("last winning alias not preferred")
				}
				t.Logf("repeat HTTP success after closing socket %v", next.Round(time.Microsecond))
			}
		})
	}
}

func TestEntryRejectsUntrustedRoutes(t *testing.T) {
	for _, tc := range []string{"wrong-name", "expired", "different-leaf", "wrong-alias-name"} {
		tc := tc
		t.Run(tc, func(t *testing.T) {
			host, expiry := testHost, time.Now().Add(time.Hour)
			if tc == "wrong-name" {
				host = "unrelated.test"
			}
			if tc == "expired" {
				expiry = time.Now().Add(-time.Minute)
			}
			var calls atomic.Int32
			server := tlsFront(t, certificate(t, host, expiry), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }), nil)
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			if tc == "different-leaf" {
				roots = LeafPool(certificate(t, testHost, expiry).Leaf)
			}
			d := &dialer{lookup: func(context.Context, string) []netip.Addr { return nil }, resolve: func(context.Context, string, string, dnsmessage.Type) []netip.Addr {
				if tc == "wrong-alias-name" {
					return nil
				}
				return []netip.Addr{netip.MustParseAddr(testIP)}
			}, connect: func(ctx context.Context, n, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, n, server.Listener.Addr().String())
			}}
			if tc == "wrong-alias-name" {
				d.primary, d.alias = testOrigin, testAlias
				d.cache.remember(testOrigin, "", true, nil)
			}
			u, _ := url.Parse("https://" + testOrigin + "/api/v1/fixture")
			_, err := d.request(context.Background(), transport(), roots, u, "fixture=ok", []byte("{}"), web)
			if err == nil || calls.Load() != 0 || len(d.cache.get(testOrigin).IPs) > 0 {
				t.Fatal("invalid certificate accepted or credentials sent")
			}
		})
	}
}

func TestAddresses(t *testing.T) {
	var bad []string
	for _, ip := range []string{"198.18.0.0", "198.19.255.255", "0.7.8.9", "127.0.0.2", "10.0.0.1", "172.16.1.2", "192.168.0.1", "169.254.169.254", "100.64.0.1", "224.0.0.1", "250.0.0.1", "::1", "::", "::ffff:198.18.0.1", "fc00::1", "fe80::1", "2001:2::1", "2001:db8::1", "64:ff9b::7f00:1", "ff02::1", "example.test"} {
		bad = append(bad, net.JoinHostPort(ip, "443"))
	}
	bad = append(bad, testIP+":0", "https://"+testIP+":443", testIP+":65536", "[2001:4860::1%en0]:443")
	good := []string{testIP + ":443", "[2001:4860::1]:443"}
	got := Addresses(append(append(bad, good...), good...))
	if !slices.Equal(got, good) {
		t.Fatalf("address filter: %v", got)
	}
}

func TestRejectReservedLiteralAndOfficialTrustOverride(t *testing.T) {
	// Deliberately supply no resolution or socket functions. All of these
	// must fail before network access, even with an explicitly supplied pin.
	d := &dialer{}
	for _, tc := range []struct {
		host  string
		roots *x509.CertPool
	}{
		{"198.18.7.8:443", nil}, {"0.0.0.0:443", nil},
		{"[::ffff:198.19.1.2]:443", nil}, {official, x509.NewCertPool()}, {deviceEntry, x509.NewCertPool()},
	} {
		if _, _, err := d.dial(context.Background(), tc.host, tc.roots, web); err == nil {
			t.Fatal("accepted invalid entry or trust override")
		}
	}
}

func TestCancelledTLSAttemptClosesSocket(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	d := &dialer{connect: func(context.Context, string, string) (net.Conn, error) { return client, nil }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, _, err := d.dial(ctx, "127.0.0.1:443", nil, web); done <- err }()
	_ = server.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 4096)
	if _, err := server.Read(buf); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("dial error %v", err)
	}
	if _, err := server.Read(buf); err != io.EOF {
		t.Fatal("cancelled socket not closed", err)
	}
}

// The official name leads to the CDN. The server itself is reached by the
// built-in or advertised addresses, without a lookup, and named with its port.
func TestOfficialNameConnectsDirectlyFirst(t *testing.T) {
	if native.primary != "go.openfieldremote.com:443" || native.alias != "go.openfieldremote.com" ||
		native.direct != "go.openfieldremote.com:28787" || officialAddresses != "" && len(native.fallback) == 0 {
		t.Fatalf("official service: %q %q %q %v", native.primary, native.alias, native.direct, native.fallback)
	}
	const primary, direct = testHost + ":443", testHost + ":28787"
	for _, down := range []bool{false, true} {
		var calls, named, resets atomic.Int32
		want := direct
		if down {
			want = testHost
		}
		check := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if r.Host != want || r.Header.Get("Origin") != "https://"+want {
				t.Errorf("host %q, origin %q, want %q", r.Host, r.Header.Get("Origin"), want)
			}
			fmt.Fprint(w, "{}")
		})
		cert := certificate(t, testHost, time.Now().Add(time.Hour))
		server, cdn := tlsFront(t, cert, check, &resets), tlsFront(t, cert, check, nil)
		roots := x509.NewCertPool()
		roots.AddCert(server.Certificate())
		d := &dialer{
			primary: primary, alias: testHost, direct: direct, fallback: []string{testIP + ":28787"},
			lookup: func(context.Context, string) []netip.Addr { t.Error("looked up the CDN name"); return nil },
			resolve: func(context.Context, string, string, dnsmessage.Type) []netip.Addr {
				t.Error("resolved the CDN name")
				return nil
			},
			connect: func(ctx context.Context, network, addr string) (net.Conn, error) {
				target := server
				switch {
				case addr == testHost+":443":
					named.Add(1)
					target = cdn
				case addr != testIP+":28787":
					t.Errorf("unexpected dial: %s", addr)
					return nil, net.ErrClosed
				case down:
					return nil, net.ErrClosed
				}
				return (&net.Dialer{}).DialContext(ctx, network, target.Listener.Addr().String())
			},
		}
		tr := transport()
		u, _ := url.Parse("https://" + testHost + "/api/v1/fixture")
		for i := 1; i <= 2; i++ {
			resp, err := d.request(context.Background(), tr, roots, u, "", nil, web)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if calls.Load() != int32(i) {
				t.Fatalf("calls %d", calls.Load())
			}
		}
		tr.CloseIdleConnections()
		if resets.Load() != 0 || (named.Load() == 1) != down {
			t.Fatalf("server down %v: %d resets, %d CDN dials", down, resets.Load(), named.Load())
		}
	}
}

// The official name leads to the CDN, so its TURN port is reached at the
// built-in address and still verified under the name.
func TestOfficialTURNUsesKnownAddress(t *testing.T) {
	server := tlsFront(t, certificate(t, deviceEntry, time.Now().Add(time.Hour)), http.NotFoundHandler(), nil)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	d := &dialer{
		primary: official, alias: deviceEntry, direct: officialDirect, fallback: []string{testIP + ":28787"},
		lookup: func(context.Context, string) []netip.Addr { t.Error("looked up the CDN name"); return nil },
		resolve: func(context.Context, string, string, dnsmessage.Type) []netip.Addr {
			t.Error("resolved the CDN name")
			return nil
		},
		connect: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != testIP+":23480" {
				t.Errorf("unexpected dial: %s", addr)
				return nil, net.ErrClosed
			}
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		},
	}
	conn, authority, err := d.dial(context.Background(), deviceEntry+":23480", roots, turn)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if authority != deviceEntry+":23480" {
		t.Fatalf("authority %q", authority)
	}
}
