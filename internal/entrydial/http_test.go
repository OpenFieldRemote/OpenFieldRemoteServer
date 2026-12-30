package entrydial

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestExchangeIsolatesTrustAndCachesVerifiedHints(t *testing.T) {
	var d dialer
	d.lookup = func(context.Context, string) []netip.Addr {
		ips := make([]netip.Addr, 64)
		for i := range ips {
			ips[i] = netip.AddrFrom4([4]byte{17, 2, 3, byte(i)})
		}
		return ips
	}
	d.resolve = func(ctx context.Context, _, _ string, typ dnsmessage.Type) []netip.Addr {
		return []netip.Addr{netip.MustParseAddr(testIP)}
	}
	var calls, dials atomic.Int32
	s := tlsFront(t, certificate(t, testHost, time.Now().Add(time.Hour)), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, `{"entryAddresses":["10.1.2.3:443","198.19.2.3:443","9.8.7.5:9876"]}`)
	}), nil)
	d.connect = func(ctx context.Context, n, addr string) (net.Conn, error) {
		if addr != testIP+":28787" {
			return nil, net.ErrClosed
		}
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, n, s.Listener.Addr().String())
	}
	dir := t.TempDir()
	d.cache.attach(testOrigin, dir)
	req := apiRequest{URL: "https://" + testOrigin + "/api/v1/server-info", Pin: s.Certificate().Raw}
	ctx := context.Background()
	if reply := d.exchange(ctx, req); reply.Status != 200 {
		t.Fatal("large polluted answer suppressed DoH")
	}
	files, _ := os.ReadDir(dir)
	if len(files) != 0 || len(d.cache.get(testOrigin).IPs) != 0 {
		t.Fatal("persisted an unconfirmed probe")
	}
	req.CacheDir = dir
	for i := 0; i < 2; i++ {
		if reply := d.exchange(ctx, req); reply.Status != 200 || !slices.Equal(reply.Leaf, req.Pin) {
			t.Fatal("pinned call failed")
		}
	}
	if dials.Load() != 2 || calls.Load() != 3 {
		t.Fatal("expected one probe and one pooled connection")
	}
	var fresh cache
	fresh.attach(testOrigin, dir)
	if !slices.Equal(fresh.get(testOrigin).IPs, []string{testIP + ":28787", "9.8.7.5:9876"}) {
		t.Fatal("verified hints missing or invalid")
	}
	if len(fresh.get(testHost+":443").IPs) != 0 {
		t.Fatal("cache crossed ports")
	}
	req.Pin = certificate(t, testHost, time.Now().Add(time.Hour)).Leaf.Raw
	req.Cookie = "fixture=ok"
	if reply := d.exchange(ctx, req); reply.Error != "pinMismatch" || calls.Load() != 3 {
		t.Fatal("reused connection across pin change")
	}
}

func TestLeafPoolDoesNotTrustOtherLeaves(t *testing.T) {
	// A self-signed user leaf may have CA=true. It still authorizes
	// exactly one certificate, never arbitrary certificates it signed.
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "fixture"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	child := certificate(t, testHost, time.Now().Add(time.Hour)).Leaf
	der, err = x509.CreateCertificate(rand.Reader, child, root, child.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	child, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if _, err = child.Verify(x509.VerifyOptions{Roots: roots, DNSName: testHost}); err != nil {
		t.Fatal("invalid fixture", err)
	}
	if _, err = child.Verify(x509.VerifyOptions{Roots: LeafPool(root), DNSName: testHost}); err == nil {
		t.Fatal("pin treated as trust anchor for others")
	}
}
