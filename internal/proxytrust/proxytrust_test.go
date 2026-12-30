package proxytrust

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseTrustedProxyRanges(t *testing.T) {
	resolver, err := Parse("127.0.0.1, 10.0.0.0/8, ::ffff:192.0.2.0/120, 10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if resolver.Count() != 3 {
		t.Fatalf("ranges=%d", resolver.Count())
	}
	for _, value := range []string{"10.0.0.0/99", "example.test", "127.0.0.1,", "fe80::1%lo0"} {
		if _, err := Parse(value); err == nil {
			t.Fatalf("invalid value %q was accepted", value)
		}
	}
	if resolver, err := Parse(""); err != nil || resolver.Count() != 0 {
		t.Fatalf("empty resolver=%+v err=%v", resolver, err)
	}
}

func TestUntrustedPeerCannotAssertForwardedSecurityOrAddress(t *testing.T) {
	resolver, err := Parse("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://remote.example.test/", nil)
	request.RemoteAddr = "203.0.113.9:42000"
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-For", "198.51.100.7")
	info := resolver.Resolve(request)
	if info.Secure || info.ClientIP != "203.0.113.9" || info.DirectPeerTrusted || info.LocalBypass ||
		info.ForwardedProtoStatus != StatusIgnored || info.ForwardedForStatus != StatusIgnored {
		t.Fatalf("info=%+v", info)
	}

	request.TLS = &tls.ConnectionState{}
	info = resolver.Resolve(request)
	if !info.Secure || info.SecureSource != SecureSourceTLS {
		t.Fatalf("TLS info=%+v", info)
	}
}

func TestTrustedPeerUsesStrictProtoAndRightToLeftAddressChain(t *testing.T) {
	resolver, err := Parse("10.0.0.0/8, 192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://remote.example.test/", nil)
	request.RemoteAddr = "10.1.2.3:42000"
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-For", "203.0.113.77, 198.51.100.9, 192.0.2.44")
	info := resolver.Resolve(request)
	if !info.Secure || info.SecureSource != SecureSourceForwarded || info.ClientIP != "198.51.100.9" ||
		info.ClientIPSource != ClientIPSourceForwarded || !info.DirectPeerTrusted || info.LocalBypass ||
		info.ForwardedProtoStatus != StatusAccepted || info.ForwardedForStatus != StatusAccepted {
		t.Fatalf("info=%+v", info)
	}

	request.Header.Set("X-Forwarded-Proto", "https,http")
	request.Header.Set("X-Forwarded-For", "not-an-ip")
	info = resolver.Resolve(request)
	if info.Secure || info.ClientIP != "10.1.2.3" || info.ForwardedProtoStatus != StatusInvalid || info.ForwardedForStatus != StatusInvalid {
		t.Fatalf("invalid info=%+v", info)
	}
}

func TestForwardedChainStopsAtFirstUntrustedHop(t *testing.T) {
	resolver, err := Parse("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://remote.example.test/", nil)
	request.RemoteAddr = "10.1.2.3:42000"
	request.Header.Set("X-Forwarded-For", "203.0.113.99, 198.51.100.20")
	info := resolver.Resolve(request)
	if info.ClientIP != "198.51.100.20" {
		t.Fatalf("client IP=%q info=%+v", info.ClientIP, info)
	}
}

func TestLoopbackBypassDoesNotApplyToTrustedProxy(t *testing.T) {
	unconfigured, _ := Parse("")
	request := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	request.RemoteAddr = "127.0.0.1:42000"
	if info := unconfigured.Resolve(request); !info.LocalBypass {
		t.Fatalf("direct loopback info=%+v", info)
	}
	request.Header.Set("X-Forwarded-Proto", "https")
	if info := unconfigured.Resolve(request); info.LocalBypass || info.Secure || info.ForwardedProtoStatus != StatusIgnored {
		t.Fatalf("untrusted forwarded loopback info=%+v", info)
	}
	request.Header.Del("X-Forwarded-Proto")

	trusted, _ := Parse("127.0.0.1")
	request.Header.Set("X-Forwarded-For", "198.51.100.30")
	if info := trusted.Resolve(request); info.LocalBypass || info.ClientIP != "198.51.100.30" {
		t.Fatalf("trusted loopback info=%+v", info)
	}
}

func TestForwardedHeadersAreBounded(t *testing.T) {
	resolver, _ := Parse("127.0.0.1")
	request := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	request.RemoteAddr = "127.0.0.1:42000"
	request.Header.Set("X-Forwarded-Proto", strings.Repeat("h", maximumHeaderBytes+1))
	request.Header.Set("X-Forwarded-For", strings.Repeat("1.1.1.1,", maximumForwardedHops)+"1.1.1.1")
	info := resolver.Resolve(request)
	if info.ForwardedProtoStatus != StatusInvalid || info.ForwardedForStatus != StatusInvalid {
		t.Fatalf("info=%+v", info)
	}
}
