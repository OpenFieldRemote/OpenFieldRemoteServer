package rtcnet

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/pion/stun/v3"
	"github.com/pion/webrtc/v4"
)

func TestHostFilters(t *testing.T) {
	for _, name := range []string{"utun3", "tun0", "TAP-Windows", "wg2", "ipsec1", "veth777", "awdl0"} {
		if usableInterface(name) {
			t.Errorf("unexpected interface %s", name)
		}
	}
	for _, name := range []string{"en0", "eth0", "rmnet_data1", "wlan0"} {
		if !usableInterface(name) {
			t.Errorf("missing interface %s", name)
		}
	}
	for _, ip := range []string{"198.18.0.0", "198.19.255.255", "::ffff:198.18.1.1", "fe80::1", "::", "127.0.0.1"} {
		if usableIP(net.ParseIP(ip)) {
			t.Errorf("unexpected host %s", ip)
		}
	}
	for _, ip := range []string{"192.168.1.1", "100.80.1.1", "198.20.0.1", "2001:db8::2", "fd00::10"} {
		if !usableIP(net.ParseIP(ip)) {
			t.Errorf("missing host %s", ip)
		}
	}
	for _, raw := range []string{"[2001:db8::1]:23478", "2001:db8::1:23478"} {
		a, err := new(liveNet).ResolveUDPAddr("udp6", raw)
		if err != nil || a.Port != 23478 || !a.IP.Equal(net.ParseIP("2001:db8::1")) {
			t.Error("IPv6 STUN resolution")
		}
	}
}

func fakeSTUN(t *testing.T, offset int) webrtc.ICEServer {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 512)
		for {
			n, addr, err := c.ReadFromUDP(b)
			if err != nil {
				return
			}
			var req stun.Message
			if stun.Decode(b[:n], &req) != nil {
				return
			}
			if offset < 0 {
				continue
			}
			port := addr.Port
			if offset > 0 {
				port = port%65535 + 1
			}
			msg, err := stun.Build(&req, stun.BindingSuccess, &stun.XORMappedAddress{IP: addr.IP, Port: port}, stun.Fingerprint)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDP(msg.Raw, addr)
		}
	}()
	return webrtc.ICEServer{URLs: []string{"stun:" + c.LocalAddr().String()}}
}

func TestCheck(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset int
		want   Report
	}{
		{"stable", 0, Report{"reachable", "stable", "observed"}},
		{"varies", 1, Report{"reachable", "varies", "observed"}},
		{"blocked", -1, Report{"no_response", "unknown", "unknown"}},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 650*time.Millisecond)
			defer cancel()
			got := Check(ctx, []webrtc.ICEServer{fakeSTUN(t, min(0, tc.offset)), fakeSTUN(t, tc.offset)})
			// Either probe can win. Only the unmodified loopback mapping
			// names our real socket and is eligible for the hairpin test.
			if tc.offset == 1 && got.Hairpin == "unknown" {
				tc.want.Hairpin = "unknown"
			}
			if !got.Valid() || got != tc.want {
				t.Errorf("result %+v", got)
			}
		})
	}
	if got := Check(context.Background(), nil); got.UDP != "unknown" || !got.Valid() {
		t.Fatal("absence of STUN treated as blocked")
	}
	if (Report{UDP: "private data", Mapping: "stable", Hairpin: "observed"}).Valid() {
		t.Fatal("free-form report accepted")
	}
}
