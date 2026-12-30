package portmap

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"testing"
	"time"
)

const fixturePort = 43001

// Keep all three protocols on an ephemeral loopback socket. No multicast
// or live network traffic is involved.
func fixture(t *testing.T, reply func([]byte) []byte) mapper {
	t.Helper()
	ip := net.IPv4(127, 0, 0, 1)
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { socket.Close(); <-done })
	go func() {
		defer close(done)
		b := make([]byte, 4096)
		for {
			n, address, err := socket.ReadFromUDP(b)
			if err != nil {
				return
			}
			if out := reply(b[:n]); len(out) > 0 {
				socket.WriteToUDP(out, address)
			}
		}
	}()
	gateway := *socket.LocalAddr().(*net.UDPAddr)
	return mapper{local: net.UDPAddr{IP: ip, Port: fixturePort}, gateway: gateway, search: gateway}
}

func awaitChange(t *testing.T, changes chan uint32, seconds uint32) {
	t.Helper()
	select {
	case got := <-changes:
		if got != seconds {
			t.Fatalf("lease changed to %d, want %d", got, seconds)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for lease %d", seconds)
	}
}

func TestUDPGateway(t *testing.T) {
	for _, proto := range []string{"PCP", "NAT-PMP"} {
		t.Run(proto, func(t *testing.T) {
			changes := make(chan uint32, 8)
			var nonce []byte
			var renewed bool
			public := net.IPv4(203, 0, 113, 77)
			m := fixture(t, func(req []byte) []byte {
				if proto == "PCP" && req[0] == 2 {
					if !net.IP(req[8:24]).Equal(net.IPv4(127, 0, 0, 1)) {
						t.Error("PCP client IP")
					}
					out := bytes.Clone(req)
					out[1] |= 128
					if len(req) == 24 && req[1] == 0 {
						return out
					}
					if len(req) != 60 || req[1] != 1 || req[36] != 17 || binary.BigEndian.Uint16(req[40:]) != fixturePort {
						t.Error("invalid PCP MAP request")
						return nil
					}
					if nonce == nil {
						nonce = bytes.Clone(req[24:36])
					}
					if !bytes.Equal(req[24:36], nonce) || bytes.Equal(nonce, make([]byte, 12)) {
						t.Error("invalid PCP mapping nonce")
					}
					ttl := binary.BigEndian.Uint32(req[4:])
					changes <- ttl
					if ttl == 0 {
						if !bytes.Equal(req[42:], make([]byte, 18)) {
							t.Error("delete suggested external mapping must be zero")
						}
					} else {
						if renewed && (binary.BigEndian.Uint16(req[42:]) != 54321 || !net.IP(req[44:60]).Equal(public)) {
							t.Error("renewal did not suggest the assigned endpoint")
						}
						binary.BigEndian.PutUint32(out[4:], 1)
						binary.BigEndian.PutUint16(out[42:], 54321)
						copy(out[44:], public)
						renewed = true
					}
					return out
				}
				if proto == "NAT-PMP" && req[0] == 0 {
					if bytes.Equal(req, []byte{0, 0}) {
						return append([]byte{0, 128, 0, 0, 0, 0, 0, 1}, public.To4()...)
					}
					if len(req) != 12 || req[1] != 1 || binary.BigEndian.Uint16(req[4:]) != fixturePort {
						t.Error("invalid PMP map request")
						return nil
					}
					out := make([]byte, 16)
					out[1] = 129
					binary.BigEndian.PutUint16(out[8:], fixturePort)
					ttl := binary.BigEndian.Uint32(req[8:])
					changes <- ttl
					suggested := binary.BigEndian.Uint16(req[6:])
					if ttl == 0 {
						if suggested != 0 {
							t.Error("PMP delete must use external port zero")
						}
					} else {
						if renewed && suggested != 54321 {
							t.Error("renewal did not suggest the assigned external port")
						}
						binary.BigEndian.PutUint32(out[12:], 1)
						binary.BigEndian.PutUint16(out[10:], 54321)
						renewed = true
					}
					return out
				}
				return nil
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			mapping, err := m.acquire(ctx)
			if err != nil || !mapping.Addr.IP.Equal(public) || mapping.Addr.Port != 54321 {
				t.Fatalf("mapped %v, %v", mapping, err)
			}
			awaitChange(t, changes, leaseSeconds)
			awaitChange(t, changes, leaseSeconds)
			cancel()
			awaitChange(t, changes, 0)
		})
	}
}

func TestIgnoreMalformedGatewayReplies(t *testing.T) {
	for _, mutation := range []string{"nonce", "opcode", "version", "error", "length", "internal", "protocol"} {
		t.Run(mutation, func(t *testing.T) {
			m := fixture(t, func(req []byte) []byte {
				req[1] |= 128
				if len(req) == 60 {
					switch mutation {
					case "nonce":
						req[24]++
					case "opcode":
						req[1]++
					case "version":
						req[0]++
					case "error":
						req[3]++
					case "length":
						return req[:59]
					case "internal":
						req[40]++
					case "protocol":
						req[36]++
					}
				}
				return req
			})
			pcp, err := m.pcp(context.Background())
			if err != nil {
				t.Fatal("PCP discovery failed")
			}
			if _, _, err := request(pcp.change, leaseSeconds); err == nil {
				t.Fatal("accepted malformed PCP response")
			}
		})
	}
}

func TestGatewayBounds(t *testing.T) {
	m := mapper{gateway: net.UDPAddr{IP: net.IPv4(192, 168, 1, 1)}}
	base, _ := url.Parse("http://192.168.1.1/igd.xml")
	for _, target := range []string{"//192.168.1.2/control", "https://192.168.1.1/", "http://gateway.local/", "http://user@192.168.1.1/", "http://127.0.0.1/", "http://192.168.1.1.example.org/"} {
		doc := fmt.Sprintf(`<service><serviceType>%s</serviceType><controlURL>%s</controlURL></service>`, serviceType, target)
		if _, err := m.services([]byte(doc), base); err == nil {
			t.Errorf("accepted %s", target)
		}
	}
	for _, ip := range []string{"100.64.0.1", "100.127.255.254", "198.18.0.1", "198.19.255.1", "10.1.1.1", "192.168.1.1", "127.0.0.1", "::1", "0.0.0.0", "240.0.0.1", "224.0.0.1", "169.254.1.1"} {
		if publicIPv4(netip.MustParseAddr(ip)) {
			t.Errorf("accepted %s", ip)
		}
	}
}

func TestCanceledAndDisabled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	t.Setenv("OPENFIELD_PORTMAP", "0")
	if _, err := Map(ctx, &net.UDPAddr{IP: net.IPv4(192, 168, 1, 10), Port: fixturePort}); err == nil {
		t.Fatal("disabled mapping succeeded")
	}
	m := fixture(t, func([]byte) []byte { return nil })
	time.AfterFunc(10*time.Millisecond, cancel)
	start := time.Now()
	if _, err := m.acquire(ctx); err == nil || time.Since(start) > time.Second {
		t.Fatal("did not cancel discovery promptly")
	}
}

func TestCancelDuringAddReleasesLease(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changes := make(chan uint32, 4)
	m := fixture(t, func(req []byte) []byte {
		if bytes.Equal(req, []byte{0, 0}) {
			return []byte{0, 128, 0, 0, 0, 0, 0, 1, 203, 0, 113, 77}
		}
		if len(req) != 12 || req[0] != 0 || req[1] != 1 {
			return nil
		}
		cancel()
		changes <- binary.BigEndian.Uint32(req[8:])
		return append([]byte{0, 129, 0, 0, 0, 0, 0, 1}, req[4:12]...)
	})
	if _, err := m.acquire(ctx); err == nil {
		t.Fatal("acquired a canceled lease")
	}
	awaitChange(t, changes, leaseSeconds)
	awaitChange(t, changes, 0)
}
