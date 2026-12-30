package portmap

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"time"
)

// PCP and NAT-PMP both use UDP 5351. The connected socket accepts replies
// only from our gateway. Both protocols put the response bit in byte 1 and
// the result code in byte 3 (NAT-PMP also uses byte 2).
func (m mapper) exchange(ctx context.Context, b []byte, minLength int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: m.local.IP}, &m.gateway)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(exchangeTimeout)); err != nil {
		return nil, err
	}
	if _, err := conn.Write(b); err != nil {
		return nil, err
	}
	response := make([]byte, 1100)
	n, err := conn.Read(response)
	if err != nil || n < minLength || response[0] != b[0] || response[1] != b[1]|128 ||
		response[3] != 0 || (b[0] == 0 && response[2] != 0) {
		return nil, errUnavailable
	}
	return response[:n], nil
}

// RFC 6886, sections 3.2–3.4. Discover the public address first, then map
// only the bound UDP port. The router may choose a different external port.
func (m mapper) pmp(ctx context.Context) (*method, error) {
	resp, err := m.exchange(ctx, []byte{0, 0}, 12)
	if err != nil || len(resp) != 12 {
		return nil, errUnavailable
	}
	ip := netip.AddrFrom4([4]byte(resp[8:12]))
	if !publicIPv4(ip) {
		return nil, ErrNotPublic
	}
	internal := uint16(m.local.Port)
	external := internal
	return &method{name: "natpmp", lease: leaseSeconds, change: func(ctx context.Context, seconds uint32) (netip.AddrPort, time.Duration, error) {
		req := make([]byte, 12)
		req[1] = 1
		binary.BigEndian.PutUint16(req[4:], internal)
		if seconds != 0 {
			binary.BigEndian.PutUint16(req[6:], external)
		}
		binary.BigEndian.PutUint32(req[8:], seconds)
		resp, err := m.exchange(ctx, req, 16)
		if err != nil || len(resp) != 16 || binary.BigEndian.Uint16(resp[8:]) != internal {
			return netip.AddrPort{}, 0, errUnavailable
		}
		external = binary.BigEndian.Uint16(resp[10:])
		return netip.AddrPortFrom(ip, external), time.Duration(binary.BigEndian.Uint32(resp[12:])) * time.Second, nil
	}}, nil
}

// RFC 6887, ANNOUNCE and MAP. Use a distinct random nonce for each mapping,
// retaining it for renewals and deletion. IPv4 addresses use IPv4-mapped IPv6.
func (m mapper) pcp(ctx context.Context) (*method, error) {
	req := make([]byte, 60)
	req[0] = 2
	copy(req[8:24], m.local.IP.To16())
	if _, err := m.exchange(ctx, req[:24], 24); err != nil {
		return nil, errUnavailable
	}
	if _, err := rand.Read(req[24:36]); err != nil {
		return nil, errUnavailable
	}
	req[1], req[36] = 1, 17 // MAP, UDP
	binary.BigEndian.PutUint16(req[40:], uint16(m.local.Port))
	return &method{name: "pcp", lease: leaseSeconds, change: func(ctx context.Context, seconds uint32) (netip.AddrPort, time.Duration, error) {
		binary.BigEndian.PutUint32(req[4:], seconds)
		if seconds == 0 {
			clear(req[42:])
		}
		resp, err := m.exchange(ctx, req, 60)
		if err != nil || !bytes.Equal(req[24:37], resp[24:37]) || !bytes.Equal(req[40:42], resp[40:42]) {
			return netip.AddrPort{}, 0, errUnavailable
		}
		copy(req[42:], resp[42:60])
		ip := netip.AddrFrom16([16]byte(resp[44:60])).Unmap()
		external := binary.BigEndian.Uint16(resp[42:])
		return netip.AddrPortFrom(ip, external), time.Duration(binary.BigEndian.Uint32(resp[4:])) * time.Second, nil
	}}, nil
}
