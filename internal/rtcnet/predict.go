package rtcnet

import (
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/pion/stun/v3"
	"github.com/pion/transport/v3"
)

// Many home routers give one socket a new public port for every destination,
// usually the next free one. The port a peer learned from a STUN server is
// then never the port its checks come from, and ICE can only relay. Checks
// that stay unanswered are therefore repeated to the ports that follow. The
// peer has already opened one of them toward this socket, so its ICE agent
// receives an ordinary authenticated check, answers it and checks back from
// the real port, which ICE accepts as a peer reflexive candidate.
const (
	predictAfter  = 400 * time.Millisecond
	predictEvery  = 600 * time.Millisecond
	predictPorts  = 64
	predictRounds = 4
	// Bounds the work for one socket when a peer lists many addresses.
	predictTargets = 6
)

// predictor is shared by the sockets of one network. It remembers the STUN
// and TURN servers, whose neighboring ports are never worth a check.
type predictor struct {
	mu      sync.Mutex
	servers map[netip.Addr]bool
}

func (p *predictor) server(a netip.Addr) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.servers == nil {
		p.servers = make(map[netip.Addr]bool)
	}
	if len(p.servers) < 64 {
		p.servers[a] = true
	}
}

func (p *predictor) isServer(a netip.Addr) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.servers[a]
}

func (p *predictor) wrap(conn transport.UDPConn) transport.UDPConn {
	return &predictConn{UDPConn: conn, shared: p, targets: make(map[netip.AddrPort]*predictTarget), heard: make(map[netip.Addr]bool)}
}

type predictTarget struct {
	first, last time.Time
	rounds      int
}

type predictConn struct {
	transport.UDPConn
	shared *predictor

	mu      sync.Mutex
	targets map[netip.AddrPort]*predictTarget
	heard   map[netip.Addr]bool
	logged  bool
}

func udpAddrPort(a net.Addr) (netip.AddrPort, bool) {
	u, ok := a.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ip, ok := netip.AddrFromSlice(u.IP)
	return netip.AddrPortFrom(ip.Unmap(), uint16(u.Port)), ok
}

func (c *predictConn) WriteTo(b []byte, to net.Addr) (int, error) {
	n, err := c.UDPConn.WriteTo(b, to)
	if err == nil && stun.IsMessage(b) {
		if dst, ok := udpAddrPort(to); ok && dst.Addr().Is4() {
			c.predict(b, dst, time.Now())
		}
	}
	return n, err
}

func (c *predictConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, err := c.UDPConn.ReadFrom(b)
	if err == nil && stun.IsMessage(b[:n]) {
		if src, ok := udpAddrPort(from); ok && src.Addr().Is4() {
			c.mu.Lock()
			if len(c.targets) > 0 {
				c.heard[src.Addr()] = true
			}
			c.mu.Unlock()
		}
	}
	return n, from, err
}

func (c *predictConn) predict(b []byte, dst netip.AddrPort, now time.Time) {
	// The first two bytes hold the message type. Only a check names a user.
	if b[0] != 0 || b[1] != 1 {
		return
	}
	m := stun.Message{Raw: b}
	if m.Decode() != nil {
		return
	}
	if !m.Contains(stun.AttrUsername) {
		c.shared.server(dst.Addr())
		return
	}
	if ip := dst.Addr(); ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || c.shared.isServer(ip) {
		return
	}
	c.mu.Lock()
	t := c.targets[dst]
	if t == nil {
		if len(c.targets) < predictTargets {
			c.targets[dst] = &predictTarget{first: now}
		}
		c.mu.Unlock()
		return
	}
	if c.heard[dst.Addr()] || t.rounds >= predictRounds || now.Sub(t.first) < predictAfter || now.Sub(t.last) < predictEvery {
		c.mu.Unlock()
		return
	}
	// The peer's own checks and other devices behind its router use up ports
	// after the one it reported, so look a little further every second time.
	offset := 1 + t.rounds%2*predictPorts
	t.rounds++
	t.last = now
	log := !c.logged
	c.logged = true
	c.mu.Unlock()
	if log {
		slog.Default().Info("ICE port prediction started")
	}
	for i := 0; i < predictPorts; i++ {
		port := int(dst.Port()) + offset + i
		if port > 65535 {
			port -= 64512 // Continue at 1024.
		}
		if _, err := c.UDPConn.WriteTo(b, &net.UDPAddr{IP: dst.Addr().AsSlice(), Port: port}); err != nil {
			return
		}
	}
}
