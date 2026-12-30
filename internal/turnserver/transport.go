package turnserver

import (
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/pion/stun/v3"
)

// stream converts TCP or TLS to a bounded sequence of STUN and ChannelData
// packets (RFC 8656 §12.5). Reject oversize frames before buffering a body.
type stream struct {
	net.Conn
	server       *Server
	allocated    bool // changed by the request reader only
	authDeadline time.Time
}

func (c *stream) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.readFrame(b)
	if err != nil {
		c.Close()
	}
	return n, c.RemoteAddr(), err
}

func (c *stream) readFrame(b []byte) (int, error) {
	deadline := c.authDeadline
	if c.allocated {
		deadline = time.Now().Add(6 * time.Minute)
	}
	if err := c.SetReadDeadline(deadline); err != nil {
		return 0, err
	}
	if len(b) < 4 {
		return 0, io.ErrShortBuffer
	}
	if _, err := io.ReadFull(c.Conn, b[:4]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	switch b[0] >> 6 {
	case 0:
		n += 20
	case 1:
		n = 4 + (n+3)&^3
	default:
		return 0, errors.New("invalid TURN framing")
	}
	if n >= len(b) || n%4 != 0 {
		return 0, errors.New("invalid TURN packet size")
	}
	_, err := io.ReadFull(c.Conn, b[4:n])
	return n, err
}

func (c *stream) WriteTo(p []byte, _ net.Addr) (int, error) {
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return c.Write(p)
}

func (c *stream) Close() error {
	c.server.mu.Lock()
	delete(c.server.streams, c.Conn)
	c.server.mu.Unlock()
	return c.Conn.Close()
}

// endpoint is private to a single Pion read loop. Pion v4.0.0 calls
// Authenticate and AllocatePacketConn synchronously but does not pass the
// username to the latter. Discard the grant before reading the next request.
type endpoint struct {
	net.PacketConn
	server    *Server
	transport string                // udp, tcp or tls; for diagnostics only
	bySource  map[string]*relayPort // guarded by Server.mu
	current   *credential
	source    string
	window    time.Time
	count     int
	requests  map[netip.Addr]int
}

func (e *endpoint) ReadFrom(b []byte) (int, net.Addr, error) {
	e.current = nil
	for {
		n, addr, err := e.PacketConn.ReadFrom(b)
		if err != nil {
			return 0, nil, err
		}
		if n < 4 || n >= len(b) {
			continue
		}
		// Bound unauthenticated UDP challenge traffic. ChannelData and
		// Send indications cannot forward without an existing allocation.
		if b[0]>>6 == 0 {
			if n < 20 || n%4 != 0 || !stun.IsMessage(b[:n]) || int(binary.BigEndian.Uint16(b[2:4]))+20 != n {
				continue
			}
			var typ stun.MessageType
			typ.ReadValue(binary.BigEndian.Uint16(b))
			if typ.Class == stun.ClassRequest {
				now := time.Now()
				if now.Sub(e.window) >= time.Second {
					e.window, e.count = now, 0
					clear(e.requests)
				}
				if e.count >= 512 {
					continue
				}
				if udp, ok := addr.(*net.UDPAddr); ok {
					ip := udp.AddrPort().Addr()
					if e.requests == nil {
						e.requests = make(map[netip.Addr]int)
					}
					if e.requests[ip] >= 64 {
						continue
					}
					e.requests[ip]++
				}
				e.count++
			}
		}
		return n, addr, nil
	}
}

// Only bill relayed data after Pion has checked permissions, not unsolicited
// packets addressed to a relay port or negotiation responses.
func (e *endpoint) WriteTo(b []byte, addr net.Addr) (int, error) {
	if len(b) >= 4 && (b[0]>>6 == 1 || binary.BigEndian.Uint16(b) == stun.NewType(stun.MethodData, stun.ClassIndication).Value()) {
		e.server.mu.Lock()
		p := e.bySource[addr.String()]
		e.server.mu.Unlock()
		if p == nil || !p.charge(len(b)) {
			return len(b), nil
		}
	}
	return e.PacketConn.WriteTo(b, addr)
}

func (e *endpoint) authenticate(username, r string, src net.Addr) ([]byte, bool) {
	s := e.server
	s.mu.Lock()
	defer s.mu.Unlock()
	cred := s.credentials[username]
	if r != realm || cred == nil || time.Now().Unix() >= cred.session.expires {
		reason := "unknown_credential"
		if cred != nil {
			reason = "expired"
		}
		s.config.Logger.Info("TURN authentication refused", "reason", reason, "transport", e.transport)
		return nil, false
	}
	source := src.String()
	if existing := e.bySource[source]; existing != nil && existing.cred != cred {
		s.config.Logger.Info("TURN authentication refused", "reason", "source_bound_to_other_credential", "transport", e.transport, "role", cred.role())
		return nil, false
	}
	e.current, e.source = cred, source
	return cred.key, true
}

// Limit distinct permissions for the lifetime of an allocation. This is
// called only by Pion after it has authenticated the request.
//
// Permissions only decide which peers may send to the client. The relay
// never exchanges data with a forbidden peer (private, loopback, metadata,
// CGNAT, ...): relayPort.WriteTo and ReadFrom drop it. A permission for such
// a peer is therefore granted as a no-op instead of refused. Refusing it made
// Pion's TURN client repeat CreatePermission synchronously on every ICE check
// toward the peer's host candidates, stalling relay-to-relay checks on both
// ends by one round trip per unreachable remote candidate.
func (e *endpoint) permit(src net.Addr, ip net.IP) bool {
	s := e.server
	s.mu.Lock()
	defer s.mu.Unlock()
	p := e.bySource[src.String()]
	if p == nil || e.current != p.cred {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip.To4())
	if !ok {
		return false
	}
	if _, known := p.peers[addr]; !known && len(p.peers) >= 64 {
		return false
	}
	if p.peers == nil {
		p.peers = make(map[netip.Addr]bool)
	}
	p.peers[addr] = s.allowedPeer(ip)
	return true
}

func (*endpoint) Validate() error { return nil }
func (*endpoint) AllocateConn(string, int) (net.Conn, net.Addr, error) {
	return nil, nil, errors.New("TCP peer allocation unsupported")
}

func (e *endpoint) AllocatePacketConn(network string, requested int) (net.PacketConn, net.Addr, error) {
	s := e.server
	s.mu.Lock()
	defer s.mu.Unlock()
	cred, c := e.current, s.config
	refuse := ""
	switch {
	case network != "udp4":
		refuse = "unsupported_network"
	case cred == nil || s.closed || s.credentials[cred.ice.Username] != cred:
		refuse = "unauthorized"
	case time.Now().Unix() >= cred.session.expires:
		refuse = "expired"
	case e.bySource[e.source] != nil:
		refuse = "source_already_allocated"
	case cred.session.budget.allocations >= c.UserAllocations:
		refuse = "user_allocation_quota"
	}
	if refuse != "" {
		c.Logger.Info("TURN allocation refused", "reason", refuse, "transport", e.transport, "role", cred.role())
		return nil, nil, errors.New("TURN authorization or allocation quota")
	}
	span := c.MaxPort - c.MinPort + 1
	start := rand.Intn(span) // port selection only, never used for authentication
	host, _, _ := net.SplitHostPort(c.Listen)
	for i := 0; i < min(span, 128); i++ {
		port := c.MinPort + (start+i)%span
		if requested != 0 {
			if requested < c.MinPort || requested > c.MaxPort || i > 0 {
				break
			}
			port = requested
		}
		if s.ports[port] != nil {
			continue
		}
		socket, err := net.ListenPacket("udp4", net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			continue
		}
		p := &relayPort{PacketConn: socket, endpoint: e, source: e.source, port: port, cred: cred, budget: cred.session.budget, opened: time.Now()}
		p.budget.allocations++
		e.bySource[e.source] = p
		s.ports[port] = p
		if tcp, ok := e.PacketConn.(*stream); ok {
			tcp.allocated = true
		}
		c.Logger.Info("TURN allocation created", "transport", e.transport, "role", cred.role(), "relay_port", port,
			"user_allocations", p.budget.allocations)
		return p, &net.UDPAddr{IP: c.PublicIP, Port: port}, nil
	}
	c.Logger.Info("TURN allocation refused", "reason", "relay_ports_exhausted", "transport", e.transport, "role", cred.role())
	return nil, nil, errors.New("TURN relay ports exhausted")
}

type relayPort struct {
	net.PacketConn
	endpoint *endpoint
	cred     *credential
	budget   *budget
	port     int
	source   string
	peers    map[netip.Addr]bool
	opened   time.Time
}

func (p *relayPort) Close() error {
	s := p.endpoint.server
	s.mu.Lock()
	defer s.mu.Unlock()
	return p.closeLocked()
}

func (p *relayPort) closeLocked() error {
	s := p.endpoint.server
	if s.ports[p.port] != p {
		return nil
	}
	delete(s.ports, p.port)
	delete(p.endpoint.bySource, p.source)
	p.budget.allocations--
	routable := 0
	for _, allowed := range p.peers {
		if allowed {
			routable++
		}
	}
	s.config.Logger.Info("TURN allocation released", "transport", p.endpoint.transport, "role", p.cred.role(), "relay_port", p.port,
		"peers", len(p.peers), "routable_peers", routable, "lifetime_ms", time.Since(p.opened).Milliseconds())
	return p.PacketConn.Close()
}

// Cloud NAT may not support sending from the instance to its own public IP.
// Loop only to a live opposite allocation in this session, restoring public
// addresses on receipt before Pion checks TURN permissions. Charge this once
// on output to the destination client.
func (p *relayPort) partner(port int) bool {
	s := p.endpoint.server
	s.mu.Lock()
	defer s.mu.Unlock()
	other := s.ports[port]
	return other != nil && other.cred != p.cred && other.cred.session == p.cred.session
}

func (p *relayPort) WriteTo(b []byte, addr net.Addr) (int, error) {
	s := p.endpoint.server
	dst, ok := addr.(*net.UDPAddr)
	if !ok || !s.allowedPeer(dst.IP) || dst.Port < 1024 {
		return len(b), nil
	}
	if dst.IP.Equal(s.config.PublicIP) {
		if !p.partner(dst.Port) {
			return len(b), nil
		}
		return p.PacketConn.WriteTo(b, &net.UDPAddr{IP: s.localIP, Port: dst.Port})
	}
	if !p.charge(len(b)) {
		return len(b), nil
	}
	return p.PacketConn.WriteTo(b, addr)
}

func (p *relayPort) ReadFrom(b []byte) (int, net.Addr, error) {
	s := p.endpoint.server
	for {
		n, addr, err := p.PacketConn.ReadFrom(b)
		if err != nil {
			return 0, nil, err
		}
		src := addr.(*net.UDPAddr)
		if src.IP.Equal(s.localIP) {
			if !p.partner(src.Port) {
				continue
			}
			addr = &net.UDPAddr{IP: s.config.PublicIP, Port: src.Port}
		} else if src.IP.Equal(s.config.PublicIP) || !s.allowedPeer(src.IP) {
			continue
		}
		return n, addr, nil
	}
}

// role names the session endpoint for diagnostics. Callers hold Server.mu.
func (c *credential) role() string {
	switch {
	case c == nil:
		return "unknown"
	case c.session.agent == c:
		return "agent"
	case c.session.viewer == c:
		return "viewer"
	}
	return "revoked"
}
