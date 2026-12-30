// Package turnserver embeds TURN for authenticated OpenFieldRemote sessions.
package turnserver

import (
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turnauth"
	"github.com/pion/logging"
	"github.com/pion/turn/v4"
)

const realm = "openfield"

type Config struct {
	PublicIP                   net.IP
	Listen, TLSListen, TLSHost string
	TLS                        *tls.Config
	MinPort, MaxPort           int
	UserAllocations            int
	UserBPS                    int64
	TTL                        time.Duration
	STUN                       []protocol.ICEServer
	// Logger receives allocation diagnostics without addresses or
	// credentials. Nil disables them.
	Logger *slog.Logger
}

type Server struct {
	config      Config
	urls        []string
	localIP     net.IP // endpoint used for same-node relay pairs
	mu          sync.Mutex
	closed      bool
	closers     []io.Closer
	streams     map[net.Conn]bool
	users       map[string]*budget
	credentials map[string]*credential
	ports       map[int]*relayPort
}

func bindAddress(address string, localOnly bool) (net.IP, string, error) {
	host, port, err := net.SplitHostPort(address)
	ip := net.ParseIP(host).To4()
	n, parseErr := strconv.ParseUint(port, 10, 16)
	if err != nil || parseErr != nil || n == 0 || host != "" && ip == nil || localOnly && !ip.Equal(net.IPv4(127, 0, 0, 1)) {
		return nil, "", errors.New("TURN requires an IPv4 bind address and nonzero port, with loopback-only listeners in local mode")
	}
	return ip, port, nil
}

func New(c Config) (*Server, error) {
	if !publicIPv4(c.PublicIP) && !c.PublicIP.Equal(net.IPv4(127, 0, 0, 1)) {
		return nil, errors.New("OPENFIELD_TURN_PUBLIC_IP must be a public IPv4 address or 127.0.0.1")
	}
	if c.MinPort < 1024 || c.MaxPort > 65535 || c.MaxPort <= c.MinPort ||
		c.UserAllocations < 1 || c.UserAllocations > 1024 || c.UserBPS < 64000 || c.UserBPS > 10000000000 ||
		c.TTL < turnauth.MinTTL || c.TTL > turnauth.MaxTTL {
		return nil, errors.New("invalid TURN relay port range, user quota, or TTL")
	}
	localIP, port, err := bindAddress(c.Listen, c.PublicIP.IsLoopback())
	if err != nil {
		return nil, err
	}
	if localIP == nil || localIP.IsUnspecified() {
		localIP = net.IPv4(127, 0, 0, 1)
	}
	addr := net.JoinHostPort(c.PublicIP.String(), port)
	urls := []string{"turn:" + addr + "?transport=udp", "turn:" + addr + "?transport=tcp"}
	if c.TLSListen != "" || c.TLSHost != "" {
		_, tlsPort, err := bindAddress(c.TLSListen, c.PublicIP.IsLoopback())
		if err != nil || c.TLS == nil || c.TLSHost == "" || len(c.TLSHost) > 253 || strings.ContainsAny(c.TLSHost, " \t\r\n/:?#@%") {
			return nil, errors.New("TURN TLS requires OPENFIELD_TURN_TLS_LISTEN, OPENFIELD_TURN_TLS_HOST and HTTPS certificates")
		}
		c.TLS = c.TLS.Clone()
		urls = append(urls, "turns:"+net.JoinHostPort(c.TLSHost, tlsPort)+"?transport=tcp")
	}
	count := len(urls)
	for _, server := range c.STUN {
		for _, u := range server.URLs {
			if server.Username != "" || server.Credential != "" || !(strings.HasPrefix(u, "stun:") || strings.HasPrefix(u, "stuns:")) {
				return nil, errors.New("only STUN URLs without credentials may accompany embedded TURN")
			}
			count++
		}
	}
	if len(c.STUN) >= 8 || count > 16 {
		return nil, errors.New("embedded TURN requires one ICE server slot and 2-3 URLs")
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Server{
		config: c, urls: urls, localIP: localIP,
		streams: make(map[net.Conn]bool), users: make(map[string]*budget),
		credentials: make(map[string]*credential), ports: make(map[int]*relayPort),
	}, nil
}

// SetLogger replaces Config.Logger. Call it before Start.
func (s *Server) SetLogger(l *slog.Logger) {
	if l != nil {
		s.config.Logger = l
	}
}

func (s *Server) Start() error {
	udp, err := net.ListenPacket("udp4", s.config.Listen)
	if err != nil {
		return err
	}
	if err := s.serve(udp, "udp"); err != nil {
		udp.Close()
		return err
	}
	s.closers = append(s.closers, udp)
	for _, address := range []string{s.config.Listen, s.config.TLSListen} {
		if address == "" {
			continue
		}
		listener, err := net.Listen("tcp4", address)
		if err != nil {
			s.Close()
			return err
		}
		transport := "tcp"
		if address == s.config.TLSListen {
			listener = tls.NewListener(listener, s.config.TLS)
			transport = "tls"
		}
		s.closers = append(s.closers, listener)
		go s.accept(listener, transport)
	}
	return nil
}

func (s *Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	var conns []net.Conn
	for conn := range s.streams {
		conns = append(conns, conn)
	}
	for _, cred := range s.credentials {
		cred.session.revokeLocked()
	}
	s.mu.Unlock()
	for _, c := range s.closers {
		_ = c.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *Server) accept(l net.Listener, transport string) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		// Bound unauthenticated handshakes independently of allocation quotas.
		if s.closed || len(s.streams) >= 512 {
			s.mu.Unlock()
			conn.Close()
			continue
		}
		s.streams[conn] = true
		s.mu.Unlock()
		c := &stream{Conn: conn, server: s, authDeadline: time.Now().Add(10 * time.Second)}
		if err := s.serve(c, transport); err != nil {
			c.Close()
		}
	}
}

func (s *Server) serve(c net.PacketConn, transport string) error {
	ep := &endpoint{PacketConn: c, server: s, transport: transport, bySource: make(map[string]*relayPort)}
	// One PacketConn per Pion server means one serial read loop, including
	// over TCP. Authentication and allocation are synchronous in that loop.
	// Never share the per-request grant across concurrent socket readers.
	_, err := turn.NewServer(turn.ServerConfig{
		Realm: realm, AuthHandler: ep.authenticate, InboundMTU: 2048,
		// Pion error messages may include usernames from the wire.
		LoggerFactory: &logging.DefaultLoggerFactory{Writer: io.Discard, DefaultLogLevel: logging.LogLevelDisabled},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: ep, RelayAddressGenerator: ep, PermissionHandler: ep.permit,
		}},
	})
	return err
}

func (s *Server) allowedPeer(ip net.IP) bool {
	if s.config.PublicIP.IsLoopback() {
		return ip.Equal(s.config.PublicIP)
	}
	return publicIPv4(ip)
}

var special = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func publicIPv4(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip.To4())
	if !ok || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, prefix := range special {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}
