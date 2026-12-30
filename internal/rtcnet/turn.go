package rtcnet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/entrydial"
	"github.com/pion/stun/v3"
	"github.com/pion/webrtc/v4"
)

// Pion ICE v4.0.10 calls the proxy hook for both turn:tcp and turns:tcp,
// passing only host:port, and uses the returned stream directly. Keep the
// authenticated URL schemes for this signaling connection, across ICE
// restarts. No credentials are retained. Unknown addresses fail closed.
type TURN struct {
	origin string
	roots  *x509.CertPool

	mu     sync.Mutex
	routes map[string]turnRoute
}

type turnRoute struct {
	secure     bool
	waitForUDP bool
	hint       string
	remote     *net.UDPAddr
}

func NewTURN(origin string, roots *x509.CertPool) *TURN {
	d := &TURN{routes: make(map[string]turnRoute)}
	if u, err := url.Parse(origin); err == nil && (u.Scheme == "https" || u.Scheme == "wss") {
		d.origin, d.roots = u.Hostname(), roots
	}
	return d
}

func (d *TURN) Bind(s *webrtc.SettingEngine) {
	s.SetICEProxyDialer(d)
	s.SetNet(&liveNet{turn: d})
}

// Register must precede installing each new ICE configuration. The embedded
// server sends its IP in the plain TURN URLs alongside the TLS hostname.
// The viewer splits a single ICE server into individual URL entries.
func (d *TURN) Register(servers []webrtc.ICEServer) {
	if d == nil { // callers using their own WebRTC API
		return
	}
	hints := make(map[string]string)
	var hasUDP bool
	type streamURL struct {
		u    *stun.URI
		user string
	}
	var streams []streamURL
	for _, s := range servers {
		for _, raw := range s.URLs {
			u, err := stun.ParseURI(raw)
			if err != nil || (u.Scheme != stun.SchemeTypeTURN && u.Scheme != stun.SchemeTypeTURNS) || u.Port < 1 || u.Port > 65535 {
				continue
			}
			ip := net.ParseIP(u.Host)
			if fakeIP(ip) {
				continue
			}
			if u.Scheme == stun.SchemeTypeTURN {
				hasUDP = hasUDP || u.Proto == stun.ProtoTypeUDP
				if s.Username != "" && ip.To4() != nil {
					hints[s.Username] = ip.String()
				}
			}
			if u.Proto == stun.ProtoTypeTCP {
				streams = append(streams, streamURL{u, s.Username})
			}
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, stream := range streams {
		u := stream.u
		address := u.Host + ":" + strconv.Itoa(u.Port) // Pion formats host:port this way.
		r, ok := d.routes[address]
		if !ok && len(d.routes) >= 1024 {
			continue
		}
		r.waitForUDP = hasUDP
		// A collision or late refresh must never downgrade a TLS endpoint.
		if u.Scheme == stun.SchemeTypeTURNS {
			r.secure = true
			if net.ParseIP(u.Host) == nil {
				r.hint = hints[stream.user]
			}
		}
		d.routes[address] = r
	}
}

func (d *TURN) route(address string) (turnRoute, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	r, ok := d.routes[address]
	return r, ok
}

func (d *TURN) Dial(network, address string) (net.Conn, error) {
	r, ok := d.route(address)
	if !ok || network != "tcp4" {
		return nil, errors.New("unknown TURN endpoint")
	}
	// Preserve the TURN/UDP head start only when gathering it.
	if r.waitForUDP {
		time.Sleep(turnUDPHeadStart)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if !r.secure {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	// An external provider uses system trust even for a pinned signaling
	// origin. Only the same hostname can inherit the user's leaf pin.
	var roots *x509.CertPool
	if strings.EqualFold(host, d.origin) {
		roots = d.roots
	}
	var conn net.Conn
	if r.hint != "" {
		attempt, stop := context.WithTimeout(ctx, time.Second)
		conn, _ = dialTURNHint(attempt, net.JoinHostPort(r.hint, port), host, roots)
		stop()
	}
	if conn == nil {
		conn, err = entrydial.DialTURN(ctx, address, roots)
		if err != nil {
			return nil, err
		}
	}
	// turn.NewClient resolves even an already connected STUNConn as UDP.
	// Give it the verified socket address, avoiding a second DNS lookup.
	remote := conn.RemoteAddr().(*net.TCPAddr)
	d.mu.Lock()
	r = d.routes[address]
	r.remote = &net.UDPAddr{IP: remote.IP, Port: remote.Port}
	d.routes[address] = r
	d.mu.Unlock()
	return conn, nil
}

func dialTURNHint(ctx context.Context, address, host string, roots *x509.CertPool) (net.Conn, error) {
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp4", address)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, entrydial.TLSConfig(host, roots))
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}
