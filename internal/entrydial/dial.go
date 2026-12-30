package entrydial

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// The official service. Its name leads to the CDN, which reaches the
	// same API. Clients connect to the server itself first, by the addresses
	// that are built in or listed in its server-info reply. Browsers opening
	// the name are sent to the website.
	deviceEntry = "go.openfieldremote.com"
	official    = deviceEntry + ":443"
	// The authority on a direct connection to the same service.
	officialDirect = deviceEntry + ":28787"
	aliasDelay     = 1500 * time.Millisecond
)

// Override (including an empty list) via -ldflags -X at build time.
var officialAddresses string

type dialer struct {
	refresh        sync.Once
	cache          cache
	lookup         func(context.Context, string) []netip.Addr
	resolve        func(context.Context, string, string, dnsmessage.Type) []netip.Addr
	connect        func(context.Context, string, string) (net.Conn, error)
	primary, alias string
	// direct replaces the primary's authority on a direct connection. It
	// also marks a primary whose own name leads to the alias, not the server.
	direct   string
	fallback []string
}

var native = &dialer{
	lookup: system, resolve: doh, connect: (&net.Dialer{Timeout: 4 * time.Second}).DialContext,
	primary: official, alias: deviceEntry, direct: officialDirect, fallback: Addresses(strings.Split(officialAddresses, ",")),
}

func address(authority string) string {
	if h, p, err := net.SplitHostPort(authority); err == nil {
		return net.JoinHostPort(strings.ToLower(h), p)
	}
	return net.JoinHostPort(strings.ToLower(strings.Trim(authority, "[]")), "443")
}

// Dial returns the verified socket and the HTTP authority to put on it.
// Only the built-in official pair may change authority. Never derive a
// hostname or an alias from a resolver answer or a server-info response.
func Dial(ctx context.Context, authority string, roots *x509.CertPool) (net.Conn, string, error) {
	return native.dial(ctx, authority, roots, web)
}

// DialTURN uses the same address race but never an HTTP alias or alternate port.
func DialTURN(ctx context.Context, addr string, roots *x509.CertPool) (net.Conn, error) {
	conn, _, err := native.dial(ctx, addr, roots, turn)
	return conn, err
}

type purpose int

const (
	web   purpose = iota
	probe         // no unconfirmed winner or hints may reach the shared cache
	turn
)

type result struct {
	conn  *tls.Conn
	err   error
	ip    string
	alias bool
	ips   []netip.Addr
}

// A literal LAN server or explicitly local name is a deliberate choice.
// Never send local names to public resolvers. DNS for public names is
// untrusted even if the system and every DoH service agree.
func localName(host string) bool {
	host = strings.TrimSuffix(host, ".")
	return !strings.Contains(host, ".") || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".home.arpa")
}

func localIP(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

func (d *dialer) dial(parent context.Context, authority string, roots *x509.CertPool, use purpose) (net.Conn, string, error) {
	key := address(authority)
	host, port, err := net.SplitHostPort(key)
	if err != nil || host == "" || port == "" {
		return nil, "", errors.New("invalid entry address")
	}
	if roots != nil && (key == official) {
		return nil, "", errors.New("official entries require system trust")
	}
	ctx, cancel := context.WithTimeout(parent, 9*time.Second)
	defer cancel()
	local := localName(host)
	// The official name leads to the CDN, which does not carry TURN.
	officialTURN := use == turn && d.direct != "" && host == deviceEntry
	literal, ipErr := netip.ParseAddr(host)
	officialService := use != turn && key == d.primary && d.alias != ""
	var cached record
	if use != turn && !local && ipErr != nil {
		cached = d.cache.get(key)
	}

	// A single coordinator deduplicates addresses and chooses the first
	// authenticated TLS result. Losers never see HTTP or WebSocket bytes.
	results := make(chan result)
	pending := 0
	start := func(delay time.Duration, f func() result) {
		pending++
		go func() {
			if delay > 0 {
				timer := time.NewTimer(delay)
				defer timer.Stop()
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
				}
			}
			r := f()
			select {
			case results <- r:
			case <-ctx.Done():
				if r.conn != nil {
					_ = r.conn.Close()
				}
			}
		}()
	}
	seen := make(map[string]bool)
	attempt := func(addr string, delay time.Duration) {
		if seen[addr] {
			return
		}
		seen[addr] = true
		start(delay, func() result {
			raw, e := d.connect(ctx, "tcp", addr)
			if e != nil {
				return result{err: e}
			}
			c, e := handshake(ctx, raw, TLSConfig(host, roots))
			return result{conn: c, err: e, ip: addr}
		})
	}
	headStart := time.Duration(0)
	if officialService {
		delay := aliasDelay
		if cached.Alias {
			delay = 0
			headStart = 75 * time.Millisecond
		}
		start(delay, func() result {
			// The device entry is a separate, fixed virtual host. Use the
			// normal name-based TLS path for its virtual-host certificate.
			dest := address(d.alias)
			name, _, _ := net.SplitHostPort(dest)
			raw, e := d.connect(ctx, "tcp", dest)
			if e != nil {
				return result{err: e}
			}
			c, e := handshake(ctx, raw, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: name, RootCAs: roots})
			return result{conn: c, err: e, alias: true}
		})
	}
	if ipErr == nil {
		if !public(literal) && !localIP(literal) {
			return nil, "", errors.New("invalid entry IP")
		}
		attempt(net.JoinHostPort(literal.String(), port), 0)
	} else {
		for i, addr := range cached.IPs {
			attempt(addr, headStart+time.Duration(i)*60*time.Millisecond)
		}
		if len(cached.IPs) > 0 {
			headStart = 75 * time.Millisecond
		}
		named := !officialTURN && (!officialService || d.direct == "")
		if named {
			start(0, func() result { return result{ips: d.lookup(ctx, host)} })
		}
		if !local && named {
			for i, server := range resolvers {
				server := server
				for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
					typ := typ
					delay := headStart + time.Duration(50+100*i)*time.Millisecond
					if typ == dnsmessage.TypeAAAA {
						delay += 50 * time.Millisecond
					}
					start(delay, func() result { return result{ips: d.resolve(ctx, server, host, typ)} })
				}
			}
		}
		if officialTURN {
			known := append(append([]string(nil), d.cache.get(d.primary).IPs...), d.fallback...)
			for i, addr := range known {
				if ip, _, e := net.SplitHostPort(addr); e == nil {
					attempt(net.JoinHostPort(ip, port), time.Duration(i)*60*time.Millisecond)
				}
			}
		}
		if officialService {
			for i, addr := range d.fallback {
				attempt(addr, headStart+time.Duration(25+i*60)*time.Millisecond)
			}
		}
	}
	last := errors.New("no usable entry address")
	var trust *trustError
	for pending > 0 {
		select {
		case <-ctx.Done():
			if trust != nil && parent.Err() == nil {
				return nil, "", trust
			}
			return nil, "", ctx.Err()
		case r := <-results:
			pending--
			if r.conn != nil {
				if ctx.Err() != nil {
					_ = r.conn.Close()
					return nil, "", ctx.Err()
				}
				cancel()
				if use == web && ipErr != nil && !local {
					d.cache.remember(key, r.ip, r.alias, nil)
				}
				if r.alias {
					authority = d.alias
				} else if officialService && d.direct != "" {
					authority = d.direct
				}
				return r.conn, authority, nil
			}
			if r.err != nil {
				last = r.err
				if trust == nil {
					errors.As(r.err, &trust)
				}
			}
			delay := headStart
			// Bound each source separately: a polluted system answer must
			// not exhaust the budget for an independent resolver or family.
			var ipv4, ipv6 int
			for _, ip := range r.ips {
				ip = ip.Unmap()
				if !public(ip) && !(local && localIP(ip)) {
					continue
				}
				if ip.Is4() {
					ipv4++
					if ipv4 > 2 {
						continue
					}
				} else {
					ipv6++
					if ipv6 > 2 {
						continue
					}
				}
				attempt(net.JoinHostPort(ip.String(), port), delay)
				delay += 60 * time.Millisecond
			}
		}
	}
	if trust != nil {
		return nil, "", trust
	}
	return nil, "", last
}
