// Package proxytrust derives a bounded, request-scoped network view from the
// direct TCP peer and explicitly configured reverse-proxy ranges. Forwarded
// headers are ignored unless the direct peer is trusted.
package proxytrust

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

const (
	maximumTrustedRanges = 64
	maximumHeaderBytes   = 4096
	maximumForwardedHops = 32

	StatusAbsent   = "absent"
	StatusAccepted = "accepted"
	StatusIgnored  = "ignored"
	StatusInvalid  = "invalid"

	SecureSourceNone      = "none"
	SecureSourceTLS       = "tls"
	SecureSourceForwarded = "forwarded"

	ClientIPSourceDirect    = "direct"
	ClientIPSourceForwarded = "forwarded"
)

// Resolver contains canonical IP prefixes for reverse proxies allowed to
// assert X-Forwarded-Proto and X-Forwarded-For. An empty Resolver is safe: it
// trusts no forwarded headers.
type Resolver struct {
	prefixes []netip.Prefix
}

// RequestInfo is the non-secret network view used by authentication, audit,
// cookies, and public deployment diagnostics.
type RequestInfo struct {
	Configured           bool
	TrustedRanges        int
	DirectPeerTrusted    bool
	Secure               bool
	SecureSource         string
	LocalBypass          bool
	ClientIP             string
	ClientIPSource       string
	ForwardedProtoStatus string
	ForwardedForStatus   string
}

// Parse accepts a comma-separated list of IP addresses or CIDR prefixes.
// Invalid, ambiguous, or oversized configuration fails startup closed.
func Parse(raw string) (Resolver, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Resolver{}, nil
	}
	if len(raw) > maximumHeaderBytes {
		return Resolver{}, errors.New("trusted proxy configuration exceeds 4096 bytes")
	}
	items := strings.Split(raw, ",")
	if len(items) > maximumTrustedRanges {
		return Resolver{}, fmt.Errorf("at most %d trusted proxy ranges are allowed", maximumTrustedRanges)
	}
	seen := make(map[string]struct{}, len(items))
	prefixes := make([]netip.Prefix, 0, len(items))
	for _, item := range items {
		value := strings.TrimSpace(item)
		if value == "" {
			return Resolver{}, errors.New("trusted proxy entries must not be empty")
		}
		prefix, err := parsePrefix(value)
		if err != nil {
			return Resolver{}, fmt.Errorf("invalid trusted proxy %q: %w", value, err)
		}
		key := prefix.String()
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		prefixes = append(prefixes, prefix)
	}
	return Resolver{prefixes: prefixes}, nil
}

func parsePrefix(value string) (netip.Prefix, error) {
	if !strings.Contains(value, "/") {
		address, err := parseAddress(value)
		if err != nil {
			return netip.Prefix{}, err
		}
		bits := 128
		if address.Is4() {
			bits = 32
		}
		return netip.PrefixFrom(address, bits), nil
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil || prefix.Addr().Zone() != "" {
		return netip.Prefix{}, errors.New("must be an IP address or CIDR prefix without a zone")
	}
	address := prefix.Addr()
	bits := prefix.Bits()
	if address.Is4In6() {
		if bits < 96 {
			return netip.Prefix{}, errors.New("IPv4-mapped IPv6 prefixes must be at least /96")
		}
		address, bits = address.Unmap(), bits-96
	}
	return netip.PrefixFrom(address, bits).Masked(), nil
}

func parseAddress(value string) (netip.Addr, error) {
	address, err := netip.ParseAddr(value)
	if err != nil || address.Zone() != "" {
		return netip.Addr{}, errors.New("must be a canonical IP address without a port or zone")
	}
	return address.Unmap(), nil
}

// Count reports the number of distinct canonical trusted ranges.
func (r Resolver) Count() int { return len(r.prefixes) }

// Resolve ignores forwarded headers from untrusted direct peers. For a
// trusted peer, X-Forwarded-Proto must contain exactly one http/https value.
// X-Forwarded-For is evaluated right-to-left, stopping at the first
// untrusted hop so client-supplied entries to its left cannot override it.
func (r Resolver) Resolve(request *http.Request) RequestInfo {
	direct, directOK := remoteAddress(request.RemoteAddr)
	trusted := directOK && r.contains(direct)
	info := RequestInfo{
		Configured: len(r.prefixes) > 0, TrustedRanges: len(r.prefixes), DirectPeerTrusted: trusted,
		SecureSource: SecureSourceNone, ClientIP: fallbackRemoteIP(request.RemoteAddr), ClientIPSource: ClientIPSourceDirect,
		ForwardedProtoStatus: StatusAbsent, ForwardedForStatus: StatusAbsent,
	}
	if directOK {
		info.ClientIP = direct.String()
	}
	if request.TLS != nil {
		info.Secure, info.SecureSource = true, SecureSourceTLS
	}
	protoValues := request.Header.Values("X-Forwarded-Proto")
	forValues := request.Header.Values("X-Forwarded-For")
	if !trusted {
		if len(protoValues) > 0 {
			info.ForwardedProtoStatus = StatusIgnored
		}
		if len(forValues) > 0 {
			info.ForwardedForStatus = StatusIgnored
		}
		// A normal local browser sends neither forwarded header. Their presence
		// on an untrusted loopback peer usually indicates a reverse proxy that
		// was not configured and must not inherit the development exception.
		info.LocalBypass = directOK && direct.IsLoopback() && len(protoValues) == 0 && len(forValues) == 0
		return info
	}
	info.LocalBypass = false

	if len(protoValues) > 0 {
		proto, ok := singleForwardedProto(protoValues)
		if !ok {
			info.ForwardedProtoStatus = StatusInvalid
		} else {
			info.ForwardedProtoStatus = StatusAccepted
			if proto == "https" && !info.Secure {
				info.Secure, info.SecureSource = true, SecureSourceForwarded
			}
		}
	}
	if len(forValues) > 0 {
		chain, ok := forwardedChain(forValues)
		if !ok || !directOK {
			info.ForwardedForStatus = StatusInvalid
		} else {
			current := direct
			for index := len(chain) - 1; index >= 0 && r.contains(current); index-- {
				current = chain[index]
			}
			info.ClientIP = current.String()
			info.ClientIPSource = ClientIPSourceForwarded
			info.ForwardedForStatus = StatusAccepted
		}
	}
	return info
}

func (r Resolver) contains(address netip.Addr) bool {
	address = address.Unmap()
	for _, prefix := range r.prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func singleForwardedProto(values []string) (string, bool) {
	if len(values) != 1 || len(values[0]) > maximumHeaderBytes || strings.Contains(values[0], ",") {
		return "", false
	}
	value := strings.ToLower(strings.TrimSpace(values[0]))
	return value, value == "http" || value == "https"
}

func forwardedChain(values []string) ([]netip.Addr, bool) {
	joined := strings.Join(values, ",")
	if joined == "" || len(joined) > maximumHeaderBytes {
		return nil, false
	}
	items := strings.Split(joined, ",")
	if len(items) == 0 || len(items) > maximumForwardedHops {
		return nil, false
	}
	chain := make([]netip.Addr, 0, len(items))
	for _, item := range items {
		address, err := parseAddress(strings.TrimSpace(item))
		if err != nil {
			return nil, false
		}
		chain = append(chain, address)
	}
	return chain, true
}

func remoteAddress(remoteAddr string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	if address.Zone() != "" {
		address = address.WithZone("")
	}
	return address.Unmap(), true
}

func fallbackRemoteIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		return host
	}
	return remoteAddr
}
