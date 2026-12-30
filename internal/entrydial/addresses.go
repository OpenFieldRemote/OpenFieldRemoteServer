package entrydial

import (
	"net/netip"
	"strings"
)

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return false
	}
	for _, prefix := range reserved {
		if prefix.Contains(ip) {
			return false
		}
	}
	// Excludes IPv4-compatible, translation, and other special prefixes.
	return ip.Is4() || ip.As16()[0]&0xe0 == 0x20
}

// Addresses is the shared parser for operator config, advertised server-info
// hints, and the on-disk cache. No hostnames, schemes, or private addresses.
func Addresses(values []string) []string {
	out := make([]string, 0, 8)
	seen := make(map[string]bool)
	for _, value := range values {
		addr, err := netip.ParseAddrPort(strings.TrimSpace(value))
		if err != nil || addr.Port() == 0 || !public(addr.Addr()) {
			continue
		}
		value = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()).String()
		if !seen[value] {
			out = append(out, value)
			seen[value] = true
			if len(out) == 8 {
				break
			}
		}
	}
	return out
}
