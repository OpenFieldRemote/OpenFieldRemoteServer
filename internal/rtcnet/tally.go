package rtcnet

import (
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
)

// CandidateTally counts ICE candidates for field diagnostics: by type, by
// address family and by transport. It never keeps an address. Pion calls
// back on its own goroutines, so the counters are atomic.
type CandidateTally struct {
	host, srflx, prflx, relay atomic.Int32
	ipv6, hostIPv6, tcp       atomic.Int32
}

// Add counts one SDP candidate line ("candidate:… udp … <addr> <port> typ host …").
func (t *CandidateTally) Add(candidate string) {
	fields := strings.Fields(strings.ToLower(candidate))
	typ := ""
	for i := 1; i < len(fields); i++ {
		if fields[i-1] == "typ" {
			typ = fields[i]
			break
		}
	}
	switch typ {
	case "host":
		t.host.Add(1)
	case "srflx":
		t.srflx.Add(1)
	case "prflx":
		t.prflx.Add(1)
	case "relay":
		t.relay.Add(1)
	}
	if len(fields) > 4 && strings.Contains(fields[4], ":") {
		t.ipv6.Add(1)
		if typ == "host" {
			t.hostIPv6.Add(1)
		}
	}
	if len(fields) > 2 && fields[2] == "tcp" {
		t.tcp.Add(1)
	}
}

func (t *CandidateTally) Reset() {
	for _, c := range []*atomic.Int32{&t.host, &t.srflx, &t.prflx, &t.relay, &t.ipv6, &t.hostIPv6, &t.tcp} {
		c.Store(0)
	}
}

// Relay returns the number of relay candidates counted.
func (t *CandidateTally) Relay() int32 { return t.relay.Load() }

// Attrs returns slog key/value pairs: <prefix>_host, _srflx, _prflx,
// _relay, _ipv6 (any type), _host_ipv6 and _tcp.
func (t *CandidateTally) Attrs(prefix string) []any {
	return []any{prefix + "_host", t.host.Load(), prefix + "_srflx", t.srflx.Load(), prefix + "_prflx", t.prflx.Load(),
		prefix + "_relay", t.relay.Load(), prefix + "_ipv6", t.ipv6.Load(), prefix + "_host_ipv6", t.hostIPv6.Load(), prefix + "_tcp", t.tcp.Load()}
}

// Family names the address family of a candidate address for logs.
func Family(address string) string {
	if a, err := netip.ParseAddr(address); err == nil && a.Unmap().Is4() {
		return "ipv4"
	} else if err == nil {
		return "ipv6"
	}
	return "unknown"
}

var lastInterfaces atomic.Value

// logInterfaces reports what ICE can gather from: interface and address
// counts that pass the ICE filters, by family. A failed enumeration means
// no host candidates at all (and no srflx, which share the host sockets).
func logInterfaces(ifaces int, err error, v4, v6 int) {
	// Pion enumerates several times per gather; log only changes.
	key := fmt.Sprint(ifaces, err, v4, v6)
	if last, _ := lastInterfaces.Swap(&key).(*string); last != nil && *last == key {
		return
	}
	if err != nil {
		slog.Default().Info("ICE interface enumeration failed", "error", err.Error())
		return
	}
	slog.Default().Info("ICE interfaces", "interfaces", ifaces, "usable_ipv4", v4, "usable_ipv6", v6)
}

func usableAddrs(i *net.Interface, addrs []net.Addr) (v4, v6 int) {
	if i.Flags&net.FlagUp == 0 || !usableInterface(i.Name) {
		return 0, 0
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && usableIP(n.IP) {
			if n.IP.To4() != nil {
				v4++
			} else {
				v6++
			}
		}
	}
	return v4, v6
}
