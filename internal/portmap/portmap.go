// Package portmap requests temporary UDP mappings for a live ICE socket.
// Only the default gateway on that socket's LAN can be a mapping server.
package portmap

import (
	"context"
	"errors"
	"flag"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/pion/transport/v3/stdnet"
)

const (
	// PCP and NAT-PMP renew cheaply, so a short lease bounds exposure when
	// an explicit delete is lost. Many IGDs mishandle short UPnP leases.
	leaseSeconds    = 120
	igdLeaseSeconds = 7200
	// Discovery and the first mapping request each have their own bound,
	// keeping the total under about 4.5 s. Callers run Map asynchronously.
	probeTimeout   = 3 * time.Second
	requestTimeout = 1500 * time.Millisecond
	// A single PCP or NAT-PMP datagram exchange.
	exchangeTimeout = 400 * time.Millisecond
)

var (
	errUnavailable = errors.New("no usable gateway port mapping")
	// ErrNotPublic reports a gateway whose external address is private,
	// shared (CGNAT) or otherwise unusable, so it is not the outermost NAT.
	ErrNotPublic = errors.New("gateway external address is not public")
)

// Mapping is a live lease. It is renewed until the context passed to Map is
// canceled, then deleted.
type Mapping struct {
	Addr     *net.UDPAddr
	Protocol string // "pcp", "natpmp" or "upnp"
}

// Map returns an IPv4 mapping for the supplied bound UDP socket. The caller
// must cancel ctx when the socket closes, or to drop the mapping early.
func Map(ctx context.Context, local *net.UDPAddr) (*Mapping, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Never contact a real router during go test.
	if flag.Lookup("test.v") != nil || os.Getenv("OPENFIELD_PORTMAP") == "0" ||
		ctx.Done() == nil || local == nil || local.Port < 1024 || local.Port > 65535 ||
		local.IP.To4() == nil || !local.IP.IsPrivate() {
		return nil, errUnavailable
	}
	gw := gatewayFor(local.IP)
	if gw == nil {
		return nil, errUnavailable
	}
	return newMapper(local, gw).acquire(ctx)
}

func newMapper(local *net.UDPAddr, gw net.IP) mapper {
	return mapper{
		local:   net.UDPAddr{IP: append(net.IP(nil), local.IP.To4()...), Port: local.Port},
		gateway: net.UDPAddr{IP: gw, Port: 5351},
		search:  net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900},
		ssdp:    net.UDPAddr{IP: gw, Port: 1900},
	}
}

func gatewayFor(local net.IP) net.IP {
	network, err := stdnet.NewNet()
	if err != nil {
		return nil
	}
	interfaces, _ := network.Interfaces()
	for _, i := range interfaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, addr := range addrs {
			if lan, ok := addr.(*net.IPNet); ok && lan.IP.Equal(local) {
				gw := defaultGateway(i.Index)
				if gw.IsPrivate() && !gw.Equal(local) && lan.Contains(gw) {
					return gw
				}
			}
		}
	}
	return nil
}

// search is the SSDP multicast group and ssdp the gateway's own SSDP port.
// Some gateways answer only one of them.
type mapper struct {
	local, gateway, search, ssdp net.UDPAddr
}

// An update requests or renews a mapping. Lifetime zero deletes it.
type update func(ctx context.Context, seconds uint32) (netip.AddrPort, time.Duration, error)

type method struct {
	name   string
	lease  uint32
	change update
}

func (m mapper) acquire(ctx context.Context) (*Mapping, error) {
	probe, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	// Probe concurrently, but serialize changes. Two protocols can share the
	// same forwarding table, so deleting a losing lease can remove the winner.
	probes := []func(context.Context) (*method, error){m.pcp, m.pmp, m.igd}
	type outcome struct {
		found *method
		err   error
	}
	results := make(chan outcome, len(probes))
	for _, discover := range probes {
		go func(f func(context.Context) (*method, error)) {
			found, err := f(probe)
			results <- outcome{found, err}
		}(discover)
	}
	failure := errUnavailable
	for range probes {
		var result outcome
		select {
		case <-probe.Done():
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, failure
		case result = <-results:
		}
		if errors.Is(result.err, ErrNotPublic) {
			failure = ErrNotPublic
		}
		if result.found == nil || ctx.Err() != nil {
			continue
		}
		// Allow an in-flight add to finish even on cancellation so an
		// acknowledged mapping can always be deleted.
		change := result.found.change
		addr, ttl, err := request(change, result.found.lease)
		if err != nil {
			continue
		}
		if !publicIPv4(addr.Addr()) || addr.Port() == 0 || ttl <= 0 || ctx.Err() != nil {
			if !publicIPv4(addr.Addr()) {
				failure = ErrNotPublic
			}
			request(change, 0)
			continue
		}
		go maintain(ctx, change, result.found.lease, addr, ttl)
		return &Mapping{Addr: net.UDPAddrFromAddrPort(addr), Protocol: result.found.name}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return nil, failure
}

func request(change update, seconds uint32) (netip.AddrPort, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	return change(ctx, seconds)
}

func maintain(ctx context.Context, change update, lease uint32, addr netip.AddrPort, ttl time.Duration) {
	defer request(change, 0)
	for {
		timer := time.NewTimer(ttl / 2)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		next, lifetime, err := request(change, lease)
		if err != nil {
			if ttl <= 4*time.Second {
				return
			}
			ttl /= 2 // Retry before the last known lease expires.
			continue
		}
		if next != addr || lifetime <= 0 {
			return // The advertised candidate is no longer valid.
		}
		ttl = lifetime
	}
}

// PublicIPv4 reports whether ip can be a reachable public IPv4 address.
func PublicIPv4(ip netip.Addr) bool { return publicIPv4(ip.Unmap()) }

func publicIPv4(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	b := ip.As4()
	// Exclude shared CGNAT space and synthetic addresses used by proxies.
	return b[0] != 0 && b[0] < 224 && !(b[0] == 100 && b[1]&0xc0 == 64) &&
		!(b[0] == 198 && b[1]&0xfe == 18)
}
