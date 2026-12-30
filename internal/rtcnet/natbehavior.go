package rtcnet

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/pion/stun/v3"
	"github.com/pion/webrtc/v4"
)

// NATBehavior describes how the outermost IPv4 NAT allocates mappings, as
// seen from fresh sockets (RFC 4787 terms). It holds no addresses.
type NATBehavior struct {
	// endpoint_independent, address_dependent, address_port_dependent or unknown.
	Mapping string
	// PortTested is false when every server answered on a distinct IP, so
	// a destination-port dependency could not be distinguished.
	PortTested bool
	// Delta is the external port change between the first two destinations
	// from one socket; zero when the mapping was reused.
	Delta int
	// Sequential reports that each new mapping took a nearby higher port.
	Sequential bool
}

var natObserved struct {
	sync.Mutex
	key     string
	running bool
}

// ObserveNAT classifies the NAT once per local network change and logs it.
// It runs in the background and never delays a session. TURN URLs are used
// only as Binding targets; no allocation is made.
func ObserveNAT(urls []string) {
	key := InterfaceKey()
	if key == "" || len(urls) == 0 {
		return
	}
	natObserved.Lock()
	if natObserved.running || natObserved.key == key {
		natObserved.Unlock()
		return
	}
	natObserved.running = true
	natObserved.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		behavior, ok := classifyNAT(ctx, natTargets(ctx, urls))
		natObserved.Lock()
		defer natObserved.Unlock()
		natObserved.running = false
		if !ok {
			return // Retry on the next session.
		}
		natObserved.key = key
		slog.Default().Info("NAT behavior", "mapping", behavior.Mapping, "port_tested", behavior.PortTested,
			"delta", behavior.Delta, "sequential", behavior.Sequential)
	}()
}

// ICEURLs flattens a server list for ObserveNAT.
func ICEURLs(servers []webrtc.ICEServer) []string {
	var urls []string
	for _, s := range servers {
		urls = append(urls, s.URLs...)
	}
	return urls
}

// natTargets resolves STUN and TURN/UDP servers to distinct IPv4 endpoints,
// STUN first.
func natTargets(ctx context.Context, urls []string) []*net.UDPAddr {
	var stunURIs, turnURIs []*stun.URI
	for _, raw := range urls {
		u, err := stun.ParseURI(raw)
		if err != nil {
			continue
		}
		switch {
		case u.Scheme == stun.SchemeTypeSTUN:
			stunURIs = append(stunURIs, u)
		case u.Scheme == stun.SchemeTypeTURN && u.Proto == stun.ProtoTypeUDP:
			turnURIs = append(turnURIs, u)
		}
	}
	var result []*net.UDPAddr
	for _, u := range append(stunURIs, turnURIs...) {
		if len(result) == 4 {
			break
		}
		ips, _ := net.DefaultResolver.LookupIP(ctx, "ip4", u.Host)
		sawFake := false
		added := false
		for _, ip := range ips {
			if fakeIP(ip) {
				sawFake = true
				continue
			}
			if ip.To4() == nil {
				continue
			}
			addr := &net.UDPAddr{IP: ip.To4(), Port: u.Port}
			duplicate := false
			for _, seen := range result {
				duplicate = duplicate || (seen.IP.Equal(addr.IP) && seen.Port == addr.Port)
			}
			if !duplicate {
				result = append(result, addr)
			}
			added = true
			break
		}
		if !added && sawFake {
			if ip, ok := resolvePublicIP(ctx, u.Host, false); ok && ip.Is4() && !fakeIP(ip.AsSlice()) {
				addr := &net.UDPAddr{IP: ip.AsSlice(), Port: u.Port}
				duplicate := false
				for _, seen := range result {
					duplicate = duplicate || (seen.IP.Equal(addr.IP) && seen.Port == addr.Port)
				}
				if !duplicate {
					result = append(result, addr)
				}
			}
		}
	}
	return result
}

// stunBinding sends one Binding request with retransmissions and returns the
// observed mapping for that destination.
func stunBinding(ctx context.Context, conn *net.UDPConn, dst *net.UDPAddr) (*net.UDPAddr, error) {
	req, err := stun.Build(stun.TransactionID, stun.BindingRequest, stun.Fingerprint)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 1500)
	for attempt := 0; attempt < 3 && ctx.Err() == nil; attempt++ {
		if _, err := conn.WriteToUDP(req.Raw, dst); err != nil {
			return nil, err
		}
		wait := time.Now().Add(400 * time.Millisecond)
		if d, ok := ctx.Deadline(); ok && d.Before(wait) {
			wait = d
		}
		_ = conn.SetReadDeadline(wait)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				break
			}
			var msg stun.Message
			if !from.IP.Equal(dst.IP) || from.Port != dst.Port || stun.Decode(buf[:n], &msg) != nil ||
				msg.Type != stun.BindingSuccess || msg.TransactionID != req.TransactionID {
				continue
			}
			var mapped stun.XORMappedAddress
			if mapped.GetFrom(&msg) != nil || mapped.IP.To4() == nil || mapped.Port <= 0 || fakeIP(mapped.IP) {
				return nil, errors.New("invalid mapped address")
			}
			return &net.UDPAddr{IP: mapped.IP.To4(), Port: mapped.Port}, nil
		}
	}
	return nil, errors.New("no binding response")
}

// classifyNAT probes in a fixed order so allocation order is known:
// socket A to d1, d2 (and a different-IP d3 if available), then a new
// socket B to d1. The same-IP pair (STUN and TURN ports on one server)
// separates port dependency; a different-IP pair separates address dependency.
func classifyNAT(ctx context.Context, targets []*net.UDPAddr) (NATBehavior, bool) {
	result := NATBehavior{Mapping: "unknown"}
	if len(targets) < 2 {
		return result, false
	}
	d1 := targets[0]
	var samePort, otherIP *net.UDPAddr
	for _, t := range targets[1:] {
		if t.IP.Equal(d1.IP) && samePort == nil {
			samePort = t
		}
		if !t.IP.Equal(d1.IP) && otherIP == nil {
			otherIP = t
		}
	}
	a, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return result, false
	}
	defer a.Close()
	b, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return result, false
	}
	defer b.Close()
	if !d1.IP.IsLoopback() && !d1.IP.IsPrivate() {
		bindDefaultPhysicalIPv4IfFakeTUN(a)
		bindDefaultPhysicalIPv4IfFakeTUN(b)
	}
	stop := context.AfterFunc(ctx, func() { a.Close(); b.Close() })
	defer stop()

	first, err := stunBinding(ctx, a, d1)
	if err != nil {
		return result, false
	}
	allocated := []*net.UDPAddr{first}
	same := func(x, y *net.UDPAddr) bool { return x.IP.Equal(y.IP) && x.Port == y.Port }
	fresh := func(m *net.UDPAddr) {
		for _, seen := range allocated {
			if same(seen, m) {
				return
			}
		}
		allocated = append(allocated, m)
	}
	var portDependent, addressDependent, tested bool
	var second *net.UDPAddr
	if samePort != nil {
		if m, err := stunBinding(ctx, a, samePort); err == nil {
			second, tested, result.PortTested = m, true, true
			portDependent = !same(first, m)
			fresh(m)
		}
	}
	if otherIP != nil {
		if m, err := stunBinding(ctx, a, otherIP); err == nil {
			if second == nil {
				second = m
			}
			tested = true
			addressDependent = !same(first, m)
			fresh(m)
		}
	}
	if !tested {
		return result, false
	}
	result.Delta = second.Port - first.Port
	if !same(first, second) && !first.IP.Equal(second.IP) {
		result.Delta = 0 // A different external IP; a port delta is meaningless.
	}
	if m, err := stunBinding(ctx, b, d1); err == nil {
		fresh(m)
	}
	switch {
	case portDependent:
		result.Mapping = "address_port_dependent"
	case addressDependent:
		result.Mapping = "address_dependent"
	default:
		result.Mapping = "endpoint_independent"
	}
	// Each new mapping, in send order, on a nearby higher port of the same IP.
	if len(allocated) >= 2 {
		result.Sequential = true
		for i := 1; i < len(allocated); i++ {
			step := allocated[i].Port - allocated[i-1].Port
			if !allocated[i].IP.Equal(allocated[i-1].IP) || step < 1 || step > 16 {
				result.Sequential = false
			}
		}
	}
	return result, true
}
