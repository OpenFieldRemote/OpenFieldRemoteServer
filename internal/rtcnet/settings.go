// Package rtcnet holds the ICE policy shared by the native peers.
package rtcnet

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/entrydial"
	"github.com/pion/ice/v4"
	"github.com/pion/transport/v3"
	"github.com/pion/transport/v3/stdnet"
	"github.com/pion/webrtc/v4"
)

var (
	fakeRange       = netip.MustParsePrefix("198.18.0.0/15")
	fakeRange6      = netip.MustParsePrefix("2001:2::/48")
	lookupUDPAddr   = net.ResolveUDPAddr
	resolvePublicIP = entrydial.ResolvePublicIP
)

func usableIP(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	return ok && a.Unmap().IsGlobalUnicast() && !fakeIP(ip)
}

func usableInterface(name string) bool {
	name = strings.ToLower(name)
	for _, prefix := range []string{"utun", "tun", "tap", "ipsec", "ppp", "wg", "awdl", "llw", "anpi", "veth", "docker", "vmnet", "vboxnet"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	return true
}

// Pion caches the interfaces in a stdnet.Net. Refresh on each gather (including
// restarts), without mutating a net shared by multiple host sessions.
type liveNet struct {
	stdnet.Net
	turn    *TURN
	predict predictor
}

func (n *liveNet) ListenUDP(network string, local *net.UDPAddr) (transport.UDPConn, error) {
	conn, err := n.Net.ListenUDP(network, local)
	if err != nil {
		return nil, err
	}
	if udp, ok := conn.(*net.UDPConn); ok {
		bindPhysicalIfFakeTUN(udp, network, local)
	}
	return n.predict.wrap(conn), nil
}

func (*liveNet) Interfaces() ([]*transport.Interface, error) {
	n, err := stdnet.NewNet()
	if err != nil {
		logInterfaces(0, err, 0, 0)
		return nil, err
	}
	ifaces, err := n.Interfaces()
	var v4, v6 int
	for _, i := range ifaces {
		addrs, _ := i.Addrs()
		a, b := usableAddrs(&i.Interface, addrs)
		v4, v6 = v4+a, v6+b
	}
	logInterfaces(len(ifaces), err, v4, v6)
	return ifaces, err
}

func (n *liveNet) ResolveUDPAddr(network, address string) (*net.UDPAddr, error) {
	if n.turn != nil && network == "udp4" {
		if route, ok := n.turn.route(address); ok && route.remote != nil {
			return route.remote, nil
		}
	}
	// ice v4.0.10 formats a literal IPv6 STUN host as host:port.
	if i := strings.LastIndexByte(address, ':'); i > 0 && strings.Count(address, ":") > 1 && address[0] != '[' {
		address = net.JoinHostPort(address[:i], address[i+1:])
	}
	addr, err := lookupUDPAddr(network, address)
	if err == nil && fakeIP(addr.IP) {
		if host, _, splitErr := net.SplitHostPort(address); splitErr == nil {
			if ip, ok := resolvePublicIP(context.Background(), host, network == "udp6"); ok && !fakeIP(ip.AsSlice()) {
				return &net.UDPAddr{IP: ip.AsSlice(), Port: addr.Port}, nil
			}
		}
		return nil, &net.AddrError{Err: "synthetic ICE endpoint", Addr: address}
	}
	return addr, err
}

const turnUDPHeadStart = 950 * time.Millisecond

func (*liveNet) DialTCP(network string, local, remote *net.TCPAddr) (transport.TCPConn, error) {
	// Pion gathers all TURN URLs concurrently. Give UDP a head start before
	// TURN/TCP or TLS, which are otherwise indistinguishable in the SDP.
	if local == nil {
		time.Sleep(turnUDPHeadStart)
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	if local != nil {
		d.LocalAddr = local
	}
	c, err := d.Dial(network, remote.String())
	if err != nil {
		return nil, err
	}
	return c.(*net.TCPConn), nil
}

func Configure(s *webrtc.SettingEngine) {
	s.SetNet(&liveNet{})
	s.SetInterfaceFilter(usableInterface)
	s.SetIPFilter(usableIP)
	s.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4, webrtc.NetworkTypeUDP6, webrtc.NetworkTypeTCP4, webrtc.NetworkTypeTCP6})
	s.SetICETimeouts(4*time.Second, 8*time.Second, 1500*time.Millisecond)
	s.SetSTUNGatherTimeout(2500 * time.Millisecond)
	s.SetHostAcceptanceMinWait(0)
	s.SetSrflxAcceptanceMinWait(50 * time.Millisecond)
	s.SetPrflxAcceptanceMinWait(80 * time.Millisecond)
	// The picture already arrives through the WebSocket relay meanwhile, and a
	// selected TURN pair ends the search. Leave time for port prediction.
	s.SetRelayAcceptanceMinWait(2 * time.Second)
	// Checks run every 200 ms. A peer whose answer or candidates arrive late
	// must still find the pair alive: the controlling side of pion/ice never
	// checks a pair again once it used up its requests.
	s.SetICEMaxBindingRequests(25)
}

// The controller offers an ephemeral passive TCP candidate. The host can
// initiate ICE-TCP on a reachable LAN or IPv6 route without a standing listener.
func PassiveTCP(s *webrtc.SettingEngine) ice.TCPMux {
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		return nil
	}
	mux := ice.NewTCPMuxDefault(ice.TCPMuxParams{Listener: l, ReadBufferSize: 8192, WriteBufferSize: 1 << 20,
		FirstStunBindTimeout: 3 * time.Second, AliveDurationForConnFromStun: 3 * time.Second})
	s.SetICETCPMux(mux)
	return mux
}

func fakeIP(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	return fakeRange.Contains(a) || fakeRange6.Contains(a)
}

// NativeProbeTimeout bounds the background attempt, not first presentation.
const NativeProbeTimeout = 8 * time.Second

// NativeTURNProbeTimeout bounds a probe that has relay candidates on both
// ends. TURN pairs start only after both allocations and a signaling round
// trip, then need DTLS and SCTP through the relay, so on a mobile round trip
// they routinely finish after NativeProbeTimeout. ICE itself gives up after
// the disconnected+failed timeouts (12 s) if no pair works.
const NativeTURNProbeTimeout = 16 * time.Second

// InterfaceKey returns only the locally usable interfaces for detecting
// changes. Never send this value to the peer or include it in logs.
func InterfaceKey() string {
	n, err := stdnet.NewNet()
	if err != nil {
		return ""
	}
	ifaces, _ := n.Interfaces()
	var result []string
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 || !usableInterface(i.Name) {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if prefix, ok := a.(*net.IPNet); ok && usableIP(prefix.IP) {
				result = append(result, i.Name+"="+prefix.String())
			}
		}
	}
	sort.Strings(result)
	return strings.Join(result, ",")
}
