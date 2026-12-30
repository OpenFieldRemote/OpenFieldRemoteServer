package rtcnet

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/portmap"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/pion/webrtc/v4"
)

// A mapping waits this long for a STUN-observed address to compare against.
const mappingVerifyWait = 3 * time.Second

type acquirer func(context.Context, *net.UDPAddr) (*portmap.Mapping, error)

// Trickle attaches a mapping to the actual UDP host socket. Only the remote
// peer needs the extra candidate: its checks arrive on that socket and ICE
// validates the pair normally. Mapping runs beside gathering and never
// delays the other candidates; a late mapping still precedes end-of-candidates.
func Trickle(ctx context.Context, emit func(*protocol.ICECandidate)) func(*webrtc.ICECandidate) {
	return trickle(ctx, emit, portmap.Map)
}

func trickle(ctx context.Context, emit func(*protocol.ICECandidate), acquire acquirer) func(*webrtc.ICECandidate) {
	var mu sync.Mutex
	var pending, sent int
	var complete bool
	// Public IPv4 addresses seen by STUN or TURN. A gateway mapping on any
	// other address sits behind a further NAT (double NAT) and is useless.
	public := map[netip.Addr]bool{}
	wake := make(chan struct{})
	notify := func() {
		close(wake)
		wake = make(chan struct{})
	}
	observe := func(address string) {
		if a, err := netip.ParseAddr(address); err == nil && portmap.PublicIPv4(a) && !public[a.Unmap()] {
			public[a.Unmap()] = true
			notify()
		}
	}
	send := func(c webrtc.ICECandidate) {
		x := c.ToJSON()
		msg := &protocol.ICECandidate{Candidate: x.Candidate, SDPMid: x.SDPMid, SDPMLineIndex: x.SDPMLineIndex, UsernameFragment: x.UsernameFragment}
		if sent < 64 && protocol.ValidICECandidate(msg) {
			sent++
			emit(msg)
		}
	}
	return func(c *webrtc.ICECandidate) {
		mu.Lock()
		defer mu.Unlock()
		if complete || ctx.Err() != nil {
			return
		}
		if c == nil {
			complete = true
			notify()
			if pending == 0 {
				emit(nil)
			}
			return
		}
		ip := net.ParseIP(c.Address)
		if ip != nil && fakeIP(ip) {
			return
		}
		switch c.Typ {
		case webrtc.ICECandidateTypeSrflx:
			observe(c.Address)
		case webrtc.ICECandidateTypeRelay:
			observe(c.RelatedAddress)
		}
		send(*c)
		if c.Typ != webrtc.ICECandidateTypeHost || c.Protocol != webrtc.ICEProtocolUDP || ip.To4() == nil || !ip.IsPrivate() || pending >= 4 {
			return
		}
		pending++
		go func(base webrtc.ICECandidate) {
			started := time.Now()
			// Canceling lease deletes the mapping; it also ends with ctx.
			lease, release := context.WithCancel(ctx)
			mapping, err := acquire(lease, &net.UDPAddr{IP: ip, Port: int(base.Port)})
			mu.Lock()
			defer mu.Unlock()
			defer func() {
				pending--
				if complete && pending == 0 && ctx.Err() == nil {
					emit(nil)
				}
			}()
			var mapped *net.UDPAddr
			protocolName := ""
			if err == nil && mapping != nil {
				mapped, protocolName = mapping.Addr, mapping.Protocol
			}
			usable := err == nil && mapped != nil && mapped.IP.To4() != nil && usableIP(mapped.IP) && !mapped.IP.IsPrivate() && mapped.Port > 0 && mapped.Port <= 65535
			result := "mapped"
			switch {
			case errors.Is(err, portmap.ErrNotPublic):
				result = "rejected_non_public"
			case err != nil:
				result = "unavailable"
			case !usable:
				result = "rejected_non_public"
			}
			verified := false
			if usable {
				// Compare with the STUN-observed address before advertising.
				// Without any STUN result the gateway's public claim stands.
				deadline := time.NewTimer(mappingVerifyWait)
				for expired := false; len(public) == 0 && !complete && !expired && ctx.Err() == nil; {
					w := wake
					mu.Unlock()
					select {
					case <-w:
					case <-deadline.C:
						expired = true
					case <-ctx.Done():
					}
					mu.Lock()
				}
				deadline.Stop()
				a, _ := netip.AddrFromSlice(mapped.IP.To4())
				if len(public) > 0 {
					verified = public[a]
					if !verified {
						usable, result = false, "rejected_double_nat"
					}
				}
			}
			if ctx.Err() != nil {
				release()
				return
			}
			// PCP, NAT-PMP or UPnP IGD on the LAN gateway (IPv4 only). No address.
			slog.Default().Info("ICE port mapping", "result", result, "protocol", protocolName, "verified", verified, "elapsed_ms", time.Since(started).Milliseconds())
			if !usable {
				release()
				return
			}
			context.AfterFunc(ctx, release)
			base.Typ = webrtc.ICECandidateTypeSrflx
			base.RelatedAddress, base.RelatedPort = base.Address, base.Port
			base.Address, base.Port = mapped.IP.String(), uint16(mapped.Port)
			// Let pion/ice derive a distinct srflx foundation and priority.
			base.Foundation, base.Priority = "", 0
			send(base)
		}(*c)
	}
}
