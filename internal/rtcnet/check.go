package rtcnet

import (
	"bytes"
	"context"
	"net"
	"time"

	"github.com/pion/stun/v3"
	"github.com/pion/webrtc/v4"
)

// Report is safe to share with the authenticated peer. It deliberately
// contains no addresses, server names, credentials or interface identifiers.
// A timeout is evidence of no response, not proof of firewall policy.
type Report struct {
	UDP     string `json:"udp"`
	Mapping string `json:"mapping"`
	Hairpin string `json:"hairpin"`
}

func (r Report) Valid() bool {
	return (r.UDP == "reachable" || r.UDP == "no_response" || r.UDP == "unknown") &&
		(r.Mapping == "varies" || r.Mapping == "stable" || r.Mapping == "unknown") &&
		(r.Hairpin == "observed" || r.Hairpin == "not_observed" || r.Hairpin == "unknown")
}

type binding struct {
	addr    *net.UDPAddr
	request *stun.Message
	mapped  *net.UDPAddr
}

func endpoints(ctx context.Context, servers []webrtc.ICEServer) <-chan *net.UDPAddr {
	out := make(chan *net.UDPAddr, 4)
	count := 0
	for _, server := range servers {
		for _, raw := range server.URLs {
			u, err := stun.ParseURI(raw)
			if err != nil || (u.Scheme != stun.SchemeTypeSTUN && !(u.Scheme == stun.SchemeTypeTURN && u.Proto == stun.ProtoTypeUDP)) {
				continue
			}
			go func(host string, port int) {
				ips, _ := net.DefaultResolver.LookupIP(ctx, "ip4", host)
				sawFake := false
				for _, ip := range ips {
					if fakeIP(ip) {
						sawFake = true
						continue
					}
					out <- &net.UDPAddr{IP: ip, Port: port}
					return
				}
				if sawFake {
					if ip, ok := resolvePublicIP(ctx, host, false); ok && !fakeIP(ip.AsSlice()) {
						out <- &net.UDPAddr{IP: ip.AsSlice(), Port: port}
					}
				}
			}(u.Host, u.Port)
			count++
			if count == cap(out) {
				return out
			}
		}
	}
	if count == 0 {
		return nil
	}
	return out
}

// Check compares destinations from one UDP socket. Pion may use distinct
// sockets for separate srflx candidates, so comparing SDP ports is invalid.
func Check(parent context.Context, servers []webrtc.ICEServer) Report {
	report := Report{UDP: "unknown", Mapping: "unknown", Hairpin: "unknown"}
	ctx, cancel := context.WithTimeout(parent, 1800*time.Millisecond)
	defer cancel()
	addrs := endpoints(ctx, servers)
	if addrs == nil {
		return report
	}
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return report
	}
	defer conn.Close()
	var probes []*binding
	var bounce []byte
	var first *net.UDPAddr
	var next time.Time
	var bound bool
	buf := make([]byte, 1500)
	for ctx.Err() == nil {
		select {
		case addr := <-addrs:
			if !bound && !addr.IP.IsLoopback() && !addr.IP.IsPrivate() {
				bindDefaultPhysicalIPv4IfFakeTUN(conn)
				bound = true
			}
			duplicate := false
			for _, p := range probes {
				if p.addr.String() == addr.String() {
					duplicate = true
				}
			}
			if !duplicate {
				req, err := stun.Build(stun.TransactionID, stun.BindingRequest, stun.Fingerprint)
				if err != nil {
					return report
				}
				probes = append(probes, &binding{addr: addr, request: req})
				next = time.Time{}
			}
		default:
		}
		if time.Now().After(next) {
			for _, p := range probes {
				if p.mapped == nil {
					if _, err := conn.WriteToUDP(p.request.Raw, p.addr); err == nil && first == nil {
						report.UDP = "no_response"
					}
				}
			}
			next = time.Now().Add(400 * time.Millisecond)
		}
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Millisecond))
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			if e, ok := err.(net.Error); ok && e.Timeout() {
				continue
			}
			break
		}
		if len(bounce) > 0 && bytes.Equal(buf[:n], bounce) {
			report.Hairpin = "observed"
			continue
		}
		var msg stun.Message
		if stun.Decode(buf[:n], &msg) != nil || msg.Type != stun.BindingSuccess {
			continue
		}
		for _, p := range probes {
			if p.mapped != nil || !p.addr.IP.Equal(from.IP) || p.addr.Port != from.Port || msg.TransactionID != p.request.TransactionID {
				continue
			}
			var mapped stun.XORMappedAddress
			if mapped.GetFrom(&msg) != nil || mapped.IP.To4() == nil || mapped.Port <= 0 || fakeIP(mapped.IP) {
				continue
			}
			p.mapped = &net.UDPAddr{IP: append(net.IP(nil), mapped.IP...), Port: mapped.Port}
			report.UDP = "reachable"
			if first != nil {
				if !first.IP.Equal(p.mapped.IP) || first.Port != p.mapped.Port {
					report.Mapping = "varies"
				} else if report.Mapping == "unknown" {
					report.Mapping = "stable"
				}
				continue
			}
			first = p.mapped
			// Do not bounce traffic at a private or low port supplied by a STUN service.
			// A loopback fixture can safely bounce only to this exact socket.
			self := first.IP.IsLoopback() && from.IP.IsLoopback() && first.Port == conn.LocalAddr().(*net.UDPAddr).Port
			if self || usableIP(first.IP) && !first.IP.IsPrivate() && first.Port >= 1024 {
				r, err := stun.Build(stun.TransactionID, stun.BindingRequest, stun.Fingerprint)
				if err == nil {
					bounce = r.Raw
					if _, err = conn.WriteToUDP(bounce, first); err == nil {
						report.Hairpin = "not_observed"
					}
				}
			}
		}
	}
	return report
}

// Status travels inside the ordered, encrypted session metadata channel.
type Status struct {
	Type          string `json:"type"`
	SessionID     string `json:"sessionId"`
	NegotiationID string `json:"negotiationId"`
	Report        Report `json:"report"`
}
