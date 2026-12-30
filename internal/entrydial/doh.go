package entrydial

import (
	"bytes"
	"context"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// RFC 8484 wire format. An IP literal is both the HTTPS endpoint and
// certificate identity. No bootstrap DNS, OS proxy, redirect or cookies.
var resolvers = []string{"223.5.5.5", "1.12.12.12", "119.29.29.29"}

var dohTransport = &http.Transport{
	TLSHandshakeTimeout:    2 * time.Second,
	MaxResponseHeaderBytes: 8192,
	IdleConnTimeout:        45 * time.Second,
	DisableCompression:     true,
}

func doh(ctx context.Context, resolver, host string, typ dnsmessage.Type) []netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	return query(ctx, dohTransport, "https://"+resolver+"/dns-query", host, typ)
}

func query(ctx context.Context, tr http.RoundTripper, endpoint, host string, typ dnsmessage.Type) []netip.Addr {
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil
	}
	q := dnsmessage.Question{Name: name, Type: typ, Class: dnsmessage.ClassINET}
	m := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
	data, err := m.Pack()
	if err != nil {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(data))
	if err != nil {
		return nil
	}
	const media = "application/dns-message"
	req.Header.Set("Content-Type", media)
	req.Header.Set("Accept", media)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	content, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != 200 || content != media {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil || len(body) > 65535 {
		return nil
	}
	return answers(body, q)
}

func answers(body []byte, q dnsmessage.Question) []netip.Addr {
	var p dnsmessage.Parser
	h, err := p.Start(body)
	if err != nil || !h.Response || h.Truncated || h.ID != 0 || h.OpCode != 0 || h.RCode != dnsmessage.RCodeSuccess {
		return nil
	}
	question, err := p.Question()
	if err != nil || question.Type != q.Type || question.Class != q.Class || !strings.EqualFold(question.Name.String(), q.Name.String()) {
		return nil
	}
	if _, err = p.Question(); err != dnsmessage.ErrSectionDone {
		return nil
	}
	// Only accept answers belonging to the question or its CNAME chain.
	aliases := map[string]string{}
	records := map[string][]netip.Addr{}
	for i := 0; ; i++ {
		r, err := p.Answer()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil || i >= 64 {
			return nil
		}
		if r.Header.Class != dnsmessage.ClassINET {
			continue
		}
		name := strings.ToLower(r.Header.Name.String())
		var ip netip.Addr
		switch a := r.Body.(type) {
		case *dnsmessage.CNAMEResource:
			aliases[name] = strings.ToLower(a.CNAME.String())
		case *dnsmessage.AResource:
			ip = netip.AddrFrom4(a.A)
		case *dnsmessage.AAAAResource:
			ip = netip.AddrFrom16(a.AAAA).Unmap()
		}
		if r.Header.Type == q.Type && public(ip) && len(records[name]) < 4 {
			records[name] = append(records[name], ip)
		}
	}
	name := strings.ToLower(q.Name.String())
	for i := 0; i < 8; i++ {
		if aliases[name] == "" {
			return records[name]
		}
		name = aliases[name]
	}
	return nil
}

func system(ctx context.Context, host string) []netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	return ips
}

// ResolvePublicIP resolves a non-local public hostname through the built-in
// IP-literal DoH resolvers when system DNS returns a synthetic Fake-IP.
// Literal IPs and local hostnames are never queried remotely.
func ResolvePublicIP(ctx context.Context, host string, ipv6 bool) (netip.Addr, bool) {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" || localName(host) {
		return netip.Addr{}, false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return netip.Addr{}, false
	}
	typ := dnsmessage.TypeA
	if ipv6 {
		typ = dnsmessage.TypeAAAA
	}
	qctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	ch := make(chan netip.Addr, len(resolvers))
	for _, r := range resolvers {
		r := r
		go func() {
			for _, ip := range doh(qctx, r, host, typ) {
				if public(ip) {
					select {
					case ch <- ip:
					default:
					}
					return
				}
			}
			select {
			case ch <- netip.Addr{}:
			default:
			}
		}()
	}
	for range resolvers {
		select {
		case ip := <-ch:
			if ip.IsValid() {
				return ip, true
			}
		case <-qctx.Done():
			return netip.Addr{}, false
		}
	}
	return netip.Addr{}, false
}
