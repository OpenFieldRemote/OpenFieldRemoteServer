package portmap

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/ipv4"
)

const (
	urnDevice  = "urn:schemas-upnp-org:device:"
	urnService = "urn:schemas-upnp-org:service:"
	// Wait for a gateway answer, resending lost M-SEARCH datagrams.
	ssdpWait = 2200 * time.Millisecond
)

// Gateways differ in which search targets they answer, and whether they
// answer multicast, unicast or both. Specific targets come first.
var (
	searchTargets = []string{
		urnDevice + "InternetGatewayDevice:1",
		urnDevice + "InternetGatewayDevice:2",
		urnService + "WANIPConnection:1",
		urnService + "WANIPConnection:2",
		urnService + "WANPPPConnection:1",
		"ssdp:all",
	}
	ssdpResend = []time.Duration{0, 700 * time.Millisecond, 1500 * time.Millisecond}
	// Preferred order. Only WANIPConnection:2 has AddAnyPortMapping.
	connectionServices = []string{urnService + "WANIPConnection:2", urnService + "WANIPConnection:1", urnService + "WANPPPConnection:1"}
)

func searchRequest(host, target string, multicast bool) []byte {
	mx := ""
	if multicast {
		mx = "MX: 1\r\n" // UDA 1.1: unicast searches carry no MX.
	}
	return []byte("M-SEARCH * HTTP/1.1\r\nHOST: " + host + "\r\nMAN: \"ssdp:discover\"\r\n" + mx + "ST: " + target + "\r\n\r\n")
}

// The SSDP sender, descriptor, and SOAP endpoint must be on the router.
// Avoid name resolution, proxies and redirects for all gateway traffic.
func (m mapper) gatewayURL(u *url.URL) bool {
	return u != nil && u.Scheme == "http" && u.User == nil && u.Hostname() == m.gateway.IP.String()
}

// Send multicast on the socket's own LAN, not a default route via a VPN.
func multicastInterface(conn *net.UDPConn, local net.IP) {
	ifaces, _ := net.Interfaces()
	for i := range ifaces {
		addrs, _ := ifaces[i].Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(local) {
				_ = ipv4.NewPacketConn(conn).SetMulticastInterface(&ifaces[i])
				return
			}
		}
	}
}

func (m mapper) discoverIGD(ctx context.Context) *url.URL {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: m.local.IP})
	if err != nil {
		return nil
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	multicastInterface(conn, m.local.IP)
	start := time.Now()
	if conn.SetDeadline(start.Add(ssdpWait)) != nil {
		return nil
	}
	send := func() {
		for _, target := range searchTargets {
			_, _ = conn.WriteToUDP(searchRequest(m.search.String(), target, true), &m.search)
			if m.ssdp.Port != 0 {
				_, _ = conn.WriteToUDP(searchRequest(m.ssdp.String(), target, false), &m.ssdp)
			}
		}
	}
	// ssdp:all may surface other root devices on the gateway. Prefer a
	// response naming a gateway or WAN connection; keep any other as a fallback.
	var fallback *url.URL
	sent := 0
	b := make([]byte, 4096)
	for i := 0; i < 1024; i++ {
		if sent < len(ssdpResend) && time.Since(start) >= ssdpResend[sent] {
			send()
			sent++
		}
		if sent < len(ssdpResend) {
			_ = conn.SetReadDeadline(start.Add(ssdpResend[sent]))
		} else {
			_ = conn.SetReadDeadline(start.Add(ssdpWait))
		}
		n, from, err := conn.ReadFromUDP(b)
		if err != nil {
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() && sent < len(ssdpResend) && ctx.Err() == nil {
				continue
			}
			return fallback
		}
		if !from.IP.Equal(m.gateway.IP) {
			continue
		}
		response, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b[:n])), nil)
		if err != nil {
			continue
		}
		response.Body.Close()
		location, err := response.Location()
		if err != nil || response.StatusCode != http.StatusOK || !m.gatewayURL(location) {
			continue
		}
		st := response.Header.Get("ST")
		if strings.Contains(st, "InternetGatewayDevice") || strings.Contains(st, "WANIPConnection") || strings.Contains(st, "WANPPPConnection") {
			return location
		}
		if fallback == nil {
			fallback = location
		}
	}
	return fallback
}

type igdService struct {
	Type    string `xml:"serviceType"`
	Control string `xml:"controlURL"`
}

// services returns the gateway's WAN connection services in preferred order.
func (m mapper) services(doc []byte, base *url.URL) ([]igdService, error) {
	decoder := xml.NewDecoder(bytes.NewReader(doc))
	var found []igdService
	for {
		token, err := decoder.Token()
		if err != nil {
			break
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Local == "URLBase" {
			var raw string
			if decoder.DecodeElement(&raw, &start) != nil {
				return nil, errUnavailable
			}
			if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && m.gatewayURL(u) {
				base = u
			}
			continue
		}
		if start.Name.Local != "service" {
			continue
		}
		var s igdService
		if decoder.DecodeElement(&s, &start) != nil {
			return nil, errUnavailable
		}
		s.Type = strings.TrimSpace(s.Type)
		control := strings.TrimSpace(s.Control)
		for _, known := range connectionServices {
			if s.Type != known || control == "" {
				continue
			}
			// Resolve against the final URLBase after the whole document.
			s.Control = control
			found = append(found, s)
		}
	}
	var result []igdService
	for _, preferred := range connectionServices {
		for _, s := range found {
			target, err := base.Parse(s.Control)
			if s.Type == preferred && err == nil && m.gatewayURL(target) && len(result) < 4 {
				s.Control = target.String()
				result = append(result, s)
			}
		}
	}
	if len(result) == 0 {
		return nil, errUnavailable
	}
	return result, nil
}

// A SOAP fault carrying a UPnP error code.
type upnpError int

func (e upnpError) Error() string { return "UPnP error " + strconv.Itoa(int(e)) }

const (
	errInvalidArgs        upnpError = 402
	errConflict           upnpError = 718
	errOnlyPermanentLease upnpError = 725
)

func igdRequest(client *http.Client, request *http.Request) ([]byte, error) {
	resp, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	const limit = 128 << 10
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(b) > limit {
		return nil, errUnavailable
	}
	if resp.StatusCode == http.StatusInternalServerError {
		if code := faultCode(b); code != 0 {
			return nil, code
		}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errUnavailable
	}
	return b, nil
}

func faultCode(b []byte) upnpError {
	decoder := xml.NewDecoder(bytes.NewReader(b))
	for {
		token, err := decoder.Token()
		if err != nil {
			return 0
		}
		if start, ok := token.(xml.StartElement); ok && start.Name.Local == "errorCode" {
			var raw string
			if decoder.DecodeElement(&raw, &start) != nil {
				return 0
			}
			code, err := strconv.Atoi(strings.TrimSpace(raw))
			if err != nil || code <= 0 || code > 999 {
				return 0
			}
			return upnpError(code)
		}
	}
}

type soapResponse struct {
	XMLName  xml.Name
	External string `xml:"NewExternalIPAddress"`
	Client   string `xml:"NewInternalClient"`
	Port     int    `xml:"NewInternalPort"`
	Reserved int    `xml:"NewReservedPort"`
}

func (s igdService) call(ctx context.Context, client *http.Client, action, fields string) (soapResponse, error) {
	envelope := fmt.Sprintf(`<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
<s:Body><u:%s xmlns:u="%s">%s</u:%s></s:Body></s:Envelope>`, action, s.Type, fields, action)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Control, strings.NewReader(envelope))
	if err != nil {
		return soapResponse{}, err
	}
	req.Header.Set("SOAPAction", `"`+s.Type+"#"+action+`"`)
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	data, err := igdRequest(client, req)
	if err != nil {
		return soapResponse{}, err
	}
	var result struct {
		Body struct {
			Reply soapResponse `xml:",any"`
		} `xml:"Body"`
	}
	if xml.Unmarshal(data, &result) != nil || result.Body.Reply.XMLName.Local != action+"Response" {
		return soapResponse{}, errUnavailable
	}
	return result.Body.Reply, nil
}

// randomPort picks an alternative external port after a conflict.
func randomPort() int {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return 32768 + int(binary.BigEndian.Uint16(b[:]))%28000
}

func (m mapper) igd(ctx context.Context) (*method, error) {
	base := m.discoverIGD(ctx)
	if base == nil {
		return nil, errUnavailable
	}
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: m.local.IP}}
	client := &http.Client{
		Transport: &http.Transport{DialContext: dialer.DialContext, DisableKeepAlives: true,
			MaxResponseHeaderBytes: 16 << 10, DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String(), nil)
	if err != nil {
		return nil, errUnavailable
	}
	doc, err := igdRequest(client, req)
	if err != nil {
		return nil, errUnavailable
	}
	services, err := m.services(doc, base)
	if err != nil {
		return nil, errUnavailable
	}
	// A gateway may list a disconnected PPP service beside the live IP one.
	// The mapping is useful only if the gateway itself holds a public address.
	failure := errUnavailable
	for _, s := range services {
		result, err := s.call(ctx, client, "GetExternalIPAddress", "")
		if err != nil {
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(result.External))
		if err != nil || !publicIPv4(ip.Unmap()) {
			failure = ErrNotPublic
			continue
		}
		return &method{name: "upnp", lease: igdLeaseSeconds, change: m.igdLease(s, client, ip.Unmap())}, nil
	}
	return nil, failure
}

// igdLease adds, renews and deletes one UDP mapping for the bound socket.
func (m mapper) igdLease(s igdService, client *http.Client, ip netip.Addr) update {
	var external int
	permanent := false
	addAny := s.Type == urnService+"WANIPConnection:2"
	entry := func(port int) string {
		return fmt.Sprintf(`<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>UDP</NewProtocol>`, port)
	}
	add := func(ctx context.Context, action string, port int, seconds uint32) (int, error) {
		call := func(lease uint32) (soapResponse, error) {
			fields := entry(port) + fmt.Sprintf(`<NewInternalPort>%d</NewInternalPort><NewInternalClient>%s</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>OpenFieldRemote</NewPortMappingDescription><NewLeaseDuration>%d</NewLeaseDuration>`, m.local.Port, m.local.IP, lease)
			return s.call(ctx, client, action, fields)
		}
		var reply soapResponse
		var err error
		if permanent {
			reply, err = call(0)
		} else {
			reply, err = call(seconds)
			if errors.Is(err, errOnlyPermanentLease) || errors.Is(err, errInvalidArgs) {
				// The gateway refuses finite leases. Delete explicitly at session end.
				if reply, err = call(0); err == nil {
					permanent = true
				}
			}
		}
		if err != nil {
			return 0, err
		}
		if action == "AddAnyPortMapping" {
			if reply.Reserved <= 0 || reply.Reserved > 65535 {
				return 0, errUnavailable
			}
			return reply.Reserved, nil
		}
		return port, nil
	}
	return func(ctx context.Context, seconds uint32) (netip.AddrPort, time.Duration, error) {
		if seconds == 0 {
			if external == 0 {
				return netip.AddrPort{}, 0, errUnavailable
			}
			// DeletePortMapping is keyed by external port alone. Avoid
			// deleting a replacement lease after a gateway reboot/expiry.
			current, err := s.call(ctx, client, "GetSpecificPortMappingEntry", entry(external))
			if err != nil || current.Client != m.local.IP.String() || current.Port != m.local.Port {
				return netip.AddrPort{}, 0, errUnavailable
			}
			_, err = s.call(ctx, client, "DeletePortMapping", entry(external))
			return netip.AddrPort{}, 0, err
		}
		lifetime := func() time.Duration {
			if permanent {
				return igdLeaseSeconds * time.Second // Refresh in case the gateway restarted.
			}
			return time.Duration(seconds) * time.Second
		}
		if external != 0 {
			// Renewal: AddPortMapping for the same client updates the entry.
			if _, err := add(ctx, "AddPortMapping", external, seconds); err != nil {
				return netip.AddrPort{}, 0, err
			}
			return netip.AddrPortFrom(ip, uint16(external)), lifetime(), nil
		}
		port := m.local.Port
		for attempt := 0; attempt < 3; attempt++ {
			if addAny {
				got, err := add(ctx, "AddAnyPortMapping", port, seconds)
				if err == nil {
					external = got
					return netip.AddrPortFrom(ip, uint16(external)), lifetime(), nil
				}
				if ctx.Err() != nil {
					return netip.AddrPort{}, 0, err
				}
				addAny = false // Fall back to AddPortMapping on any failure.
			}
			_, err := add(ctx, "AddPortMapping", port, seconds)
			if err == nil {
				external = port
				return netip.AddrPortFrom(ip, uint16(external)), lifetime(), nil
			}
			if !errors.Is(err, errConflict) {
				return netip.AddrPort{}, 0, err
			}
			port = randomPort() // The external port is taken by another client.
		}
		return netip.AddrPort{}, 0, errConflict
	}
}
