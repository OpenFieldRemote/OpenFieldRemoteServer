package portmap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const serviceType = "urn:schemas-upnp-org:service:WANIPConnection:2"

// fakeIGD is a loopback UPnP gateway: SSDP on a UDP socket, description and
// SOAP control on an httptest server. Nothing leaves the host.
type fakeIGD struct {
	t        *testing.T
	services map[string]string // service type -> external IP
	// Faults by action. The function sees the requested external port and lease.
	fault func(action string, port, lease int) int
	// Reserved port returned by AddAnyPortMapping.
	reserved int
	mu       sync.Mutex
	calls    []string
	entries  map[int]int // external port -> internal port
	leases   []int
	server   *httptest.Server
}

var field = regexp.MustCompile(`<(New[A-Za-z]+)>([^<]*)<`)

func (f *fakeIGD) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" && r.URL.Path == "/igd.xml" {
		var services strings.Builder
		for _, kind := range []string{urnService + "WANPPPConnection:1", urnService + "WANIPConnection:1", serviceType} {
			if _, ok := f.services[kind]; ok {
				fmt.Fprintf(&services, `<service><serviceType>%s</serviceType><controlURL>/ctl/%s</controlURL></service>`, kind, kind[len(urnService):])
			}
		}
		fmt.Fprintf(w, `<root><device><deviceList><device><deviceList><device><serviceList>%s</serviceList></device></deviceList></device></deviceList></device></root>`, services.String())
		return
	}
	kind := urnService + strings.TrimPrefix(r.URL.Path, "/ctl/")
	external, ok := f.services[kind]
	if r.Method != "POST" || !ok {
		f.t.Errorf("unexpected HTTP request %s %s", r.Method, r.URL.Path)
		http.Error(w, "unexpected", 400)
		return
	}
	action := strings.TrimSuffix(strings.TrimPrefix(r.Header.Get("SOAPAction"), `"`+kind+`#`), `"`)
	body, _ := io.ReadAll(r.Body)
	args := map[string]string{}
	for _, m := range field.FindAllStringSubmatch(string(body), -1) {
		args[m[1]] = m[2]
	}
	port, _ := strconv.Atoi(args["NewExternalPort"])
	lease, _ := strconv.Atoi(args["NewLeaseDuration"])
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, action)
	if f.fault != nil {
		if code := f.fault(action, port, lease); code != 0 {
			w.WriteHeader(500)
			fmt.Fprintf(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>%d</errorCode><errorDescription>x</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`, code)
			return
		}
	}
	response := ""
	switch action {
	case "GetExternalIPAddress":
		response = "<NewExternalIPAddress>" + external + "</NewExternalIPAddress>"
	case "AddPortMapping", "AddAnyPortMapping":
		if args["NewProtocol"] != "UDP" || args["NewInternalClient"] != "127.0.0.1" || args["NewInternalPort"] != strconv.Itoa(fixturePort) {
			f.t.Errorf("bad mapping request %v", args)
		}
		f.leases = append(f.leases, lease)
		if action == "AddAnyPortMapping" {
			port = f.reserved
			response = fmt.Sprintf("<NewReservedPort>%d</NewReservedPort>", port)
		}
		f.entries[port] = fixturePort
	case "GetSpecificPortMappingEntry":
		internal, ok := f.entries[port]
		if !ok {
			w.WriteHeader(500)
			fmt.Fprint(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><detail><UPnPError><errorCode>714</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>`)
			return
		}
		response = fmt.Sprintf("<NewInternalClient>127.0.0.1</NewInternalClient><NewInternalPort>%d</NewInternalPort>", internal)
	case "DeletePortMapping":
		delete(f.entries, port)
	default:
		f.t.Errorf("unknown SOAP request %s", action)
	}
	fmt.Fprintf(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:%sResponse xmlns:u="%s">%s</u:%sResponse></s:Body></s:Envelope>`, action, kind, response, action)
}

func (f *fakeIGD) history() ([]string, []int, map[int]int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	entries := map[int]int{}
	for k, v := range f.entries {
		entries[k] = v
	}
	return append([]string(nil), f.calls...), append([]int(nil), f.leases...), entries
}

// newIGD answers SSDP only on the multicast or the unicast path. PCP and
// NAT-PMP get no reply, as on the field gateway.
func newIGD(t *testing.T, unicastOnly bool, services map[string]string) (*fakeIGD, mapper) {
	t.Helper()
	f := &fakeIGD{t: t, services: services, entries: map[int]int{}}
	f.server = httptest.NewServer(f)
	t.Cleanup(f.server.Close)
	reply := func(req []byte) []byte {
		if !strings.HasPrefix(string(req), "M-SEARCH * HTTP/1.1\r\n") {
			return nil
		}
		unicast := !strings.Contains(string(req), "\r\nMX: ")
		if unicast != unicastOnly || !strings.Contains(string(req), "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n") {
			return nil
		}
		return []byte("HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: " + f.server.URL + "/igd.xml\r\n\r\n")
	}
	m := fixture(t, reply)
	m.ssdp = m.gateway
	if unicastOnly {
		// The multicast target is a silent socket.
		m.search = fixture(t, func([]byte) []byte { return nil }).gateway
	}
	return f, m
}

func TestIGDUnicastDiscoveryAndLease(t *testing.T) {
	f, m := newIGD(t, true, map[string]string{urnService + "WANIPConnection:1": "203.0.113.77"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mapping, err := m.acquire(ctx)
	if err != nil || mapping.Addr.String() != "203.0.113.77:43001" || mapping.Protocol != "upnp" {
		t.Fatalf("mapped %v, %v", mapping, err)
	}
	calls, leases, entries := f.history()
	if strings.Join(calls, ",") != "GetExternalIPAddress,AddPortMapping" || len(leases) != 1 || leases[0] != igdLeaseSeconds || entries[fixturePort] != fixturePort {
		t.Fatalf("calls %v leases %v", calls, leases)
	}
	cancel()
	waitFor(t, func() bool { _, _, e := f.history(); return len(e) == 0 })
}

func TestIGDMulticastDiscovery(t *testing.T) {
	_, m := newIGD(t, false, map[string]string{urnService + "WANIPConnection:1": "203.0.113.77"})
	if found, err := m.igd(context.Background()); err != nil || found == nil {
		t.Fatalf("multicast discovery failed: %v", err)
	}
}

// A gateway may list an idle PPP or IP service beside the live one.
func TestIGDWANPPPConnection(t *testing.T) {
	f, m := newIGD(t, true, map[string]string{
		urnService + "WANIPConnection:1":  "0.0.0.0",
		urnService + "WANPPPConnection:1": "198.51.100.9",
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mapping, err := m.acquire(ctx)
	if err != nil || mapping.Addr.String() != "198.51.100.9:43001" {
		t.Fatalf("mapped %v, %v", mapping, err)
	}
	if _, _, entries := f.history(); entries[fixturePort] != fixturePort {
		t.Fatal("PPP mapping not created")
	}
}

func TestIGDAddAnyPortMapping(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		t.Run(fmt.Sprint("fallback=", fallback), func(t *testing.T) {
			f, m := newIGD(t, true, map[string]string{serviceType: "203.0.113.77"})
			f.reserved = 50001
			f.fault = func(action string, _, _ int) int {
				if fallback && action == "AddAnyPortMapping" {
					return 401 // Invalid Action
				}
				return 0
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			mapping, err := m.acquire(ctx)
			want := "203.0.113.77:50001"
			if fallback {
				want = "203.0.113.77:43001"
			}
			if err != nil || mapping.Addr.String() != want {
				t.Fatalf("mapped %v, %v", mapping, err)
			}
			calls, _, _ := f.history()
			if calls[1] != "AddAnyPortMapping" || fallback != (len(calls) > 2 && calls[2] == "AddPortMapping") {
				t.Fatalf("calls %v", calls)
			}
		})
	}
}

func TestIGDPermanentLeaseRetry(t *testing.T) {
	for _, code := range []int{725, 402} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			f, m := newIGD(t, true, map[string]string{urnService + "WANIPConnection:1": "203.0.113.77"})
			f.fault = func(action string, _, lease int) int {
				if strings.HasPrefix(action, "Add") && lease != 0 {
					return code
				}
				return 0
			}
			found, err := m.igd(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 2; i++ { // Add, then renew.
				addr, ttl, err := request(found.change, found.lease)
				if err != nil || addr.String() != "203.0.113.77:43001" || ttl != igdLeaseSeconds*time.Second {
					t.Fatalf("lease %v %v %v", addr, ttl, err)
				}
			}
			calls, leases, _ := f.history()
			if fmt.Sprint(leases) != "[0 0]" || strings.Count(strings.Join(calls, ","), "AddPortMapping") != 3 {
				t.Fatalf("calls %v leases %v", calls, leases)
			}
			if _, _, err := request(found.change, 0); err != nil {
				t.Fatal("permanent mapping not deleted")
			}
		})
	}
}

func TestIGDConflictTriesAnotherPort(t *testing.T) {
	f, m := newIGD(t, true, map[string]string{urnService + "WANIPConnection:1": "203.0.113.77"})
	f.fault = func(action string, port, _ int) int {
		if action == "AddPortMapping" && port == fixturePort {
			return 718
		}
		return 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mapping, err := m.acquire(ctx)
	if err != nil || mapping.Addr.Port == fixturePort || mapping.Addr.Port < 32768 {
		t.Fatalf("mapped %v, %v", mapping, err)
	}
	if _, _, entries := f.history(); entries[mapping.Addr.Port] != fixturePort {
		t.Fatal("alternative external port not mapped to the socket")
	}
	f.mu.Lock()
	f.fault = func(action string, _, _ int) int {
		if action == "AddPortMapping" {
			return 718
		}
		return 0
	}
	f.mu.Unlock()
	found, err := m.igd(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := request(found.change, found.lease); !errors.Is(err, errConflict) {
		t.Fatalf("persistent conflict: %v", err)
	}
}

// A gateway behind another NAT reports a private or shared address.
func TestIGDRejectsNonPublicExternal(t *testing.T) {
	for _, ip := range []string{"192.168.1.16", "100.64.3.4", "10.0.0.2", "172.20.0.1"} {
		f, m := newIGD(t, true, map[string]string{urnService + "WANIPConnection:1": ip})
		if _, err := m.acquire(context.Background()); !errors.Is(err, ErrNotPublic) {
			t.Errorf("%s: %v", ip, err)
		}
		if calls, _, _ := f.history(); strings.Contains(strings.Join(calls, ","), "PortMapping") {
			t.Errorf("%s: mapping requested", ip)
		}
	}
}

func TestIGDDeleteOnlyOwnLease(t *testing.T) {
	f, m := newIGD(t, true, map[string]string{urnService + "WANIPConnection:1": "203.0.113.77"})
	found, err := m.igd(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := request(found.change, found.lease); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.entries[fixturePort] = fixturePort + 1 // Replaced after a gateway restart.
	f.mu.Unlock()
	if _, _, err := request(found.change, 0); err == nil {
		t.Fatal("deleted a replacement lease")
	}
}

func TestIGDDoesNotFollowRedirect(t *testing.T) {
	var redirected atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" {
			redirected.Store(true)
			return
		}
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer server.Close()
	m := fixture(t, func([]byte) []byte {
		return []byte("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLOCATION: " + server.URL + "/router\r\n\r\n")
	})
	if found, _ := m.igd(context.Background()); found != nil || redirected.Load() {
		t.Fatal("followed a redirect")
	}
	doc := fmt.Sprintf(`<root><service><serviceType>%s</serviceType><controlURL>control</controlURL></service><URLBase>http://127.0.0.1:7777/base/</URLBase></root>`, serviceType)
	base, _ := url.Parse(server.URL + "/router")
	s, err := m.services([]byte(doc), base)
	if err != nil || s[0].Control != "http://127.0.0.1:7777/base/control" {
		t.Fatal("relative control URL did not resolve on the gateway")
	}
}

func TestSSDPIgnoresOtherHosts(t *testing.T) {
	m := fixture(t, func([]byte) []byte {
		return []byte("HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: http://127.0.0.1:1/igd.xml\r\n\r\n")
	})
	m.gateway.IP = net.IPv4(192, 0, 2, 1) // Replies come from a different LAN host.
	start := time.Now()
	if m.discoverIGD(context.Background()) != nil {
		t.Fatal("accepted an IGD that is not the default gateway")
	}
	if time.Since(start) > ssdpWait+time.Second {
		t.Fatal("discovery exceeded its budget")
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
