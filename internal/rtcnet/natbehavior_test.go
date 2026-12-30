package rtcnet

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/portmap"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/pion/stun/v3"
	"github.com/pion/webrtc/v4"
)

// fakeNAT answers Binding requests on loopback servers as a NAT would:
// key decides which (socket, destination) pairs share a mapping.
type fakeNAT struct {
	mu       sync.Mutex
	next     int
	step     int
	mappings map[string]int
	key      func(src, dst *net.UDPAddr) string
}

func (n *fakeNAT) server(t *testing.T) *net.UDPAddr {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	dst := c.LocalAddr().(*net.UDPAddr)
	go func() {
		b := make([]byte, 1500)
		for {
			size, src, err := c.ReadFromUDP(b)
			if err != nil {
				return
			}
			var req stun.Message
			if stun.Decode(b[:size], &req) != nil {
				continue
			}
			n.mu.Lock()
			k := n.key(src, dst)
			port, ok := n.mappings[k]
			if !ok {
				port = n.next
				n.next += n.step
				n.mappings[k] = port
			}
			n.mu.Unlock()
			msg, err := stun.Build(&req, stun.BindingSuccess, &stun.XORMappedAddress{IP: net.IPv4(203, 0, 113, 5), Port: port}, stun.Fingerprint)
			if err == nil {
				_, _ = c.WriteToUDP(msg.Raw, src)
			}
		}
	}()
	return dst
}

func TestClassifyNAT(t *testing.T) {
	for _, tc := range []struct {
		name string
		step int
		key  func(src, dst *net.UDPAddr) string
		want NATBehavior
	}{
		{"endpoint_independent", 1, func(src, _ *net.UDPAddr) string { return src.String() },
			NATBehavior{Mapping: "endpoint_independent", PortTested: true, Delta: 0, Sequential: true}},
		{"symmetric_sequential", 1, func(src, dst *net.UDPAddr) string { return src.String() + dst.String() },
			NATBehavior{Mapping: "address_port_dependent", PortTested: true, Delta: 1, Sequential: true}},
		{"symmetric_random", 977, func(src, dst *net.UDPAddr) string { return src.String() + dst.String() },
			NATBehavior{Mapping: "address_port_dependent", PortTested: true, Delta: 977, Sequential: false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := &fakeNAT{next: 23922, step: tc.step, mappings: map[string]int{}, key: tc.key}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			got, ok := classifyNAT(ctx, []*net.UDPAddr{n.server(t), n.server(t)})
			if !ok || got != tc.want {
				t.Fatalf("got %+v %v", got, ok)
			}
		})
	}
	silent, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addr := silent.LocalAddr().(*net.UDPAddr)
	if _, ok := classifyNAT(ctx, []*net.UDPAddr{addr, {IP: addr.IP, Port: addr.Port + 1}}); ok {
		t.Fatal("classified without responses")
	}
}

func TestNATTargetsOrderAndFilter(t *testing.T) {
	got := natTargets(context.Background(), []string{
		"turn:127.0.0.1:23479?transport=udp", "turns:127.0.0.1:5349", "turn:127.0.0.1:23480?transport=tcp",
		"stun:127.0.0.1:23478", "stun:198.18.0.7:3478", "stun:127.0.0.1:23478",
	})
	if fmt.Sprint(got) != "[127.0.0.1:23478 127.0.0.1:23479]" {
		t.Fatalf("targets %v", got)
	}
}

func candidate(typ webrtc.ICECandidateType, address string, port uint16, related string, relatedPort uint16) *webrtc.ICECandidate {
	return &webrtc.ICECandidate{Foundation: "1", Priority: 100, Address: address, Protocol: webrtc.ICEProtocolUDP, Port: port,
		Typ: typ, Component: 1, RelatedAddress: related, RelatedPort: relatedPort, SDPMid: "0"}
}

type trickleRecorder struct {
	mu   sync.Mutex
	got  []string
	done chan struct{}
}

func (r *trickleRecorder) emit(c *protocol.ICECandidate) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c == nil {
		r.got = append(r.got, "end")
		close(r.done)
		return
	}
	r.got = append(r.got, c.Candidate)
}

func TestTrickleMappedCandidate(t *testing.T) {
	host := candidate(webrtc.ICECandidateTypeHost, "192.168.1.20", 50000, "", 0)
	stunSrflx := candidate(webrtc.ICECandidateTypeSrflx, "203.0.113.5", 23922, "192.168.1.20", 50000)
	for _, tc := range []struct {
		name       string
		mapped     string
		srflxLater bool // STUN answers after the gateway.
		want       bool
	}{
		{"verified", "203.0.113.5", false, true},
		{"verified_after_stun", "203.0.113.5", true, true},
		{"double_nat", "198.51.100.7", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r := &trickleRecorder{done: make(chan struct{})}
			gate := make(chan struct{})
			released := make(chan struct{})
			acquire := func(lease context.Context, local *net.UDPAddr) (*portmap.Mapping, error) {
				if local.Port != 50000 || local.IP.String() != "192.168.1.20" {
					t.Errorf("mapping requested for %v", local)
				}
				go func() { <-lease.Done(); close(released) }()
				<-gate // Gathering continues while the gateway is slow.
				return &portmap.Mapping{Addr: &net.UDPAddr{IP: net.ParseIP(tc.mapped), Port: 50000}, Protocol: "upnp"}, nil
			}
			on := trickle(ctx, r.emit, acquire)
			on(host)
			if !tc.srflxLater {
				on(stunSrflx)
			}
			r.mu.Lock()
			early := len(r.got)
			r.mu.Unlock()
			if early == 0 {
				t.Fatal("host candidate delayed by mapping")
			}
			close(gate)
			if tc.srflxLater {
				time.Sleep(50 * time.Millisecond)
				on(stunSrflx)
			}
			on(nil)
			select {
			case <-r.done:
			case <-time.After(5 * time.Second):
				t.Fatal("no end-of-candidates")
			}
			r.mu.Lock()
			defer r.mu.Unlock()
			last := r.got[len(r.got)-2]
			mappedLine := fmt.Sprintf("%s 50000 typ srflx raddr 192.168.1.20 rport 50000", tc.mapped)
			found := false
			for _, c := range r.got {
				found = found || strings.Contains(c, mappedLine)
			}
			if found != tc.want || (tc.want && !strings.Contains(last, mappedLine)) {
				t.Fatalf("candidates %q", r.got)
			}
			if !tc.want {
				select {
				case <-released:
				case <-time.After(time.Second):
					t.Fatal("rejected mapping was not released")
				}
			}
		})
	}
}
