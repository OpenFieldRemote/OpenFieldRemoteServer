package rtcnet

import "testing"

func TestCandidateTallyFamilies(t *testing.T) {
	var tally CandidateTally
	for _, c := range []string{
		"candidate:1 1 udp 2130706431 2001:db8::1 50000 typ host",
		"candidate:2 1 tcp 1671430143 2001:db8::1 9 typ host tcptype passive",
		"candidate:3 1 udp 2130706431 192.0.2.1 50001 typ host",
		"candidate:4 1 udp 1694498815 198.51.100.1 50002 typ srflx raddr 0.0.0.0 rport 0",
		"candidate:5 1 udp 16777215 203.0.113.1 50003 typ relay raddr 0.0.0.0 rport 0",
	} {
		tally.Add(c)
	}
	got := map[string]int32{}
	attrs := tally.Attrs("local")
	for i := 0; i+1 < len(attrs); i += 2 {
		got[attrs[i].(string)] = attrs[i+1].(int32)
	}
	want := map[string]int32{"local_host": 3, "local_srflx": 1, "local_prflx": 0, "local_relay": 1, "local_ipv6": 2, "local_host_ipv6": 2, "local_tcp": 1}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %d, want %d", k, got[k], v)
		}
	}
	if tally.Relay() != 1 || Family("2001:db8::1") != "ipv6" || Family("192.0.2.1") != "ipv4" || Family("x.local") != "unknown" {
		t.Error("family or relay count")
	}
}
