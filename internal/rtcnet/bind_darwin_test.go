//go:build darwin

package rtcnet

import (
	"net"
	"net/netip"
	"syscall"
	"testing"
)

func TestSelectPhysicalInterfaceIfFakeTUN(t *testing.T) {
	en0 := ifaceSnapshot{
		name:  "en0",
		index: 7,
		flags: net.FlagUp | net.FlagMulticast,
		ips:   []netip.Addr{netip.MustParseAddr("192.168.1.37"), netip.MustParseAddr("2606:4700:4700::1111")},
	}
	lo0 := ifaceSnapshot{
		name:  "lo0",
		index: 1,
		flags: net.FlagUp | net.FlagLoopback,
		ips:   []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")},
	}
	fakeTUN := ifaceSnapshot{
		name:  "utun4",
		index: 20,
		flags: net.FlagUp | net.FlagPointToPoint,
		ips:   []netip.Addr{netip.MustParseAddr("198.18.0.0")},
	}
	fakeTUNv6 := ifaceSnapshot{
		name:  "utun5",
		index: 21,
		flags: net.FlagUp | net.FlagPointToPoint,
		ips:   []netip.Addr{netip.MustParseAddr("2001:2::1")},
	}
	corpVPN := ifaceSnapshot{
		name:  "utun2",
		index: 18,
		flags: net.FlagUp | net.FlagPointToPoint,
		ips:   []netip.Addr{netip.MustParseAddr("100.64.0.5")},
	}

	if got := selectPhysicalInterfaceIfFakeTUN([]ifaceSnapshot{lo0, en0, fakeTUN}, net.ParseIP("192.168.1.37")); got != 7 {
		t.Fatalf("expected en0 (7) for IPv4 under Fake-IP TUN, got %d", got)
	}
	if got := selectPhysicalInterfaceIfFakeTUN([]ifaceSnapshot{lo0, en0, fakeTUN}, net.ParseIP("2606:4700:4700::1111")); got != 7 {
		t.Fatalf("expected en0 (7) for IPv6 under Fake-IP TUN, got %d", got)
	}
	if got := selectPhysicalInterfaceIfFakeTUN([]ifaceSnapshot{lo0, en0, fakeTUNv6}, nil); got != 7 {
		t.Fatalf("expected en0 (7) for default IPv4 under IPv6 Fake-IP TUN, got %d", got)
	}
	if got := selectPhysicalInterfaceIfFakeTUN([]ifaceSnapshot{lo0, en0, fakeTUN}, net.ParseIP("127.0.0.1")); got != 0 {
		t.Fatalf("expected loopback untouched, got %d", got)
	}
	if got := selectPhysicalInterfaceIfFakeTUN([]ifaceSnapshot{lo0, en0, corpVPN}, net.ParseIP("192.168.1.37")); got != 0 {
		t.Fatalf("expected corporate VPN without Fake-IP untouched, got %d", got)
	}
}

func TestBindUDPInterfaceSetsBoundIF(t *testing.T) {
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skip("lo0 unavailable")
	}
	c4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c4.Close()
	bindUDPInterface(c4, false, lo.Index)
	raw4, err := c4.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got4 int
	if err := raw4.Control(func(fd uintptr) {
		got4, err = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF)
	}); err != nil {
		t.Fatal(err)
	}
	if got4 != lo.Index {
		t.Fatalf("IP_BOUND_IF = %d, want %d", got4, lo.Index)
	}

	c6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Skip("IPv6 loopback unavailable")
	}
	defer c6.Close()
	bindUDPInterface(c6, true, lo.Index)
	raw6, err := c6.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var got6 int
	if err := raw6.Control(func(fd uintptr) {
		got6, err = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF)
	}); err != nil {
		t.Fatal(err)
	}
	if got6 != lo.Index {
		t.Fatalf("IPV6_BOUND_IF = %d, want %d", got6, lo.Index)
	}
}
