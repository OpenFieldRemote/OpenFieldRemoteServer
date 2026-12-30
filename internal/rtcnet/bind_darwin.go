//go:build darwin

package rtcnet

import (
	"net"
	"net/netip"
	"strings"
	"syscall"
)

type ifaceSnapshot struct {
	name  string
	index int
	flags net.Flags
	ips   []netip.Addr
}

func snapshotInterfaces() []ifaceSnapshot {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]ifaceSnapshot, 0, len(ifaces))
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		snap := ifaceSnapshot{name: iface.Name, index: iface.Index, flags: iface.Flags}
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok {
				if a, ok := netip.AddrFromSlice(ipNet.IP); ok {
					snap.ips = append(snap.ips, a.Unmap())
				}
			}
		}
		out = append(out, snap)
	}
	return out
}

// selectPhysicalInterfaceIfFakeTUN detects a local Fake-IP proxy TUN
// (198.18.0.0/15 or 2001:2::/48 on an excluded TUN interface) and returns the
// owning physical interface index so ICE UDP sockets can bypass TUN port
// rewriting via IP_BOUND_IF / IPV6_BOUND_IF. Corporate VPNs without Fake-IP
// ranges are left untouched.
func selectPhysicalInterfaceIfFakeTUN(snaps []ifaceSnapshot, target net.IP) int {
	hasFakeTUN := false
	for _, s := range snaps {
		if s.flags&net.FlagUp == 0 || usableInterface(s.name) {
			continue
		}
		for _, ip := range s.ips {
			if fakeIP(ip.AsSlice()) {
				hasFakeTUN = true
				break
			}
		}
		if hasFakeTUN {
			break
		}
	}
	if !hasFakeTUN {
		return 0
	}
	var want netip.Addr
	if target != nil {
		if a, ok := netip.AddrFromSlice(target); ok {
			want = a.Unmap()
		}
		if !want.IsValid() || want.IsUnspecified() || want.IsLoopback() {
			return 0
		}
		for _, s := range snaps {
			if s.flags&net.FlagUp == 0 || s.flags&net.FlagLoopback != 0 || !usableInterface(s.name) {
				continue
			}
			for _, ip := range s.ips {
				if ip == want {
					return s.index
				}
			}
		}
		return 0
	}
	fallback := 0
	for _, s := range snaps {
		if s.flags&net.FlagUp == 0 || s.flags&net.FlagLoopback != 0 || !usableInterface(s.name) {
			continue
		}
		for _, ip := range s.ips {
			if ip.Is4() && usableIP(ip.AsSlice()) {
				if strings.HasPrefix(strings.ToLower(s.name), "en") {
					return s.index
				}
				if fallback == 0 {
					fallback = s.index
				}
			}
		}
	}
	return fallback
}

func bindUDPInterface(conn *net.UDPConn, ipv6 bool, ifIndex int) {
	if conn == nil || ifIndex <= 0 {
		return
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	_ = raw.Control(func(fd uintptr) {
		if ipv6 {
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_BOUND_IF, ifIndex)
		} else {
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, ifIndex)
		}
	})
}

func bindPhysicalIfFakeTUN(conn *net.UDPConn, network string, local *net.UDPAddr) {
	if conn == nil || local == nil || local.IP == nil || local.IP.IsUnspecified() || local.IP.IsLoopback() {
		return
	}
	ifIndex := selectPhysicalInterfaceIfFakeTUN(snapshotInterfaces(), local.IP)
	if ifIndex <= 0 {
		return
	}
	ipv6 := network == "udp6" || (network != "udp4" && local.IP.To4() == nil)
	bindUDPInterface(conn, ipv6, ifIndex)
}

func bindDefaultPhysicalIPv4IfFakeTUN(conn *net.UDPConn) {
	if conn == nil {
		return
	}
	ifIndex := selectPhysicalInterfaceIfFakeTUN(snapshotInterfaces(), nil)
	if ifIndex <= 0 {
		return
	}
	bindUDPInterface(conn, false, ifIndex)
}
