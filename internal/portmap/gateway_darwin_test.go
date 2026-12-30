package portmap

import (
	"net"
	"syscall"
	"testing"

	"golang.org/x/net/route"
)

func TestDefaultRouteForInterface(t *testing.T) {
	makeRoute := func(index int, gateway, mask byte) route.Message {
		return &route.RouteMessage{
			Index: index,
			Flags: syscall.RTF_UP | syscall.RTF_GATEWAY,
			Addrs: []route.Addr{
				syscall.RTAX_DST:     &route.Inet4Addr{},
				syscall.RTAX_GATEWAY: &route.Inet4Addr{IP: [4]byte{192, 168, 1, gateway}},
				syscall.RTAX_NETMASK: &route.Inet4Addr{IP: [4]byte{mask}},
			},
		}
	}
	routes := []route.Message{makeRoute(1, 1, 0), makeRoute(2, 2, 128), makeRoute(2, 3, 0)}
	if !gatewayFromRIB(2, routes).Equal(net.IPv4(192, 168, 1, 3)) || gatewayFromRIB(3, routes) != nil {
		t.Fatal("wrong default gateway")
	}
}
