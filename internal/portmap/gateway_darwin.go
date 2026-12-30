package portmap

import (
	"net"
	"syscall"

	"golang.org/x/net/route"
)

func defaultGateway(index int) net.IP {
	data, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return nil
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, data)
	if err != nil {
		return nil
	}
	return gatewayFromRIB(index, messages)
}

func gatewayFromRIB(index int, messages []route.Message) net.IP {
	for _, message := range messages {
		r, ok := message.(*route.RouteMessage)
		if !ok || r.Index != index || r.Flags&syscall.RTF_GATEWAY == 0 || r.Flags&syscall.RTF_UP == 0 ||
			r.Flags&syscall.RTF_HOST != 0 || len(r.Addrs) <= syscall.RTAX_GATEWAY {
			continue
		}
		dest, _ := r.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
		gateway, _ := r.Addrs[syscall.RTAX_GATEWAY].(*route.Inet4Addr)
		if dest == nil || dest.IP != [4]byte{} || gateway == nil {
			continue
		}
		if len(r.Addrs) > syscall.RTAX_NETMASK {
			mask, _ := r.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr)
			if mask != nil && mask.IP != [4]byte{} {
				continue
			}
		}
		return net.IP(gateway.IP[:])
	}
	return nil
}
