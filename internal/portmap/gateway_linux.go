package portmap

import (
	"encoding/binary"
	"net"
	"syscall"
)

func defaultGateway(index int) net.IP {
	data, err := routeTable(syscall.RTM_GETROUTE, syscall.AF_INET)
	if err != nil {
		return nil
	}
	messages, err := syscall.ParseNetlinkMessage(data)
	if err != nil {
		return nil
	}
	for _, msg := range messages {
		// rtmsg starts with the address family and prefix length.
		if msg.Header.Type != syscall.RTM_NEWROUTE || len(msg.Data) < syscall.SizeofRtMsg ||
			msg.Data[0] != syscall.AF_INET || msg.Data[1] != 0 {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&msg)
		if err != nil {
			continue
		}
		var gateway net.IP
		var device int
		for _, a := range attrs {
			if len(a.Value) != 4 {
				continue
			}
			switch a.Attr.Type {
			case syscall.RTA_GATEWAY:
				gateway = net.IP(a.Value)
			case syscall.RTA_OIF:
				device = int(binary.NativeEndian.Uint32(a.Value))
			}
		}
		if device == index && gateway != nil {
			return gateway
		}
	}
	return nil
}
