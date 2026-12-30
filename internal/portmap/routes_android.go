package portmap

import "github.com/wlynxg/anet"

// Android can restrict netlink route sockets. Skip mapping if the OS
// withholds the route table instead of guessing a gateway on the LAN.
func routeTable(proto, family int) ([]byte, error) {
	return anet.NetlinkRIB(proto, family)
}
