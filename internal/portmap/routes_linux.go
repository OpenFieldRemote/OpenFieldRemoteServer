//go:build !android

package portmap

import "syscall"

func routeTable(proto, family int) ([]byte, error) {
	return syscall.NetlinkRIB(proto, family)
}
