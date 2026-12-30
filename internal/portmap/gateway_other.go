//go:build !darwin && !linux

package portmap

import "net"

func defaultGateway(int) net.IP { return nil }
