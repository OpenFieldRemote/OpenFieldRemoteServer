//go:build !darwin

package rtcnet

import "net"

func bindPhysicalIfFakeTUN(*net.UDPConn, string, *net.UDPAddr) {}

func bindDefaultPhysicalIPv4IfFakeTUN(*net.UDPConn) {}
