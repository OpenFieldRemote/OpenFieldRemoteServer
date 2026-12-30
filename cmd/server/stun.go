package main

import (
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/pion/stun/v3"
)

func withLocalSTUN(servers []protocol.ICEServer, listen, public string) ([]protocol.ICEServer, error) {
	count := 0
	for _, s := range servers {
		count += len(s.URLs)
	}
	host, port, err := net.SplitHostPort(public)
	n, parseErr := strconv.ParseUint(port, 10, 16)
	_, _, bindErr := net.SplitHostPort(listen)
	if len(servers) >= 8 || count >= 16 || bindErr != nil || err != nil || parseErr != nil || n == 0 ||
		host == "" || len(host) > 253 || strings.ContainsAny(host, " \t\r\n/?#@%") || net.ParseIP(host).IsUnspecified() {
		return nil, errors.New("require OPENFIELD_STUN_LISTEN and OPENFIELD_STUN_PUBLIC host:port and one available ICE slot")
	}
	return append([]protocol.ICEServer{{URLs: []string{"stun:" + public}}}, servers...), nil
}

// Binding only. No TURN allocations, alternate destination, peer-controlled
// response attributes or per-client goroutines. Keep both rate and state bounded.
func serveBinding(conn net.PacketConn) error {
	buf := make([]byte, 1025)
	start := time.Now()
	counts := make(map[string]int)
	total := 0
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return err
		}
		peer, ok := addr.(*net.UDPAddr)
		if !ok || !peer.IP.IsGlobalUnicast() && !peer.IP.IsLoopback() || peer.Port == 0 ||
			n < 20 || n > 1024 || n%4 != 0 || int(binary.BigEndian.Uint16(buf[2:]))+20 != n || !stun.IsMessage(buf[:n]) {
			continue
		}
		if time.Since(start) >= time.Second {
			clear(counts)
			total = 0
			start = time.Now()
		}
		if total >= 512 {
			continue
		}
		key := peer.IP.String()
		if counts[key] >= 24 {
			continue
		}
		total++
		counts[key]++
		msg := stun.Message{Raw: buf[:n]}
		if msg.Decode() != nil || msg.Type != stun.BindingRequest {
			continue
		}
		valid := true
		for _, a := range msg.Attributes {
			switch a.Type {
			case stun.AttrFingerprint:
				valid = stun.Fingerprint.Check(&msg) == nil
			case stun.AttrSoftware:
			default:
				valid = false
			}
			if !valid {
				break
			}
		}
		if !valid {
			continue
		}
		mapped := &stun.XORMappedAddress{IP: peer.IP, Port: peer.Port}
		reply, err := stun.Build(stun.NewTransactionIDSetter(msg.TransactionID), stun.BindingSuccess, mapped, stun.Fingerprint)
		if err == nil {
			_, _ = conn.WriteTo(reply.Raw, peer)
		}
	}
}
