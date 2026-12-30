package main

import (
	"net"
	"testing"
	"time"

	"github.com/pion/stun/v3"
)

func TestOpenFieldBinding(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	go serveBinding(conn)
	client, err := net.Dial("udp4", conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	bad := stun.MustBuild(stun.TransactionID, stun.BindingRequest, stun.Fingerprint)
	bad.Raw[len(bad.Raw)-1] ^= 1
	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	for _, b := range [][]byte{{1, 2}, bad.Raw, req.Raw} {
		if _, err := client.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	b := make([]byte, 1024)
	n, err := client.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	msg := stun.Message{Raw: b[:n]}
	var mapped stun.XORMappedAddress
	if msg.Decode() != nil || msg.Type != stun.BindingSuccess || msg.TransactionID != req.TransactionID ||
		stun.Fingerprint.Check(&msg) != nil || mapped.GetFrom(&msg) != nil || mapped.String() != client.LocalAddr().String() {
		t.Fatal("unexpected binding response")
	}
	if _, err := withLocalSTUN(nil, ":3478", ""); err == nil {
		t.Fatal("missing advertised address accepted")
	}
	servers, err := withLocalSTUN(nil, ":3478", "openfield.example.org:3478")
	if err != nil || servers[0].URLs[0] != "stun:openfield.example.org:3478" {
		t.Fatal("advertisement", err)
	}
}

func TestOpenFieldBindingIPv6(t *testing.T) {
	socket, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback unavailable")
	}
	defer socket.Close()
	addr := socket.LocalAddr().String()
	servers, err := withLocalSTUN(nil, addr, addr)
	if err != nil || servers[0].URLs[0] != "stun:"+addr {
		t.Fatal("IPv6 STUN address")
	}
	go serveBinding(socket)
	client, err := net.Dial("udp6", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	request := stun.MustBuild(stun.TransactionID, stun.BindingRequest, stun.Fingerprint)
	if _, err = client.Write(request.Raw); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1024)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	m := stun.Message{Raw: buf[:n]}
	var addr6 stun.XORMappedAddress
	if m.Decode() != nil || m.TransactionID != request.TransactionID || m.Type != stun.BindingSuccess || stun.Fingerprint.Check(&m) != nil || addr6.GetFrom(&m) != nil || addr6.String() != client.LocalAddr().String() {
		t.Fatal("invalid IPv6 binding response")
	}
}
