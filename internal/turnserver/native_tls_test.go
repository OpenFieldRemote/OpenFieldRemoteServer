package turnserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/entrydial"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/rtcnet"
	"github.com/pion/webrtc/v4"
)

// Exercise Pion itself: if a dependency switches back to wrapping the
// stream in TLS, merely testing the dialer would miss the double handshake.
func TestNativeTURNNoSNI(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := localConfig(t)
	c.TLSListen = localAddress(t)
	c.TLSHost = "localhost"
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{c.TLSHost},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	var hellos atomic.Int32
	c.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello.ServerName != "" {
				return nil, errors.New("SNI blocked")
			}
			hellos.Add(1)
			return nil, nil
		},
	}
	s := makeNode(t, c)
	issue, revoke := s.OpenTURN("test", nil)
	defer revoke()
	servers, _, _ := issue(time.Now())
	turn := servers[1]
	d := rtcnet.NewTURN("wss://localhost:28787/ws/agent", entrydial.LeafPool(leaf))
	d.Register([]webrtc.ICEServer{{URLs: turn.URLs, Username: turn.Username, Credential: turn.Credential}})
	var settings webrtc.SettingEngine
	rtcnet.Configure(&settings)
	d.Bind(&settings)
	// Allow only TLS to actually gather, leaving UDP/TCP as address hints.
	pc, err := webrtc.NewAPI(webrtc.WithSettingEngine(settings)).NewPeerConnection(webrtc.Configuration{
		ICEServers:         []webrtc.ICEServer{{URLs: turn.URLs[2:], Username: turn.Username, Credential: turn.Credential}},
		ICETransportPolicy: webrtc.ICETransportPolicyRelay,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if _, err = pc.CreateDataChannel("test", nil); err != nil {
		t.Fatal(err)
	}
	offer, err := pc.CreateOffer(nil)
	if err != nil {
		t.Fatal(err)
	}
	done := webrtc.GatheringCompletePromise(pc)
	started := time.Now()
	if err = pc.SetLocalDescription(offer); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		if hellos.Load() != 1 || !strings.Contains(pc.LocalDescription().SDP, " typ relay") {
			t.Fatal("expected one no-SNI handshake and a TLS relay allocation")
		}
		t.Logf("local TURN-TLS relay candidate including UDP head start: %v", time.Since(started).Round(time.Millisecond))
	case <-time.After(5 * time.Second):
		t.Fatal("timed out gathering TLS relay")
	}
}
