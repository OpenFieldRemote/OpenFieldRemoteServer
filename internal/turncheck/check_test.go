package turncheck

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/pion/logging"
	"github.com/pion/turn/v4"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turnauth"
)

const checkSecret = "0123456789abcdef0123456789abcdef"

func TestValidateURL(t *testing.T) {
	valid := map[string]string{
		"turn:turn.example.test:3478":                "udp",
		"turn:turn.example.test:3478?transport=tcp":  "tcp",
		"turns:turn.example.test:5349?transport=tcp": "tls/tcp",
	}
	for raw, want := range valid {
		if got, err := validateURL(raw); err != nil || got != want {
			t.Errorf("validateURL(%q)=%q err=%v, want %q", raw, got, err, want)
		}
	}
	invalid := []string{
		"", " turn:turn.example.test", "stun:turn.example.test", "turn:",
		"turn:user@turn.example.test", "turn:turn.example.test/path",
		"turn:turn.example.test?transport=invalid", "turn:turn.example.test?transport=udp&extra=1",
	}
	for _, raw := range invalid {
		if _, err := validateURL(raw); err == nil {
			t.Errorf("validateURL(%q) unexpectedly passed", raw)
		}
	}
}

func TestCheckCarriesDataOverTwoRelayCandidates(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := turn.NewServer(turn.ServerConfig{
		AuthHandler: turn.LongTermTURNRESTAuthHandler(checkSecret, nil),
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn: listener,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{
				RelayAddress: net.ParseIP("127.0.0.1"),
				Address:      "127.0.0.1",
			},
		}},
		Realm:         "openfield.test",
		LoggerFactory: logging.NewDefaultLoggerFactory(),
	})
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	defer server.Close()

	result, err := Check(context.Background(), "turn:"+listener.LocalAddr().String()+"?transport=udp", checkSecret, 15*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "passed" || result.Path != "turn-relay" || result.Transport != "udp" || result.ElapsedMillis < 0 {
		t.Fatalf("result=%+v", result)
	}

	issuer, err := turnauth.New([]protocol.ICEServer{{URLs: []string{"turn:" + listener.LocalAddr().String() + "?transport=udp"}}}, checkSecret, turnauth.DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}
	var endpoints []string
	result, err = CheckWithIssuer(context.Background(), func(endpoint string, now time.Time) ([]protocol.ICEServer, int64) {
		endpoints = append(endpoints, endpoint)
		return issuer.ForEndpoint(endpoint, now)
	}, 15*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "passed" || result.Path != "turn-relay" || result.Transport != "relay" || len(endpoints) != 2 ||
		endpoints[0] == endpoints[1] || !strings.HasPrefix(endpoints[0], "viewer\x00turn-data-plane-check\x00") ||
		!strings.HasPrefix(endpoints[1], "viewer\x00turn-data-plane-check\x00") {
		t.Fatalf("result=%+v endpoints=%q", result, endpoints)
	}
	encoded, err := json.Marshal(result)
	if err != nil || strings.Contains(string(encoded), checkSecret) || strings.Contains(string(encoded), "turn:") || strings.Contains(string(encoded), "viewer") {
		t.Fatalf("unsafe aggregate=%s err=%v", encoded, err)
	}
}

func TestCheckRejectsConfigurationBeforeNetworkUse(t *testing.T) {
	if _, err := Check(context.Background(), "stun:example.test", checkSecret, DefaultTimeout); err == nil {
		t.Fatal("STUN URL passed")
	}
	if _, err := Check(context.Background(), "turn:example.test", "short", DefaultTimeout); err == nil {
		t.Fatal("short secret passed")
	}
	if _, err := Check(context.Background(), "turn:example.test", checkSecret, time.Second); err == nil {
		t.Fatal("short timeout passed")
	}
}

func TestCheckWithIssuerRejectsInvalidCredentialsBeforeNetworkUse(t *testing.T) {
	issuer := func(string, time.Time) ([]protocol.ICEServer, int64) {
		return []protocol.ICEServer{{URLs: []string{"stun:stun.example.test:3478"}}}, time.Now().Add(time.Hour).Unix()
	}
	if _, err := CheckWithIssuer(context.Background(), issuer, MinTimeout); err == nil || FailureStage(err) != FailureStageCredentials {
		t.Fatalf("invalid credentials err=%v stage=%q", err, FailureStage(err))
	}
	if _, err := CheckWithIssuer(context.Background(), nil, MinTimeout); err == nil || FailureStage(err) != FailureStageCredentials {
		t.Fatalf("nil issuer err=%v stage=%q", err, FailureStage(err))
	}
	if stage := FailureStage(errors.New("unclassified")); stage != FailureStageAllocation {
		t.Fatalf("unclassified stage=%q", stage)
	}
}

func TestIssuePairReturnsIndependentValidatedSnapshots(t *testing.T) {
	issuer, err := turnauth.New([]protocol.ICEServer{{URLs: []string{"turn:relay.example.test:3478"}}}, checkSecret, turnauth.DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}
	var endpoints []string
	offerer, answerer, err := IssuePair(func(endpoint string, now time.Time) ([]protocol.ICEServer, int64) {
		endpoints = append(endpoints, endpoint)
		return issuer.ForEndpoint(endpoint, now)
	}, DefaultTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if len(endpoints) != 2 || endpoints[0] == endpoints[1] || len(offerer.Servers) == 0 || len(answerer.Servers) == 0 ||
		offerer.Servers[0].Username == answerer.Servers[0].Username || offerer.ExpiresAt <= time.Now().Add(DefaultTimeout).Unix() ||
		answerer.ExpiresAt <= time.Now().Add(DefaultTimeout).Unix() {
		t.Fatalf("unexpected pair endpoints=%q offerer=%+v answerer=%+v", endpoints, offerer, answerer)
	}
	offerer.Servers[0].URLs[0] = "mutated"
	if answerer.Servers[0].URLs[0] == "mutated" {
		t.Fatal("credential snapshots share URL storage")
	}
}

func TestIssuePairRejectsCredentialReuseAcrossEndpoints(t *testing.T) {
	issuer, err := turnauth.New([]protocol.ICEServer{{URLs: []string{"turn:relay.example.test:3478"}}}, checkSecret, turnauth.DefaultTTL)
	if err != nil {
		t.Fatal(err)
	}
	servers, expiresAt := issuer.ForEndpoint("shared-endpoint", time.Now().UTC())
	if _, _, err := IssuePair(func(string, time.Time) ([]protocol.ICEServer, int64) {
		return servers, expiresAt
	}, DefaultTimeout); err == nil || FailureStage(err) != FailureStageCredentials {
		t.Fatalf("shared credentials err=%v stage=%q", err, FailureStage(err))
	}
}

func TestCheckWithSnapshotsRejectsInvalidCredentialsBeforeAllocation(t *testing.T) {
	valid := CredentialSnapshot{
		Servers:   []protocol.ICEServer{{URLs: []string{"turn:relay.example.test:3478"}, Username: "endpoint", Credential: strings.Repeat("a", 32)}},
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}
	invalid := valid
	invalid.ExpiresAt = time.Now().Add(time.Second).Unix()
	if _, err := CheckWithSnapshots(context.Background(), invalid, valid, MinTimeout); err == nil || FailureStage(err) != FailureStageCredentials {
		t.Fatalf("expired snapshot err=%v stage=%q", err, FailureStage(err))
	}
	if _, _, err := IssuePair(nil, DefaultTimeout); err == nil || FailureStage(err) != FailureStageCredentials {
		t.Fatalf("nil issuer err=%v stage=%q", err, FailureStage(err))
	}
}
