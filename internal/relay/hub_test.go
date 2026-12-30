package relay

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/assistancecrypto"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relaylimit"
)

type testAssistanceSigner struct{ private ed25519.PrivateKey }

func (s testAssistanceSigner) SignPayload(payload []byte) string {
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.private, payload))
}

type testAgentAssistanceState struct {
	mu       sync.Mutex
	exchange *assistancecrypto.Exchange
	code     string
	deviceID string
	identity string
	private  ed25519.PrivateKey
}

var testAgentAssistance sync.Map

type captureAuthorizer struct {
	mu             sync.Mutex
	agent          AgentIdentity
	agentError     error
	calls          int
	viewer         ViewerIdentity
	viewerCalls    int
	viewerOverride *ViewerIdentity
	events         []RelayEvent
}

type testSessionICEProvider struct {
	mu        sync.Mutex
	endpoints []string
	defaults  []protocol.ICEServer
}

type pairedSessionICEProvider struct {
	pairCalls   int
	singleCalls int
	partial     bool
}

func (provider *pairedSessionICEProvider) AgentDefaults() []protocol.ICEServer { return nil }

func (provider *pairedSessionICEProvider) ForEndpoint(string, time.Time) ([]protocol.ICEServer, int64) {
	provider.singleCalls++
	return nil, 0
}

func (provider *pairedSessionICEProvider) ForEndpointPair(_, _ string, now time.Time) (
	[]protocol.ICEServer, int64, []protocol.ICEServer, int64,
) {
	provider.pairCalls++
	if provider.partial {
		return []protocol.ICEServer{{URLs: []string{"turn:agent.example.test:3478"}}}, now.Add(time.Minute).Unix(), nil, 0
	}
	return []protocol.ICEServer{{URLs: []string{"turn:agent.example.test:3478"}}}, now.Add(time.Minute).Unix(),
		[]protocol.ICEServer{{URLs: []string{"turn:viewer.example.test:3478"}}}, now.Add(time.Minute).Unix()
}

type testTeamTrustPolicyProvider struct {
	mu     sync.Mutex
	policy protocol.TeamTrustPolicy
	err    error
	calls  int
}

func (p *testTeamTrustPolicyProvider) TeamTrustPolicy(_ context.Context, deviceID string, now time.Time) (*protocol.TeamTrustPolicy, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if p.err != nil {
		return nil, p.err
	}
	policy := p.policy
	policy.DeviceID = deviceID
	if policy.IssuedAt == 0 {
		policy.IssuedAt = now.Unix()
	}
	return &policy, nil
}

func (p *testSessionICEProvider) AgentDefaults() []protocol.ICEServer {
	return cloneICEServers(p.defaults)
}

func (p *testSessionICEProvider) ForEndpoint(endpoint string, now time.Time) ([]protocol.ICEServer, int64) {
	p.mu.Lock()
	p.endpoints = append(p.endpoints, endpoint)
	p.mu.Unlock()
	username := "viewer-temporary"
	if strings.HasPrefix(endpoint, "agent\x00") {
		username = "agent-temporary"
	}
	parts := strings.Split(endpoint, "\x00")
	credential := "short-lived-password"
	if len(parts) >= 4 {
		credential += "-" + parts[len(parts)-1]
	}
	return []protocol.ICEServer{{
		URLs: []string{"turn:turn.example.test:3478"}, Username: username, Credential: credential,
	}}, now.Add(10 * time.Minute).Unix()
}

func TestSessionICEPairUsesAtomicProviderAndRejectsPartialFallback(t *testing.T) {
	now := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	paired := &pairedSessionICEProvider{}
	agent, agentExpiry, viewer, viewerExpiry := sessionICEPair(paired, "agent", "viewer", now)
	if paired.pairCalls != 1 || paired.singleCalls != 0 || len(agent) != 1 || len(viewer) != 1 ||
		agentExpiry <= 0 || viewerExpiry <= 0 {
		t.Fatalf("paired calls=%d single=%d agent=%+v/%d viewer=%+v/%d", paired.pairCalls, paired.singleCalls, agent, agentExpiry, viewer, viewerExpiry)
	}

	paired.partial = true
	agent, agentExpiry, viewer, viewerExpiry = sessionICEPair(paired, "agent", "viewer", now)
	if agent != nil || viewer != nil || agentExpiry != 0 || viewerExpiry != 0 {
		t.Fatalf("partial atomic pair escaped agent=%+v/%d viewer=%+v/%d", agent, agentExpiry, viewer, viewerExpiry)
	}

	fallback := &testSessionICEProvider{}
	agent, agentExpiry, viewer, viewerExpiry = sessionICEPair(fallback, "agent", "viewer", now)
	if len(agent) != 1 || len(viewer) != 1 || agentExpiry <= 0 || viewerExpiry <= 0 || len(fallback.endpoints) != 2 {
		t.Fatalf("legacy pair agent=%+v/%d viewer=%+v/%d endpoints=%+v", agent, agentExpiry, viewer, viewerExpiry, fallback.endpoints)
	}
}

func (a *captureAuthorizer) AuthorizeViewer(_ context.Context, viewer ViewerIdentity) (ViewerIdentity, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.viewer = viewer
	a.viewerCalls++
	if a.viewerOverride != nil {
		return *a.viewerOverride, nil
	}
	return viewer, nil
}

func (a *captureAuthorizer) AuthorizeAgent(_ context.Context, agent AgentIdentity) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.agent = agent
	a.calls++
	if a.agentError != nil {
		return false, a.agentError
	}
	return true, nil
}

func TestAgentAuthorizationFailureUsesStableCodeAndFixedText(t *testing.T) {
	malicious := errors.New("token=secret /private/path 203.0.113.9")
	authorizer := &captureAuthorizer{agentError: NewAgentAuthorizationError(AgentAuthorizationEnrollmentDenied, malicious)}
	hub := NewWithAuthorizer("", authorizer)
	server, client := websocketPair(t)
	done := make(chan error, 1)
	go func() { done <- hub.ServeAgent(server) }()
	if _, err := writeAgentHello(client, protocol.Message{
		Type: "agent_hello", DeviceID: "new-host", Name: "New Host", Platform: "darwin", Version: "test",
	}); err != nil {
		t.Fatal(err)
	}
	var response protocol.Message
	if err := client.ReadJSON(&response); err != nil {
		t.Fatal(err)
	}
	if response.Type != "error" || response.ErrorCode != AgentAuthorizationEnrollmentDenied || response.Error != "设备加入令牌不可用" {
		t.Fatalf("response=%+v", response)
	}
	if strings.Contains(response.Error, "secret") || strings.Contains(response.Error, "/private") || strings.Contains(response.Error, "203.0.113.9") {
		t.Fatalf("authorization response leaked cause: %+v", response)
	}
	if err := <-done; !errors.Is(err, malicious) {
		t.Fatalf("serve error=%v", err)
	}
}

func TestInvalidAssistanceKeyProofCannotReachEnrollmentAuthorizer(t *testing.T) {
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("", authorizer)
	server, client := websocketPair(t)
	done := make(chan error, 1)
	go func() { done <- hub.ServeAgent(server) }()
	var challenge protocol.Message
	if err := client.ReadJSON(&challenge); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encodedPublicKey := base64.RawURLEncoding.EncodeToString(publicKey)
	expiresAt := time.Now().Add(time.Minute).Unix()
	capabilities := protocol.AssistanceCapabilities(false)
	exchange, err := assistancecrypto.New("invalid-assistance-key-host", encodedPublicKey, expiresAt, testAssistanceSigner{private: privateKey})
	if err != nil {
		t.Fatal(err)
	}
	hello := protocol.Message{
		Type: "agent_hello", DeviceID: "invalid-assistance-key-host", Name: "Invalid Assistance Key Host",
		ExpiresAt: expiresAt, AssistanceKey: exchange.PublicKey(),
		AssistanceKeySignature: base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
		AssistanceKeyExpiresAt: expiresAt, PublicKey: encodedPublicKey, Capabilities: capabilities,
		AssistanceEnabled: true, TrustedAccessEnabled: true,
	}
	hello.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, protocol.AgentProofPayload(
		challenge.Challenge, hello.DeviceID, hello.PublicKey, hello.AssistanceKey, hello.AssistanceKeyExpiresAt,
		hello.Capabilities, hello.AssistanceEnabled, hello.TrustedAccessEnabled,
	)))
	if err := client.WriteJSON(hello); err != nil {
		t.Fatal(err)
	}
	var response protocol.Message
	if err := client.ReadJSON(&response); err != nil {
		t.Fatal(err)
	}
	if response.Type != "error" || response.ErrorCode != "invalid_agent_proof" || response.Error != "设备临时授权密钥证明无效" {
		t.Fatalf("response=%+v", response)
	}
	if err := <-done; !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("serve result=%v", err)
	}
	if authorizer.calls != 0 {
		t.Fatalf("invalid assistance proof reached enrollment authorizer %d times", authorizer.calls)
	}
}

func (a *captureAuthorizer) RecordRelayEvent(_ context.Context, event RelayEvent) {
	a.mu.Lock()
	a.events = append(a.events, event)
	a.mu.Unlock()
}

func TestValidateAgentHello(t *testing.T) {
	hub := New("secret-token")
	expiresAt := time.Now().Add(time.Minute).Unix()
	privateKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	assistanceKey := base64.RawURLEncoding.EncodeToString(privateKey.PublicKey().Bytes())
	keySignature := base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	valid := protocol.Message{
		Type: "agent_hello", DeviceID: "office-pc", Name: "Office", Token: "secret-token",
		AssistanceKey: assistanceKey, AssistanceKeySignature: keySignature,
		AssistanceKeyExpiresAt: expiresAt, ExpiresAt: expiresAt, Capabilities: protocol.AssistanceCapabilities(true),
	}
	tests := []struct {
		name    string
		message protocol.Message
		wantErr bool
	}{
		{"valid", valid, false},
		{"bad id", withAgentHello(valid, func(message *protocol.Message) { message.DeviceID = "!" }), true},
		{"bad token", withAgentHello(valid, func(message *protocol.Message) { message.Token = "wrong" }), true},
		{"legacy code verifier forbidden", withAgentHello(valid, func(message *protocol.Message) { message.CodeHash = "offline-verifier" }), true},
		{"raw code forbidden", withAgentHello(valid, func(message *protocol.Message) { message.Code = "482631" }), true},
		{"expired key", withAgentHello(valid, func(message *protocol.Message) {
			message.ExpiresAt = time.Now().Add(-time.Minute).Unix()
			message.AssistanceKeyExpiresAt = message.ExpiresAt
		}), true},
		{"key expiry mismatch", withAgentHello(valid, func(message *protocol.Message) { message.AssistanceKeyExpiresAt++ }), true},
		{"bad capabilities", withAgentHello(valid, func(message *protocol.Message) { message.Capabilities = []string{protocol.CapabilityControl} }), true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := hub.validateAgentHello(&test.message)
			if (err != nil) != test.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, test.wantErr)
			}
		})
	}
}

func TestAgentReceivesInitialAndRefreshedSignedTeamPolicy(t *testing.T) {
	provider := &testTeamTrustPolicyProvider{policy: protocol.TeamTrustPolicy{
		Version: 2, Revision: 3, Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h",
		AllowedCapabilities: []string{protocol.CapabilityScreen, protocol.CapabilityControl}, ExpiresAt: time.Now().Add(time.Hour).Unix(),
		KeyID: "policy-key", Signature: "signed-snapshot",
	}}
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("", authorizer)
	hub.SetTeamTrustPolicyProvider(provider)
	hub.mu.Lock()
	hub.policyRefresh = 100 * time.Millisecond
	hub.mu.Unlock()
	agentServer, agentClient := websocketPair(t)
	agentDone := make(chan error, 1)
	go func() { agentDone <- hub.ServeAgent(agentServer) }()
	agentPrivate, err := writeAgentHello(agentClient, protocol.Message{
		Type: "agent_hello", DeviceID: "managed-host", Name: "Managed Host", Platform: "darwin", Version: "test",
		Capabilities: protocol.AssistanceCapabilities(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	var ready protocol.Message
	if err := agentClient.ReadJSON(&ready); err != nil || ready.Type != "agent_ready" || ready.TeamTrustPolicy == nil ||
		ready.TeamTrustPolicy.DeviceID != "managed-host" || ready.TeamTrustPolicy.Revision != 3 || ready.TeamTrustPolicy.MaxTrustLease != "7d" {
		t.Fatalf("ready=%+v err=%v", ready, err)
	}
	ack := protocol.TeamTrustPolicyAck{
		Version: 2, DeviceID: "managed-host", Revision: ready.TeamTrustPolicy.Revision,
		PolicyKeyID: ready.TeamTrustPolicy.KeyID, PolicyExpiresAt: ready.TeamTrustPolicy.ExpiresAt,
		EffectiveMaxTrustLease: "7d", EffectiveMaxSessionDuration: "30m",
		EffectiveCapabilities: []string{protocol.CapabilityScreen}, State: "enforced", AcceptedAt: time.Now().Unix(),
	}
	ack.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(agentPrivate, protocol.TeamTrustPolicyAckPayload(ack)))
	if err := agentClient.WriteJSON(protocol.Message{Type: "team_trust_policy_ack", TeamTrustPolicyAck: &ack}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		devices := hub.Devices()
		if len(devices) == 1 && devices[0].TeamTrustPolicyAck != nil && devices[0].TeamTrustPolicyAck.Revision == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Agent policy receipt was not published: %+v", devices)
		}
		time.Sleep(time.Millisecond)
	}
	authorizer.mu.Lock()
	events := append([]RelayEvent(nil), authorizer.events...)
	authorizer.mu.Unlock()
	if len(events) != 1 || events[0].Action != "device.trust_policy.ack" || events[0].PolicyRevision != 3 ||
		events[0].PolicyState != "enforced" || events[0].EffectiveMaxTrustLease != "7d" ||
		events[0].PolicyVersion != 2 || events[0].EffectiveMaxSessionDuration != "30m" ||
		len(events[0].EffectiveCapabilities) != 1 || events[0].EffectiveCapabilities[0] != protocol.CapabilityScreen {
		t.Fatalf("policy receipt events=%+v", events)
	}
	provider.mu.Lock()
	provider.policy.Revision = 4
	provider.policy.MaxTrustLease = "8h"
	provider.policy.MaxSessionDuration = "30m"
	provider.policy.IssuedAt = time.Now().Unix()
	provider.policy.ExpiresAt = time.Now().Add(time.Hour).Unix()
	provider.mu.Unlock()
	if err := agentClient.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var refreshed protocol.Message
	if err := agentClient.ReadJSON(&refreshed); err != nil || refreshed.Type != "team_trust_policy" ||
		refreshed.TeamTrustPolicy == nil || refreshed.TeamTrustPolicy.Revision != 4 || refreshed.TeamTrustPolicy.MaxTrustLease != "8h" {
		t.Fatalf("refreshed=%+v err=%v", refreshed, err)
	}
	if devices := hub.Devices(); len(devices) != 1 || devices[0].TeamTrustPolicyAck != nil {
		t.Fatalf("old policy receipt survived a newer delivery: %+v", devices)
	}
	invalidAck := ack
	invalidAck.Revision = 4
	invalidAck.PolicyExpiresAt = refreshed.TeamTrustPolicy.ExpiresAt
	invalidAck.EffectiveMaxTrustLease = "manual"
	invalidAck.AcceptedAt = time.Now().Unix()
	invalidAck.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(agentPrivate, protocol.TeamTrustPolicyAckPayload(invalidAck)))
	if err := agentClient.WriteJSON(protocol.Message{Type: "team_trust_policy_ack", TeamTrustPolicyAck: &invalidAck}); err != nil {
		t.Fatal(err)
	}
	var rejected protocol.Message
	if err := agentClient.ReadJSON(&rejected); err != nil || rejected.ErrorCode != "invalid_team_policy_ack" {
		t.Fatalf("rejected=%+v err=%v", rejected, err)
	}
	_ = agentClient.Close()
	select {
	case <-agentDone:
	case <-time.After(time.Second):
		t.Fatal("agent did not stop")
	}
}

func TestExactTeamPolicyProbeRecordsSameRevisionForEachSignerKey(t *testing.T) {
	now := time.Now().UTC()
	provider := &testTeamTrustPolicyProvider{policy: protocol.TeamTrustPolicy{
		Version: 2, Revision: 8, Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h",
		AllowedCapabilities: []string{protocol.CapabilityScreen}, IssuedAt: now.Unix(),
		ExpiresAt: now.Add(time.Hour).Unix(), KeyID: "active-key", Signature: "active-signature",
	}}
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("", authorizer)
	hub.SetTeamTrustPolicyProvider(provider)
	hub.mu.Lock()
	hub.policyRefresh = time.Hour
	hub.mu.Unlock()
	agentServer, agentClient := websocketPair(t)
	agentDone := make(chan error, 1)
	go func() { agentDone <- hub.ServeAgent(agentServer) }()
	agentPrivate, err := writeAgentHello(agentClient, protocol.Message{
		Type: "agent_hello", DeviceID: "rotation-probe-host", Name: "Rotation Probe Host", Platform: "darwin", Version: "test",
		Capabilities: protocol.AssistanceCapabilities(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	var ready protocol.Message
	if err := agentClient.ReadJSON(&ready); err != nil || ready.TeamTrustPolicy == nil {
		t.Fatalf("ready=%+v err=%v", ready, err)
	}
	if err := hub.PushTeamTrustPolicySnapshot("rotation-probe-host", &protocol.TeamTrustPolicy{
		Version: 2, DeviceID: "wrong-host", Revision: 8, Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h",
		AllowedCapabilities: []string{protocol.CapabilityScreen}, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(), KeyID: "candidate-key", Signature: "candidate-signature",
	}); err == nil {
		t.Fatal("mismatched candidate snapshot was accepted")
	}
	acknowledge := func(keyID, signature string) {
		t.Helper()
		snapshot := &protocol.TeamTrustPolicy{
			Version: 2, DeviceID: "rotation-probe-host", Revision: 8, Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h",
			AllowedCapabilities: []string{protocol.CapabilityScreen}, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(), KeyID: keyID, Signature: signature,
		}
		if err := hub.PushTeamTrustPolicySnapshot("rotation-probe-host", snapshot); err != nil {
			t.Fatal(err)
		}
		var delivered protocol.Message
		if err := agentClient.ReadJSON(&delivered); err != nil || delivered.Type != "team_trust_policy" ||
			delivered.TeamTrustPolicy == nil || delivered.TeamTrustPolicy.KeyID != keyID {
			t.Fatalf("delivered=%+v err=%v", delivered, err)
		}
		ack := protocol.TeamTrustPolicyAck{
			Version: 2, DeviceID: snapshot.DeviceID, Revision: snapshot.Revision, PolicyKeyID: keyID,
			PolicyExpiresAt: snapshot.ExpiresAt, EffectiveMaxTrustLease: "7d", EffectiveMaxSessionDuration: "1h",
			EffectiveCapabilities: []string{protocol.CapabilityScreen}, State: "enforced", AcceptedAt: time.Now().Unix(),
		}
		ack.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(agentPrivate, protocol.TeamTrustPolicyAckPayload(ack)))
		if err := agentClient.WriteJSON(protocol.Message{Type: "team_trust_policy_ack", TeamTrustPolicyAck: &ack}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(time.Second)
		for {
			authorizer.mu.Lock()
			count := len(authorizer.events)
			authorizer.mu.Unlock()
			if count > 0 && func() bool {
				devices := hub.Devices()
				return len(devices) == 1 && devices[0].TeamTrustPolicyAck != nil && devices[0].TeamTrustPolicyAck.PolicyKeyID == keyID
			}() {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("receipt for %q was not accepted", keyID)
			}
			time.Sleep(time.Millisecond)
		}
	}
	acknowledge("candidate-key", "candidate-signature")
	acknowledge("active-key", "active-signature")
	acknowledge("candidate-key", "candidate-signature")
	authorizer.mu.Lock()
	events := append([]RelayEvent(nil), authorizer.events...)
	authorizer.mu.Unlock()
	if len(events) != 2 || events[0].PolicyKeyID != "candidate-key" || events[1].PolicyKeyID != "active-key" ||
		events[0].PolicyRevision != 8 || events[0].PolicyExpiresAt == 0 || events[0].PolicyAcceptedAt == 0 {
		t.Fatalf("per-key receipt events=%+v", events)
	}
	_ = agentClient.Close()
	select {
	case <-agentDone:
	case <-time.After(time.Second):
		t.Fatal("agent did not stop")
	}
}

func withAgentHello(message protocol.Message, mutate func(*protocol.Message)) protocol.Message {
	mutate(&message)
	return message
}

func TestValidInput(t *testing.T) {
	if !protocol.ValidInput(&protocol.InputEvent{Kind: "pointer_move", X: .5, Y: .5}) {
		t.Fatal("expected pointer input to be valid")
	}
	if protocol.ValidInput(&protocol.InputEvent{Kind: "pointer_move", X: 2, Y: .5}) {
		t.Fatal("out of range pointer input should be invalid")
	}
	if protocol.ValidInput(&protocol.InputEvent{Kind: "unknown"}) {
		t.Fatal("unknown input should be invalid")
	}
}

func TestAssistanceEpochExpiryAndSingleUse(t *testing.T) {
	now := time.Date(2026, 7, 19, 12, 0, 0, 0, time.UTC)
	hub := New("")
	hub.now = func() time.Time { return now }
	agent := &agentSession{
		codeExpires:       now.Add(time.Minute),
		assistanceEnabled: true,
	}
	if err := hub.verifyAssistanceLocked(agent); err != nil {
		t.Fatalf("valid grant error = %v", err)
	}
	agent.codePending = true
	if err := hub.verifyAssistanceLocked(agent); err != ErrGrantUsed {
		t.Fatalf("concurrent grant error = %v", err)
	}
	agent.codePending = false
	agent.codeUsed = true
	if err := hub.verifyAssistanceLocked(agent); err != ErrGrantUsed {
		t.Fatalf("used grant error = %v", err)
	}
	agent.codeUsed = false
	now = now.Add(time.Minute)
	if err := hub.verifyAssistanceLocked(agent); err != ErrGrantExpired {
		t.Fatalf("expired grant error = %v", err)
	}
}

func TestRelayRejectsHostDisabledAuthorizationPaths(t *testing.T) {
	for _, test := range []struct {
		name, authorization, code, errorCode    string
		assistanceEnabled, trustedAccessEnabled bool
		want                                    error
	}{
		{
			name: "temporary assistance", authorization: protocol.AuthorizationAssistance, code: "482631",
			errorCode: "assistance_disabled", assistanceEnabled: false, trustedAccessEnabled: true,
			want: ErrAssistanceDisabled,
		},
		{
			name: "trusted device access", authorization: protocol.AuthorizationDeviceTrust,
			errorCode: "trusted_access_disabled", assistanceEnabled: true, trustedAccessEnabled: false,
			want: ErrTrustedAccessDisabled,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			hub := New("enroll-secret")
			agentServer, agentClient := websocketPair(t)
			defer agentClient.Close()
			go func() { _ = hub.ServeAgent(agentServer) }()
			if _, err := writeAgentHello(agentClient, protocol.Message{
				Type: "agent_hello", DeviceID: "policy-host", Name: "Policy Host", Code: "482631", Token: "enroll-secret",
				AssistanceEnabled: test.assistanceEnabled, TrustedAccessEnabled: test.trustedAccessEnabled,
			}); err != nil {
				t.Fatal(err)
			}
			var ready protocol.Message
			if err := agentClient.ReadJSON(&ready); err != nil || ready.Type != "agent_ready" {
				t.Fatalf("ready=%+v err=%v", ready, err)
			}

			viewerServer, viewerClient := websocketPair(t)
			defer viewerClient.Close()
			done := make(chan error, 1)
			go func() { done <- hub.ServeViewer(viewerServer, "127.0.0.1:17001") }()
			writeViewerHello(t, viewerClient, protocol.Message{
				Type: "viewer_hello", DeviceID: "policy-host", ViewerID: "viewer-policy-test",
				Authorization: test.authorization, Code: test.code, Mode: "watch",
			})
			var rejection protocol.Message
			if err := viewerClient.ReadJSON(&rejection); err != nil || rejection.ErrorCode != test.errorCode {
				t.Fatalf("rejection=%+v err=%v", rejection, err)
			}
			if err := <-done; !errors.Is(err, test.want) {
				t.Fatalf("serve result=%v", err)
			}
		})
	}
}

func TestGeneratedAccessCodes(t *testing.T) {
	if id := newPublicID("session"); !deviceIDPattern.MatchString(id) {
		t.Fatalf("unexpected public ID %q", id)
	}
}

func TestScreenOnlyAssistanceCannotUpgradeToControl(t *testing.T) {
	hub := New("enroll-secret")
	agentServer, agentClient := websocketPair(t)
	agentDone := make(chan error, 1)
	go func() { agentDone <- hub.ServeAgent(agentServer) }()
	agentPrivate, err := writeAgentHello(agentClient, protocol.Message{
		Type: "agent_hello", DeviceID: "view-only-host", Name: "View Only Host", Code: "482631",
		Token: "enroll-secret", Platform: "darwin", Version: "test", Capabilities: protocol.AssistanceCapabilities(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	var agentReady protocol.Message
	if err := agentClient.ReadJSON(&agentReady); err != nil || agentReady.Type != "agent_ready" ||
		!agentReady.SessionListIncluded || len(agentReady.Sessions) != 0 || agentReady.Count != 0 ||
		protocol.HasCapability(agentReady.Capabilities, protocol.CapabilityControl) {
		t.Fatalf("agent ready=%+v err=%v", agentReady, err)
	}
	probeID := "_-7dzLuqXkP0Xz_WTjM2Vw"
	if err := agentClient.WriteJSON(protocol.Message{Type: "session_list_probe", PingID: probeID}); err != nil {
		t.Fatal(err)
	}
	var initialSnapshot protocol.Message
	if err := agentClient.ReadJSON(&initialSnapshot); err != nil || initialSnapshot.Type != "session_list" ||
		initialSnapshot.PingID != probeID || initialSnapshot.Count != 0 || len(initialSnapshot.Sessions) != 0 {
		t.Fatalf("initial session snapshot=%+v err=%v", initialSnapshot, err)
	}

	viewerServer, viewerClient := websocketPair(t)
	viewerDone := make(chan error, 1)
	go func() { viewerDone <- hub.ServeViewer(viewerServer, "127.0.0.1:10008") }()
	viewOnlyPublicKey := writeViewerHello(t, viewerClient, protocol.Message{
		Type: "viewer_hello", DeviceID: "view-only-host", Code: "482631",
		ViewerID: "view-only-browser", ViewerName: "Viewer", Mode: "control",
	})
	answerAssistanceChallenge(t, viewerClient, "482631")
	answerSessionRequest(t, agentClient, agentPrivate)
	var viewerReady protocol.Message
	if err := viewerClient.ReadJSON(&viewerReady); err != nil || viewerReady.Type != "viewer_ready" || viewerReady.Mode != "watch" || protocol.HasCapability(viewerReady.Capabilities, protocol.CapabilityControl) {
		t.Fatalf("viewer ready=%+v err=%v", viewerReady, err)
	}
	assertViewerReadyGrant(t, viewerReady, "view-only-browser", viewOnlyPublicKey, agentPrivate)
	var viewerCount, sessions protocol.Message
	if err := agentClient.ReadJSON(&viewerCount); err != nil || viewerCount.Type != "viewer_count" {
		t.Fatalf("viewer count=%+v err=%v", viewerCount, err)
	}
	if err := agentClient.ReadJSON(&sessions); err != nil || sessions.Type != "session_list" || len(sessions.Sessions) != 1 || sessions.Sessions[0].Mode != "watch" || protocol.HasCapability(sessions.Sessions[0].Capabilities, protocol.CapabilityControl) {
		t.Fatalf("sessions=%+v err=%v", sessions, err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "mode", Mode: "control"}); err != nil {
		t.Fatal(err)
	}
	var denied protocol.Message
	if err := viewerClient.ReadJSON(&denied); err != nil || denied.Type != "mode" || denied.Mode != "watch" {
		t.Fatalf("denied mode=%+v err=%v", denied, err)
	}
	if err := agentClient.ReadJSON(&sessions); err != nil || sessions.Type != "session_list" || sessions.Sessions[0].Mode != "watch" {
		t.Fatalf("updated sessions=%+v err=%v", sessions, err)
	}

	_ = viewerClient.Close()
	select {
	case <-viewerDone:
	case <-time.After(time.Second):
		t.Fatal("viewer did not stop")
	}
	_ = agentClient.Close()
	select {
	case <-agentDone:
	case <-time.After(time.Second):
		t.Fatal("agent did not stop")
	}
}

func TestSignedGuestShareBypassesAccountRegistrationButNotAgentGrant(t *testing.T) {
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("", authorizer)
	agentServer, agentClient := websocketPair(t)
	agentDone := make(chan error, 1)
	go func() { agentDone <- hub.ServeAgent(agentServer) }()
	agentPrivate, err := writeAgentHello(agentClient, protocol.Message{
		Type: "agent_hello", DeviceID: "guest-share-host", Name: "Guest Share Host", Code: "482631",
		Platform: "darwin", Version: "test", Capabilities: protocol.AssistanceCapabilities(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	var agentReady protocol.Message
	if err := agentClient.ReadJSON(&agentReady); err != nil || agentReady.Type != "agent_ready" {
		t.Fatalf("agent ready=%+v err=%v", agentReady, err)
	}
	share := signedAssistanceShare(t, agentPrivate, "guest-share-host", "482631", protocol.AssistanceCapabilities(false), agentReady.ExpiresAt)

	// A structurally present but tampered share selects guest mode and must be
	// rejected before it can consume the one-time code or reach the account DB.
	tampered := share
	replacement := "A"
	if strings.HasPrefix(tampered.Signature, replacement) {
		replacement = "B"
	}
	tampered.Signature = replacement + tampered.Signature[1:]
	invalidServer, invalidClient := websocketPair(t)
	invalidDone := make(chan error, 1)
	go func() { invalidDone <- hub.ServeGuestViewer(invalidServer, "127.0.0.1:12001") }()
	writeViewerHello(t, invalidClient, protocol.Message{
		Type: "viewer_hello", DeviceID: "guest-share-host", Code: "482631", ViewerID: "guest-invalid",
		ViewerName: "Guest", Mode: "watch", Share: &tampered,
	})
	var rejection protocol.Message
	if err := invalidClient.ReadJSON(&rejection); err != nil || rejection.ErrorCode != "invalid_share" {
		t.Fatalf("tampered share rejection=%+v err=%v", rejection, err)
	}
	if err := <-invalidDone; !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("tampered share serve result=%v", err)
	}

	viewerServer, viewerClient := websocketPair(t)
	viewerDone := make(chan error, 1)
	go func() { viewerDone <- hub.ServeGuestViewer(viewerServer, "127.0.0.1:12002") }()
	viewerPublicKey := writeViewerHello(t, viewerClient, protocol.Message{
		Type: "viewer_hello", DeviceID: "guest-share-host", Code: "482631", ViewerID: "guest-browser-one",
		ViewerName: "临时协助访客", Mode: "control", Share: &share,
	})
	answerAssistanceChallenge(t, viewerClient, "482631")
	request := answerSessionRequest(t, agentClient, agentPrivate)
	if !request.Guest || request.Authorization != protocol.AuthorizationAssistance || request.Mode != "watch" ||
		protocol.HasCapability(request.Capabilities, protocol.CapabilityControl) {
		t.Fatalf("guest session request=%+v", request)
	}
	var ready protocol.Message
	if err := viewerClient.ReadJSON(&ready); err != nil || ready.Type != "viewer_ready" || !ready.Guest || ready.Mode != "watch" {
		t.Fatalf("guest viewer ready=%+v err=%v", ready, err)
	}
	assertViewerReadyGrant(t, ready, "guest-browser-one", viewerPublicKey, agentPrivate)
	var viewerCount, sessions protocol.Message
	if err := agentClient.ReadJSON(&viewerCount); err != nil || viewerCount.Type != "viewer_count" {
		t.Fatalf("guest viewer count=%+v err=%v", viewerCount, err)
	}
	if err := agentClient.ReadJSON(&sessions); err != nil || sessions.Type != "session_list" || len(sessions.Sessions) != 1 || !sessions.Sessions[0].Guest {
		t.Fatalf("guest session list=%+v err=%v", sessions, err)
	}
	authorizer.mu.Lock()
	viewerCalls := authorizer.viewerCalls
	authorizer.mu.Unlock()
	if viewerCalls != 0 {
		t.Fatalf("guest share unexpectedly used account viewer authorizer %d times", viewerCalls)
	}

	_ = viewerClient.Close()
	select {
	case <-viewerDone:
	case <-time.After(time.Second):
		t.Fatal("guest viewer did not stop")
	}
	_ = agentClient.Close()
	select {
	case <-agentDone:
	case <-time.After(time.Second):
		t.Fatal("agent did not stop")
	}
	authorizer.mu.Lock()
	events := append([]RelayEvent(nil), authorizer.events...)
	authorizer.mu.Unlock()
	sawGuestStart, sawGuestEnd := false, false
	for _, event := range events {
		if event.Guest && event.Action == "session.start" {
			sawGuestStart = true
		}
		if event.Guest && event.Action == "session.end" {
			sawGuestEnd = true
		}
	}
	if !sawGuestStart || !sawGuestEnd {
		t.Fatalf("guest audit events=%+v", events)
	}
}

func TestGuestViewerWithoutSignedShareIsRejected(t *testing.T) {
	hub := New("")
	server, client := websocketPair(t)
	done := make(chan error, 1)
	go func() { done <- hub.ServeGuestViewer(server, "127.0.0.1:12003") }()
	writeViewerHello(t, client, protocol.Message{
		Type: "viewer_hello", DeviceID: "missing-host", Code: "482631", ViewerID: "guest-no-share", Mode: "watch",
	})
	var rejection protocol.Message
	if err := client.ReadJSON(&rejection); err != nil || rejection.ErrorCode != "viewer_unauthorized" {
		t.Fatalf("missing share rejection=%+v err=%v", rejection, err)
	}
	if err := <-done; !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("missing share serve result=%v", err)
	}
}

func TestSignedGuestShareCannotRequestPortForwarding(t *testing.T) {
	hub := New("")
	agentServer, agentClient := websocketPair(t)
	agentDone := make(chan error, 1)
	go func() { agentDone <- hub.ServeAgent(agentServer) }()
	portsOnly := protocol.ToolCapabilities(false, true)
	agentPrivate, err := writeAgentHello(agentClient, protocol.Message{
		Type: "agent_hello", DeviceID: "guest-port-host", Name: "Guest Port Host", Code: "482631",
		Platform: "darwin", Version: "test", Capabilities: portsOnly,
	})
	if err != nil {
		t.Fatal(err)
	}
	var agentReady protocol.Message
	if err := agentClient.ReadJSON(&agentReady); err != nil || agentReady.Type != "agent_ready" {
		t.Fatalf("agent ready=%+v err=%v", agentReady, err)
	}
	share := signedAssistanceShare(t, agentPrivate, "guest-port-host", "482631", portsOnly, agentReady.ExpiresAt)
	viewerServer, viewerClient := websocketPair(t)
	viewerDone := make(chan error, 1)
	go func() { viewerDone <- hub.ServeGuestViewer(viewerServer, "127.0.0.1:12003") }()
	writeViewerHello(t, viewerClient, protocol.Message{
		Type: "viewer_hello", DeviceID: "guest-port-host", ViewerID: "guest-port-viewer",
		ViewerName: "Guest", Mode: "watch", Capabilities: portsOnly, Share: &share,
	})
	var rejection protocol.Message
	if err := viewerClient.ReadJSON(&rejection); err != nil || rejection.ErrorCode != "capability_unavailable" {
		t.Fatalf("guest port rejection=%+v err=%v", rejection, err)
	}
	if err := <-viewerDone; !errors.Is(err, ErrHostGrant) {
		t.Fatalf("guest port serve result=%v", err)
	}
	_ = viewerClient.Close()
	_ = agentClient.Close()
	select {
	case <-agentDone:
	case <-time.After(time.Second):
		t.Fatal("Agent did not stop")
	}
}

func TestSignedGuestShareCannotRequestRemotePower(t *testing.T) {
	hub := New("")
	agentServer, agentClient := websocketPair(t)
	agentDone := make(chan error, 1)
	go func() { agentDone <- hub.ServeAgent(agentServer) }()
	powerOnly := protocol.DeviceToolCapabilities(false, false, false, false, true)
	agentPrivate, err := writeAgentHello(agentClient, protocol.Message{
		Type: "agent_hello", DeviceID: "guest-power-host", Name: "Guest Power Host", Code: "482631",
		Platform: "darwin", Version: "test", Capabilities: powerOnly,
	})
	if err != nil {
		t.Fatal(err)
	}
	var agentReady protocol.Message
	if err := agentClient.ReadJSON(&agentReady); err != nil || agentReady.Type != "agent_ready" {
		t.Fatalf("agent ready=%+v err=%v", agentReady, err)
	}
	share := signedAssistanceShare(t, agentPrivate, "guest-power-host", "482631", powerOnly, agentReady.ExpiresAt)
	viewerServer, viewerClient := websocketPair(t)
	viewerDone := make(chan error, 1)
	go func() { viewerDone <- hub.ServeGuestViewer(viewerServer, "127.0.0.1:12004") }()
	writeViewerHello(t, viewerClient, protocol.Message{
		Type: "viewer_hello", DeviceID: "guest-power-host", ViewerID: "guest-power-viewer",
		ViewerName: "Guest", Mode: "watch", Capabilities: powerOnly, Share: &share,
	})
	var rejection protocol.Message
	if err := viewerClient.ReadJSON(&rejection); err != nil || rejection.ErrorCode != "capability_unavailable" {
		t.Fatalf("guest power rejection=%+v err=%v", rejection, err)
	}
	if err := <-viewerDone; !errors.Is(err, ErrHostGrant) {
		t.Fatalf("guest power serve result=%v", err)
	}
	_ = viewerClient.Close()
	_ = agentClient.Close()
	select {
	case <-agentDone:
	case <-time.After(time.Second):
		t.Fatal("Agent did not stop")
	}
}

func TestPeerTransportEligibilitySeparatesInitialMediaFromOnDemandTools(t *testing.T) {
	if !hasPeerTransportCapability(protocol.ToolCapabilities(false, true)) ||
		hasInitialPeerTransportCapability(protocol.ToolCapabilities(false, true)) {
		t.Fatal("ports-only session did not receive on-demand-only WebRTC eligibility")
	}
	if !hasPeerTransportCapability(protocol.DeviceToolCapabilities(true, false, false)) ||
		hasInitialPeerTransportCapability(protocol.DeviceToolCapabilities(true, false, false)) {
		t.Fatal("files-only session did not receive on-demand-only WebRTC eligibility")
	}
	if hasPeerTransportCapability(protocol.DeviceToolCapabilities(false, false, false, true)) {
		t.Fatal("wake-only session enabled WebRTC eligibility")
	}
	if hasPeerTransportCapability(protocol.DeviceToolCapabilities(false, false, false, false, true)) {
		t.Fatal("power-only session enabled WebRTC eligibility")
	}
	if !hasPeerTransportCapability(protocol.ToolCapabilities(true, true)) ||
		hasInitialPeerTransportCapability(protocol.ToolCapabilities(true, true)) {
		t.Fatal("terminal-only session did not receive on-demand-only WebRTC eligibility")
	}
	if !hasPeerTransportCapability(protocol.SessionCapabilities(false, false, false, false, true)) ||
		!hasInitialPeerTransportCapability(protocol.SessionCapabilities(false, false, false, false, true)) {
		t.Fatal("screen session lost WebRTC eligibility")
	}
	if !hasPeerTransportCapability(protocol.SessionCapabilities(false, false, false, true, false)) {
		t.Fatal("screen plus terminal session lost WebRTC eligibility")
	}
}

func TestDirectICEServersRemoveTURNURLsAndCredentials(t *testing.T) {
	servers := []protocol.ICEServer{
		{URLs: []string{"stun:stun.example.test:3478", "turn:turn.example.test:3478"}, Username: "temporary-user", Credential: "temporary-password"},
		{URLs: []string{"turns:turn.example.test:5349"}, Username: "turn-only", Credential: "secret"},
		{URLs: []string{"stuns:stun.example.test:5349"}},
	}
	direct := directICEServers(servers)
	if len(direct) != 2 || len(direct[0].URLs) != 1 || direct[0].URLs[0] != "stun:stun.example.test:3478" ||
		direct[0].Username != "" || direct[0].Credential != "" || len(direct[1].URLs) != 1 || direct[1].URLs[0] != "stuns:stun.example.test:5349" {
		t.Fatalf("direct ICE=%+v", direct)
	}
}

func TestTerminalOnlySessionAllocatesPeerTransportOnlyAfterAuthenticatedPrepare(t *testing.T) {
	provider := &testSessionICEProvider{defaults: []protocol.ICEServer{{URLs: []string{"stun:stun.example.test:3478"}}}}
	hub := New("enroll-secret")
	hub.SetSessionICEProvider(provider)
	terminalOnly := protocol.DeviceToolCapabilities(false, true, false)

	agentServer, agentClient := websocketPair(t)
	agentDone := make(chan error, 1)
	go func() { agentDone <- hub.ServeAgent(agentServer) }()
	agentPrivate, err := writeAgentHello(agentClient, protocol.Message{
		Type: "agent_hello", DeviceID: "terminal-host", Name: "Terminal Host", Code: "482631",
		Token: "enroll-secret", Platform: "darwin", Version: "test", Capabilities: terminalOnly,
	})
	if err != nil {
		t.Fatal(err)
	}
	var agentReady protocol.Message
	if err := agentClient.ReadJSON(&agentReady); err != nil || agentReady.Type != "agent_ready" {
		t.Fatalf("agent ready=%+v err=%v", agentReady, err)
	}
	if len(agentReady.ICEServers) != 1 || agentReady.ICEServers[0].URLs[0] != "stun:stun.example.test:3478" {
		t.Fatalf("Agent defaults=%+v", agentReady.ICEServers)
	}

	viewerServer, viewerClient := websocketPair(t)
	viewerDone := make(chan error, 1)
	go func() { viewerDone <- hub.ServeViewer(viewerServer, "127.0.0.1:11009") }()
	writeViewerHello(t, viewerClient, protocol.Message{
		Type: "viewer_hello", DeviceID: "terminal-host", Code: "482631", Mode: "watch",
		ViewerID: "terminal-browser", ViewerName: "Terminal Browser", Capabilities: terminalOnly,
	})
	answerAssistanceChallenge(t, viewerClient, "482631")
	answerSessionRequest(t, agentClient, agentPrivate)

	var viewerReady protocol.Message
	if err := viewerClient.ReadJSON(&viewerReady); err != nil || viewerReady.Type != "viewer_ready" {
		t.Fatalf("viewer ready=%+v err=%v", viewerReady, err)
	}
	if viewerReady.NegotiationID != "" || len(viewerReady.ICEServers) != 0 || viewerReady.ICEExpiresAt != 0 || viewerReady.ICERenewAt != 0 ||
		len(viewerReady.Capabilities) != 1 || viewerReady.Capabilities[0] != protocol.CapabilityTerminal {
		t.Fatalf("terminal-only Viewer received media material: %+v", viewerReady)
	}
	for _, messageType := range []string{"viewer_count", "session_list"} {
		var message protocol.Message
		if err := agentClient.ReadJSON(&message); err != nil || message.Type != messageType {
			t.Fatalf("first terminal-only Agent session message=%+v want=%s err=%v", message, messageType, err)
		}
	}
	provider.mu.Lock()
	endpoints := append([]string(nil), provider.endpoints...)
	provider.mu.Unlock()
	if len(endpoints) != 0 {
		t.Fatalf("terminal-only session allocated endpoint ICE=%q", endpoints)
	}

	if err := viewerClient.WriteJSON(protocol.Message{Type: "secure_hello", ViewerKey: "viewer-ephemeral-key", Signature: "viewer-signature"}); err != nil {
		t.Fatal(err)
	}
	var secureHello protocol.Message
	if err := agentClient.ReadJSON(&secureHello); err != nil || secureHello.Type != "secure_hello" {
		t.Fatalf("secure hello=%+v err=%v", secureHello, err)
	}
	if err := agentClient.WriteJSON(protocol.Message{
		Type: "secure_ready", SessionID: viewerReady.SessionID, AgentKey: "agent-ephemeral-key",
		PublicKey: "agent-identity-key", Signature: "agent-signature",
	}); err != nil {
		t.Fatal(err)
	}
	var secureReady protocol.Message
	if err := viewerClient.ReadJSON(&secureReady); err != nil || secureReady.Type != "secure_ready" {
		t.Fatalf("secure ready=%+v err=%v", secureReady, err)
	}
	var secureSessions protocol.Message
	if err := agentClient.ReadJSON(&secureSessions); err != nil || secureSessions.Type != "session_list" ||
		len(secureSessions.Sessions) != 1 || !secureSessions.Sessions[0].Secure {
		t.Fatalf("secure sessions=%+v err=%v", secureSessions, err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "transport", Transport: "webrtc"}); err != nil {
		t.Fatal(err)
	}
	var transport protocol.Message
	if err := viewerClient.ReadJSON(&transport); err != nil || transport.Type != "transport" || transport.Transport != "relay" {
		t.Fatalf("terminal-only transport=%+v err=%v", transport, err)
	}
	var relaySessions protocol.Message
	if err := agentClient.ReadJSON(&relaySessions); err != nil || relaySessions.Type != "session_list" ||
		len(relaySessions.Sessions) != 1 || relaySessions.Sessions[0].Transport != "relay" {
		t.Fatalf("terminal-only Relay session=%+v err=%v", relaySessions, err)
	}

	if err := viewerClient.WriteJSON(protocol.Message{Type: "webrtc_prepare", Transport: "p2p_only"}); err != nil {
		t.Fatal(err)
	}
	var prepared protocol.Message
	if err := viewerClient.ReadJSON(&prepared); err != nil || prepared.Type != "webrtc_prepared" ||
		!protocol.ValidNegotiationID(prepared.NegotiationID) || len(prepared.ICEServers) != 0 || prepared.ICEExpiresAt != 0 || prepared.ICERenewAt != 0 {
		t.Fatalf("terminal-only Viewer on-demand ICE=%+v err=%v", prepared, err)
	}
	provider.mu.Lock()
	endpoints = append([]string(nil), provider.endpoints...)
	provider.mu.Unlock()
	if len(endpoints) != 0 {
		t.Fatalf("terminal-only P2P-only preparation minted TURN endpoints=%q", endpoints)
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "webrtc_offer", NegotiationID: prepared.NegotiationID, SDP: "terminal-tool-offer"}); err != nil {
		t.Fatal(err)
	}
	var offer protocol.Message
	if err := agentClient.ReadJSON(&offer); err != nil || offer.Type != "webrtc_offer" ||
		offer.NegotiationID != prepared.NegotiationID || offer.SDP != "terminal-tool-offer" {
		t.Fatalf("terminal-only offer=%+v err=%v", offer, err)
	}
	if err := agentClient.WriteJSON(protocol.Message{Type: "webrtc_answer", SessionID: viewerReady.SessionID, NegotiationID: prepared.NegotiationID, SDP: "terminal-tool-answer"}); err != nil {
		t.Fatal(err)
	}
	var answer protocol.Message
	if err := viewerClient.ReadJSON(&answer); err != nil || answer.Type != "webrtc_answer" ||
		answer.NegotiationID != prepared.NegotiationID || answer.SDP != "terminal-tool-answer" {
		t.Fatalf("terminal-only answer=%+v err=%v", answer, err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "transport", Transport: "webrtc"}); err != nil {
		t.Fatal(err)
	}
	if err := viewerClient.ReadJSON(&transport); err != nil || transport.Type != "transport" || transport.Transport != "webrtc" {
		t.Fatalf("terminal-only negotiated transport=%+v err=%v", transport, err)
	}
	if err := agentClient.ReadJSON(&relaySessions); err != nil || relaySessions.Type != "session_list" ||
		len(relaySessions.Sessions) != 1 || relaySessions.Sessions[0].Transport != "webrtc" {
		t.Fatalf("terminal-only P2P session=%+v err=%v", relaySessions, err)
	}

	_ = viewerClient.Close()
	_ = agentClient.Close()
	select {
	case <-viewerDone:
	case <-time.After(time.Second):
		t.Fatal("Viewer did not stop")
	}
	select {
	case <-agentDone:
	case <-time.After(time.Second):
		t.Fatal("Agent did not stop")
	}
}

func TestPowerCapabilityProjectionRevocationAndContentFreeAudit(t *testing.T) {
	powerOnly := protocol.DeviceToolCapabilities(false, false, false, false, true)
	projected := capabilitiesLike(powerOnly, false, false, false, false, false, false, false, true)
	if len(projected) != 1 || projected[0] != protocol.CapabilityPower || protocol.HasCapability(projected, protocol.CapabilityScreen) {
		t.Fatalf("screen-free power projection=%v", projected)
	}
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("", authorizer)
	agent := &agentSession{
		id: "power-host", assistanceEnabled: true, trustedAccessEnabled: true,
		capabilities: powerOnly, viewers: make(map[*viewerSession]struct{}), controls: make(chan []byte, 8), done: make(chan struct{}),
	}
	viewer := &viewerSession{
		agent: agent, id: "power-session", viewerID: "native-viewer", name: "Native Viewer",
		authorization: protocol.AuthorizationDeviceTrust, capabilities: powerOnly,
		controls: make(chan []byte, 4), done: make(chan struct{}),
	}
	viewer.power.Store(true)
	viewer.secure.Store(true)
	agent.viewers[viewer] = struct{}{}
	hub.devices[agent.id] = agent
	hub.recordCapabilityEvent(agent, protocol.Message{
		SessionID: viewer.id, Action: "power.request", Outcome: "success", Ciphertext: "must-not-be-recorded",
	})
	authorizer.mu.Lock()
	if len(authorizer.events) != 1 || authorizer.events[0].Action != "power.request" ||
		authorizer.events[0].SessionID != viewer.id || authorizer.events[0].Outcome != "success" {
		t.Fatalf("power audit=%+v", authorizer.events)
	}
	authorizer.mu.Unlock()
	hub.updateAccessPolicy(agent, protocol.Message{
		Type: "access_policy", AssistanceEnabled: true, TrustedAccessEnabled: true,
		Capabilities: protocol.SessionCapabilities(false, false),
	})
	if viewer.power.Load() {
		t.Fatal("viewer power capability survived host revocation")
	}
}

func TestWakeCapabilityProjectionRevocationAndContentFreeAudit(t *testing.T) {
	wakeOnly := protocol.DeviceToolCapabilities(false, false, false, true)
	projected := capabilitiesLike(wakeOnly, false, false, false, false, false, false, true, false)
	if len(projected) != 1 || projected[0] != protocol.CapabilityWake || protocol.HasCapability(projected, protocol.CapabilityScreen) {
		t.Fatalf("screen-free wake projection=%v", projected)
	}
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("", authorizer)
	agent := &agentSession{
		id: "wake-host", assistanceEnabled: true, trustedAccessEnabled: true,
		capabilities: wakeOnly, viewers: make(map[*viewerSession]struct{}), controls: make(chan []byte, 8), done: make(chan struct{}),
	}
	viewer := &viewerSession{
		agent: agent, id: "wake-session", viewerID: "native-viewer", name: "Native Viewer",
		authorization: protocol.AuthorizationDeviceTrust, capabilities: wakeOnly,
		controls: make(chan []byte, 4), done: make(chan struct{}),
	}
	viewer.wake.Store(true)
	viewer.secure.Store(true)
	agent.viewers[viewer] = struct{}{}
	hub.devices[agent.id] = agent
	hub.recordCapabilityEvent(agent, protocol.Message{SessionID: viewer.id, Action: "wake.request", Outcome: "success", Ciphertext: "must-not-be-recorded"})
	authorizer.mu.Lock()
	if len(authorizer.events) != 1 || authorizer.events[0].Action != "wake.request" || authorizer.events[0].SessionID != viewer.id || authorizer.events[0].Outcome != "success" {
		t.Fatalf("wake audit=%+v", authorizer.events)
	}
	authorizer.mu.Unlock()
	hub.updateAccessPolicy(agent, protocol.Message{
		Type: "access_policy", AssistanceEnabled: true, TrustedAccessEnabled: true,
		Capabilities: protocol.SessionCapabilities(false, false),
	})
	if viewer.wake.Load() {
		t.Fatal("viewer wake capability survived host revocation")
	}
}

func TestScreenFreeFilesSurviveRelayCapabilityProjection(t *testing.T) {
	filesOnly := protocol.DeviceToolCapabilities(true, false, false)
	projected := capabilitiesLike(filesOnly, false, false, true, false, false, false, false, false)
	if len(projected) != 1 || projected[0] != protocol.CapabilityFiles || protocol.HasCapability(projected, protocol.CapabilityScreen) {
		t.Fatalf("screen-free files projection=%v", projected)
	}
}

func TestFinalControlIsDeliveredBeforeViewerTransportCloses(t *testing.T) {
	server, client := websocketPair(t)
	defer client.Close()
	viewer := &viewerSession{
		conn: server, controls: make(chan []byte, 2), finalControls: make(chan []byte, 1),
		frames: make(chan []byte, 1), done: make(chan struct{}),
	}
	viewer.writerActive.Store(true)
	go viewer.writeLoop()
	viewer.enqueueFinalControl(protocol.Message{Type: "error", ErrorCode: "host_policy_disabled"})
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var message protocol.Message
	if err := client.ReadJSON(&message); err != nil || message.Type != "error" || message.ErrorCode != "host_policy_disabled" {
		t.Fatalf("final control=%+v err=%v", message, err)
	}
	select {
	case <-viewer.done:
	case <-time.After(time.Second):
		t.Fatal("Viewer transport remained open after final control")
	}
}

func TestAssistancePolicyAudit(t *testing.T) {
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("", authorizer)
	agent := &agentSession{
		id:           "audit-host",
		capabilities: protocol.AssistanceCapabilities(true),
		viewers:      make(map[*viewerSession]struct{}),
		controls:     make(chan []byte, 2),
		done:         make(chan struct{}),
	}
	hub.devices[agent.id] = agent
	hub.updateAssistancePolicy(agent, protocol.AssistanceCapabilities(false))
	hub.updateAssistancePolicy(agent, []string{protocol.CapabilityControl})

	authorizer.mu.Lock()
	events := append([]RelayEvent(nil), authorizer.events...)
	authorizer.mu.Unlock()
	if len(events) != 2 {
		t.Fatalf("policy audit events=%+v", events)
	}
	if events[0].Action != "access.policy" || events[0].DeviceID != agent.id || events[0].Outcome != "success" || protocol.HasCapability(events[0].Capabilities, protocol.CapabilityControl) {
		t.Fatalf("successful policy audit=%+v", events[0])
	}
	if events[1].Action != "access.policy" || events[1].Outcome != "denied" {
		t.Fatalf("denied policy audit=%+v", events[1])
	}
}

func TestSecureClipboardRoutingRevocationAndAudit(t *testing.T) {
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("", authorizer)
	agent := &agentSession{
		id: "clipboard-host", assistanceEnabled: true, trustedAccessEnabled: true,
		capabilities: protocol.SessionCapabilities(true, true), viewers: make(map[*viewerSession]struct{}),
		controls: make(chan []byte, 8), done: make(chan struct{}),
	}
	viewer := &viewerSession{
		agent: agent, id: "clipboard-session", viewerID: "browser-one", name: "Browser",
		authorization: protocol.AuthorizationAssistance,
		capabilities:  protocol.SessionCapabilities(true, true), controls: make(chan []byte, 4), done: make(chan struct{}),
	}
	viewer.control.Store(true)
	viewer.clipboard.Store(true)
	viewer.secure.Store(true)
	agent.viewers[viewer] = struct{}{}
	hub.devices[agent.id] = agent

	hub.forwardViewerClipboard(viewer, protocol.Message{Type: "secure_clipboard", SessionID: "spoofed", Ciphertext: "dmlld2VyLWNpcGhlcnRleHQ"})
	var toAgent protocol.Message
	if err := json.Unmarshal(<-agent.controls, &toAgent); err != nil || toAgent.Type != "secure_clipboard" || toAgent.SessionID != viewer.id || toAgent.Ciphertext != "dmlld2VyLWNpcGhlcnRleHQ" {
		t.Fatalf("viewer to Agent clipboard=%+v err=%v", toAgent, err)
	}
	hub.forwardAgentClipboard(agent, protocol.Message{Type: "secure_clipboard", SessionID: viewer.id, Ciphertext: "YWdlbnQtY2lwaGVydGV4dA"})
	var toViewer protocol.Message
	if err := json.Unmarshal(<-viewer.controls, &toViewer); err != nil || toViewer.Type != "secure_clipboard" || toViewer.SessionID != viewer.id || toViewer.Ciphertext != "YWdlbnQtY2lwaGVydGV4dA" {
		t.Fatalf("Agent to viewer clipboard=%+v err=%v", toViewer, err)
	}

	hub.recordCapabilityEvent(agent, protocol.Message{SessionID: viewer.id, Action: "clipboard.read", Outcome: "success"})
	authorizer.mu.Lock()
	if len(authorizer.events) != 1 || authorizer.events[0].Action != "clipboard.read" || authorizer.events[0].SessionID != viewer.id || authorizer.events[0].Outcome != "success" {
		t.Fatalf("clipboard audit=%+v", authorizer.events)
	}
	authorizer.mu.Unlock()

	hub.updateAccessPolicy(agent, protocol.Message{
		Type: "access_policy", AssistanceEnabled: true, TrustedAccessEnabled: true,
		Capabilities: protocol.SessionCapabilities(true, false),
	})
	var policyAck protocol.Message
	if err := json.Unmarshal(<-agent.controls, &policyAck); err != nil || policyAck.Type != "access_policy" {
		t.Fatalf("policy acknowledgement=%+v err=%v", policyAck, err)
	}
	var restriction protocol.Message
	if err := json.Unmarshal(<-viewer.controls, &restriction); err != nil || restriction.Type != "mode" || restriction.Mode != "control" || protocol.HasCapability(restriction.Capabilities, protocol.CapabilityClipboard) || !protocol.HasCapability(restriction.Capabilities, protocol.CapabilityControl) {
		t.Fatalf("clipboard restriction=%+v err=%v", restriction, err)
	}
	if viewer.clipboard.Load() || !viewer.control.Load() {
		t.Fatalf("viewer capabilities after restriction: clipboard=%v control=%v", viewer.clipboard.Load(), viewer.control.Load())
	}
	var sessions protocol.Message
	if err := json.Unmarshal(<-agent.controls, &sessions); err != nil || sessions.Type != "session_list" || len(sessions.Sessions) != 1 || protocol.HasCapability(sessions.Sessions[0].Capabilities, protocol.CapabilityClipboard) {
		t.Fatalf("restricted session list=%+v err=%v", sessions, err)
	}
	hub.forwardViewerClipboard(viewer, protocol.Message{Ciphertext: "ZHJvcA"})
	select {
	case payload := <-agent.controls:
		t.Fatalf("revoked viewer clipboard was forwarded: %s", payload)
	default:
	}
	hub.forwardAgentClipboard(agent, protocol.Message{SessionID: viewer.id, Ciphertext: "ZHJvcA"})
	select {
	case payload := <-viewer.controls:
		t.Fatalf("revoked Agent clipboard was forwarded: %s", payload)
	default:
	}
}

func TestHostSessionCapabilityRevokeOnlyNarrowsExactViewer(t *testing.T) {
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("", authorizer)
	all := protocol.SessionCapabilities(true, true, true, true, true, true, true, true)
	agent := &agentSession{
		id: "revoke-host", viewers: make(map[*viewerSession]struct{}),
		controls: make(chan []byte, 16), done: make(chan struct{}),
	}
	viewer := &viewerSession{
		agent: agent, id: "revoke-session", viewerID: "viewer-one", name: "Viewer One",
		authorization: protocol.AuthorizationDeviceTrust, capabilities: append([]string(nil), all...),
		controls: make(chan []byte, 16), done: make(chan struct{}),
	}
	viewer.control.Store(true)
	viewer.clipboard.Store(true)
	viewer.files.Store(true)
	viewer.terminal.Store(true)
	viewer.ports.Store(true)
	viewer.audio.Store(true)
	viewer.wake.Store(true)
	viewer.power.Store(true)
	agent.viewers[viewer] = struct{}{}
	hub.devices[agent.id] = agent

	readViewer := func() protocol.Message {
		t.Helper()
		var message protocol.Message
		if err := json.Unmarshal(<-viewer.controls, &message); err != nil {
			t.Fatal(err)
		}
		return message
	}
	readAgent := func() protocol.Message {
		t.Helper()
		var message protocol.Message
		if err := json.Unmarshal(<-agent.controls, &message); err != nil {
			t.Fatal(err)
		}
		return message
	}
	assertRevoked := func(capability, wantMode string) {
		t.Helper()
		hub.revokeSessionCapability(agent, protocol.Message{
			Type: "session_capability_revoke", SessionID: viewer.id, Capability: capability,
		})
		toViewer := readViewer()
		if toViewer.Type != "mode" || toViewer.Mode != wantMode ||
			protocol.HasCapability(toViewer.Capabilities, capability) || !protocol.HasCapability(toViewer.Capabilities, protocol.CapabilityScreen) {
			t.Fatalf("Viewer revoke update=%+v", toViewer)
		}
		toAgent := readAgent()
		if toAgent.Type != "session_list" || toAgent.Count != 1 || len(toAgent.Sessions) != 1 ||
			toAgent.Sessions[0].ID != viewer.id || protocol.HasCapability(toAgent.Sessions[0].Capabilities, capability) {
			t.Fatalf("Agent revoke session list=%+v", toAgent)
		}
	}

	assertRevoked(protocol.CapabilityAudio, "control")
	if viewer.audio.Load() || !viewer.control.Load() || protocol.HasCapability(viewer.capabilities, protocol.CapabilityAudio) {
		t.Fatalf("audio revoke state: audio=%v control=%v capabilities=%v", viewer.audio.Load(), viewer.control.Load(), viewer.capabilities)
	}
	assertRevoked(protocol.CapabilityControl, "watch")
	if viewer.control.Load() || !viewer.files.Load() || protocol.HasCapability(viewer.capabilities, protocol.CapabilityControl) {
		t.Fatalf("control revoke state: control=%v files=%v capabilities=%v", viewer.control.Load(), viewer.files.Load(), viewer.capabilities)
	}

	// The same stale or invented command cannot re-add anything and cannot
	// remove screen through this irreversible path.
	hub.revokeSessionCapability(agent, protocol.Message{SessionID: viewer.id, Capability: protocol.CapabilityAudio})
	select {
	case payload := <-viewer.controls:
		t.Fatalf("duplicate revoke produced Viewer update: %s", payload)
	default:
	}
	select {
	case payload := <-agent.controls:
		t.Fatalf("duplicate revoke produced Agent update: %s", payload)
	default:
	}
	hub.revokeSessionCapability(agent, protocol.Message{SessionID: viewer.id, Capability: protocol.CapabilityScreen})
	invalid := readAgent()
	if invalid.Type != "error" || invalid.ErrorCode != "invalid_session_capability_revoke" ||
		!protocol.HasCapability(viewer.capabilities, protocol.CapabilityScreen) {
		t.Fatalf("screen revoke response=%+v capabilities=%v", invalid, viewer.capabilities)
	}

	last := &viewerSession{
		agent: agent, id: "last-tool", viewerID: "viewer-two", authorization: protocol.AuthorizationDeviceTrust,
		capabilities: []string{protocol.CapabilityFiles}, controls: make(chan []byte, 4), done: make(chan struct{}),
	}
	last.files.Store(true)
	agent.viewers[last] = struct{}{}
	hub.revokeSessionCapability(agent, protocol.Message{SessionID: last.id, Capability: protocol.CapabilityFiles})
	if !last.files.Load() || !reflect.DeepEqual(last.capabilities, []string{protocol.CapabilityFiles}) {
		t.Fatalf("last capability was removed: files=%v capabilities=%v", last.files.Load(), last.capabilities)
	}
	select {
	case payload := <-last.controls:
		t.Fatalf("last capability refusal produced Viewer update: %s", payload)
	default:
	}

	authorizer.mu.Lock()
	events := append([]RelayEvent(nil), authorizer.events...)
	authorizer.mu.Unlock()
	if len(events) != 5 || events[0].Action != "session.capability_revoke" || events[0].Outcome != "success" ||
		!reflect.DeepEqual(events[0].Capabilities, []string{protocol.CapabilityAudio}) ||
		events[1].Outcome != "success" || !reflect.DeepEqual(events[1].Capabilities, []string{protocol.CapabilityControl}) ||
		events[2].Outcome != "denied" || events[3].Outcome != "denied" || events[4].Outcome != "denied" {
		t.Fatalf("session capability revoke audit=%+v", events)
	}
}

func TestSecureFileRoutingRevocationAndContentFreeAudit(t *testing.T) {
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("", authorizer)
	agent := &agentSession{
		id: "files-host", assistanceEnabled: true, trustedAccessEnabled: true,
		capabilities: protocol.SessionCapabilities(false, false, true), viewers: make(map[*viewerSession]struct{}),
		controls: make(chan []byte, 8), done: make(chan struct{}),
	}
	viewer := &viewerSession{
		agent: agent, id: "files-session", viewerID: "browser-one", name: "Browser",
		authorization: protocol.AuthorizationAssistance,
		capabilities:  protocol.SessionCapabilities(false, false, true), controls: make(chan []byte, 4), done: make(chan struct{}),
	}
	viewer.files.Store(true)
	viewer.secure.Store(true)
	agent.viewers[viewer] = struct{}{}
	hub.devices[agent.id] = agent

	for _, messageType := range []string{"secure_file"} {
		hub.forwardViewerFile(viewer, protocol.Message{Type: messageType, SessionID: "spoofed", Ciphertext: "b3BhcXVl"})
		var toAgent protocol.Message
		if err := json.Unmarshal(<-agent.controls, &toAgent); err != nil || toAgent.Type != messageType || toAgent.SessionID != viewer.id || toAgent.Ciphertext != "b3BhcXVl" {
			t.Fatalf("viewer to Agent %s=%+v err=%v", messageType, toAgent, err)
		}
		hub.forwardAgentFile(agent, protocol.Message{Type: messageType, SessionID: viewer.id, Ciphertext: "Y2lwaGVydGV4dA"})
		var toViewer protocol.Message
		if err := json.Unmarshal(<-viewer.controls, &toViewer); err != nil || toViewer.Type != messageType || toViewer.SessionID != viewer.id || toViewer.Ciphertext != "Y2lwaGVydGV4dA" {
			t.Fatalf("Agent to viewer %s=%+v err=%v", messageType, toViewer, err)
		}
	}

	hub.recordCapabilityEvent(agent, protocol.Message{SessionID: viewer.id, Action: "files.upload", Outcome: "success", Name: "must-not-be-recorded.txt", Ciphertext: "must-not-be-recorded"})
	authorizer.mu.Lock()
	if len(authorizer.events) != 1 || authorizer.events[0].Action != "files.upload" || authorizer.events[0].SessionID != viewer.id || authorizer.events[0].Outcome != "success" {
		t.Fatalf("file audit=%+v", authorizer.events)
	}
	authorizer.mu.Unlock()

	hub.updateAccessPolicy(agent, protocol.Message{
		Type: "access_policy", AssistanceEnabled: true, TrustedAccessEnabled: true,
		Capabilities: protocol.SessionCapabilities(false, false),
	})
	<-agent.controls  // access_policy acknowledgement
	<-viewer.controls // capability restriction
	<-agent.controls  // session_list
	if viewer.files.Load() {
		t.Fatal("viewer files capability survived host revocation")
	}
	hub.forwardViewerFile(viewer, protocol.Message{Type: "secure_file", Ciphertext: "ZHJvcA"})
	select {
	case payload := <-agent.controls:
		t.Fatalf("revoked viewer file chunk was forwarded: %s", payload)
	default:
	}
	hub.forwardAgentFile(agent, protocol.Message{Type: "secure_file", SessionID: viewer.id, Ciphertext: "ZHJvcA"})
	select {
	case payload := <-viewer.controls:
		t.Fatalf("revoked Agent file chunk was forwarded: %s", payload)
	default:
	}
}

func TestSecureTerminalRoutingRevocationAndContentFreeAudit(t *testing.T) {
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("", authorizer)
	terminalOnly := protocol.SessionCapabilities(false, false, false, true)
	agent := &agentSession{
		id: "terminal-host", assistanceEnabled: true, trustedAccessEnabled: true,
		capabilities: terminalOnly, viewers: make(map[*viewerSession]struct{}),
		controls: make(chan []byte, 8), done: make(chan struct{}),
	}
	viewer := &viewerSession{
		agent: agent, id: "terminal-session", viewerID: "browser-one", name: "Browser",
		authorization: protocol.AuthorizationAssistance,
		capabilities:  terminalOnly, controls: make(chan []byte, 4), done: make(chan struct{}),
	}
	viewer.terminal.Store(true)
	viewer.secure.Store(true)
	agent.viewers[viewer] = struct{}{}
	hub.devices[agent.id] = agent

	hub.forwardViewerTerminal(viewer, protocol.Message{Type: "secure_terminal", SessionID: "spoofed", Ciphertext: "b3BhcXVl"})
	var toAgent protocol.Message
	if err := json.Unmarshal(<-agent.controls, &toAgent); err != nil || toAgent.Type != "secure_terminal" || toAgent.SessionID != viewer.id || toAgent.Ciphertext != "b3BhcXVl" {
		t.Fatalf("viewer to Agent terminal=%+v err=%v", toAgent, err)
	}
	hub.forwardAgentTerminal(agent, protocol.Message{Type: "secure_terminal", SessionID: viewer.id, Ciphertext: "Y2lwaGVydGV4dA"})
	var toViewer protocol.Message
	if err := json.Unmarshal(<-viewer.controls, &toViewer); err != nil || toViewer.Type != "secure_terminal" || toViewer.SessionID != viewer.id || toViewer.Ciphertext != "Y2lwaGVydGV4dA" {
		t.Fatalf("Agent to viewer terminal=%+v err=%v", toViewer, err)
	}

	hub.recordCapabilityEvent(agent, protocol.Message{SessionID: viewer.id, Action: "terminal.start", Outcome: "success", Ciphertext: "must-not-be-recorded"})
	authorizer.mu.Lock()
	if len(authorizer.events) != 1 || authorizer.events[0].Action != "terminal.start" || authorizer.events[0].SessionID != viewer.id || authorizer.events[0].Outcome != "success" {
		t.Fatalf("terminal audit=%+v", authorizer.events)
	}
	authorizer.mu.Unlock()

	hub.updateAccessPolicy(agent, protocol.Message{
		Type: "access_policy", AssistanceEnabled: true, TrustedAccessEnabled: true,
		Capabilities: protocol.SessionCapabilities(false, false),
	})
	<-agent.controls
	<-viewer.controls
	<-agent.controls
	if viewer.terminal.Load() {
		t.Fatal("viewer terminal capability survived host revocation")
	}
	hub.forwardViewerTerminal(viewer, protocol.Message{Type: "secure_terminal", Ciphertext: "ZHJvcA"})
	select {
	case payload := <-agent.controls:
		t.Fatalf("revoked viewer terminal was forwarded: %s", payload)
	default:
	}
	hub.forwardAgentTerminal(agent, protocol.Message{Type: "secure_terminal", SessionID: viewer.id, Ciphertext: "ZHJvcA"})
	select {
	case payload := <-viewer.controls:
		t.Fatalf("revoked Agent terminal was forwarded: %s", payload)
	default:
	}
}

func TestSecurePortsRoutingRevocationAndContentFreeAudit(t *testing.T) {
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("", authorizer)
	viewerServer, viewerClient := websocketPair(t)
	defer viewerClient.Close()
	portsOnly := protocol.ToolCapabilities(false, true)
	agent := &agentSession{
		id: "ports-host", assistanceEnabled: true, trustedAccessEnabled: true,
		capabilities: protocol.SessionCapabilities(false, false, false, false, true),
		viewers:      make(map[*viewerSession]struct{}), controls: make(chan []byte, 8), done: make(chan struct{}),
	}
	viewer := &viewerSession{
		conn:  viewerServer,
		agent: agent, id: "ports-session", viewerID: "viewer-native", name: "Native Viewer",
		authorization: protocol.AuthorizationDeviceTrust, capabilities: portsOnly,
		controls: make(chan []byte, 4), done: make(chan struct{}),
	}
	viewer.ports.Store(true)
	viewer.secure.Store(true)
	agent.viewers[viewer] = struct{}{}
	hub.devices[agent.id] = agent

	hub.forwardViewerPorts(viewer, protocol.Message{Type: "secure_ports", SessionID: "spoofed", Ciphertext: "b3BhcXVl"})
	var toAgent protocol.Message
	if err := json.Unmarshal(<-agent.controls, &toAgent); err != nil || toAgent.Type != "secure_ports" || toAgent.SessionID != viewer.id || toAgent.Ciphertext != "b3BhcXVl" {
		t.Fatalf("viewer to Agent ports=%+v err=%v", toAgent, err)
	}
	hub.forwardAgentPorts(agent, protocol.Message{Type: "secure_ports", SessionID: viewer.id, Ciphertext: "Y2lwaGVydGV4dA"})
	var toViewer protocol.Message
	if err := json.Unmarshal(<-viewer.controls, &toViewer); err != nil || toViewer.Type != "secure_ports" || toViewer.SessionID != viewer.id || toViewer.Ciphertext != "Y2lwaGVydGV4dA" {
		t.Fatalf("Agent to viewer ports=%+v err=%v", toViewer, err)
	}

	hub.recordCapabilityEvent(agent, protocol.Message{SessionID: viewer.id, Action: "ports.start", Outcome: "success", Ciphertext: "must-not-be-recorded"})
	authorizer.mu.Lock()
	if len(authorizer.events) != 1 || authorizer.events[0].Action != "ports.start" || authorizer.events[0].SessionID != viewer.id || authorizer.events[0].Outcome != "success" {
		t.Fatalf("ports audit=%+v", authorizer.events)
	}
	authorizer.mu.Unlock()

	hub.updateAccessPolicy(agent, protocol.Message{
		Type: "access_policy", AssistanceEnabled: true, TrustedAccessEnabled: true,
		Capabilities: protocol.SessionCapabilities(false, false),
	})
	<-agent.controls
	<-viewer.controls
	<-agent.controls
	if viewer.ports.Load() {
		t.Fatal("viewer ports capability survived host revocation")
	}
	hub.forwardViewerPorts(viewer, protocol.Message{Type: "secure_ports", Ciphertext: "ZHJvcA"})
	select {
	case payload := <-agent.controls:
		t.Fatalf("revoked viewer ports were forwarded: %s", payload)
	default:
	}
	hub.forwardAgentPorts(agent, protocol.Message{Type: "secure_ports", SessionID: viewer.id, Ciphertext: "ZHJvcA"})
	select {
	case payload := <-viewer.controls:
		t.Fatalf("revoked Agent ports were forwarded: %s", payload)
	default:
	}
}

func TestSecureAudioRoutingIsLatestOnlyRevocableAndContentFree(t *testing.T) {
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("", authorizer)
	agent := &agentSession{
		id: "audio-host", assistanceEnabled: true, trustedAccessEnabled: true,
		capabilities: protocol.SessionCapabilities(false, false, false, false, false, true),
		viewers:      make(map[*viewerSession]struct{}), controls: make(chan []byte, 8), done: make(chan struct{}),
	}
	viewer := &viewerSession{
		agent: agent, id: "audio-session", viewerID: "viewer-browser", name: "Browser Viewer",
		authorization: protocol.AuthorizationDeviceTrust,
		capabilities:  protocol.SessionCapabilities(false, false, false, false, false, true),
		controls:      make(chan []byte, 4), audioFrames: make(chan []byte, 1), done: make(chan struct{}),
	}
	viewer.audio.Store(true)
	viewer.secure.Store(true)
	agent.viewers[viewer] = struct{}{}
	hub.devices[agent.id] = agent

	hub.forwardAgentAudio(agent, protocol.Message{Type: "secure_audio", SessionID: viewer.id, Ciphertext: "Zmlyc3Q"})
	hub.forwardAgentAudio(agent, protocol.Message{Type: "secure_audio", SessionID: viewer.id, Ciphertext: "c2Vjb25k"})
	var latest protocol.Message
	if err := json.Unmarshal(<-viewer.audioFrames, &latest); err != nil || latest.Type != "secure_audio" || latest.Ciphertext != "c2Vjb25k" {
		t.Fatalf("latest audio=%+v err=%v", latest, err)
	}

	hub.recordCapabilityEvent(agent, protocol.Message{SessionID: viewer.id, Action: "audio.start", Outcome: "success", Ciphertext: "must-not-be-recorded"})
	authorizer.mu.Lock()
	if len(authorizer.events) != 1 || authorizer.events[0].Action != "audio.start" || authorizer.events[0].SessionID != viewer.id {
		t.Fatalf("audio audit=%+v", authorizer.events)
	}
	authorizer.mu.Unlock()

	hub.updateAccessPolicy(agent, protocol.Message{
		Type: "access_policy", AssistanceEnabled: true, TrustedAccessEnabled: true,
		Capabilities: protocol.SessionCapabilities(false, false),
	})
	if viewer.audio.Load() {
		t.Fatal("viewer audio capability survived host revocation")
	}
	hub.forwardAgentAudio(agent, protocol.Message{Type: "secure_audio", SessionID: viewer.id, Ciphertext: "ZHJvcA"})
	select {
	case payload := <-viewer.audioFrames:
		t.Fatalf("revoked Agent audio was forwarded: %s", payload)
	default:
	}
}

func TestReenablingAssistanceRotatesWhileTrustedViewerIsActive(t *testing.T) {
	hub := New("")
	agent := &agentSession{
		id: "policy-host", assistanceEnabled: false, trustedAccessEnabled: true, codeUsed: true,
		capabilities: protocol.AssistanceCapabilities(false), viewers: make(map[*viewerSession]struct{}),
		controls: make(chan []byte, 3), done: make(chan struct{}),
	}
	agent.viewers[&viewerSession{authorization: protocol.AuthorizationDeviceTrust, capabilities: protocol.AssistanceCapabilities(false)}] = struct{}{}
	hub.devices[agent.id] = agent
	hub.updateAccessPolicy(agent, protocol.Message{
		Type: "access_policy", AssistanceEnabled: true, TrustedAccessEnabled: true,
		Capabilities: protocol.AssistanceCapabilities(false),
	})
	var acknowledgement, rotation protocol.Message
	if err := json.Unmarshal(<-agent.controls, &acknowledgement); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(<-agent.controls, &rotation); err != nil {
		t.Fatal(err)
	}
	if acknowledgement.Type != "access_policy" || rotation.Type != "assistance_rotate_required" {
		t.Fatalf("ack=%+v rotation=%+v", acknowledgement, rotation)
	}
}

func TestHubEndToEndRelay(t *testing.T) {
	hub := New("enroll-secret")
	hub.SetICEServers([]protocol.ICEServer{{URLs: []string{"turn:turn.example.test:3478"}, Username: "temporary-user", Credential: "temporary-password"}})

	agentServer, agentClient := websocketPair(t)
	agentDone := make(chan error, 1)
	go func() { agentDone <- hub.ServeAgent(agentServer) }()
	agentPrivate, err := writeAgentHello(agentClient, protocol.Message{
		Type: "agent_hello", DeviceID: "studio-mac", Name: "Studio Mac",
		Code: "482631", Token: "enroll-secret", Platform: "darwin", Version: "test",
	})
	if err != nil {
		t.Fatalf("agent hello: %v", err)
	}
	var agentReady protocol.Message
	if err := agentClient.ReadJSON(&agentReady); err != nil || agentReady.Type != "agent_ready" {
		t.Fatalf("agent ready: message=%+v err=%v", agentReady, err)
	}
	if agentReady.Code != "" || agentReady.ExpiresAt == 0 || !protocol.HasCapability(agentReady.Capabilities, protocol.CapabilityControl) {
		t.Fatalf("agent assistance grant: %+v", agentReady)
	}
	if len(agentReady.ICEServers) != 1 || agentReady.ICEServers[0].Credential != "temporary-password" {
		t.Fatalf("Agent ICE configuration: %+v", agentReady.ICEServers)
	}

	wrongServer, wrongClient := websocketPair(t)
	wrongDone := make(chan error, 1)
	go func() { wrongDone <- hub.ServeViewer(wrongServer, "127.0.0.1:10001") }()
	writeViewerHello(t, wrongClient, protocol.Message{Type: "viewer_hello", DeviceID: "studio-mac", Code: "wrong-code", ViewerID: "browser-wrong"})
	answerAssistanceChallenge(t, wrongClient, "wrong-code")
	denyAssistanceRequest(t, agentClient, "wrong-code", "invalid_assistance_credential")
	var rejection protocol.Message
	if err := wrongClient.ReadJSON(&rejection); err != nil || rejection.ErrorCode != "invalid_code" {
		t.Fatalf("wrong code rejection: message=%+v err=%v", rejection, err)
	}
	if err := <-wrongDone; err != ErrHostGrant {
		t.Fatalf("wrong viewer result: %v", err)
	}

	viewerServer, viewerClient := websocketPair(t)
	viewerDone := make(chan error, 1)
	go func() { viewerDone <- hub.ServeViewer(viewerServer, "127.0.0.1:10002") }()
	viewerPublicKey := writeViewerHello(t, viewerClient, protocol.Message{
		Type: "viewer_hello", DeviceID: "studio-mac", Code: "482631", Mode: "control",
		ViewerID: "browser-one", ViewerName: "支持人员浏览器",
	})
	answerAssistanceChallenge(t, viewerClient, "482631")
	answerSessionRequest(t, agentClient, agentPrivate)
	var viewerReady protocol.Message
	if err := viewerClient.ReadJSON(&viewerReady); err != nil || viewerReady.Type != "viewer_ready" {
		t.Fatalf("viewer ready: message=%+v err=%v", viewerReady, err)
	}
	if !viewerReady.FastStart || viewerReady.SessionID == "" || !protocol.ValidNegotiationID(viewerReady.NegotiationID) {
		t.Fatalf("viewer ready identifiers are invalid: %+v", viewerReady)
	}
	if viewerReady.Mode != "control" || !protocol.HasCapability(viewerReady.Capabilities, protocol.CapabilityControl) {
		t.Fatalf("viewer capabilities: %+v", viewerReady)
	}
	assertViewerReadyGrant(t, viewerReady, "browser-one", viewerPublicKey, agentPrivate)
	if len(viewerReady.ICEServers) != 1 || viewerReady.ICEServers[0].URLs[0] != "turn:turn.example.test:3478" {
		t.Fatalf("Viewer ICE configuration: %+v", viewerReady.ICEServers)
	}
	var viewerCount protocol.Message
	if err := agentClient.ReadJSON(&viewerCount); err != nil || viewerCount.Type != "viewer_count" || viewerCount.Count != 1 {
		t.Fatalf("viewer count: message=%+v err=%v", viewerCount, err)
	}
	var sessionList protocol.Message
	if err := agentClient.ReadJSON(&sessionList); err != nil || sessionList.Type != "session_list" || len(sessionList.Sessions) != 1 {
		t.Fatalf("session list: message=%+v err=%v", sessionList, err)
	}
	if got := sessionList.Sessions[0]; got.ID != viewerReady.SessionID || got.ViewerID != "browser-one" || got.ViewerName != "支持人员浏览器" || got.ViewerFingerprint == "" || got.Mode != "control" || !protocol.HasCapability(got.Capabilities, protocol.CapabilityControl) {
		t.Fatalf("session identity = %+v", got)
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "ping", PingID: "diag-1", SentAt: 1784430000123}); err != nil {
		t.Fatalf("invalid viewer ping: %v", err)
	}
	if err := viewerClient.SetReadDeadline(time.Now().Add(80 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if err := viewerClient.ReadJSON(&protocol.Message{}); err == nil {
		t.Fatal("Relay answered a Viewer ping without a canonical 128-bit challenge")
	}
	if err := viewerClient.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "ping", PingID: "_-7dzLuqXkP0Xz_WTjM2Vw", SentAt: 1784430000123}); err != nil {
		t.Fatalf("viewer ping: %v", err)
	}
	var pong protocol.Message
	if err := viewerClient.ReadJSON(&pong); err != nil || pong.Type != "pong" || pong.PingID != "_-7dzLuqXkP0Xz_WTjM2Vw" || pong.SentAt != 1784430000123 {
		t.Fatalf("viewer pong: message=%+v err=%v", pong, err)
	}

	if err := viewerClient.WriteJSON(protocol.Message{Type: "secure_hello", SessionID: "spoofed", ViewerKey: "viewer-ephemeral-key", Signature: "viewer-session-signature"}); err != nil {
		t.Fatalf("viewer secure hello: %v", err)
	}
	var secureHello protocol.Message
	if err := agentClient.ReadJSON(&secureHello); err != nil || secureHello.Type != "secure_hello" || secureHello.SessionID != viewerReady.SessionID || secureHello.ViewerID != "browser-one" || secureHello.PublicKey != viewerPublicKey || secureHello.ViewerKey != "viewer-ephemeral-key" || secureHello.Signature != "viewer-session-signature" {
		t.Fatalf("agent secure hello: message=%+v err=%v", secureHello, err)
	}
	if err := agentClient.WriteJSON(protocol.Message{
		Type: "secure_ready", SessionID: secureHello.SessionID, AgentKey: "agent-ephemeral-key",
		PublicKey: "agent-identity-key", Signature: "agent-signature",
	}); err != nil {
		t.Fatalf("agent secure ready: %v", err)
	}
	var secureReady protocol.Message
	if err := viewerClient.ReadJSON(&secureReady); err != nil || secureReady.Type != "secure_ready" || secureReady.SessionID != viewerReady.SessionID || secureReady.Signature != "agent-signature" {
		t.Fatalf("viewer secure ready: message=%+v err=%v", secureReady, err)
	}
	var secureSessions protocol.Message
	if err := agentClient.ReadJSON(&secureSessions); err != nil || secureSessions.Type != "session_list" || len(secureSessions.Sessions) != 1 || !secureSessions.Sessions[0].Secure {
		t.Fatalf("agent secure session list: message=%+v err=%v", secureSessions, err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "secure_session", SessionID: "spoofed", Ciphertext: "bWV0YWRhdGEtcmVxdWVzdA", StreamPreference: "clarity", ResolutionPreference: "720p"}); err != nil {
		t.Fatalf("viewer encrypted metadata: %v", err)
	}
	var metadataRequest protocol.Message
	if err := agentClient.ReadJSON(&metadataRequest); err != nil || metadataRequest.Type != "secure_session" || metadataRequest.SessionID != viewerReady.SessionID || metadataRequest.Ciphertext != "bWV0YWRhdGEtcmVxdWVzdA" || metadataRequest.StreamPreference != "" || metadataRequest.ResolutionPreference != "" {
		t.Fatalf("agent encrypted metadata: message=%+v err=%v", metadataRequest, err)
	}
	// Liveness has its own bounded outer lane so ordinary metadata cannot starve
	// it. The Relay binds only the session and forwards opaque ciphertext.
	if err := viewerClient.WriteJSON(protocol.Message{Type: "secure_liveness", SessionID: "spoofed", Ciphertext: "ZW5jcnlwdGVkLWxpdmVuZXNz", PingID: "must-not-leak"}); err != nil {
		t.Fatalf("viewer encrypted liveness: %v", err)
	}
	var livenessRequest protocol.Message
	if err := agentClient.ReadJSON(&livenessRequest); err != nil || livenessRequest.Type != "secure_liveness" ||
		livenessRequest.SessionID != viewerReady.SessionID || livenessRequest.Ciphertext != "ZW5jcnlwdGVkLWxpdmVuZXNz" || livenessRequest.PingID != "" {
		t.Fatalf("agent encrypted liveness: message=%+v err=%v", livenessRequest, err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{
		Type: "secure_feedback", SessionID: "spoofed", Ciphertext: "ZW5jcnlwdGVkLWZlZWRiYWNr",
		FeedbackIntervalMs: 1, ReceivedBytes: 1, ReceivedFrames: 1, FrameGaps: 1, RTTMs: 1, LastCaptureID: 1,
	}); err != nil {
		t.Fatalf("viewer encrypted delivery feedback: %v", err)
	}
	var feedbackRequest protocol.Message
	if err := agentClient.ReadJSON(&feedbackRequest); err != nil || feedbackRequest.Type != "secure_feedback" ||
		feedbackRequest.SessionID != viewerReady.SessionID || feedbackRequest.Ciphertext != "ZW5jcnlwdGVkLWZlZWRiYWNr" ||
		feedbackRequest.FeedbackIntervalMs != 0 || feedbackRequest.ReceivedBytes != 0 || feedbackRequest.ReceivedFrames != 0 ||
		feedbackRequest.FrameGaps != 0 || feedbackRequest.RTTMs != 0 || feedbackRequest.LastCaptureID != 0 {
		t.Fatalf("agent encrypted delivery feedback: message=%+v err=%v", feedbackRequest, err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "secure_feedback", Ciphertext: "c2Vjb25kLWZlZWRiYWNr"}); err != nil {
		t.Fatal(err)
	}
	if err := agentClient.SetReadDeadline(time.Now().Add(80 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var rateLimitedFeedback protocol.Message
	if err := agentClient.ReadJSON(&rateLimitedFeedback); err == nil {
		t.Fatalf("feedback rate limit was bypassed: %+v", rateLimitedFeedback)
	}
	if err := agentClient.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := agentClient.WriteJSON(protocol.Message{Type: "secure_session", SessionID: viewerReady.SessionID, Ciphertext: "bWV0YWRhdGEtcmVzcG9uc2U", StreamPreference: "smooth", ResolutionPreference: "1080p"}); err != nil {
		t.Fatalf("agent encrypted metadata response: %v", err)
	}
	var metadataResponse protocol.Message
	if err := viewerClient.ReadJSON(&metadataResponse); err != nil || metadataResponse.Type != "secure_session" || metadataResponse.SessionID != viewerReady.SessionID || metadataResponse.Ciphertext != "bWV0YWRhdGEtcmVzcG9uc2U" || metadataResponse.StreamPreference != "" || metadataResponse.ResolutionPreference != "" {
		t.Fatalf("viewer encrypted metadata: message=%+v err=%v", metadataResponse, err)
	}
	if err := agentClient.WriteJSON(protocol.Message{Type: "secure_liveness", SessionID: viewerReady.SessionID, Ciphertext: "ZW5jcnlwdGVkLXJlY2VpcHQ", PingID: "must-not-leak"}); err != nil {
		t.Fatalf("agent encrypted liveness response: %v", err)
	}
	var livenessResponse protocol.Message
	if err := viewerClient.ReadJSON(&livenessResponse); err != nil || livenessResponse.Type != "secure_liveness" ||
		livenessResponse.SessionID != viewerReady.SessionID || livenessResponse.Ciphertext != "ZW5jcnlwdGVkLXJlY2VpcHQ" || livenessResponse.PingID != "" {
		t.Fatalf("viewer encrypted liveness: message=%+v err=%v", livenessResponse, err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "screen_keyframe", SessionID: "spoofed"}); err != nil {
		t.Fatalf("viewer keyframe request: %v", err)
	}
	var keyFrameRequest protocol.Message
	if err := agentClient.ReadJSON(&keyFrameRequest); err != nil || keyFrameRequest.Type != "screen_keyframe" || keyFrameRequest.SessionID != viewerReady.SessionID {
		t.Fatalf("agent keyframe request: message=%+v err=%v", keyFrameRequest, err)
	}

	wantCiphertext := []byte("encrypted-jpeg-frame")
	envelope, err := protocol.EncodeSessionPayload(viewerReady.SessionID, wantCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	if err := agentClient.WriteMessage(protocol.BinaryMessage, envelope); err != nil {
		t.Fatalf("agent encrypted frame: %v", err)
	}
	kind, frame, err := viewerClient.ReadMessage()
	if err != nil || kind != protocol.BinaryMessage || string(frame) != string(wantCiphertext) {
		t.Fatalf("viewer encrypted frame: kind=%d frame=%v err=%v", kind, frame, err)
	}

	if err := viewerClient.WriteJSON(protocol.Message{Type: "secure_control", SessionID: "spoofed", Ciphertext: "Y2lwaGVydGV4dA"}); err != nil {
		t.Fatalf("viewer encrypted control: %v", err)
	}
	var encryptedControl protocol.Message
	if err := agentClient.ReadJSON(&encryptedControl); err != nil || encryptedControl.Type != "secure_control" || encryptedControl.SessionID != viewerReady.SessionID || encryptedControl.Ciphertext != "Y2lwaGVydGV4dA" {
		t.Fatalf("agent encrypted control: message=%+v err=%v", encryptedControl, err)
	}

	if err := viewerClient.WriteJSON(protocol.Message{Type: "webrtc_offer", SessionID: "spoofed", SDP: "offer-without-negotiation"}); err != nil {
		t.Fatal(err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "webrtc_offer", SessionID: "spoofed", NegotiationID: viewerReady.NegotiationID, SDP: "viewer-offer"}); err != nil {
		t.Fatalf("viewer WebRTC offer: %v", err)
	}
	var offer protocol.Message
	if err := agentClient.ReadJSON(&offer); err != nil || offer.Type != "webrtc_offer" || offer.SessionID != viewerReady.SessionID || offer.NegotiationID != viewerReady.NegotiationID || offer.SDP != "viewer-offer" {
		t.Fatalf("agent WebRTC offer: message=%+v err=%v", offer, err)
	}
	if err := agentClient.WriteJSON(protocol.Message{Type: "webrtc_answer", SessionID: offer.SessionID, NegotiationID: offer.NegotiationID, SDP: "agent-answer"}); err != nil {
		t.Fatalf("agent WebRTC answer: %v", err)
	}
	var answer protocol.Message
	if err := viewerClient.ReadJSON(&answer); err != nil || answer.Type != "webrtc_answer" || answer.SessionID != viewerReady.SessionID || answer.NegotiationID != viewerReady.NegotiationID || answer.SDP != "agent-answer" {
		t.Fatalf("viewer WebRTC answer: message=%+v err=%v", answer, err)
	}
	mid := "0"
	line := uint16(0)
	viewerCandidate := &protocol.ICECandidate{
		Candidate: "candidate:viewer 1 UDP 2122260223 192.0.2.10 50000 typ host", SDPMid: &mid, SDPMLineIndex: &line,
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "webrtc_ice_candidate", SessionID: "spoofed", NegotiationID: viewerReady.NegotiationID, ICECandidate: viewerCandidate}); err != nil {
		t.Fatalf("viewer ICE candidate: %v", err)
	}
	var agentCandidate protocol.Message
	if err := agentClient.ReadJSON(&agentCandidate); err != nil || agentCandidate.Type != "webrtc_ice_candidate" || agentCandidate.SessionID != viewerReady.SessionID || agentCandidate.NegotiationID != viewerReady.NegotiationID || agentCandidate.ICECandidate == nil || agentCandidate.ICECandidate.Candidate != viewerCandidate.Candidate {
		t.Fatalf("agent ICE candidate: message=%+v err=%v", agentCandidate, err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "webrtc_ice_complete", SessionID: "spoofed", NegotiationID: viewerReady.NegotiationID}); err != nil {
		t.Fatalf("viewer ICE complete: %v", err)
	}
	var agentICEComplete protocol.Message
	if err := agentClient.ReadJSON(&agentICEComplete); err != nil || agentICEComplete.Type != "webrtc_ice_complete" || agentICEComplete.SessionID != viewerReady.SessionID || agentICEComplete.ICECandidate != nil {
		t.Fatalf("agent ICE complete: message=%+v err=%v", agentICEComplete, err)
	}
	agentCandidateValue := &protocol.ICECandidate{
		Candidate: "candidate:agent 1 UDP 2122260223 192.0.2.20 50001 typ host", SDPMid: &mid, SDPMLineIndex: &line,
	}
	if err := agentClient.WriteJSON(protocol.Message{Type: "webrtc_ice_candidate", SessionID: offer.SessionID, NegotiationID: offer.NegotiationID, ICECandidate: agentCandidateValue}); err != nil {
		t.Fatalf("agent ICE candidate: %v", err)
	}
	var viewerCandidateMessage protocol.Message
	if err := viewerClient.ReadJSON(&viewerCandidateMessage); err != nil || viewerCandidateMessage.Type != "webrtc_ice_candidate" || viewerCandidateMessage.SessionID != viewerReady.SessionID || viewerCandidateMessage.NegotiationID != viewerReady.NegotiationID || viewerCandidateMessage.ICECandidate == nil || viewerCandidateMessage.ICECandidate.Candidate != agentCandidateValue.Candidate {
		t.Fatalf("viewer ICE candidate: message=%+v err=%v", viewerCandidateMessage, err)
	}
	if err := agentClient.WriteJSON(protocol.Message{Type: "webrtc_ice_complete", SessionID: offer.SessionID, NegotiationID: offer.NegotiationID}); err != nil {
		t.Fatalf("agent ICE complete: %v", err)
	}
	var viewerICEComplete protocol.Message
	if err := viewerClient.ReadJSON(&viewerICEComplete); err != nil || viewerICEComplete.Type != "webrtc_ice_complete" || viewerICEComplete.SessionID != viewerReady.SessionID || viewerICEComplete.ICECandidate != nil {
		t.Fatalf("viewer ICE complete: message=%+v err=%v", viewerICEComplete, err)
	}

	usedServer, usedClient := websocketPair(t)
	usedDone := make(chan error, 1)
	go func() { usedDone <- hub.ServeViewer(usedServer, "127.0.0.1:10003") }()
	writeViewerHello(t, usedClient, protocol.Message{Type: "viewer_hello", DeviceID: "studio-mac", Code: "482631", ViewerID: "browser-used"})
	var usedRejection protocol.Message
	if err := usedClient.ReadJSON(&usedRejection); err != nil || usedRejection.ErrorCode != "code_used" {
		t.Fatalf("used code rejection: message=%+v err=%v", usedRejection, err)
	}
	if err := <-usedDone; err != ErrGrantUsed {
		t.Fatalf("used viewer result: %v", err)
	}

	if err := viewerClient.WriteJSON(protocol.Message{Type: "transport", Transport: "webrtc"}); err != nil {
		t.Fatalf("viewer transport: %v", err)
	}
	var transport protocol.Message
	if err := viewerClient.ReadJSON(&transport); err != nil || transport.Type != "transport" || transport.Transport != "webrtc" {
		t.Fatalf("viewer transport acknowledgement: message=%+v err=%v", transport, err)
	}
	var p2pSessions protocol.Message
	if err := agentClient.ReadJSON(&p2pSessions); err != nil || p2pSessions.Type != "session_list" || len(p2pSessions.Sessions) != 1 || p2pSessions.Sessions[0].Transport != "webrtc" {
		t.Fatalf("agent P2P session list: message=%+v err=%v", p2pSessions, err)
	}
	if err := agentClient.WriteJSON(protocol.Message{Type: "assistance_policy", Capabilities: protocol.AssistanceCapabilities(false)}); err != nil {
		t.Fatalf("host control revocation: %v", err)
	}
	var policyAck protocol.Message
	if err := agentClient.ReadJSON(&policyAck); err != nil || policyAck.Type != "access_policy" || protocol.HasCapability(policyAck.Capabilities, protocol.CapabilityControl) {
		t.Fatalf("policy acknowledgement: message=%+v err=%v", policyAck, err)
	}
	var forcedWatch protocol.Message
	if err := viewerClient.ReadJSON(&forcedWatch); err != nil || forcedWatch.Type != "mode" || forcedWatch.Mode != "watch" || protocol.HasCapability(forcedWatch.Capabilities, protocol.CapabilityControl) {
		t.Fatalf("forced watch mode: message=%+v err=%v", forcedWatch, err)
	}
	var revokedSessions protocol.Message
	if err := agentClient.ReadJSON(&revokedSessions); err != nil || revokedSessions.Type != "session_list" || len(revokedSessions.Sessions) != 1 || revokedSessions.Sessions[0].Mode != "watch" || protocol.HasCapability(revokedSessions.Sessions[0].Capabilities, protocol.CapabilityControl) {
		t.Fatalf("revoked session list: message=%+v err=%v", revokedSessions, err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "mode", Mode: "control"}); err != nil {
		t.Fatal(err)
	}
	var deniedUpgrade protocol.Message
	if err := viewerClient.ReadJSON(&deniedUpgrade); err != nil || deniedUpgrade.Type != "mode" || deniedUpgrade.Mode != "watch" {
		t.Fatalf("denied mode upgrade: message=%+v err=%v", deniedUpgrade, err)
	}
	var deniedSessions protocol.Message
	if err := agentClient.ReadJSON(&deniedSessions); err != nil || deniedSessions.Type != "session_list" || deniedSessions.Sessions[0].Mode != "watch" {
		t.Fatalf("denied upgrade session list: message=%+v err=%v", deniedSessions, err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "secure_control", Ciphertext: "Y2lwaGVydGV4dA"}); err != nil {
		t.Fatal(err)
	}
	if err := agentClient.SetReadDeadline(time.Now().Add(80 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var forbiddenControl protocol.Message
	if err := agentClient.ReadJSON(&forbiddenControl); err == nil {
		t.Fatalf("revoked control reached Agent: %+v", forbiddenControl)
	}
	if err := agentClient.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "secure_hello", ViewerKey: "replacement-viewer-key"}); err != nil {
		t.Fatalf("duplicate secure hello: %v", err)
	}
	if err := agentClient.SetReadDeadline(time.Now().Add(80 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var duplicateSecureHello protocol.Message
	if err := agentClient.ReadJSON(&duplicateSecureHello); err == nil {
		t.Fatalf("established session accepted duplicate secure hello: %+v", duplicateSecureHello)
	}
	if err := agentClient.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}

	_ = viewerClient.Close()
	select {
	case <-viewerDone:
	case <-time.After(time.Second):
		t.Fatal("viewer did not stop")
	}
	var emptyViewerCount protocol.Message
	if err := agentClient.ReadJSON(&emptyViewerCount); err != nil || emptyViewerCount.Type != "viewer_count" || emptyViewerCount.Count != 0 {
		t.Fatalf("empty viewer count: message=%+v err=%v", emptyViewerCount, err)
	}
	var emptySessionList protocol.Message
	if err := agentClient.ReadJSON(&emptySessionList); err != nil || emptySessionList.Type != "session_list" || len(emptySessionList.Sessions) != 0 {
		t.Fatalf("empty session list: message=%+v err=%v", emptySessionList, err)
	}
	rotated := answerAssistanceRotation(t, agentClient, "593817", protocol.AssistanceCapabilities(false))
	if rotated.Code != "" || rotated.ExpiresAt == 0 {
		t.Fatalf("rotated assistance grant exposed raw code: message=%+v", rotated)
	}

	oldServer, oldClient := websocketPair(t)
	oldDone := make(chan error, 1)
	go func() { oldDone <- hub.ServeViewer(oldServer, "127.0.0.1:10004") }()
	writeViewerHello(t, oldClient, protocol.Message{Type: "viewer_hello", DeviceID: "studio-mac", Code: "482631", ViewerID: "browser-old"})
	answerAssistanceChallenge(t, oldClient, "482631")
	denyAssistanceRequest(t, agentClient, "482631", "invalid_assistance_credential")
	var oldRejection protocol.Message
	if err := oldClient.ReadJSON(&oldRejection); err != nil || oldRejection.ErrorCode != "invalid_code" {
		t.Fatalf("old code rejection: message=%+v err=%v", oldRejection, err)
	}
	if err := <-oldDone; err != ErrHostGrant {
		t.Fatalf("old viewer result: %v", err)
	}

	_ = agentClient.Close()
	select {
	case <-agentDone:
	case <-time.After(time.Second):
		t.Fatal("agent did not stop")
	}
}

func TestAgentTrickleICEIsBoundedAndEndsOnce(t *testing.T) {
	hub := New("")
	agent := &agentSession{viewers: make(map[*viewerSession]struct{})}
	viewer := &viewerSession{
		agent: agent, id: "session-one", negotiationID: "neg_0123456789abcdef", agentAnswered: true,
		controls: make(chan []byte, maxTrickleICE+2), done: make(chan struct{}),
	}
	viewer.secure.Store(true)
	agent.viewers[viewer] = struct{}{}
	mid := "0"
	for index := 0; index < maxTrickleICE+2; index++ {
		hub.forwardAgentICE(agent, protocol.Message{
			Type: "webrtc_ice_candidate", SessionID: viewer.id, NegotiationID: viewer.negotiationID,
			ICECandidate: &protocol.ICECandidate{Candidate: fmt.Sprintf("candidate:%d 1 UDP 1 192.0.2.1 %d typ host", index, 40000+index), SDPMid: &mid},
		})
	}
	hub.forwardAgentICE(agent, protocol.Message{Type: "webrtc_ice_complete", SessionID: viewer.id, NegotiationID: viewer.negotiationID})
	hub.forwardAgentICE(agent, protocol.Message{Type: "webrtc_ice_complete", SessionID: viewer.id, NegotiationID: viewer.negotiationID})
	if got := len(viewer.controls); got != maxTrickleICE+1 {
		t.Fatalf("forwarded ICE signals=%d want=%d", got, maxTrickleICE+1)
	}
	for index := 0; index < maxTrickleICE; index++ {
		var message protocol.Message
		if err := json.Unmarshal(<-viewer.controls, &message); err != nil || message.Type != "webrtc_ice_candidate" || message.SessionID != viewer.id || message.NegotiationID != viewer.negotiationID {
			t.Fatalf("candidate %d: message=%+v err=%v", index, message, err)
		}
	}
	var complete protocol.Message
	if err := json.Unmarshal(<-viewer.controls, &complete); err != nil || complete.Type != "webrtc_ice_complete" || complete.ICECandidate != nil {
		t.Fatalf("complete: message=%+v err=%v", complete, err)
	}
}

func TestWebRTCRedialIsRateAndCountBounded(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	hub := New("")
	hub.now = func() time.Time { return now }
	agent := &agentSession{id: "bounded-host", viewers: make(map[*viewerSession]struct{}), controls: make(chan []byte, 8), done: make(chan struct{})}
	viewer := &viewerSession{
		agent: agent, id: "bounded-session", viewerID: "bounded-viewer", negotiationID: "neg_initial_0123456789",
		controls: make(chan []byte, 8), done: make(chan struct{}),
	}
	viewer.secure.Store(true)
	agent.viewers[viewer] = struct{}{}
	hub.devices[agent.id] = agent

	seen := map[string]struct{}{viewer.negotiationID: {}}
	for attempt := 0; attempt < maxWebRTCRedials; attempt++ {
		prepared, ok := hub.prepareViewerWebRTC(viewer, false)
		if !ok || !protocol.ValidNegotiationID(prepared.NegotiationID) {
			t.Fatalf("attempt %d was not prepared: message=%+v ok=%t", attempt+1, prepared, ok)
		}
		if _, duplicate := seen[prepared.NegotiationID]; duplicate {
			t.Fatalf("attempt %d reused negotiation ID %q", attempt+1, prepared.NegotiationID)
		}
		seen[prepared.NegotiationID] = struct{}{}
		if _, ok := hub.prepareViewerWebRTC(viewer, false); ok {
			t.Fatalf("attempt %d bypassed the redial gap", attempt+1)
		}
		now = now.Add(webRTCRedialGap)
	}
	if _, ok := hub.prepareViewerWebRTC(viewer, false); ok {
		t.Fatal("fourth WebRTC redial was accepted")
	}
	now = now.Add(recoveryRefill)
	if _, ok := hub.prepareViewerWebRTC(viewer, false); !ok {
		t.Fatal("a long relayed session could not look for a direct route again")
	}
}

func TestICERestartIsRateCountAndStateBounded(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	hub := New("")
	hub.now = func() time.Time { return now }
	agent := &agentSession{id: "restart-host", viewers: make(map[*viewerSession]struct{}), controls: make(chan []byte, 8), done: make(chan struct{})}
	viewer := &viewerSession{
		agent: agent, id: "restart-session", viewerID: "restart-viewer", negotiationID: "neg_initial_0123456789",
		viewerOffered: true, agentAnswered: true, controls: make(chan []byte, 8), done: make(chan struct{}),
	}
	viewer.secure.Store(true)
	agent.viewers[viewer] = struct{}{}
	hub.devices[agent.id] = agent

	if _, ok := hub.prepareViewerICERestart(viewer, "neg_stale_0123456789"); ok {
		t.Fatal("stale active negotiation ID authorized an ICE restart")
	}
	if _, ok := hub.prepareViewerCredentialRenewal(viewer, viewer.negotiationID); ok {
		t.Fatal("static ICE session authorized credential renewal")
	}
	seen := map[string]struct{}{viewer.negotiationID: {}}
	for attempt := 0; attempt < maxICERestarts; attempt++ {
		previous := viewer.negotiationID
		prepared, ok := hub.prepareViewerICERestart(viewer, previous)
		if !ok || prepared.Type != "webrtc_restart_ready" || !prepared.ICERestart ||
			prepared.PreviousNegotiationID != previous || !protocol.ValidNegotiationID(prepared.NegotiationID) {
			t.Fatalf("attempt %d was not prepared: message=%+v ok=%t", attempt+1, prepared, ok)
		}
		if _, duplicate := seen[prepared.NegotiationID]; duplicate {
			t.Fatalf("attempt %d reused negotiation ID %q", attempt+1, prepared.NegotiationID)
		}
		seen[prepared.NegotiationID] = struct{}{}
		var agentRestart protocol.Message
		if err := json.Unmarshal(<-agent.controls, &agentRestart); err != nil || agentRestart.Type != "webrtc_restart" ||
			agentRestart.NegotiationID != prepared.NegotiationID || agentRestart.PreviousNegotiationID != previous || !agentRestart.ICERestart {
			t.Fatalf("attempt %d Agent restart=%+v err=%v", attempt+1, agentRestart, err)
		}
		if _, ok := hub.prepareViewerICERestart(viewer, prepared.NegotiationID); ok {
			t.Fatalf("attempt %d bypassed pending-state or recovery-gap bound", attempt+1)
		}
		// Simulate the exact offer/answer transition before another recovery.
		viewer.viewerOffered = true
		viewer.agentAnswered = true
		viewer.iceRestart = false
		viewer.previousNegotiationID = ""
		now = now.Add(webRTCRedialGap)
	}
	if _, ok := hub.prepareViewerICERestart(viewer, viewer.negotiationID); ok {
		t.Fatal("third in-place ICE restart was accepted")
	}
}

func TestCredentialRenewalIsWindowEpochAndRateBoundedWithoutConsumingRecoveryBudget(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	provider := &testSessionICEProvider{}
	hub := New("")
	hub.now = func() time.Time { return now }
	hub.SetSessionICEProvider(provider)
	agent := &agentSession{id: "renew-host", viewers: make(map[*viewerSession]struct{}), controls: make(chan []byte, 16), done: make(chan struct{})}
	viewer := &viewerSession{
		agent: agent, id: "renew-session", viewerID: "renew-viewer", negotiationID: "neg_initial_0123456789",
		viewerOffered: true, agentAnswered: true, controls: make(chan []byte, 8), done: make(chan struct{}),
		iceExpiresAt: now.Add(10 * time.Minute).Unix(), iceRenewAt: now.Add(15 * time.Minute / 2).Unix(),
	}
	viewer.secure.Store(true)
	agent.viewers[viewer] = struct{}{}
	hub.devices[agent.id] = agent

	if _, ok := hub.prepareViewerCredentialRenewal(viewer, viewer.negotiationID); ok {
		t.Fatal("credential renewal was accepted before its Relay-issued window")
	}
	now = time.Unix(viewer.iceRenewAt, 0).UTC()
	previous := viewer.negotiationID
	prepared, ok := hub.prepareViewerCredentialRenewal(viewer, previous)
	if !ok || !prepared.ICERestart || !prepared.CredentialRenewal || prepared.PreviousNegotiationID != previous ||
		prepared.ICERenewAt <= now.Unix() || viewer.restartCount != 0 {
		t.Fatalf("first credential renewal=%+v ok=%t restartCount=%d", prepared, ok, viewer.restartCount)
	}
	var agentRenewal protocol.Message
	if err := json.Unmarshal(<-agent.controls, &agentRenewal); err != nil || !agentRenewal.CredentialRenewal ||
		agentRenewal.Type != "webrtc_restart" || agentRenewal.NegotiationID != prepared.NegotiationID {
		t.Fatalf("Agent renewal=%+v err=%v", agentRenewal, err)
	}
	if _, ok := hub.prepareViewerCredentialRenewal(viewer, previous); ok {
		t.Fatal("old credential epoch was renewed twice")
	}

	viewer.viewerOffered = true
	viewer.agentAnswered = true
	viewer.iceRestart = false
	viewer.credentialRenewal = false
	viewer.previousNegotiationID = ""
	viewer.iceRenewAt = now.Unix()
	now = now.Add(webRTCRedialGap)
	if _, ok := hub.prepareViewerCredentialRenewal(viewer, viewer.negotiationID); ok {
		t.Fatal("credential renewal bypassed its independent minimum gap")
	}
	now = viewer.lastCredentialRenewal.Add(iceRenewalGap)
	prepared, ok = hub.prepareViewerCredentialRenewal(viewer, viewer.negotiationID)
	if !ok || !prepared.CredentialRenewal || viewer.restartCount != 0 {
		t.Fatalf("second scheduled renewal=%+v ok=%t restartCount=%d", prepared, ok, viewer.restartCount)
	}
	<-agent.controls

	viewer.viewerOffered = true
	viewer.agentAnswered = true
	viewer.iceRestart = false
	viewer.credentialRenewal = false
	viewer.previousNegotiationID = ""
	now = now.Add(webRTCRedialGap)
	for attempt := 0; attempt < maxICERestarts; attempt++ {
		prepared, ok = hub.prepareViewerICERestart(viewer, viewer.negotiationID)
		if !ok || prepared.CredentialRenewal || viewer.restartCount != attempt+1 {
			t.Fatalf("failure restart %d=%+v ok=%t count=%d", attempt+1, prepared, ok, viewer.restartCount)
		}
		<-agent.controls
		viewer.viewerOffered = true
		viewer.agentAnswered = true
		viewer.iceRestart = false
		viewer.credentialRenewal = false
		viewer.previousNegotiationID = ""
		now = now.Add(webRTCRedialGap)
	}
}

func TestCredentialRenewAtIsThreeQuartersAndRejectsUnsafeTTL(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	if got, want := credentialRenewAt(now, now.Add(10*time.Minute).Unix()), now.Add(15*time.Minute/2).Unix(); got != want {
		t.Fatalf("renewAt=%d want=%d", got, want)
	}
	for _, expiresAt := range []int64{
		now.Unix(),
		now.Add(minRenewableICETTL - time.Second).Unix(),
		now.Add(maxRenewableICETTL + time.Second).Unix(),
	} {
		if got := credentialRenewAt(now, expiresAt); got != 0 {
			t.Fatalf("unsafe expiry %d produced renewAt=%d", expiresAt, got)
		}
	}
}

func TestHubQueuesFreshEndpointICEBeforeViewerCanOffer(t *testing.T) {
	fixedNow := time.Now().UTC().Truncate(time.Second)
	provider := &testSessionICEProvider{defaults: []protocol.ICEServer{{URLs: []string{"stun:stun.example.test:3478"}}}}
	hub := New("enroll-secret")
	hub.now = func() time.Time { return fixedNow }
	hub.SetSessionICEProvider(provider)

	agentServer, agentClient := websocketPair(t)
	agentDone := make(chan error, 1)
	go func() { agentDone <- hub.ServeAgent(agentServer) }()
	agentPrivate, err := writeAgentHello(agentClient, protocol.Message{
		Type: "agent_hello", DeviceID: "turn-host", Name: "TURN Host", Code: "482631",
		Token: "enroll-secret", Platform: "darwin", Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	var agentReady protocol.Message
	if err := agentClient.ReadJSON(&agentReady); err != nil || agentReady.Type != "agent_ready" {
		t.Fatalf("agent ready=%+v err=%v", agentReady, err)
	}
	if len(agentReady.ICEServers) != 1 || agentReady.ICEServers[0].URLs[0] != "stun:stun.example.test:3478" || agentReady.ICEExpiresAt != 0 {
		t.Fatalf("long-lived Agent received expiring TURN credentials: %+v", agentReady)
	}

	viewerServer, viewerClient := websocketPair(t)
	viewerDone := make(chan error, 1)
	go func() { viewerDone <- hub.ServeViewer(viewerServer, "127.0.0.1:11000") }()
	writeViewerHello(t, viewerClient, protocol.Message{
		Type: "viewer_hello", DeviceID: "turn-host", Code: "482631", Mode: "watch",
		ViewerID: "turn-browser", ViewerName: "TURN Browser",
	})
	answerAssistanceChallenge(t, viewerClient, "482631")
	answerSessionRequest(t, agentClient, agentPrivate)

	var agentICE protocol.Message
	if err := agentClient.ReadJSON(&agentICE); err != nil || agentICE.Type != "ice_servers" || agentICE.SessionID == "" {
		t.Fatalf("first Agent session message=%+v err=%v", agentICE, err)
	}
	if len(agentICE.ICEServers) != 1 || agentICE.ICEServers[0].Username != "agent-temporary" || agentICE.ICEExpiresAt != fixedNow.Add(10*time.Minute).Unix() {
		t.Fatalf("Agent endpoint ICE=%+v", agentICE)
	}
	var viewerReady protocol.Message
	if err := viewerClient.ReadJSON(&viewerReady); err != nil || viewerReady.Type != "viewer_ready" {
		t.Fatalf("viewer ready=%+v err=%v", viewerReady, err)
	}
	if viewerReady.SessionID != agentICE.SessionID || len(viewerReady.ICEServers) != 1 ||
		viewerReady.ICEServers[0].Username != "viewer-temporary" || viewerReady.ICEExpiresAt != agentICE.ICEExpiresAt ||
		viewerReady.ICERenewAt != fixedNow.Add(15*time.Minute/2).Unix() {
		t.Fatalf("Viewer endpoint ICE=%+v Agent ICE=%+v", viewerReady, agentICE)
	}
	if viewerReady.ICEServers[0].Username == agentICE.ICEServers[0].Username {
		t.Fatal("Agent and Viewer reused one TURN username")
	}
	provider.mu.Lock()
	endpoints := append([]string(nil), provider.endpoints...)
	provider.mu.Unlock()
	if len(endpoints) != 2 || !strings.HasPrefix(endpoints[0], "agent\x00turn-host\x00") || !strings.HasPrefix(endpoints[1], "viewer\x00turn-browser\x00") {
		t.Fatalf("provider endpoints=%q", endpoints)
	}

	_ = viewerClient.Close()
	_ = agentClient.Close()
	select {
	case <-viewerDone:
	case <-time.After(time.Second):
		t.Fatal("viewer did not stop")
	}
	select {
	case <-agentDone:
	case <-time.After(time.Second):
		t.Fatal("Agent did not stop")
	}
}

type forbiddenTURNIssuer struct{ t *testing.T }

func (f forbiddenTURNIssuer) OpenTURN(string, *relaylimit.Session) (func(time.Time) ([]protocol.ICEServer, []protocol.ICEServer, int64), func()) {
	return func(time.Time) ([]protocol.ICEServer, []protocol.ICEServer, int64) {
		f.t.Error("embedded TURN issued for a direct-only viewer")
		return nil, nil, 0
	}, func() {}
}

func TestDirectViewerHelloRestrictsBothPeersAcrossNegotiations(t *testing.T) {
	const stun = "stun:local.example.test:23478"
	mixed := []protocol.ICEServer{{URLs: []string{stun, "turn:local.example.test:23479"}, Username: "fixture", Credential: "fixture"}}
	want := []protocol.ICEServer{{URLs: []string{stun}}}
	for _, mode := range []string{"static", "external", "embedded"} {
		t.Run(mode, func(t *testing.T) {
			h := New("enroll-test")
			now := time.Now().UTC()
			h.now = func() time.Time { return now }
			provider := &testSessionICEProvider{defaults: mixed}
			switch mode {
			case "static":
				h.SetICEServers(mixed)
			case "external":
				h.SetSessionICEProvider(provider)
			case "embedded":
				h.SetICEServers(want)
				h.SetLocalTURN(forbiddenTURNIssuer{t})
			}
			send := func(c *protocol.Conn, m protocol.Message) {
				t.Helper()
				if err := c.WriteJSON(m); err != nil {
					t.Fatal(err)
				}
			}
			read := func(c *protocol.Conn, kind string) protocol.Message {
				t.Helper()
				var m protocol.Message
				if err := c.ReadJSON(&m); err != nil || m.Type != kind {
					t.Fatalf("want %s, got %s: %v", kind, m.Type, err)
				}
				return m
			}
			agentServer, a := websocketPair(t)
			defer a.Close()
			go h.ServeAgent(agentServer)
			private, err := writeAgentHello(a, protocol.Message{Type: "agent_hello", DeviceID: "direct-host", Name: "Demo", Token: "enroll-test", Platform: "darwin", Version: "test"})
			if err != nil {
				t.Fatal(err)
			}
			read(a, "agent_ready")
			viewerServer, v := websocketPair(t)
			defer v.Close()
			go h.ServeViewer(viewerServer, "127.0.0.1:11004")
			writeViewerHello(t, v, protocol.Message{Type: "viewer_hello", DeviceID: "direct-host", ViewerID: "direct-viewer", Mode: "watch", Authorization: protocol.AuthorizationDeviceTrust, Transport: "p2p_only"})
			grant := read(a, "session_request")
			grant.Type = "session_grant"
			grant.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, protocol.SessionGrantPayload(
				grant.SessionID, grant.DeviceID, grant.ViewerID, grant.PublicKey, grant.Authorization,
				grant.Guest, grant.Capabilities, grant.ExpiresAt, grant.GrantNonce,
			)))
			attachTestSessionDataBoundary(private, &grant)
			send(a, grant)
			checkPair := func(hostKind, viewerKind string) protocol.Message {
				t.Helper()
				host, viewer := read(a, hostKind), read(v, viewerKind)
				if !protocol.ValidNegotiationID(host.NegotiationID) || host.NegotiationID != viewer.NegotiationID {
					t.Fatal("negotiation mismatch")
				}
				for _, m := range []protocol.Message{host, viewer} {
					if !reflect.DeepEqual(m.ICEServers, want) || m.ICEExpiresAt != 0 || m.ICERenewAt != 0 {
						t.Fatalf("%s did not carry only uncredentialed STUN defaults", m.Type)
					}
				}
				return viewer
			}
			ready := checkPair("ice_servers", "viewer_ready")
			read(a, "viewer_count")
			read(a, "session_list")
			send(v, protocol.Message{Type: "secure_hello", ViewerKey: "test", Signature: "test"})
			read(a, "secure_hello")
			send(a, protocol.Message{Type: "secure_ready", SessionID: ready.SessionID, AgentKey: "test", PublicKey: "test", Signature: "test"})
			read(v, "secure_ready")
			read(a, "session_list")

			// No per-attempt restriction here: the session restriction must persist.
			send(v, protocol.Message{Type: "webrtc_prepare"})
			id := checkPair("ice_servers", "webrtc_prepared").NegotiationID
			send(v, protocol.Message{Type: "webrtc_offer", NegotiationID: id, SDP: "offer"})
			read(a, "webrtc_offer")
			send(a, protocol.Message{Type: "webrtc_answer", SessionID: ready.SessionID, NegotiationID: id, SDP: "answer"})
			read(v, "webrtc_answer")
			now = now.Add(webRTCRedialGap)
			send(v, protocol.Message{Type: "webrtc_renew", NegotiationID: id})
			if read(v, "webrtc_failed").ErrorCode != "webrtc_renewal_denied" {
				t.Fatal("credential renewal accepted")
			}
			send(v, protocol.Message{Type: "webrtc_restart", NegotiationID: id})
			checkPair("webrtc_restart", "webrtc_restart_ready")
			provider.mu.Lock()
			defer provider.mu.Unlock()
			if len(provider.endpoints) != 0 {
				t.Fatal("external credentials issued")
			}
		})
	}
}

func TestWebRTCRedialRefreshesCredentialsAndRejectsStaleSignals(t *testing.T) {
	fixedNow := time.Now().UTC().Truncate(time.Second)
	provider := &testSessionICEProvider{defaults: []protocol.ICEServer{{URLs: []string{"stun:stun.example.test:3478"}}}}
	hub := New("enroll-secret")
	hub.now = func() time.Time { return fixedNow }
	hub.SetSessionICEProvider(provider)

	agentServer, agentClient := websocketPair(t)
	agentDone := make(chan error, 1)
	go func() { agentDone <- hub.ServeAgent(agentServer) }()
	agentPrivate, err := writeAgentHello(agentClient, protocol.Message{
		Type: "agent_hello", DeviceID: "redial-host", Name: "Redial Host", Code: "482631",
		Token: "enroll-secret", Platform: "darwin", Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	var agentReady protocol.Message
	if err := agentClient.ReadJSON(&agentReady); err != nil || agentReady.Type != "agent_ready" {
		t.Fatalf("agent ready=%+v err=%v", agentReady, err)
	}

	viewerServer, viewerClient := websocketPair(t)
	viewerDone := make(chan error, 1)
	go func() { viewerDone <- hub.ServeViewer(viewerServer, "127.0.0.1:11001") }()
	writeViewerHello(t, viewerClient, protocol.Message{
		Type: "viewer_hello", DeviceID: "redial-host", Code: "482631", Mode: "watch",
		ViewerID: "redial-browser", ViewerName: "Redial Browser",
	})
	answerAssistanceChallenge(t, viewerClient, "482631")
	answerSessionRequest(t, agentClient, agentPrivate)

	var initialAgentICE protocol.Message
	if err := agentClient.ReadJSON(&initialAgentICE); err != nil || initialAgentICE.Type != "ice_servers" || !protocol.ValidNegotiationID(initialAgentICE.NegotiationID) {
		t.Fatalf("initial Agent ICE=%+v err=%v", initialAgentICE, err)
	}
	var viewerReady protocol.Message
	if err := viewerClient.ReadJSON(&viewerReady); err != nil || viewerReady.Type != "viewer_ready" || viewerReady.NegotiationID != initialAgentICE.NegotiationID {
		t.Fatalf("viewer ready=%+v initial ICE=%+v err=%v", viewerReady, initialAgentICE, err)
	}
	for _, messageType := range []string{"viewer_count", "session_list"} {
		var message protocol.Message
		if err := agentClient.ReadJSON(&message); err != nil || message.Type != messageType {
			t.Fatalf("initial Agent message=%+v want=%s err=%v", message, messageType, err)
		}
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "secure_hello", ViewerKey: "viewer-ephemeral-key", Signature: "viewer-signature"}); err != nil {
		t.Fatal(err)
	}
	var secureHello protocol.Message
	if err := agentClient.ReadJSON(&secureHello); err != nil || secureHello.Type != "secure_hello" {
		t.Fatalf("secure hello=%+v err=%v", secureHello, err)
	}
	if err := agentClient.WriteJSON(protocol.Message{
		Type: "secure_ready", SessionID: viewerReady.SessionID, AgentKey: "agent-ephemeral-key",
		PublicKey: "agent-identity-key", Signature: "agent-signature",
	}); err != nil {
		t.Fatal(err)
	}
	var secureReady protocol.Message
	if err := viewerClient.ReadJSON(&secureReady); err != nil || secureReady.Type != "secure_ready" {
		t.Fatalf("secure ready=%+v err=%v", secureReady, err)
	}
	var secureSessions protocol.Message
	if err := agentClient.ReadJSON(&secureSessions); err != nil || secureSessions.Type != "session_list" {
		t.Fatalf("secure sessions=%+v err=%v", secureSessions, err)
	}

	if err := viewerClient.WriteJSON(protocol.Message{Type: "webrtc_prepare"}); err != nil {
		t.Fatal(err)
	}
	var prepared protocol.Message
	if err := viewerClient.ReadJSON(&prepared); err != nil || prepared.Type != "webrtc_prepared" ||
		!protocol.ValidNegotiationID(prepared.NegotiationID) || prepared.NegotiationID == viewerReady.NegotiationID {
		t.Fatalf("prepared=%+v err=%v", prepared, err)
	}
	var refreshedAgentICE protocol.Message
	if err := agentClient.ReadJSON(&refreshedAgentICE); err != nil || refreshedAgentICE.Type != "ice_servers" ||
		refreshedAgentICE.NegotiationID != prepared.NegotiationID {
		t.Fatalf("refreshed Agent ICE=%+v prepared=%+v err=%v", refreshedAgentICE, prepared, err)
	}
	if refreshedAgentICE.ICEServers[0].Credential == initialAgentICE.ICEServers[0].Credential ||
		prepared.ICEServers[0].Credential == viewerReady.ICEServers[0].Credential {
		t.Fatal("WebRTC redial reused endpoint TURN credentials")
	}
	if err := agentClient.WriteJSON(protocol.Message{Type: "webrtc_answer", SessionID: viewerReady.SessionID, NegotiationID: prepared.NegotiationID, SDP: "premature-answer"}); err != nil {
		t.Fatal(err)
	}
	// The two connections are read independently. Wait until the relay has
	// handled the premature answer before the viewer sends its offers.
	probeID := "_-7dzLuqXkP0Xz_WTjM2Vw"
	if err := agentClient.WriteJSON(protocol.Message{Type: "session_list_probe", PingID: probeID}); err != nil {
		t.Fatal(err)
	}
	var probed protocol.Message
	if err := agentClient.ReadJSON(&probed); err != nil || probed.Type != "session_list" || probed.PingID != probeID {
		t.Fatalf("probe=%+v err=%v", probed, err)
	}

	if err := viewerClient.WriteJSON(protocol.Message{Type: "webrtc_offer", NegotiationID: viewerReady.NegotiationID, SDP: "stale-offer"}); err != nil {
		t.Fatal(err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "webrtc_offer", NegotiationID: prepared.NegotiationID, SDP: "fresh-offer"}); err != nil {
		t.Fatal(err)
	}
	var offer protocol.Message
	if err := agentClient.ReadJSON(&offer); err != nil || offer.Type != "webrtc_offer" || offer.NegotiationID != prepared.NegotiationID || offer.SDP != "fresh-offer" {
		t.Fatalf("fresh offer=%+v err=%v", offer, err)
	}
	if err := agentClient.WriteJSON(protocol.Message{Type: "webrtc_answer", SessionID: viewerReady.SessionID, NegotiationID: viewerReady.NegotiationID, SDP: "stale-answer"}); err != nil {
		t.Fatal(err)
	}
	if err := agentClient.WriteJSON(protocol.Message{Type: "webrtc_answer", SessionID: viewerReady.SessionID, NegotiationID: prepared.NegotiationID, SDP: "fresh-answer"}); err != nil {
		t.Fatal(err)
	}
	var answer protocol.Message
	if err := viewerClient.ReadJSON(&answer); err != nil || answer.Type != "webrtc_answer" || answer.NegotiationID != prepared.NegotiationID || answer.SDP != "fresh-answer" {
		t.Fatalf("fresh answer=%+v err=%v", answer, err)
	}

	// The established replacement is now eligible for a standards-based
	// in-place ICE restart. The Agent preparation must be queued before the
	// Viewer can receive permission to create its restart offer.
	fixedNow = fixedNow.Add(webRTCRedialGap)
	if err := viewerClient.WriteJSON(protocol.Message{Type: "webrtc_restart", NegotiationID: prepared.NegotiationID}); err != nil {
		t.Fatal(err)
	}
	var agentRestart protocol.Message
	if err := agentClient.ReadJSON(&agentRestart); err != nil || agentRestart.Type != "webrtc_restart" || !agentRestart.ICERestart ||
		agentRestart.PreviousNegotiationID != prepared.NegotiationID || !protocol.ValidNegotiationID(agentRestart.NegotiationID) {
		t.Fatalf("Agent restart=%+v err=%v", agentRestart, err)
	}
	var restartReady protocol.Message
	if err := viewerClient.ReadJSON(&restartReady); err != nil || restartReady.Type != "webrtc_restart_ready" || !restartReady.ICERestart ||
		restartReady.NegotiationID != agentRestart.NegotiationID || restartReady.PreviousNegotiationID != prepared.NegotiationID {
		t.Fatalf("Viewer restart ready=%+v Agent restart=%+v err=%v", restartReady, agentRestart, err)
	}
	if agentRestart.ICEServers[0].Credential == refreshedAgentICE.ICEServers[0].Credential ||
		restartReady.ICEServers[0].Credential == prepared.ICEServers[0].Credential {
		t.Fatal("ICE restart reused endpoint TURN credentials")
	}
	// Wrong epochs and offers that omit the authenticated restart intent are
	// ignored; only the exact old/new transition reaches the Agent.
	if err := viewerClient.WriteJSON(protocol.Message{
		Type: "webrtc_offer", NegotiationID: restartReady.NegotiationID,
		PreviousNegotiationID: prepared.NegotiationID, SDP: "restart-without-intent",
	}); err != nil {
		t.Fatal(err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{
		Type: "webrtc_offer", NegotiationID: restartReady.NegotiationID,
		PreviousNegotiationID: viewerReady.NegotiationID, ICERestart: true, SDP: "restart-wrong-previous",
	}); err != nil {
		t.Fatal(err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{
		Type: "webrtc_offer", NegotiationID: restartReady.NegotiationID,
		PreviousNegotiationID: prepared.NegotiationID, ICERestart: true, SDP: "restart-offer",
	}); err != nil {
		t.Fatal(err)
	}
	var restartOffer protocol.Message
	if err := agentClient.ReadJSON(&restartOffer); err != nil || restartOffer.Type != "webrtc_offer" || !restartOffer.ICERestart ||
		restartOffer.NegotiationID != restartReady.NegotiationID || restartOffer.PreviousNegotiationID != prepared.NegotiationID || restartOffer.SDP != "restart-offer" {
		t.Fatalf("restart offer=%+v err=%v", restartOffer, err)
	}
	if err := agentClient.WriteJSON(protocol.Message{
		Type: "webrtc_answer", SessionID: viewerReady.SessionID, NegotiationID: prepared.NegotiationID, SDP: "stale-restart-answer",
	}); err != nil {
		t.Fatal(err)
	}
	if err := agentClient.WriteJSON(protocol.Message{
		Type: "webrtc_answer", SessionID: viewerReady.SessionID, NegotiationID: restartReady.NegotiationID, SDP: "restart-answer",
	}); err != nil {
		t.Fatal(err)
	}
	var restartAnswer protocol.Message
	if err := viewerClient.ReadJSON(&restartAnswer); err != nil || restartAnswer.Type != "webrtc_answer" || !restartAnswer.ICERestart ||
		restartAnswer.NegotiationID != restartReady.NegotiationID || restartAnswer.PreviousNegotiationID != prepared.NegotiationID || restartAnswer.SDP != "restart-answer" {
		t.Fatalf("restart answer=%+v err=%v", restartAnswer, err)
	}

	// Healthy credential renewal uses the same in-place restart primitive but
	// has an independent, Relay-issued time window instead of consuming the two
	// failure-recovery attempts. An early request is denied before either
	// endpoint receives a fresh credential.
	if err := viewerClient.WriteJSON(protocol.Message{Type: "webrtc_renew", NegotiationID: restartReady.NegotiationID}); err != nil {
		t.Fatal(err)
	}
	var earlyRenewal protocol.Message
	if err := viewerClient.ReadJSON(&earlyRenewal); err != nil || earlyRenewal.Type != "webrtc_failed" ||
		earlyRenewal.ErrorCode != "webrtc_renewal_denied" || earlyRenewal.NegotiationID != restartReady.NegotiationID {
		t.Fatalf("early renewal rejection=%+v err=%v", earlyRenewal, err)
	}

	fixedNow = time.Unix(restartReady.ICERenewAt, 0).UTC()
	if err := viewerClient.WriteJSON(protocol.Message{Type: "webrtc_renew", NegotiationID: restartReady.NegotiationID}); err != nil {
		t.Fatal(err)
	}
	var agentRenewal protocol.Message
	if err := agentClient.ReadJSON(&agentRenewal); err != nil || agentRenewal.Type != "webrtc_restart" ||
		!agentRenewal.ICERestart || !agentRenewal.CredentialRenewal || agentRenewal.PreviousNegotiationID != restartReady.NegotiationID {
		t.Fatalf("Agent credential renewal=%+v err=%v", agentRenewal, err)
	}
	var renewalReady protocol.Message
	if err := viewerClient.ReadJSON(&renewalReady); err != nil || renewalReady.Type != "webrtc_restart_ready" ||
		!renewalReady.ICERestart || !renewalReady.CredentialRenewal || renewalReady.NegotiationID != agentRenewal.NegotiationID ||
		renewalReady.PreviousNegotiationID != restartReady.NegotiationID || renewalReady.ICERenewAt <= fixedNow.Unix() {
		t.Fatalf("Viewer credential renewal=%+v Agent=%+v err=%v", renewalReady, agentRenewal, err)
	}
	if agentRenewal.ICEServers[0].Credential == agentRestart.ICEServers[0].Credential ||
		renewalReady.ICEServers[0].Credential == restartReady.ICEServers[0].Credential {
		t.Fatal("healthy credential renewal reused endpoint TURN credentials")
	}
	if err := viewerClient.WriteJSON(protocol.Message{
		Type: "webrtc_offer", NegotiationID: renewalReady.NegotiationID,
		PreviousNegotiationID: restartReady.NegotiationID, ICERestart: true, SDP: "renewal-without-intent",
	}); err != nil {
		t.Fatal(err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{
		Type: "webrtc_offer", NegotiationID: renewalReady.NegotiationID,
		PreviousNegotiationID: restartReady.NegotiationID, ICERestart: true, CredentialRenewal: true, SDP: "renewal-offer",
	}); err != nil {
		t.Fatal(err)
	}
	var renewalOffer protocol.Message
	if err := agentClient.ReadJSON(&renewalOffer); err != nil || renewalOffer.Type != "webrtc_offer" ||
		!renewalOffer.ICERestart || !renewalOffer.CredentialRenewal || renewalOffer.NegotiationID != renewalReady.NegotiationID ||
		renewalOffer.PreviousNegotiationID != restartReady.NegotiationID || renewalOffer.SDP != "renewal-offer" {
		t.Fatalf("credential renewal offer=%+v err=%v", renewalOffer, err)
	}
	if err := agentClient.WriteJSON(protocol.Message{
		Type: "webrtc_answer", SessionID: viewerReady.SessionID, NegotiationID: renewalReady.NegotiationID, SDP: "renewal-answer",
	}); err != nil {
		t.Fatal(err)
	}
	var renewalAnswer protocol.Message
	if err := viewerClient.ReadJSON(&renewalAnswer); err != nil || renewalAnswer.Type != "webrtc_answer" ||
		!renewalAnswer.ICERestart || !renewalAnswer.CredentialRenewal || renewalAnswer.NegotiationID != renewalReady.NegotiationID ||
		renewalAnswer.PreviousNegotiationID != restartReady.NegotiationID || renewalAnswer.SDP != "renewal-answer" {
		t.Fatalf("credential renewal answer=%+v err=%v", renewalAnswer, err)
	}
	if err := viewerClient.WriteJSON(protocol.Message{Type: "webrtc_renew", NegotiationID: renewalReady.NegotiationID}); err != nil {
		t.Fatal(err)
	}
	var repeatedRenewal protocol.Message
	if err := viewerClient.ReadJSON(&repeatedRenewal); err != nil || repeatedRenewal.Type != "webrtc_failed" ||
		repeatedRenewal.ErrorCode != "webrtc_renewal_denied" || repeatedRenewal.NegotiationID != renewalReady.NegotiationID {
		t.Fatalf("repeated renewal rejection=%+v err=%v", repeatedRenewal, err)
	}

	_ = viewerClient.Close()
	_ = agentClient.Close()
	select {
	case <-viewerDone:
	case <-time.After(time.Second):
		t.Fatal("viewer did not stop")
	}
	select {
	case <-agentDone:
	case <-time.After(time.Second):
		t.Fatal("Agent did not stop")
	}
}

func TestAgentChallengeProofAndDurableAuthorizer(t *testing.T) {
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("not-a-shared-session-secret", authorizer)
	server, client := websocketPair(t)
	done := make(chan error, 1)
	go func() { done <- hub.ServeAgent(server) }()
	agentPrivate, err := writeAgentHello(client, protocol.Message{
		Type: "agent_hello", DeviceID: "signed-host", Name: "Signed Host",
		Code: "482631", Token: "one-time-token", Platform: "darwin", Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	var ready protocol.Message
	if err := client.ReadJSON(&ready); err != nil || ready.Type != "agent_ready" {
		t.Fatalf("ready=%+v err=%v", ready, err)
	}
	if authorizer.calls != 1 || authorizer.agent.DeviceID != "signed-host" || authorizer.agent.Token != "one-time-token" || len(authorizer.agent.PublicKey) != ed25519.PublicKeySize {
		t.Fatalf("authorizer=%+v calls=%d", authorizer.agent, authorizer.calls)
	}
	viewerServer, viewerClient := websocketPair(t)
	viewerDone := make(chan error, 1)
	go func() { viewerDone <- hub.ServeViewer(viewerServer, "127.0.0.1:10005") }()
	writeViewerHello(t, viewerClient, protocol.Message{Type: "viewer_hello", DeviceID: "signed-host", Code: "482631", ViewerID: "audit-viewer", ViewerName: "Audit Viewer"})
	answerAssistanceChallenge(t, viewerClient, "482631")
	answerSessionRequest(t, client, agentPrivate)
	var viewerReady protocol.Message
	if err := viewerClient.ReadJSON(&viewerReady); err != nil || viewerReady.Type != "viewer_ready" {
		t.Fatalf("viewer ready=%+v err=%v", viewerReady, err)
	}
	if authorizer.viewerCalls != 1 || authorizer.viewer.ViewerID != "audit-viewer" || len(authorizer.viewer.PublicKey) != ed25519.PublicKeySize {
		t.Fatalf("viewer authorizer=%+v calls=%d", authorizer.viewer, authorizer.viewerCalls)
	}
	if count := hub.DisconnectViewerIdentity("audit-viewer", "viewer_identity_revoked"); count != 1 {
		t.Fatalf("disconnected viewer count=%d", count)
	}
	select {
	case <-viewerDone:
	case <-time.After(time.Second):
		t.Fatal("viewer did not stop")
	}
	authorizer.mu.Lock()
	events := append([]RelayEvent(nil), authorizer.events...)
	authorizer.mu.Unlock()
	if len(events) != 2 || events[0].Action != "session.start" || events[1].Action != "session.end" || events[0].SessionID != viewerReady.SessionID {
		t.Fatalf("relay audit events=%+v", events)
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("signed Agent did not stop")
	}
}

func TestAgentKeyRotationRequiresBothKeysAndReachesDurableAuthorizer(t *testing.T) {
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("", authorizer)
	server, client := websocketPair(t)
	done := make(chan error, 1)
	go func() { done <- hub.ServeAgent(server) }()
	var challenge protocol.Message
	if err := client.ReadJSON(&challenge); err != nil {
		t.Fatal(err)
	}
	oldPublic, oldPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, newPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldEncoded := base64.RawURLEncoding.EncodeToString(oldPublic)
	newEncoded := base64.RawURLEncoding.EncodeToString(newPublic)
	expiresAt := time.Now().Add(time.Minute).Unix()
	capabilities := protocol.AssistanceCapabilities(true)
	exchange, err := assistancecrypto.New("rotation-host", newEncoded, expiresAt, testAssistanceSigner{private: newPrivate})
	if err != nil {
		t.Fatal(err)
	}
	rotationSignature := ed25519.Sign(oldPrivate, protocol.AgentKeyRotationPayload("rotation-host", oldEncoded, newEncoded))
	hello := protocol.Message{
		Type: "agent_hello", DeviceID: "rotation-host", Name: "Rotation Host", Platform: "darwin", Version: "test",
		ExpiresAt: expiresAt, AssistanceKey: exchange.PublicKey(), AssistanceKeySignature: exchange.Signature(), AssistanceKeyExpiresAt: expiresAt,
		PublicKey: newEncoded, PreviousPublicKey: oldEncoded, KeyRotationSignature: base64.RawURLEncoding.EncodeToString(rotationSignature),
		Capabilities: capabilities, AssistanceEnabled: true, TrustedAccessEnabled: true,
	}
	hello.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(newPrivate, protocol.AgentProofPayload(
		challenge.Challenge, hello.DeviceID, hello.PublicKey, hello.AssistanceKey, hello.AssistanceKeyExpiresAt,
		hello.Capabilities, hello.AssistanceEnabled, hello.TrustedAccessEnabled,
	)))
	if err := client.WriteJSON(hello); err != nil {
		t.Fatal(err)
	}
	var ready protocol.Message
	if err := client.ReadJSON(&ready); err != nil || ready.Type != "agent_ready" || ready.PublicKey != newEncoded {
		t.Fatalf("ready=%+v err=%v", ready, err)
	}
	authorizer.mu.Lock()
	got := authorizer.agent
	authorizer.mu.Unlock()
	if !bytes.Equal(got.PublicKey, newPublic) || !bytes.Equal(got.PreviousPublicKey, oldPublic) ||
		!bytes.Equal(got.KeyRotationSignature, rotationSignature) {
		t.Fatalf("authorizer rotation=%+v", got)
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("rotating Agent did not stop")
	}
}

func TestAgentKeyRotationRejectsMissingOrTamperedPreviousProof(t *testing.T) {
	oldPublic, oldPrivate, _ := ed25519.GenerateKey(rand.Reader)
	newPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	oldEncoded := base64.RawURLEncoding.EncodeToString(oldPublic)
	newEncoded := base64.RawURLEncoding.EncodeToString(newPublic)
	valid := base64.RawURLEncoding.EncodeToString(ed25519.Sign(oldPrivate,
		protocol.AgentKeyRotationPayload("rotation-host", oldEncoded, newEncoded)))
	for _, test := range []struct {
		name, previous, signature string
	}{
		{name: "missing signature", previous: oldEncoded},
		{name: "missing previous", signature: valid},
		{name: "same key", previous: newEncoded, signature: valid},
		{name: "tampered signature", previous: oldEncoded, signature: base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))},
	} {
		t.Run(test.name, func(t *testing.T) {
			message := &protocol.Message{DeviceID: "rotation-host", PublicKey: newEncoded, PreviousPublicKey: test.previous, KeyRotationSignature: test.signature}
			if _, _, err := decodeAgentRotationProof(message, newPublic); !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("rotation proof err=%v", err)
			}
		})
	}
}

func TestAgentRejectsProofForAnotherChallenge(t *testing.T) {
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("", authorizer)
	server, client := websocketPair(t)
	done := make(chan error, 1)
	go func() { done <- hub.ServeAgent(server) }()
	var challenge protocol.Message
	if err := client.ReadJSON(&challenge); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encodedPublicKey := base64.RawURLEncoding.EncodeToString(publicKey)
	capabilities := protocol.AssistanceCapabilities(false)
	expiresAt := time.Now().Add(time.Minute).Unix()
	exchange, err := assistancecrypto.New("signed-host", encodedPublicKey, expiresAt, testAssistanceSigner{private: privateKey})
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(privateKey, protocol.AgentProofPayload("different-challenge", "signed-host", encodedPublicKey, exchange.PublicKey(), expiresAt, capabilities, true, true))
	if err := client.WriteJSON(protocol.Message{
		Type: "agent_hello", DeviceID: "signed-host", Name: "Signed Host", ExpiresAt: expiresAt,
		AssistanceKey: exchange.PublicKey(), AssistanceKeySignature: exchange.Signature(), AssistanceKeyExpiresAt: expiresAt,
		PublicKey: encodedPublicKey, Signature: base64.RawURLEncoding.EncodeToString(signature), Capabilities: capabilities,
		AssistanceEnabled: true, TrustedAccessEnabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	var rejection protocol.Message
	if err := client.ReadJSON(&rejection); err != nil || rejection.ErrorCode != "invalid_agent_proof" {
		t.Fatalf("rejection=%+v err=%v", rejection, err)
	}
	if err := <-done; !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("serve result=%v", err)
	}
	if authorizer.calls != 0 {
		t.Fatal("invalid proof reached authorizer")
	}
}

func TestAgentProofBindsAssistanceCapabilities(t *testing.T) {
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("", authorizer)
	server, client := websocketPair(t)
	done := make(chan error, 1)
	go func() { done <- hub.ServeAgent(server) }()
	var challenge protocol.Message
	if err := client.ReadJSON(&challenge); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encodedPublicKey := base64.RawURLEncoding.EncodeToString(publicKey)
	signedCapabilities := protocol.AssistanceCapabilities(false)
	expiresAt := time.Now().Add(time.Minute).Unix()
	exchange, err := assistancecrypto.New("signed-host", encodedPublicKey, expiresAt, testAssistanceSigner{private: privateKey})
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(privateKey, protocol.AgentProofPayload(challenge.Challenge, "signed-host", encodedPublicKey, exchange.PublicKey(), expiresAt, signedCapabilities, true, true))
	if err := client.WriteJSON(protocol.Message{
		Type: "agent_hello", DeviceID: "signed-host", Name: "Signed Host", ExpiresAt: expiresAt,
		AssistanceKey: exchange.PublicKey(), AssistanceKeySignature: exchange.Signature(), AssistanceKeyExpiresAt: expiresAt,
		PublicKey: encodedPublicKey, Signature: base64.RawURLEncoding.EncodeToString(signature),
		Capabilities:      protocol.AssistanceCapabilities(true),
		AssistanceEnabled: true, TrustedAccessEnabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	var rejection protocol.Message
	if err := client.ReadJSON(&rejection); err != nil || rejection.ErrorCode != "invalid_agent_proof" {
		t.Fatalf("rejection=%+v err=%v", rejection, err)
	}
	if err := <-done; !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("serve result=%v", err)
	}
	if authorizer.calls != 0 {
		t.Fatal("capability-tampered proof reached authorizer")
	}
}

func TestAgentProofBindsHostAccessPolicy(t *testing.T) {
	hub := NewWithAuthorizer("", &captureAuthorizer{})
	server, client := websocketPair(t)
	done := make(chan error, 1)
	go func() { done <- hub.ServeAgent(server) }()
	var challenge protocol.Message
	if err := client.ReadJSON(&challenge); err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encodedPublicKey := base64.RawURLEncoding.EncodeToString(publicKey)
	capabilities := protocol.AssistanceCapabilities(false)
	expiresAt := time.Now().Add(time.Minute).Unix()
	exchange, err := assistancecrypto.New("signed-host", encodedPublicKey, expiresAt, testAssistanceSigner{private: privateKey})
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(privateKey, protocol.AgentProofPayload(
		challenge.Challenge, "signed-host", encodedPublicKey, exchange.PublicKey(), expiresAt, capabilities, true, true,
	))
	if err := client.WriteJSON(protocol.Message{
		Type: "agent_hello", DeviceID: "signed-host", Name: "Signed Host", ExpiresAt: expiresAt,
		AssistanceKey: exchange.PublicKey(), AssistanceKeySignature: exchange.Signature(), AssistanceKeyExpiresAt: expiresAt,
		PublicKey: encodedPublicKey, Signature: base64.RawURLEncoding.EncodeToString(signature), Capabilities: capabilities,
		AssistanceEnabled: false, TrustedAccessEnabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	var rejection protocol.Message
	if err := client.ReadJSON(&rejection); err != nil || rejection.ErrorCode != "invalid_agent_proof" {
		t.Fatalf("rejection=%+v err=%v", rejection, err)
	}
	if err := <-done; !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("serve result=%v", err)
	}
}

func TestAgentProofBindsAssistanceKeyAndExpiry(t *testing.T) {
	for _, test := range []struct {
		name      string
		tamperKey bool
	}{
		{name: "key", tamperKey: true},
		{name: "expiry"},
	} {
		t.Run(test.name, func(t *testing.T) {
			hub := NewWithAuthorizer("", &captureAuthorizer{})
			server, client := websocketPair(t)
			done := make(chan error, 1)
			go func() { done <- hub.ServeAgent(server) }()
			var challenge protocol.Message
			if err := client.ReadJSON(&challenge); err != nil {
				t.Fatal(err)
			}
			publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			encodedPublicKey := base64.RawURLEncoding.EncodeToString(publicKey)
			expiresAt := time.Now().Add(time.Minute).Unix()
			capabilities := protocol.AssistanceCapabilities(false)
			exchange, err := assistancecrypto.New("signed-host", encodedPublicKey, expiresAt, testAssistanceSigner{private: privateKey})
			if err != nil {
				t.Fatal(err)
			}
			signature := ed25519.Sign(privateKey, protocol.AgentProofPayload(
				challenge.Challenge, "signed-host", encodedPublicKey, exchange.PublicKey(), expiresAt, capabilities, true, true,
			))
			messageKey, messageExpiry := exchange.PublicKey(), expiresAt
			if test.tamperKey {
				replacement, keyErr := ecdh.P256().GenerateKey(rand.Reader)
				if keyErr != nil {
					t.Fatal(keyErr)
				}
				messageKey = base64.RawURLEncoding.EncodeToString(replacement.PublicKey().Bytes())
			} else {
				messageExpiry++
			}
			if err := client.WriteJSON(protocol.Message{
				Type: "agent_hello", DeviceID: "signed-host", Name: "Signed Host",
				AssistanceKey: messageKey, AssistanceKeySignature: exchange.Signature(),
				AssistanceKeyExpiresAt: messageExpiry, ExpiresAt: messageExpiry, Capabilities: capabilities,
				PublicKey: encodedPublicKey, Signature: base64.RawURLEncoding.EncodeToString(signature),
				AssistanceEnabled: true, TrustedAccessEnabled: true,
			}); err != nil {
				t.Fatal(err)
			}
			var rejection protocol.Message
			if err := client.ReadJSON(&rejection); err != nil || rejection.ErrorCode != "invalid_agent_proof" {
				t.Fatalf("rejection=%+v err=%v", rejection, err)
			}
			if err := <-done; !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("serve result=%v", err)
			}
		})
	}
}

func TestHubDeviceTrustGrantDoesNotConsumeAssistanceCode(t *testing.T) {
	authorizer := &captureAuthorizer{}
	hub := NewWithAuthorizer("enroll-secret", authorizer)
	agentServer, agentClient := websocketPair(t)
	agentDone := make(chan error, 1)
	go func() { agentDone <- hub.ServeAgent(agentServer) }()
	agentPrivate, err := writeAgentHello(agentClient, protocol.Message{
		Type: "agent_hello", DeviceID: "trusted-host", Name: "Trusted Host", Code: "482631",
		Token: "enroll-secret", Platform: "darwin", Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	var agentReady protocol.Message
	if err := agentClient.ReadJSON(&agentReady); err != nil || agentReady.Type != "agent_ready" {
		t.Fatalf("agent ready=%+v err=%v", agentReady, err)
	}

	trustedServer, trustedClient := websocketPair(t)
	trustedDone := make(chan error, 1)
	go func() { trustedDone <- hub.ServeViewer(trustedServer, "127.0.0.1:11001") }()
	trustedPublicKey := writeViewerHello(t, trustedClient, protocol.Message{
		Type: "viewer_hello", DeviceID: "trusted-host", Authorization: protocol.AuthorizationDeviceTrust,
		ViewerID: "viewer-trusted", ViewerName: "Trusted Browser", Mode: "control",
	})
	var trustRequest protocol.Message
	if err := agentClient.ReadJSON(&trustRequest); err != nil || trustRequest.Type != "session_request" ||
		trustRequest.Authorization != protocol.AuthorizationDeviceTrust || trustRequest.Code != "" {
		t.Fatalf("trusted request=%+v err=%v", trustRequest, err)
	}
	trustResponse := trustRequest
	trustResponse.Type = "session_grant"
	trustResponse.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(agentPrivate, protocol.SessionGrantPayload(
		trustResponse.SessionID, trustResponse.DeviceID, trustResponse.ViewerID, trustResponse.PublicKey, trustResponse.Authorization,
		trustResponse.Guest, trustResponse.Capabilities, trustResponse.ExpiresAt, trustResponse.GrantNonce,
	)))
	attachTestSessionDataBoundary(agentPrivate, &trustResponse)
	if err := agentClient.WriteJSON(trustResponse); err != nil {
		t.Fatal(err)
	}
	var trustedReady protocol.Message
	if err := trustedClient.ReadJSON(&trustedReady); err != nil || trustedReady.Type != "viewer_ready" ||
		trustedReady.Authorization != protocol.AuthorizationDeviceTrust {
		t.Fatalf("trusted ready=%+v err=%v", trustedReady, err)
	}
	assertViewerReadyGrant(t, trustedReady, "viewer-trusted", trustedPublicKey, agentPrivate)
	_ = trustedClient.Close()
	<-trustedDone

	assistanceServer, assistanceClient := websocketPair(t)
	assistanceDone := make(chan error, 1)
	go func() { assistanceDone <- hub.ServeViewer(assistanceServer, "127.0.0.1:11002") }()
	writeViewerHello(t, assistanceClient, protocol.Message{
		Type: "viewer_hello", DeviceID: "trusted-host", Code: "482631",
		ViewerID: "viewer-assistance", ViewerName: "Assistance Browser", Mode: "watch",
	})
	answerAssistanceChallenge(t, assistanceClient, "482631")
	var assistanceRequest protocol.Message
	for attempt := 0; attempt < 8; attempt++ {
		if err := agentClient.ReadJSON(&assistanceRequest); err != nil {
			t.Fatal(err)
		}
		if assistanceRequest.Type == "session_request" {
			break
		}
	}
	if assistanceRequest.Type != "session_request" || assistanceRequest.Authorization != protocol.AuthorizationAssistance || assistanceRequest.Code != "" ||
		assistanceRequest.AssistanceViewerKey == "" || assistanceRequest.AssistanceCiphertext == "" {
		t.Fatalf("assistance code was consumed by trusted session: %+v", assistanceRequest)
	}
	assertSealedAssistanceCode(t, agentClient, assistanceRequest, "482631")
	response := assistanceRequest
	response.Type = "session_grant"
	response.Code = ""
	response.AssistanceViewerKey = ""
	response.AssistanceCiphertext = ""
	response.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(agentPrivate, protocol.SessionGrantPayload(
		response.SessionID, response.DeviceID, response.ViewerID, response.PublicKey, response.Authorization,
		response.Guest, response.Capabilities, response.ExpiresAt, response.GrantNonce,
	)))
	attachTestSessionDataBoundary(agentPrivate, &response)
	if err := agentClient.WriteJSON(response); err != nil {
		t.Fatal(err)
	}
	var assistanceReady protocol.Message
	if err := assistanceClient.ReadJSON(&assistanceReady); err != nil || assistanceReady.Type != "viewer_ready" {
		t.Fatalf("assistance ready=%+v err=%v", assistanceReady, err)
	}
	_ = assistanceClient.Close()
	<-assistanceDone
	_ = agentClient.Close()
	<-agentDone
	authorizer.mu.Lock()
	defer authorizer.mu.Unlock()
	var sawTrustedSession bool
	for _, event := range authorizer.events {
		if event.Action == "session.start" && event.ViewerID == "viewer-trusted" && event.Authorization == protocol.AuthorizationDeviceTrust {
			sawTrustedSession = true
		}
	}
	if !sawTrustedSession {
		t.Fatalf("trusted authorization missing from audit events: %+v", authorizer.events)
	}
}

func TestExplicitDeviceTrustReconnectRequiresFreshSessionGrant(t *testing.T) {
	hub := New("enroll-secret")
	agentServer, agentClient := websocketPair(t)
	agentDone := make(chan error, 1)
	go func() { agentDone <- hub.ServeAgent(agentServer) }()
	agentPrivate, err := writeAgentHello(agentClient, protocol.Message{
		Type: "agent_hello", DeviceID: "reconnect-host", Name: "Reconnect Host",
		Token: "enroll-secret", Platform: "darwin", Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	var agentReady protocol.Message
	if err := agentClient.ReadJSON(&agentReady); err != nil || agentReady.Type != "agent_ready" {
		t.Fatalf("agent ready=%+v err=%v", agentReady, err)
	}

	viewerPublic, viewerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	viewerKey := base64.RawURLEncoding.EncodeToString(viewerPublic)
	connect := func(remoteAddr string, replay *protocol.Message) (protocol.Message, protocol.Message) {
		t.Helper()
		viewerServer, viewerClient := websocketPair(t)
		viewerDone := make(chan error, 1)
		go func() { viewerDone <- hub.ServeViewer(viewerServer, remoteAddr) }()
		gotViewerKey := writeViewerHelloWithIdentity(t, viewerClient, protocol.Message{
			Type: "viewer_hello", DeviceID: "reconnect-host", Authorization: protocol.AuthorizationDeviceTrust,
			ViewerID: "viewer-reconnect", ViewerName: "Reconnect Viewer", Mode: "control",
		}, viewerPrivate)
		if gotViewerKey != viewerKey {
			t.Fatalf("viewer identity changed: got=%q want=%q", gotViewerKey, viewerKey)
		}
		request := readAgentSessionRequest(t, agentClient)
		if request.Authorization != protocol.AuthorizationDeviceTrust || request.SessionID == "" || request.GrantNonce == "" {
			t.Fatalf("session request=%+v", request)
		}
		if replay != nil {
			if err := agentClient.WriteJSON(*replay); err != nil {
				t.Fatal(err)
			}
		}
		grant := request
		grant.Type = "session_grant"
		grant.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(agentPrivate, protocol.SessionGrantPayload(
			grant.SessionID, grant.DeviceID, grant.ViewerID, grant.PublicKey, grant.Authorization,
			grant.Guest, grant.Capabilities, grant.ExpiresAt, grant.GrantNonce,
		)))
		attachTestSessionDataBoundary(agentPrivate, &grant)
		if err := agentClient.WriteJSON(grant); err != nil {
			t.Fatal(err)
		}
		var ready protocol.Message
		if err := viewerClient.ReadJSON(&ready); err != nil || ready.Type != "viewer_ready" {
			t.Fatalf("viewer ready=%+v err=%v", ready, err)
		}
		assertViewerReadyGrant(t, ready, "viewer-reconnect", viewerKey, agentPrivate)
		_ = viewerClient.Close()
		<-viewerDone
		return grant, ready
	}

	firstGrant, firstReady := connect("127.0.0.1:11101", nil)
	secondGrant, secondReady := connect("127.0.0.1:11102", &firstGrant)
	if firstReady.SessionID == secondReady.SessionID || firstReady.GrantNonce == secondReady.GrantNonce ||
		firstReady.Signature == secondReady.Signature {
		t.Fatalf("reconnect reused authority: first=%+v second=%+v", firstReady, secondReady)
	}
	oldSignature, err := base64.RawURLEncoding.DecodeString(firstGrant.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if ed25519.Verify(agentPrivate.Public().(ed25519.PublicKey), protocol.SessionGrantPayload(
		secondGrant.SessionID, secondGrant.DeviceID, secondGrant.ViewerID, secondGrant.PublicKey, secondGrant.Authorization,
		secondGrant.Guest, secondGrant.Capabilities, secondGrant.ExpiresAt, secondGrant.GrantNonce,
	), oldSignature) {
		t.Fatal("first Agent grant verified for the fresh reconnect request")
	}

	_ = agentClient.Close()
	<-agentDone
}

func TestRelayRejectsTamperedAgentSessionGrant(t *testing.T) {
	hub := New("enroll-secret")
	agentServer, agentClient := websocketPair(t)
	agentDone := make(chan error, 1)
	go func() { agentDone <- hub.ServeAgent(agentServer) }()
	agentPrivate, err := writeAgentHello(agentClient, protocol.Message{
		Type: "agent_hello", DeviceID: "grant-host", Name: "Grant Host", Code: "482631",
		Token: "enroll-secret", Platform: "darwin", Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	var ready protocol.Message
	if err := agentClient.ReadJSON(&ready); err != nil || ready.Type != "agent_ready" {
		t.Fatalf("ready=%+v err=%v", ready, err)
	}
	viewerServer, viewerClient := websocketPair(t)
	viewerDone := make(chan error, 1)
	go func() { viewerDone <- hub.ServeViewer(viewerServer, "127.0.0.1:10009") }()
	writeViewerHello(t, viewerClient, protocol.Message{
		Type: "viewer_hello", DeviceID: "grant-host", Code: "482631",
		ViewerID: "viewer-browser", ViewerName: "Viewer", Mode: "control",
	})
	answerAssistanceChallenge(t, viewerClient, "482631")
	var request protocol.Message
	if err := agentClient.ReadJSON(&request); err != nil || request.Type != "session_request" {
		t.Fatalf("request=%+v err=%v", request, err)
	}
	response := request
	response.Type = "session_grant"
	response.Code = ""
	response.ViewerID = "viewer-attacker"
	response.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(agentPrivate, protocol.SessionGrantPayload(
		response.SessionID, response.DeviceID, response.ViewerID, response.PublicKey, response.Authorization,
		response.Guest, response.Capabilities, response.ExpiresAt, response.GrantNonce,
	)))
	attachTestSessionDataBoundary(agentPrivate, &response)
	if err := agentClient.WriteJSON(response); err != nil {
		t.Fatal(err)
	}
	var rejection protocol.Message
	if err := viewerClient.ReadJSON(&rejection); err != nil || rejection.ErrorCode != "host_grant_denied" {
		t.Fatalf("rejection=%+v err=%v", rejection, err)
	}
	if err := <-viewerDone; !errors.Is(err, ErrHostGrant) {
		t.Fatalf("viewer result=%v", err)
	}
	if devices := hub.Devices(); len(devices) != 1 || devices[0].Viewers != 0 {
		t.Fatalf("devices after rejected grant=%+v", devices)
	}
	rotated := answerAssistanceRotation(t, agentClient, "593817", protocol.AssistanceCapabilities(true))
	if rotated.Code != "" {
		t.Fatalf("rotated grant exposed raw code=%+v", rotated)
	}
	_ = agentClient.Close()
	select {
	case <-agentDone:
	case <-time.After(time.Second):
		t.Fatal("agent did not stop")
	}
}

func TestRelayRejectsTamperedAgentSessionDataBoundary(t *testing.T) {
	t.Run("tampered", func(t *testing.T) { testRelayRejectsAgentSessionDataBoundary(t, false) })
	t.Run("missing", func(t *testing.T) { testRelayRejectsAgentSessionDataBoundary(t, true) })
}

func testRelayRejectsAgentSessionDataBoundary(t *testing.T, missing bool) {
	hub := New("enroll-secret")
	agentServer, agentClient := websocketPair(t)
	agentDone := make(chan error, 1)
	go func() { agentDone <- hub.ServeAgent(agentServer) }()
	agentPrivate, err := writeAgentHello(agentClient, protocol.Message{
		Type: "agent_hello", DeviceID: "boundary-host", Name: "Boundary Host", Code: "482631",
		Token: "enroll-secret", Platform: "darwin", Version: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	var agentReady protocol.Message
	if err := agentClient.ReadJSON(&agentReady); err != nil || agentReady.Type != "agent_ready" {
		t.Fatalf("agent ready=%+v err=%v", agentReady, err)
	}
	viewerServer, viewerClient := websocketPair(t)
	viewerDone := make(chan error, 1)
	go func() { viewerDone <- hub.ServeViewer(viewerServer, "127.0.0.1:10010") }()
	writeViewerHello(t, viewerClient, protocol.Message{
		Type: "viewer_hello", DeviceID: "boundary-host", Code: "482631",
		ViewerID: "viewer-boundary", ViewerName: "Viewer", Mode: "control",
	})
	answerAssistanceChallenge(t, viewerClient, "482631")
	var request protocol.Message
	if err := agentClient.ReadJSON(&request); err != nil || request.Type != "session_request" {
		t.Fatalf("request=%+v err=%v", request, err)
	}
	response := request
	response.Type = "session_grant"
	response.Code = ""
	response.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(agentPrivate, protocol.SessionGrantPayloadForMessage(response)))
	boundary := protocol.SessionDataBoundary{
		Version: protocol.SessionDataBoundaryVersion, OSUnlockCredentials: "not_collected",
		MicrophoneCapture: "not_implemented", SystemAudioCapture: "explicit_host_opt_in",
		SessionPreferences: "viewer_memory_only", Mutable: false,
	}
	boundary.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(agentPrivate,
		protocol.SessionDataBoundaryPayload(response.SessionID, response.DeviceID, boundary)))
	boundary.MicrophoneCapture = "enabled"
	response.SessionDataBoundary = &boundary
	if missing {
		response.SessionDataBoundary = nil
	}
	if err := agentClient.WriteJSON(response); err != nil {
		t.Fatal(err)
	}
	var rejection protocol.Message
	if err := viewerClient.ReadJSON(&rejection); err != nil || rejection.ErrorCode != "host_grant_denied" {
		t.Fatalf("rejection=%+v err=%v", rejection, err)
	}
	if err := <-viewerDone; !errors.Is(err, ErrHostGrant) {
		t.Fatalf("viewer result=%v", err)
	}
	_ = agentClient.Close()
	select {
	case <-agentDone:
	case <-time.After(time.Second):
		t.Fatal("agent did not stop")
	}
}

func TestRelayPropagatesOnlySafeHostConfirmationErrors(t *testing.T) {
	for _, test := range []struct {
		name, agentCode, agentMessage, wantCode, wantMessage string
	}{
		{
			name: "host rejected", agentCode: "host_confirmation_denied", agentMessage: "本机用户拒绝了该连接",
			wantCode: "host_confirmation_denied", wantMessage: "本机用户拒绝了该连接",
		},
		{
			name: "confirmation timeout", agentCode: "host_confirmation_timeout", agentMessage: "等待本机确认超时",
			wantCode: "host_confirmation_timeout", wantMessage: "等待本机确认超时",
		},
		{
			name: "untrusted agent detail", agentCode: "internal_policy_detail", agentMessage: "sensitive internal detail",
			wantCode: "host_grant_denied", wantMessage: "被控端未授权该会话",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			hub := New("enroll-secret")
			agentServer, agentClient := websocketPair(t)
			agentDone := make(chan error, 1)
			go func() { agentDone <- hub.ServeAgent(agentServer) }()
			if _, err := writeAgentHello(agentClient, protocol.Message{
				Type: "agent_hello", DeviceID: "confirmation-host", Name: "Confirmation Host", Code: "482631",
				Token: "enroll-secret", Platform: "darwin", Version: "test",
			}); err != nil {
				t.Fatal(err)
			}
			var agentReady protocol.Message
			if err := agentClient.ReadJSON(&agentReady); err != nil || agentReady.Type != "agent_ready" {
				t.Fatalf("agent ready=%+v err=%v", agentReady, err)
			}

			viewerServer, viewerClient := websocketPair(t)
			viewerDone := make(chan error, 1)
			go func() { viewerDone <- hub.ServeViewer(viewerServer, "127.0.0.1:10019") }()
			writeViewerHello(t, viewerClient, protocol.Message{
				Type: "viewer_hello", DeviceID: "confirmation-host", Code: "482631",
				ViewerID: "viewer-confirmation", ViewerName: "Confirmation Viewer", Mode: "watch",
			})
			answerAssistanceChallenge(t, viewerClient, "482631")
			var request protocol.Message
			if err := agentClient.ReadJSON(&request); err != nil || request.Type != "session_request" {
				t.Fatalf("request=%+v err=%v", request, err)
			}
			response := request
			response.Type = "session_denied"
			response.Code = ""
			response.ErrorCode = test.agentCode
			response.Error = test.agentMessage
			if err := agentClient.WriteJSON(response); err != nil {
				t.Fatal(err)
			}
			var rejection protocol.Message
			if err := viewerClient.ReadJSON(&rejection); err != nil || rejection.Type != "error" ||
				rejection.ErrorCode != test.wantCode || rejection.Error != test.wantMessage {
				t.Fatalf("rejection=%+v err=%v", rejection, err)
			}
			if err := <-viewerDone; !errors.Is(err, ErrHostGrant) {
				t.Fatalf("viewer result=%v", err)
			}
			answerAssistanceRotation(t, agentClient, "593817", protocol.AssistanceCapabilities(true))
			_ = agentClient.Close()
			select {
			case <-agentDone:
			case <-time.After(time.Second):
				t.Fatal("agent did not stop")
			}
		})
	}
}

func TestViewerRejectsProofForAnotherChallenge(t *testing.T) {
	hub := New("")
	server, client := websocketPair(t)
	done := make(chan error, 1)
	go func() { done <- hub.ServeViewer(server, "127.0.0.1:10006") }()
	var challenge protocol.Message
	if err := client.ReadJSON(&challenge); err != nil || challenge.Type != "viewer_challenge" {
		t.Fatalf("challenge=%+v err=%v", challenge, err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encodedPublicKey := base64.RawURLEncoding.EncodeToString(publicKey)
	signature := ed25519.Sign(privateKey, protocol.ViewerProofPayload("different-challenge", "viewer-browser", encodedPublicKey))
	if err := client.WriteJSON(protocol.Message{
		Type: "viewer_hello", DeviceID: "missing-device", ViewerID: "viewer-browser", ViewerName: "Browser",
		PublicKey: encodedPublicKey, Signature: base64.RawURLEncoding.EncodeToString(signature),
	}); err != nil {
		t.Fatal(err)
	}
	var rejection protocol.Message
	if err := client.ReadJSON(&rejection); err != nil || rejection.ErrorCode != "invalid_viewer_proof" {
		t.Fatalf("rejection=%+v err=%v", rejection, err)
	}
	if err := <-done; !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("serve result=%v", err)
	}
}

func TestViewerRejectsAuthorizerKeyReplacement(t *testing.T) {
	authorizer := &captureAuthorizer{viewerOverride: &ViewerIdentity{ViewerID: "viewer-browser", ViewerName: "Browser", PublicKey: make([]byte, ed25519.PublicKeySize)}}
	hub := NewWithAuthorizer("", authorizer)
	server, client := websocketPair(t)
	done := make(chan error, 1)
	go func() { done <- hub.ServeViewer(server, "127.0.0.1:10007") }()
	writeViewerHello(t, client, protocol.Message{
		Type: "viewer_hello", DeviceID: "missing-device", ViewerID: "viewer-browser", ViewerName: "Browser", Code: "482631",
	})
	var rejection protocol.Message
	if err := client.ReadJSON(&rejection); err != nil || rejection.ErrorCode != "viewer_unauthorized" {
		t.Fatalf("rejection=%+v err=%v", rejection, err)
	}
	if err := <-done; !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("serve result=%v", err)
	}
}

func TestScopedViewerAuthorizationRunsBeforeDeviceLookup(t *testing.T) {
	hub := New("")
	server, client := websocketPair(t)
	done := make(chan error, 1)
	requests := make(chan AccountViewerRequest, 1)
	go func() {
		done <- hub.ServeViewerAuthorized(server, "127.0.0.1:10008", func(_ context.Context, request AccountViewerRequest) (ViewerIdentity, error) {
			requests <- request
			return ViewerIdentity{}, ErrUnauthorized
		})
	}()
	writeViewerHello(t, client, protocol.Message{
		Type: "viewer_hello", DeviceID: "missing-device", ViewerID: "viewer-scoped", ViewerName: "Scoped Browser", Mode: "control",
		OfflineAccessLease: &protocol.OfflineAccessLease{Version: 1, DeviceID: "missing-device", ViewerID: "viewer-scoped"},
	})
	var rejection protocol.Message
	if err := client.ReadJSON(&rejection); err != nil || rejection.ErrorCode != "viewer_unauthorized" {
		t.Fatalf("rejection=%+v err=%v", rejection, err)
	}
	request := <-requests
	if request.DeviceID != "missing-device" || request.Mode != "control" || request.Viewer.ViewerID != "viewer-scoped" || len(request.Viewer.PublicKey) != ed25519.PublicKeySize ||
		request.OfflineAccessLease == nil || request.OfflineAccessLease.DeviceID != "missing-device" {
		t.Fatalf("authorization request=%+v", request)
	}
	if err := <-done; !errors.Is(err, ErrUnauthorized) || errors.Is(err, ErrDeviceOffline) {
		t.Fatalf("serve result=%v", err)
	}
}

func TestViewerCannotSelfAssertNativeOperation(t *testing.T) {
	hub := New("")
	server, client := websocketPair(t)
	done := make(chan error, 1)
	authorized := make(chan struct{}, 1)
	go func() {
		done <- hub.ServeViewerAuthorized(server, "127.0.0.1:10008", func(_ context.Context, request AccountViewerRequest) (ViewerIdentity, error) {
			authorized <- struct{}{}
			return request.Viewer, nil
		})
	}()
	writeViewerHello(t, client, protocol.Message{
		Type: "viewer_hello", DeviceID: "missing-device", ViewerID: "viewer-scoped", ViewerName: "Scoped Browser",
		Mode: "watch", Capabilities: protocol.DeviceToolCapabilities(true, false, false), NativeOperation: "file-put",
	})
	var rejection protocol.Message
	if err := client.ReadJSON(&rejection); err != nil || rejection.ErrorCode != "invalid_request" {
		t.Fatalf("rejection=%+v err=%v", rejection, err)
	}
	select {
	case <-authorized:
		t.Fatal("Viewer-supplied native operation reached the account authorizer")
	default:
	}
	if err := <-done; !errors.Is(err, ErrInvalidHello) {
		t.Fatalf("serve result=%v", err)
	}
}

func TestScopedViewerAuthorizationClosesEstablishedSessionAtAbsoluteExpiry(t *testing.T) {
	hub := New("")
	agentServer, agentClient := websocketPair(t)
	agentDone := make(chan error, 1)
	go func() { agentDone <- hub.ServeAgent(agentServer) }()
	agentPrivate, err := writeAgentHello(agentClient, protocol.Message{
		Type: "agent_hello", DeviceID: "lease-expiry-host", Name: "Lease Expiry Host",
		TrustedAccessEnabled: true, Capabilities: protocol.DeviceToolCapabilities(true, false, false),
	})
	if err != nil {
		t.Fatal(err)
	}
	var agentReady protocol.Message
	if err := agentClient.ReadJSON(&agentReady); err != nil || agentReady.Type != "agent_ready" {
		t.Fatalf("agent ready=%+v err=%v", agentReady, err)
	}

	viewerServer, viewerClient := websocketPair(t)
	viewerDone := make(chan error, 1)
	go func() {
		viewerDone <- hub.ServeViewerAuthorized(viewerServer, "127.0.0.1:10009", func(_ context.Context, request AccountViewerRequest) (ViewerIdentity, error) {
			authorized := request.Viewer
			authorized.AuthorizedUntil = time.Now().Add(2 * time.Second)
			authorized.NativeOperation = "file-get"
			authorized.NativeIntentDigest = strings.Repeat("A", 43)
			return authorized, nil
		})
	}()
	writeViewerHello(t, viewerClient, protocol.Message{
		Type: "viewer_hello", DeviceID: "lease-expiry-host", ViewerID: "viewer-expiring", ViewerName: "Expiring Viewer",
		Authorization: protocol.AuthorizationDeviceTrust, Mode: "watch", Capabilities: protocol.DeviceToolCapabilities(true, false, false),
	})
	var request protocol.Message
	if err := agentClient.ReadJSON(&request); err != nil || request.Type != "session_request" || request.NativeOperation != "file-get" || request.NativeIntentDigest != strings.Repeat("A", 43) {
		t.Fatalf("request=%+v err=%v", request, err)
	}
	grant := request
	grant.Type = "session_grant"
	grant.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(agentPrivate, protocol.SessionGrantPayloadForMessage(grant)))
	boundary := protocol.SessionDataBoundary{
		Version: protocol.SessionDataBoundaryVersion, OSUnlockCredentials: "not_collected",
		MicrophoneCapture: "not_implemented", SystemAudioCapture: "explicit_host_opt_in",
		SessionPreferences: "viewer_memory_only", Mutable: false,
	}
	boundary.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(agentPrivate,
		protocol.SessionDataBoundaryPayload(grant.SessionID, grant.DeviceID, boundary)))
	grant.SessionDataBoundary = &boundary
	if err := agentClient.WriteJSON(grant); err != nil {
		t.Fatal(err)
	}
	var ready protocol.Message
	if err := viewerClient.ReadJSON(&ready); err != nil || ready.Type != "viewer_ready" || ready.NativeOperation != "file-get" || ready.NativeIntentDigest != strings.Repeat("A", 43) ||
		!protocol.ValidSessionDataBoundary(ready.SessionDataBoundary) || ready.SessionDataBoundary.Signature != boundary.Signature {
		t.Fatalf("viewer ready=%+v err=%v", ready, err)
	}
	select {
	case <-viewerDone:
	case <-time.After(4 * time.Second):
		t.Fatal("established Viewer session survived its account authorization expiry")
	}
	_ = viewerClient.Close()
	_ = agentClient.Close()
	<-agentDone
}

func writeAgentHello(conn *protocol.Conn, hello protocol.Message) (ed25519.PrivateKey, error) {
	var challenge protocol.Message
	if err := conn.ReadJSON(&challenge); err != nil {
		return nil, err
	}
	if challenge.Type != "agent_challenge" || challenge.Challenge == "" {
		return nil, ErrInvalidHello
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	hello.PublicKey = base64.RawURLEncoding.EncodeToString(publicKey)
	if len(hello.Capabilities) == 0 {
		hello.Capabilities = protocol.AssistanceCapabilities(true)
	}
	if !hello.AssistanceEnabled && !hello.TrustedAccessEnabled {
		hello.AssistanceEnabled = true
		hello.TrustedAccessEnabled = true
	}
	code := hello.Code
	hello.Code = ""
	hello.ExpiresAt = time.Now().Add(assistanceTTL).Unix()
	exchange, err := assistancecrypto.New(hello.DeviceID, hello.PublicKey, hello.ExpiresAt, testAssistanceSigner{private: privateKey})
	if err != nil {
		return nil, err
	}
	hello.AssistanceKey = exchange.PublicKey()
	hello.AssistanceKeySignature = exchange.Signature()
	hello.AssistanceKeyExpiresAt = exchange.ExpiresAt()
	signature := ed25519.Sign(privateKey, protocol.AgentProofPayload(
		challenge.Challenge, hello.DeviceID, hello.PublicKey, hello.AssistanceKey, hello.AssistanceKeyExpiresAt, hello.Capabilities,
		hello.AssistanceEnabled, hello.TrustedAccessEnabled,
	))
	hello.Signature = base64.RawURLEncoding.EncodeToString(signature)
	if err := conn.WriteJSON(hello); err != nil {
		return nil, err
	}
	testAgentAssistance.Store(conn, &testAgentAssistanceState{
		exchange: exchange, code: code, deviceID: hello.DeviceID, identity: hello.PublicKey, private: privateKey,
	})
	return privateKey, nil
}

func signedAssistanceShare(t *testing.T, privateKey ed25519.PrivateKey, deviceID, code string, capabilities []string, expiresAt int64) protocol.AssistanceShare {
	t.Helper()
	_ = code
	nonce := make([]byte, 24)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	share := protocol.AssistanceShare{
		Version: protocol.AssistanceShareVersion, DeviceID: deviceID,
		AgentKey:     base64.RawURLEncoding.EncodeToString(privateKey.Public().(ed25519.PublicKey)),
		Capabilities: append([]string(nil), capabilities...),
		ExpiresAt:    expiresAt, Nonce: base64.RawURLEncoding.EncodeToString(nonce),
	}
	share.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, protocol.AssistanceSharePayload(share)))
	return share
}

func answerAssistanceRotation(t *testing.T, conn *protocol.Conn, code string, capabilities []string) protocol.Message {
	t.Helper()
	var required protocol.Message
	if err := conn.ReadJSON(&required); err != nil || required.Type != "assistance_rotate_required" {
		t.Fatalf("assistance rotation request=%+v err=%v", required, err)
	}
	stored, ok := testAgentAssistance.Load(conn)
	if !ok {
		t.Fatal("missing test Agent assistance state")
	}
	state := stored.(*testAgentAssistanceState)
	state.mu.Lock()
	expiresAt := time.Now().Add(assistanceTTL).Unix()
	exchange, err := assistancecrypto.New(state.deviceID, state.identity, expiresAt, testAssistanceSigner{private: state.private})
	if err != nil {
		state.mu.Unlock()
		t.Fatal(err)
	}
	state.exchange, state.code = exchange, code
	state.mu.Unlock()
	request := protocol.Message{
		Type: "assistance_rotate", ExpiresAt: expiresAt, Capabilities: capabilities,
		AssistanceKey: exchange.PublicKey(), AssistanceKeySignature: exchange.Signature(), AssistanceKeyExpiresAt: exchange.ExpiresAt(),
	}
	if err := conn.WriteJSON(request); err != nil {
		t.Fatal(err)
	}
	var ready protocol.Message
	if err := conn.ReadJSON(&ready); err != nil || ready.Type != "assistance_ready" {
		t.Fatalf("assistance ready=%+v err=%v", ready, err)
	}
	return ready
}

func answerSessionRequest(t *testing.T, conn *protocol.Conn, privateKey ed25519.PrivateKey) protocol.Message {
	t.Helper()
	request := readAgentSessionRequest(t, conn)
	if request.SessionID == "" || request.GrantNonce == "" ||
		request.Code != "" || request.CodeHash != "" || request.AssistanceViewerKey == "" || request.AssistanceCiphertext == "" {
		t.Fatalf("session request=%+v", request)
	}
	stored, ok := testAgentAssistance.Load(conn)
	if !ok {
		t.Fatal("missing test Agent assistance state")
	}
	state := stored.(*testAgentAssistanceState)
	state.mu.Lock()
	wantCode := state.code
	state.mu.Unlock()
	assertSealedAssistanceCode(t, conn, request, wantCode)
	response := request
	response.Type = "session_grant"
	response.Code = ""
	response.AssistanceViewerKey = ""
	response.AssistanceCiphertext = ""
	response.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, protocol.SessionGrantPayload(
		response.SessionID, response.DeviceID, response.ViewerID, response.PublicKey, response.Authorization,
		response.Guest, response.Capabilities, response.ExpiresAt, response.GrantNonce,
	)))
	attachTestSessionDataBoundary(privateKey, &response)
	if err := conn.WriteJSON(response); err != nil {
		t.Fatal(err)
	}
	return request
}

func readAgentSessionRequest(t *testing.T, conn *protocol.Conn) protocol.Message {
	t.Helper()
	for attempt := 0; attempt < 12; attempt++ {
		var message protocol.Message
		if err := conn.ReadJSON(&message); err != nil {
			t.Fatal(err)
		}
		if message.Type == "session_request" {
			return message
		}
	}
	t.Fatal("Agent did not receive a session request")
	return protocol.Message{}
}

func assertSealedAssistanceCode(t *testing.T, conn *protocol.Conn, request protocol.Message, want string) {
	t.Helper()
	stored, ok := testAgentAssistance.Load(conn)
	if !ok {
		t.Fatal("missing test Agent assistance state")
	}
	state := stored.(*testAgentAssistanceState)
	state.mu.Lock()
	code, err := state.exchange.Open(request)
	state.mu.Unlock()
	if err != nil || code != want {
		t.Fatalf("sealed assistance code=%q want=%q err=%v", code, want, err)
	}
}

func denyAssistanceRequest(t *testing.T, conn *protocol.Conn, submittedCode, errorCode string) protocol.Message {
	t.Helper()
	var request protocol.Message
	if err := conn.ReadJSON(&request); err != nil || request.Type != "session_request" || request.Code != "" ||
		request.AssistanceViewerKey == "" || request.AssistanceCiphertext == "" {
		t.Fatalf("assistance denial request=%+v err=%v", request, err)
	}
	assertSealedAssistanceCode(t, conn, request, submittedCode)
	response := protocol.Message{
		Type: "session_denied", SessionID: request.SessionID, GrantNonce: request.GrantNonce,
		Authorization: request.Authorization, ErrorCode: errorCode, Error: "test Agent rejected assistance credential",
	}
	if err := conn.WriteJSON(response); err != nil {
		t.Fatal(err)
	}
	return request
}

func assertViewerReadyGrant(t *testing.T, ready protocol.Message, viewerID, viewerPublicKey string, privateKey ed25519.PrivateKey) {
	t.Helper()
	publicKey := privateKey.Public().(ed25519.PublicKey)
	if ready.GrantNonce == "" || ready.ExpiresAt == 0 || ready.PublicKey != base64.RawURLEncoding.EncodeToString(publicKey) {
		t.Fatalf("viewer grant metadata=%+v", ready)
	}
	signature, err := base64.RawURLEncoding.DecodeString(ready.Signature)
	if err != nil || !ed25519.Verify(publicKey, protocol.SessionGrantPayload(
		ready.SessionID, ready.DeviceID, viewerID, viewerPublicKey, ready.Authorization,
		ready.Guest, ready.Capabilities, ready.ExpiresAt, ready.GrantNonce,
	), signature) {
		t.Fatal("viewer-ready Agent grant signature did not verify")
	}
}

func writeViewerHello(t *testing.T, conn *protocol.Conn, hello protocol.Message) string {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return writeViewerHelloWithIdentity(t, conn, hello, privateKey)
}

func writeViewerHelloWithIdentity(t *testing.T, conn *protocol.Conn, hello protocol.Message, privateKey ed25519.PrivateKey) string {
	t.Helper()
	var challenge protocol.Message
	if err := conn.ReadJSON(&challenge); err != nil {
		t.Fatal(err)
	}
	if challenge.Type != "viewer_challenge" || challenge.Challenge == "" {
		t.Fatalf("viewer challenge=%+v", challenge)
	}
	publicKey, ok := privateKey.Public().(ed25519.PublicKey)
	if !ok || len(privateKey) != ed25519.PrivateKeySize || len(publicKey) != ed25519.PublicKeySize {
		t.Fatal("invalid Viewer identity key")
	}
	hello.PublicKey = base64.RawURLEncoding.EncodeToString(publicKey)
	if hello.Authorization == "" {
		hello.Authorization = protocol.AuthorizationAssistance
	}
	hello.Code = ""
	hello.CodeHash = ""
	hello.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, protocol.ViewerProofPayload(challenge.Challenge, hello.ViewerID, hello.PublicKey)))
	if err := conn.WriteJSON(hello); err != nil {
		t.Fatal(err)
	}
	return hello.PublicKey
}

func answerAssistanceChallenge(t *testing.T, conn *protocol.Conn, code string) protocol.Message {
	t.Helper()
	var challenge protocol.Message
	if err := conn.ReadJSON(&challenge); err != nil || challenge.Type != "assistance_challenge" ||
		challenge.SessionID == "" || challenge.GrantNonce == "" || challenge.AssistanceKey == "" || challenge.AgentKey == "" {
		t.Fatalf("assistance challenge=%+v err=%v", challenge, err)
	}
	viewerKey, ciphertext, err := assistancecrypto.Seal(challenge, code)
	if err != nil {
		t.Fatal(err)
	}
	response := protocol.Message{
		Type: "assistance_response", SessionID: challenge.SessionID, GrantNonce: challenge.GrantNonce,
		AssistanceViewerKey: viewerKey, AssistanceCiphertext: ciphertext,
	}
	if err := conn.WriteJSON(response); err != nil {
		t.Fatal(err)
	}
	return challenge
}

func websocketPair(t *testing.T) (*protocol.Conn, *protocol.Conn) {
	t.Helper()
	left, right := net.Pipe()
	deadline := time.Now().Add(3 * time.Second)
	_ = left.SetDeadline(deadline)
	_ = right.SetDeadline(deadline)
	return protocol.NewConn(left, nil, false, true), protocol.NewConn(right, nil, true, false)
}

func TestProbeAgentRelayDataPlaneCorrelatesExactAuthenticatedAgent(t *testing.T) {
	now := time.Now().UTC()
	hub := New("")
	hub.now = func() time.Time { return now }
	agent := &agentSession{id: "probe-agent", relayMonitoringPolicy: "standard", controls: make(chan []byte, 2), done: make(chan struct{})}
	hub.devices[agent.id] = agent
	probe := protocol.RelayDataPlaneProbe{
		Version: protocol.RelayDataPlaneProbeVersion, RequestID: "AAAAAAAAAAAAAAAAAAAAAA", Purpose: "manual",
		OffererServers: []protocol.ICEServer{{URLs: []string{"turn:relay.example.test:3478"}, Username: "offerer", Credential: "secret-a"}}, OffererExpiresAt: now.Add(time.Minute).Unix(),
		AnswererServers: []protocol.ICEServer{{URLs: []string{"turn:relay.example.test:3478"}, Username: "answerer", Credential: "secret-b"}}, AnswererExpiresAt: now.Add(time.Minute).Unix(),
		Deadline: now.Add(20 * time.Second).Unix(), TimeoutSeconds: 20,
	}
	type probeResult struct {
		probe protocol.RelayDataPlaneProbe
		err   error
	}
	completed := make(chan probeResult, 1)
	go func() {
		response, err := hub.ProbeAgentRelayDataPlane(context.Background(), agent.id, probe)
		completed <- probeResult{probe: response, err: err}
	}()
	payload := <-agent.controls
	var request protocol.Message
	if err := json.Unmarshal(payload, &request); err != nil || request.Type != "relay_data_plane_probe" || request.RelayDataPlaneProbe == nil ||
		request.RelayDataPlaneProbe.RequestID != probe.RequestID || request.RelayDataPlaneProbe.OffererServers[0].Credential != "secret-a" {
		t.Fatalf("delivered request=%+v err=%v", request, err)
	}
	otherAgent := &agentSession{id: agent.id, done: make(chan struct{})}
	hub.resolveAgentRelayDataPlaneProbe(otherAgent, &protocol.RelayDataPlaneProbe{Version: protocol.RelayDataPlaneProbeVersion, RequestID: probe.RequestID, Outcome: "passed", Stage: "complete"})
	select {
	case unexpected := <-completed:
		t.Fatalf("response from another socket resolved request: %+v", unexpected)
	default:
	}
	hub.resolveAgentRelayDataPlaneProbe(agent, &protocol.RelayDataPlaneProbe{Version: protocol.RelayDataPlaneProbeVersion, RequestID: probe.RequestID, Outcome: "passed", Stage: "complete"})
	select {
	case result := <-completed:
		if result.err != nil || result.probe.Outcome != "passed" || result.probe.Stage != "complete" {
			t.Fatalf("result=%+v", result)
		}
	case <-time.After(time.Second):
		t.Fatal("probe response was not resolved")
	}
}

func TestProbeAgentRelayDataPlaneOfflineBusyAndCancellation(t *testing.T) {
	now := time.Now().UTC()
	hub := New("")
	hub.now = func() time.Time { return now }
	probe := protocol.RelayDataPlaneProbe{
		Version: protocol.RelayDataPlaneProbeVersion, RequestID: "AAAAAAAAAAAAAAAAAAAAAA", Purpose: "manual",
		OffererServers: []protocol.ICEServer{{URLs: []string{"turn:relay.example.test:3478"}, Username: "offerer", Credential: "secret-a"}}, OffererExpiresAt: now.Add(time.Minute).Unix(),
		AnswererServers: []protocol.ICEServer{{URLs: []string{"turn:relay.example.test:3478"}, Username: "answerer", Credential: "secret-b"}}, AnswererExpiresAt: now.Add(time.Minute).Unix(),
		Deadline: now.Add(20 * time.Second).Unix(), TimeoutSeconds: 20,
	}
	if _, err := hub.ProbeAgentRelayDataPlane(context.Background(), "offline-agent", probe); !errors.Is(err, ErrDeviceOffline) {
		t.Fatalf("offline err=%v", err)
	}
	agent := &agentSession{id: "online-agent", relayMonitoringPolicy: "standard", controls: make(chan []byte, 2), done: make(chan struct{})}
	hub.devices[agent.id] = agent
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := hub.ProbeAgentRelayDataPlane(ctx, agent.id, probe); first <- err }()
	<-agent.controls
	second := probe
	second.RequestID = "_-7dzLuqXkP0Xz_WTjM2Vw"
	if _, err := hub.ProbeAgentRelayDataPlane(context.Background(), agent.id, second); !errors.Is(err, ErrAgentProbeBusy) {
		t.Fatalf("busy err=%v", err)
	}
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel err=%v", err)
	}
	if len(hub.dataPlaneProbes) != 0 {
		t.Fatalf("pending probes leaked: %d", len(hub.dataPlaneProbes))
	}
}

func attachTestSessionDataBoundary(privateKey ed25519.PrivateKey, grant *protocol.Message) {
	boundary := protocol.SessionDataBoundary{
		Version: protocol.SessionDataBoundaryVersion, OSUnlockCredentials: "not_collected",
		MicrophoneCapture: "not_implemented", SystemAudioCapture: "explicit_host_opt_in",
		SessionPreferences: "viewer_memory_only",
	}
	boundary.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey,
		protocol.SessionDataBoundaryPayload(grant.SessionID, grant.DeviceID, boundary)))
	grant.SessionDataBoundary = &boundary
}
