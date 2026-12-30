package protocol

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCancelPendingUpgrade(t *testing.T) {
	arrived := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(arrived); <-release }))
	defer server.Close()
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), nil); done <- err }()
	select {
	case <-arrived:
		cancel()
	case <-ctx.Done():
		t.Fatal("no handshake")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled upgrade succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("cancel did not unblock upgrade")
	}
}

func TestDialWithRootCAsUsesExplicitTrustWithoutSkippingVerification(t *testing.T) {
	upgraded := make(chan *Conn, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		conn, err := Upgrade(writer, request)
		if err != nil {
			t.Errorf("upgrade: %v", err)
			return
		}
		upgraded <- conn
	}))
	defer server.Close()
	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Scheme = "wss"
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client, err := DialWithRootCAs(ctx, parsed.String(), nil, roots)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	select {
	case conn := <-upgraded:
		defer conn.Close()
	case <-ctx.Done():
		t.Fatal("TLS WebSocket was not upgraded")
	}
	if _, err := DialWithRootCAs(ctx, parsed.String(), nil, x509.NewCertPool()); err == nil {
		t.Fatal("untrusted TLS certificate was accepted")
	}
}

func TestRevocableSessionCapabilityClosedSetExcludesScreen(t *testing.T) {
	allowed := []string{
		CapabilityControl, CapabilityClipboard, CapabilityFiles, CapabilityTerminal,
		CapabilityPorts, CapabilityAudio, CapabilityWake, CapabilityPower,
	}
	for _, capability := range allowed {
		if !ValidRevocableSessionCapability(capability) {
			t.Errorf("revocable capability %q was rejected", capability)
		}
	}
	for _, capability := range []string{"", CapabilityScreen, "Control", "microphone", "control "} {
		if ValidRevocableSessionCapability(capability) {
			t.Errorf("non-revocable capability %q was accepted", capability)
		}
	}
}

func TestSessionDataBoundaryIsClosedSignedAndSessionBound(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	boundary := SessionDataBoundary{
		Version: SessionDataBoundaryVersion, OSUnlockCredentials: "not_collected",
		MicrophoneCapture: "not_implemented", SystemAudioCapture: "explicit_host_opt_in",
		SessionPreferences: "viewer_memory_only", Mutable: false,
	}
	boundary.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey,
		SessionDataBoundaryPayload("session-one", "host-one", boundary)))
	if !ValidSessionDataBoundary(&boundary) {
		t.Fatal("valid signed session data boundary was rejected")
	}
	signature, err := base64.RawURLEncoding.DecodeString(boundary.Signature)
	if err != nil || !ed25519.Verify(publicKey, SessionDataBoundaryPayload("session-one", "host-one", boundary), signature) {
		t.Fatal("session data boundary signature did not verify")
	}
	if ed25519.Verify(publicKey, SessionDataBoundaryPayload("session-two", "host-one", boundary), signature) ||
		ed25519.Verify(publicKey, SessionDataBoundaryPayload("session-one", "host-two", boundary), signature) {
		t.Fatal("session data boundary signature was replayable across session or device")
	}

	attacks := []func(*SessionDataBoundary){
		func(value *SessionDataBoundary) { value.Version++ },
		func(value *SessionDataBoundary) { value.OSUnlockCredentials = "locally_encrypted" },
		func(value *SessionDataBoundary) { value.MicrophoneCapture = "enabled" },
		func(value *SessionDataBoundary) { value.SystemAudioCapture = "account_enabled" },
		func(value *SessionDataBoundary) { value.SessionPreferences = "account_persisted" },
		func(value *SessionDataBoundary) { value.Mutable = true },
		func(value *SessionDataBoundary) { value.Signature = "invalid" },
	}
	for index, attack := range attacks {
		changed := boundary
		attack(&changed)
		if ValidSessionDataBoundary(&changed) {
			t.Errorf("mutated session data boundary %d was accepted", index)
		}
	}
	if ValidSessionDataBoundary(nil) {
		t.Fatal("nil session data boundary was accepted")
	}
}

func TestICERestartMessageRoundTrip(t *testing.T) {
	want := Message{
		Type: "webrtc_restart_ready", SessionID: "session-one",
		NegotiationID: "neg_restart_0123456789", PreviousNegotiationID: "neg_initial_0123456789", ICERestart: true,
		CredentialRenewal: true,
		ICEServers:        []ICEServer{{URLs: []string{"turn:turn.example.test:3478"}, Username: "temporary", Credential: "secret"}},
		ICEExpiresAt:      time.Now().Add(10 * time.Minute).Unix(),
		ICERenewAt:        time.Now().Add(7 * time.Minute).Unix(),
	}
	payload, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var got Message
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	if got.Type != want.Type || got.SessionID != want.SessionID || got.NegotiationID != want.NegotiationID ||
		got.PreviousNegotiationID != want.PreviousNegotiationID || !got.ICERestart || !got.CredentialRenewal ||
		got.ICEExpiresAt != want.ICEExpiresAt || got.ICERenewAt != want.ICERenewAt ||
		len(got.ICEServers) != 1 || got.ICEServers[0].Credential != "secret" {
		t.Fatalf("ICE restart message changed across JSON round trip: %+v", got)
	}
}

func TestStreamPreferenceMessageRoundTrip(t *testing.T) {
	want := Message{Type: "screen_quality", SessionID: "session-one", StreamPreference: "clarity", ResolutionPreference: "1080p", FrameRatePreference: 8, BandwidthPreferenceKbps: 2048}
	payload, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var got Message
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	if got.Type != want.Type || got.SessionID != want.SessionID || got.StreamPreference != want.StreamPreference || got.ResolutionPreference != want.ResolutionPreference || got.FrameRatePreference != want.FrameRatePreference || got.BandwidthPreferenceKbps != want.BandwidthPreferenceKbps {
		t.Fatalf("stream preference changed across JSON round trip: %+v", got)
	}
}

func TestScreenDeliveryFeedbackMessageRoundTrip(t *testing.T) {
	want := Message{
		Type: "screen_delivery_feedback", SessionID: "session-one", DisplayEpoch: 3,
		FeedbackIntervalMs: 2000, ReceivedBytes: 456789, ReceivedFrames: 12,
		FrameGaps: 1, RTTMs: 85, LastCaptureID: 42,
	}
	payload, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var got Message
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	if got.Type != want.Type || got.SessionID != want.SessionID || got.DisplayEpoch != want.DisplayEpoch ||
		got.FeedbackIntervalMs != want.FeedbackIntervalMs || got.ReceivedBytes != want.ReceivedBytes ||
		got.ReceivedFrames != want.ReceivedFrames || got.FrameGaps != want.FrameGaps || got.RTTMs != want.RTTMs ||
		got.LastCaptureID != want.LastCaptureID {
		t.Fatalf("screen delivery feedback changed across JSON round trip: %+v", got)
	}
}

func TestScreenDemandMessageRoundTrip(t *testing.T) {
	want := Message{
		Type: "screen_demand_status", SessionID: "session-one", Demand: "suspended",
		DemandRevision: 7, ResumeAfterCaptureID: 42,
	}
	payload, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var got Message
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	if got.Type != want.Type || got.SessionID != want.SessionID || got.Demand != want.Demand ||
		got.DemandRevision != want.DemandRevision || got.ResumeAfterCaptureID != want.ResumeAfterCaptureID {
		t.Fatalf("screen demand changed across JSON round trip: %+v", got)
	}
}

func TestWebSocketRoundTrip(t *testing.T) {
	left, right := netPipe(t)
	defer left.Close()
	defer right.Close()
	server := NewConn(left, nil, false, true)
	client := NewConn(right, nil, true, false)

	want := []byte("hello open field")
	written := make(chan error, 1)
	go func() { written <- client.WriteMessage(TextMessage, want) }()
	kind, got, err := server.ReadMessage()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := <-written; err != nil {
		t.Fatalf("write: %v", err)
	}
	if kind != TextMessage || string(got) != string(want) {
		t.Fatalf("got kind=%d payload=%q", kind, got)
	}
}

func TestWebSocketAcceptKnownVector(t *testing.T) {
	got := websocketAccept("dGhlIHNhbXBsZSBub25jZQ==")
	const want = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestPayloadLimit(t *testing.T) {
	left, right := netPipe(t)
	defer left.Close()
	defer right.Close()
	server := NewConn(left, nil, false, true)
	client := NewConn(right, nil, true, false)
	server.SetMaxPayload(4)

	done := make(chan error, 1)
	go func() { done <- client.WriteMessage(TextMessage, []byte("12345")) }()
	_, _, err := server.ReadMessage()
	if err != ErrPayloadTooLarge {
		t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
	}
	_ = left.Close()
	if err := <-done; err == nil {
		t.Fatal("writer should fail after the oversized frame is rejected")
	}
}

func TestCloseUnblocksBlockedWriter(t *testing.T) {
	left, right := netPipe(t)
	defer left.Close()
	client := NewConn(right, nil, true, false)

	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		done <- client.WriteMessage(TextMessage, []byte("peer is not reading"))
	}()
	<-started
	time.Sleep(10 * time.Millisecond)
	if err := client.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("blocked writer unexpectedly succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock the writer")
	}
}

func TestCloseWebSocketCompletesClosingHandshake(t *testing.T) {
	left, right := netPipe(t)
	defer left.Close()
	server := NewConn(left, nil, false, true)
	client := NewConn(right, nil, true, false)
	deadline := time.Now().Add(time.Second)
	if err := server.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := server.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := client.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := client.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}

	serverRead := make(chan error, 1)
	go func() {
		_, _, err := server.ReadMessage()
		serverRead <- err
	}()
	if err := client.CloseWebSocket(); err != nil {
		t.Fatalf("close handshake: %v", err)
	}
	if err := <-serverRead; err == nil || !strings.Contains(err.Error(), "EOF") {
		t.Fatalf("server read error = %v, want EOF", err)
	}
}

func TestEncryptedSessionEnvelope(t *testing.T) {
	envelope, err := EncodeSessionPayload("session-example", []byte("ciphertext"))
	if err != nil {
		t.Fatal(err)
	}
	sessionID, payload, err := DecodeSessionPayload(envelope)
	if err != nil || sessionID != "session-example" || string(payload) != "ciphertext" {
		t.Fatalf("session=%q payload=%q err=%v", sessionID, payload, err)
	}
	invalid := [][]byte{nil, []byte("OFS1"), []byte("bad-envelope"), []byte{'O', 'F', 'S', '1', 4, 'a'}}
	for _, value := range invalid {
		if _, _, err := DecodeSessionPayload(value); err != ErrSessionEnvelope {
			t.Fatalf("invalid envelope accepted: %v err=%v", value, err)
		}
	}
	if _, err := EncodeSessionPayload("", []byte("ciphertext")); err != ErrSessionEnvelope {
		t.Fatalf("empty session ID err=%v", err)
	}
}

func TestViewerIdentityPayloadsAreCanonical(t *testing.T) {
	tests := []struct {
		name string
		got  []byte
		want string
	}{
		{
			name: "enrollment",
			got:  ViewerEnrollmentPayload("viewer-one", "Web 控制台", "public-key"),
			want: "openfield-viewer-enrollment-v1\nviewer-one\nWeb 控制台\npublic-key",
		},
		{
			name: "challenge proof",
			got:  ViewerProofPayload("single-use-challenge", "viewer-one", "public-key"),
			want: "openfield-viewer-proof-v1\nsingle-use-challenge\nviewer-one\npublic-key",
		},
		{
			name: "session key",
			got:  ViewerSessionKeyPayload("session-one", "studio-mac", "viewer-one", "public-key", "viewer-ecdh-key"),
			want: "openfield-viewer-session-key-v1\nsession-one\nstudio-mac\nviewer-one\npublic-key\nviewer-ecdh-key",
		},
		{
			name: "Agent identity rotation",
			got:  AgentKeyRotationPayload("studio-mac", "old-key", "new-key"),
			want: "openfield-agent-key-rotation-v1\nstudio-mac\nold-key\nnew-key",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if string(test.got) != test.want {
				t.Fatalf("payload = %q, want %q", test.got, test.want)
			}
		})
	}
}

func TestAssistanceCapabilities(t *testing.T) {
	for _, test := range []struct {
		name      string
		values    []string
		valid     bool
		control   bool
		clipboard bool
		files     bool
		terminal  bool
		ports     bool
		audio     bool
		wake      bool
		power     bool
	}{
		{name: "screen only", values: []string{CapabilityScreen}, valid: true},
		{name: "control canonicalized", values: []string{CapabilityControl, CapabilityScreen}, valid: true, control: true},
		{name: "clipboard canonicalized", values: []string{CapabilityClipboard, CapabilityScreen}, valid: true, clipboard: true},
		{name: "all canonicalized", values: []string{CapabilityClipboard, CapabilityControl, CapabilityScreen}, valid: true, control: true, clipboard: true},
		{name: "files canonicalized", values: []string{CapabilityFiles, CapabilityScreen}, valid: true, files: true},
		{name: "all with files canonicalized", values: []string{CapabilityFiles, CapabilityClipboard, CapabilityControl, CapabilityScreen}, valid: true, control: true, clipboard: true, files: true},
		{name: "terminal canonicalized", values: []string{CapabilityTerminal, CapabilityScreen}, valid: true, terminal: true},
		{name: "all capabilities canonicalized", values: []string{CapabilityPower, CapabilityWake, CapabilityAudio, CapabilityPorts, CapabilityTerminal, CapabilityFiles, CapabilityClipboard, CapabilityControl, CapabilityScreen}, valid: true, control: true, clipboard: true, files: true, terminal: true, ports: true, audio: true, wake: true, power: true},
		{name: "missing screen", values: []string{CapabilityControl}},
		{name: "clipboard missing screen", values: []string{CapabilityClipboard}},
		{name: "duplicate", values: []string{CapabilityScreen, CapabilityScreen}},
		{name: "duplicate clipboard", values: []string{CapabilityScreen, CapabilityClipboard, CapabilityClipboard}},
		{name: "files tool session", values: []string{CapabilityFiles}, valid: true, files: true},
		{name: "duplicate files", values: []string{CapabilityScreen, CapabilityFiles, CapabilityFiles}},
		{name: "terminal tool session", values: []string{CapabilityTerminal}, valid: true, terminal: true},
		{name: "duplicate terminal", values: []string{CapabilityScreen, CapabilityTerminal, CapabilityTerminal}},
		{name: "ports tool session", values: []string{CapabilityPorts}, valid: true, ports: true},
		{name: "terminal and ports tool session", values: []string{CapabilityPorts, CapabilityTerminal}, valid: true, terminal: true, ports: true},
		{name: "duplicate ports", values: []string{CapabilityPorts, CapabilityPorts}},
		{name: "audio canonicalized", values: []string{CapabilityAudio, CapabilityScreen}, valid: true, audio: true},
		{name: "audio missing screen", values: []string{CapabilityAudio}},
		{name: "duplicate audio", values: []string{CapabilityScreen, CapabilityAudio, CapabilityAudio}},
		{name: "wake tool session", values: []string{CapabilityWake}, valid: true, wake: true},
		{name: "wake canonicalized", values: []string{CapabilityWake, CapabilityScreen}, valid: true, wake: true},
		{name: "duplicate wake", values: []string{CapabilityWake, CapabilityWake}},
		{name: "power tool session", values: []string{CapabilityPower}, valid: true, power: true},
		{name: "power canonicalized", values: []string{CapabilityPower, CapabilityScreen}, valid: true, power: true},
		{name: "duplicate power", values: []string{CapabilityPower, CapabilityPower}},
		{name: "unknown", values: []string{CapabilityScreen, "microphone"}},
		{name: "empty"},
	} {
		t.Run(test.name, func(t *testing.T) {
			normalized, valid := NormalizeCapabilities(test.values)
			if valid != test.valid {
				t.Fatalf("valid=%v normalized=%v", valid, normalized)
			}
			if valid && HasCapability(normalized, CapabilityControl) != test.control {
				t.Fatalf("normalized=%v control=%v", normalized, test.control)
			}
			if valid && HasCapability(normalized, CapabilityClipboard) != test.clipboard {
				t.Fatalf("normalized=%v clipboard=%v", normalized, test.clipboard)
			}
			if valid && HasCapability(normalized, CapabilityFiles) != test.files {
				t.Fatalf("normalized=%v files=%v", normalized, test.files)
			}
			if valid && HasCapability(normalized, CapabilityTerminal) != test.terminal {
				t.Fatalf("normalized=%v terminal=%v", normalized, test.terminal)
			}
			if valid && HasCapability(normalized, CapabilityPorts) != test.ports {
				t.Fatalf("normalized=%v ports=%v", normalized, test.ports)
			}
			if valid && HasCapability(normalized, CapabilityAudio) != test.audio {
				t.Fatalf("normalized=%v audio=%v", normalized, test.audio)
			}
			if valid && HasCapability(normalized, CapabilityWake) != test.wake {
				t.Fatalf("normalized=%v wake=%v", normalized, test.wake)
			}
			if valid && HasCapability(normalized, CapabilityPower) != test.power {
				t.Fatalf("normalized=%v power=%v", normalized, test.power)
			}
		})
	}
	if got := SessionCapabilities(true, true); len(got) != 3 || got[0] != CapabilityScreen || got[1] != CapabilityControl || got[2] != CapabilityClipboard {
		t.Fatalf("canonical session capabilities=%v", got)
	}
	if got := SessionCapabilities(true, true, true); len(got) != 4 || got[0] != CapabilityScreen || got[1] != CapabilityControl || got[2] != CapabilityClipboard || got[3] != CapabilityFiles {
		t.Fatalf("canonical file session capabilities=%v", got)
	}
	if got := SessionCapabilities(true, true, true, true); len(got) != 5 || got[4] != CapabilityTerminal {
		t.Fatalf("canonical terminal session capabilities=%v", got)
	}
	if got := SessionCapabilities(true, true, true, true, true); len(got) != 6 || got[5] != CapabilityPorts {
		t.Fatalf("canonical ports session capabilities=%v", got)
	}
	if got := ToolCapabilities(true, true); len(got) != 2 || got[0] != CapabilityTerminal || got[1] != CapabilityPorts {
		t.Fatalf("canonical tool capabilities=%v", got)
	}
	if got := DeviceToolCapabilities(true, false, false); len(got) != 1 || got[0] != CapabilityFiles {
		t.Fatalf("canonical file tool capabilities=%v", got)
	}
	if got := DeviceToolCapabilities(true, true, true); len(got) != 3 || got[0] != CapabilityFiles || got[1] != CapabilityTerminal || got[2] != CapabilityPorts {
		t.Fatalf("canonical device tool capabilities=%v", got)
	}
	if got := DeviceToolCapabilities(false, false, false, true); len(got) != 1 || got[0] != CapabilityWake {
		t.Fatalf("canonical wake tool capabilities=%v", got)
	}
	if got := DeviceToolCapabilities(false, false, false, false, true); len(got) != 1 || got[0] != CapabilityPower {
		t.Fatalf("canonical power tool capabilities=%v", got)
	}
	if got := SessionCapabilities(false, false, false, false, false, false, true); len(got) != 2 || got[0] != CapabilityScreen || got[1] != CapabilityWake {
		t.Fatalf("canonical wake desktop capabilities=%v", got)
	}
	if got := SessionCapabilities(false, false, false, false, false, false, false, true); len(got) != 2 || got[0] != CapabilityScreen || got[1] != CapabilityPower {
		t.Fatalf("canonical power desktop capabilities=%v", got)
	}
	got := string(AgentProofPayload("challenge", "studio-mac", "public-key", "assistance-key", 1784430000, AssistanceCapabilities(true), true, false))
	want := "openfield-agent-proof-v5\nchallenge\nstudio-mac\npublic-key\nassistance-key\n1784430000\nscreen,control\ntrue\nfalse"
	if got != want {
		t.Fatalf("agent proof payload=%q want=%q", got, want)
	}
	grant := string(SessionGrantPayload("session-one", "studio-mac", "viewer-one", "viewer-public-key", AuthorizationDeviceTrust, false, AssistanceCapabilities(true), 1784430000, "single-use-nonce"))
	wantGrant := "openfield-session-grant-v3\nsession-one\nstudio-mac\nviewer-one\nviewer-public-key\ndevice_trust\nfalse\nscreen,control\n1784430000\nsingle-use-nonce"
	if grant != wantGrant {
		t.Fatalf("session grant payload=%q want=%q", grant, wantGrant)
	}
	nativeGrant := string(NativeSessionGrantPayload("session-one", "studio-mac", "viewer-one", "viewer-public-key", AuthorizationDeviceTrust, false, DeviceToolCapabilities(true, false, false), 1784430000, "single-use-nonce", "file-get"))
	wantNativeGrant := "openfield-session-grant-v4\nsession-one\nstudio-mac\nviewer-one\nviewer-public-key\ndevice_trust\nfalse\nfiles\n1784430000\nsingle-use-nonce\nfile-get"
	if nativeGrant != wantNativeGrant {
		t.Fatalf("native session grant payload=%q want=%q", nativeGrant, wantNativeGrant)
	}
	intentGrant := string(NativeIntentSessionGrantPayload("session-one", "studio-mac", "viewer-one", "viewer-public-key", AuthorizationDeviceTrust, false, DeviceToolCapabilities(true, false, false), 1784430000, "single-use-nonce", "file-get", "intent-digest"))
	wantIntentGrant := "openfield-session-grant-v5\nsession-one\nstudio-mac\nviewer-one\nviewer-public-key\ndevice_trust\nfalse\nfiles\n1784430000\nsingle-use-nonce\nfile-get\nintent-digest"
	if intentGrant != wantIntentGrant {
		t.Fatalf("intent session grant payload=%q want=%q", intentGrant, wantIntentGrant)
	}
	if !ValidAuthorization(AuthorizationAssistance) || !ValidAuthorization(AuthorizationDeviceTrust) || ValidAuthorization("relay") {
		t.Fatal("authorization validation is inconsistent")
	}
	if got := string(AssistanceKeyPayload("studio-mac", "identity-key", "assistance-key", 1784430000)); got != "openfield-assistance-key-v1\nstudio-mac\nidentity-key\nassistance-key\n1784430000" {
		t.Fatalf("assistance key payload=%q", got)
	}
	aad := string(AssistanceCodeAAD(Message{
		SessionID: "session-one", DeviceID: "studio-mac", ViewerID: "viewer-one", PublicKey: "viewer-key",
		Authorization: AuthorizationAssistance, Guest: true, Mode: "control", Capabilities: AssistanceCapabilities(true),
		GrantNonce: "grant-nonce", AssistanceKey: "assistance-key", AssistanceKeyExpiresAt: 1784430000,
	}))
	wantAAD := "openfield-assistance-code-v1\nsession-one\nstudio-mac\nviewer-one\nviewer-key\nassistance\ntrue\ncontrol\nscreen,control\ngrant-nonce\nassistance-key\n1784430000"
	if aad != wantAAD {
		t.Fatalf("assistance AAD=%q want=%q", aad, wantAAD)
	}
	nativeAADMessage := Message{
		SessionID: "session-one", DeviceID: "studio-mac", ViewerID: "viewer-one", PublicKey: "viewer-key",
		Authorization: AuthorizationAssistance, Mode: "watch", Capabilities: DeviceToolCapabilities(true, false, false),
		GrantNonce: "grant-nonce", AssistanceKey: "assistance-key", AssistanceKeyExpiresAt: 1784430000,
		NativeOperation: "file-get",
	}
	wantNativeAAD := "openfield-assistance-code-v2\nsession-one\nstudio-mac\nviewer-one\nviewer-key\nassistance\nfalse\nwatch\nfiles\ngrant-nonce\nassistance-key\n1784430000\nfile-get"
	if got := string(AssistanceCodeAAD(nativeAADMessage)); got != wantNativeAAD {
		t.Fatalf("native assistance AAD=%q want=%q", got, wantNativeAAD)
	}
	nativeAADMessage.NativeIntentDigest = "intent-digest"
	wantIntentAAD := "openfield-assistance-code-v3\nsession-one\nstudio-mac\nviewer-one\nviewer-key\nassistance\nfalse\nwatch\nfiles\ngrant-nonce\nassistance-key\n1784430000\nfile-get\nintent-digest"
	if got := string(AssistanceCodeAAD(nativeAADMessage)); got != wantIntentAAD {
		t.Fatalf("intent assistance AAD=%q want=%q", got, wantIntentAAD)
	}
}

func TestInputAllowlistIncludesNativeDesktopKeys(t *testing.T) {
	requestID := "AQEBAQEBAQEBAQEBAQEBAQ"
	valid := []InputEvent{
		{Kind: "pointer_move", X: .5, Y: 1},
		{Kind: "pointer_down", X: 0, Y: 0, Button: 2},
		{Kind: "pointer_up", X: 1, Y: 1, Button: 4},
		{Kind: "wheel", DeltaX: -2000, DeltaY: 2000},
		{Kind: "pointer_click", X: .5, Y: .25, Button: 2, RequestID: requestID},
		{Kind: "wheel_step", DeltaY: -120, RequestID: requestID},
		{Kind: "wheel_step", DeltaY: 120, RequestID: requestID},
		{Kind: "key", Code: "MetaLeft", Key: "Meta", Down: true},
		{Kind: "key", Code: "KeyC", Key: "c"},
		{Kind: "key", Code: "F12", Key: "F12", Down: true},
		{Kind: "key", Code: "NumpadEnter", Key: "Enter", Down: true},
		{Kind: "key_chord", Codes: []string{"ControlLeft", "ShiftLeft", "Escape"}},
		{Kind: "key_chord", Codes: []string{"MetaLeft", "Space"}, RequestID: requestID},
		{Kind: "text", Text: "中文 Café 👨‍👩‍👧‍👦"},
		{Kind: "text", Text: "confirmed", RequestID: requestID},
	}
	for _, event := range valid {
		if !ValidInput(&event) {
			t.Errorf("valid input rejected: %+v", event)
		}
	}
	invalid := []InputEvent{
		{Kind: "pointer_move", X: -0.01},
		{Kind: "pointer_down", Button: 5},
		{Kind: "wheel", DeltaY: 2001},
		{Kind: "pointer_click", X: .5, Y: .5, Button: 2},
		{Kind: "pointer_click", X: 1.01, Y: .5, Button: 2, RequestID: requestID},
		{Kind: "pointer_click", X: .5, Y: .5, Button: 5, RequestID: requestID},
		{Kind: "pointer_click", X: .5, Y: .5, Button: 2, DeltaY: 1, RequestID: requestID},
		{Kind: "pointer_click", X: .5, Y: .5, Button: 2, RequestID: "not-canonical"},
		{Kind: "wheel_step", DeltaY: -120},
		{Kind: "wheel_step", DeltaY: 0, RequestID: requestID},
		{Kind: "wheel_step", DeltaY: 121, RequestID: requestID},
		{Kind: "wheel_step", DeltaX: 120, RequestID: requestID},
		{Kind: "wheel_step", DeltaY: 120, Button: 1, RequestID: requestID},
		{Kind: "key", Code: ""},
		{Kind: "key", Code: "LaunchCalculator"},
		{Kind: "key", Code: "KeyAA"},
		{Kind: "key", Code: "KeyA", Text: "a"},
		{Kind: "key", Code: "KeyA", Codes: []string{"ControlLeft", "KeyA"}},
		{Kind: "key", Code: "KeyA", RequestID: requestID},
		{Kind: "key_chord", Codes: []string{"ControlLeft"}},
		{Kind: "key_chord", Codes: []string{"KeyA", "KeyC"}},
		{Kind: "key_chord", Codes: []string{"ShiftLeft", "ShiftRight", "KeyA"}},
		{Kind: "key_chord", Codes: []string{"ControlLeft", "ShiftLeft"}},
		{Kind: "key_chord", Codes: []string{"ControlLeft", "LaunchCalculator"}},
		{Kind: "key_chord", Codes: []string{"ControlLeft", "KeyA"}, Text: "a"},
		{Kind: "key_chord", Codes: []string{"ControlLeft", "KeyA"}, RequestID: "not-canonical"},
		{Kind: "text"},
		{Kind: "text", Text: "line\nbreak"},
		{Kind: "text", Text: "tab\tbreak"},
		{Kind: "text", Text: "line\u2028break"},
		{Kind: "text", Text: strings.Repeat("界", MaxInputTextRunes+1)},
		{Kind: "text", Text: strings.Repeat("a", MaxInputTextBytes+1)},
		{Kind: "text", Text: "中文", Code: "KeyA"},
		{Kind: "text", Text: "中文", RequestID: "AAAAAAAAAAAAAAAAAAAAAA="},
		{Kind: "pointer_move", X: .5, Y: .5, RequestID: requestID},
	}
	for _, event := range invalid {
		if ValidInput(&event) {
			t.Errorf("invalid input accepted: %+v", event)
		}
	}
}

func TestValidInputRequestID(t *testing.T) {
	for _, value := range []string{"AAAAAAAAAAAAAAAAAAAAAA", "AQEBAQEBAQEBAQEBAQEBAQ", "_____________________w"} {
		if !ValidInputRequestID(value) {
			t.Errorf("valid request ID rejected: %q", value)
		}
	}
	for _, value := range []string{"", "short", "AAAAAAAAAAAAAAAAAAAAAA=", "AAAAAAAAAAAAAAAAAAAAA+", "AAAAAAAAAAAAAAAAAAAAAAA"} {
		if ValidInputRequestID(value) {
			t.Errorf("invalid request ID accepted: %q", value)
		}
	}
}

func TestValidICECandidate(t *testing.T) {
	mid := "0"
	line := uint16(0)
	fragment := "viewer-ufrag"
	valid := &ICECandidate{
		Candidate:        "candidate:1 1 UDP 2122260223 192.0.2.10 50000 typ host",
		SDPMid:           &mid,
		SDPMLineIndex:    &line,
		UsernameFragment: &fragment,
	}
	if !ValidICECandidate(valid) {
		t.Fatalf("valid candidate rejected: %+v", valid)
	}
	longCandidate := "candidate:" + string(make([]byte, 4097))
	badLine := uint16(17)
	empty := ""
	invalidUTF8 := "candidate:\xff"
	for name, candidate := range map[string]*ICECandidate{
		"nil":               nil,
		"empty":             {},
		"wrong prefix":      {Candidate: "a=candidate:1 1 UDP 1 192.0.2.10 9 typ host"},
		"newline":           {Candidate: "candidate:1 1 UDP 1 192.0.2.10 9 typ host\nprivate"},
		"oversized":         {Candidate: longCandidate},
		"invalid utf8":      {Candidate: invalidUTF8},
		"empty mid":         {Candidate: valid.Candidate, SDPMid: &empty},
		"line out of range": {Candidate: valid.Candidate, SDPMLineIndex: &badLine},
		"control in ufrag":  {Candidate: valid.Candidate, UsernameFragment: stringPointer("bad\x00fragment")},
	} {
		t.Run(name, func(t *testing.T) {
			if ValidICECandidate(candidate) {
				t.Fatalf("invalid candidate accepted: %+v", candidate)
			}
		})
	}
}

func TestValidNegotiationID(t *testing.T) {
	for _, value := range []string{"neg-0123456789abcd", "AbCdEfGhIjKlMnOpQrStUv_1"} {
		if !ValidNegotiationID(value) {
			t.Errorf("valid negotiation ID rejected: %q", value)
		}
	}
	for _, value := range []string{"", "neg-short", "neg with spaces 1234", "neg:0123456789abcd", string(make([]byte, 65))} {
		if ValidNegotiationID(value) {
			t.Errorf("invalid negotiation ID accepted: %q", value)
		}
	}
}

func TestValidSessionListProbeID(t *testing.T) {
	for _, value := range []string{"AAAAAAAAAAAAAAAAAAAAAA", "_-7dzLuqXkP0Xz_WTjM2Vw"} {
		if !ValidSessionListProbeID(value) {
			t.Fatalf("valid probe ID rejected: %q", value)
		}
	}
	for _, value := range []string{"", "short", "AAAAAAAAAAAAAAAAAAAAA=", "AAAAAAAAAAAAAAAAAAAAAB", "AAAAAAAAAAAAAAAAAAAAA/", "AAAAAAAAAAAAAAAAAAAAAAextra"} {
		if ValidSessionListProbeID(value) {
			t.Fatalf("invalid probe ID accepted: %q", value)
		}
	}
}

func TestValidViewerPingID(t *testing.T) {
	for _, value := range []string{"AAAAAAAAAAAAAAAAAAAAAA", "_-7dzLuqXkP0Xz_WTjM2Vw"} {
		if !ValidViewerPingID(value) {
			t.Fatalf("valid Viewer ping ID rejected: %q", value)
		}
	}
	for _, value := range []string{"", "diag-1", "AAAAAAAAAAAAAAAAAAAAA=", "AAAAAAAAAAAAAAAAAAAAAB", "AAAAAAAAAAAAAAAAAAAAAAextra"} {
		if ValidViewerPingID(value) {
			t.Fatalf("invalid Viewer ping ID accepted: %q", value)
		}
	}
}

func TestRelayDataPlaneProbeEnvelopeValidation(t *testing.T) {
	now := time.Unix(1_784_430_000, 0).UTC()
	request := &RelayDataPlaneProbe{
		Version: RelayDataPlaneProbeVersion, RequestID: "AAAAAAAAAAAAAAAAAAAAAA", Purpose: "manual",
		OffererServers:    []ICEServer{{URLs: []string{"turn:relay.example.test:3478"}, Username: "offerer", Credential: "secret-a"}},
		OffererExpiresAt:  now.Add(2 * time.Minute).Unix(),
		AnswererServers:   []ICEServer{{URLs: []string{"turn:relay.example.test:3478"}, Username: "answerer", Credential: "secret-b"}},
		AnswererExpiresAt: now.Add(2 * time.Minute).Unix(), Deadline: now.Add(20 * time.Second).Unix(), TimeoutSeconds: 20,
	}
	if !ValidRelayDataPlaneProbeRequest(request, now) {
		t.Fatal("valid Agent probe request rejected")
	}
	invalid := *request
	invalid.Outcome = "passed"
	if ValidRelayDataPlaneProbeRequest(&invalid, now) {
		t.Fatal("request carrying response fields accepted")
	}
	invalid = *request
	invalid.OffererServers = nil
	if ValidRelayDataPlaneProbeRequest(&invalid, now) {
		t.Fatal("request without both credential snapshots accepted")
	}
	invalid = *request
	invalid.Deadline = now.Add(2 * time.Minute).Unix()
	if ValidRelayDataPlaneProbeRequest(&invalid, now) {
		t.Fatal("overlong request lifetime accepted")
	}

	for _, response := range []*RelayDataPlaneProbe{
		{Version: RelayDataPlaneProbeVersion, RequestID: request.RequestID, Outcome: "passed", Stage: "complete"},
		{Version: RelayDataPlaneProbeVersion, RequestID: request.RequestID, Outcome: "failed", Stage: "allocation"},
		{Version: RelayDataPlaneProbeVersion, RequestID: request.RequestID, Outcome: "suppressed", Stage: "busy"},
	} {
		if !ValidRelayDataPlaneProbeResponse(response) {
			t.Fatalf("valid response rejected: %+v", response)
		}
	}
	unsafeResponse := &RelayDataPlaneProbe{Version: RelayDataPlaneProbeVersion, RequestID: request.RequestID, Outcome: "passed", Stage: "complete", OffererServers: request.OffererServers}
	if ValidRelayDataPlaneProbeResponse(unsafeResponse) {
		t.Fatal("response leaking credentials accepted")
	}
	if ValidRelayDataPlaneProbeResponse(&RelayDataPlaneProbe{Version: RelayDataPlaneProbeVersion, RequestID: request.RequestID, Outcome: "failed", Stage: "network_error"}) {
		t.Fatal("raw network stage accepted")
	}
}

func stringPointer(value string) *string { return &value }

func TestAgentSignedAssistanceShare(t *testing.T) {
	now := time.Unix(1784430000, 0)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 24)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	share := AssistanceShare{
		Version: AssistanceShareVersion, DeviceID: "studio-mac",
		AgentKey:     base64.RawURLEncoding.EncodeToString(publicKey),
		Capabilities: AssistanceCapabilities(true), ExpiresAt: now.Add(time.Minute).Unix(),
		Nonce: base64.RawURLEncoding.EncodeToString(nonce),
	}
	share.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, AssistanceSharePayload(share)))
	capabilities, valid := VerifyAssistanceShare(&share, "studio-mac", publicKey, now)
	if !valid || !HasCapability(capabilities, CapabilityControl) {
		t.Fatalf("share valid=%v capabilities=%v", valid, capabilities)
	}
	for name, mutate := range map[string]func(*AssistanceShare){
		"device": func(value *AssistanceShare) { value.DeviceID = "other-device" },
		"agent key": func(value *AssistanceShare) {
			value.AgentKey = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
		},
		"version":      func(value *AssistanceShare) { value.Version++ },
		"capabilities": func(value *AssistanceShare) { value.Capabilities = AssistanceCapabilities(false) },
		"expiry":       func(value *AssistanceShare) { value.ExpiresAt++ },
		"nonce":        func(value *AssistanceShare) { value.Nonce = base64.RawURLEncoding.EncodeToString(make([]byte, 24)) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := share
			changed.Capabilities = append([]string(nil), share.Capabilities...)
			mutate(&changed)
			if _, valid := VerifyAssistanceShare(&changed, "studio-mac", publicKey, now); valid {
				t.Fatal("tampered assistance share verified")
			}
		})
	}
	if _, valid := VerifyAssistanceShare(&share, "studio-mac", publicKey, time.Unix(share.ExpiresAt, 0)); valid {
		t.Fatal("expired assistance share verified")
	}
}

func TestValidAssistanceCode(t *testing.T) {
	for _, code := range []string{"482631", "help-2026", "AbC9"} {
		if !ValidAssistanceCode(code) {
			t.Fatalf("valid assistance code rejected: %q", code)
		}
	}
	for _, code := range []string{"", "123", "with space", "中文码", "123456789012345678901234567890123"} {
		if ValidAssistanceCode(code) {
			t.Fatalf("invalid assistance code accepted: %q", code)
		}
	}
}

func netPipe(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	return net.Pipe()
}
