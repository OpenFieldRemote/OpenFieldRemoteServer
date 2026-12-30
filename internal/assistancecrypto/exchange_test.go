package assistancecrypto

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

type testSigner struct{ private ed25519.PrivateKey }

func (s testSigner) SignPayload(payload []byte) string {
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.private, payload))
}

func TestExchangeSealsCodeToSignedAgentKey(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identityKey := base64.RawURLEncoding.EncodeToString(publicKey)
	expiresAt := time.Now().Add(time.Minute).Unix()
	exchange, err := New("studio-mac", identityKey, expiresAt, testSigner{private: privateKey})
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(exchange.Signature())
	if err != nil || !ed25519.Verify(publicKey, protocol.AssistanceKeyPayload(
		"studio-mac", identityKey, exchange.PublicKey(), expiresAt,
	), signature) {
		t.Fatal("ephemeral assistance key signature did not verify")
	}

	message := assistanceMessage(t, exchange)
	viewerKey, ciphertext, err := Seal(message, "482631")
	if err != nil {
		t.Fatal(err)
	}
	message.AssistanceViewerKey = viewerKey
	message.AssistanceCiphertext = ciphertext
	code, err := exchange.Open(message)
	if err != nil || code != "482631" {
		t.Fatalf("opened code=%q err=%v", code, err)
	}
	if message.Code != "" || message.CodeHash != "" {
		t.Fatalf("sealed message exposed legacy credential fields: %+v", message)
	}
}

func TestExchangeRejectsAADKeyAndCiphertextTampering(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	exchange, err := New(
		"studio-mac", base64.RawURLEncoding.EncodeToString(publicKey), time.Now().Add(time.Minute).Unix(),
		testSigner{private: privateKey},
	)
	if err != nil {
		t.Fatal(err)
	}
	message := assistanceMessage(t, exchange)
	message.AssistanceViewerKey, message.AssistanceCiphertext, err = Seal(message, "482631")
	if err != nil {
		t.Fatal(err)
	}

	replacementKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	replacementViewer, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*protocol.Message){
		"session":       func(value *protocol.Message) { value.SessionID = "session-two" },
		"device":        func(value *protocol.Message) { value.DeviceID = "other-mac" },
		"viewer":        func(value *protocol.Message) { value.ViewerID = "viewer-two" },
		"viewer key":    func(value *protocol.Message) { value.PublicKey = "other-viewer-key" },
		"authorization": func(value *protocol.Message) { value.Authorization = protocol.AuthorizationDeviceTrust },
		"guest":         func(value *protocol.Message) { value.Guest = true },
		"mode":          func(value *protocol.Message) { value.Mode = "control" },
		"capabilities":  func(value *protocol.Message) { value.Capabilities = protocol.AssistanceCapabilities(true) },
		"grant nonce":   func(value *protocol.Message) { value.GrantNonce = "different-nonce" },
		"Agent key": func(value *protocol.Message) {
			value.AssistanceKey = base64.RawURLEncoding.EncodeToString(replacementKey.PublicKey().Bytes())
		},
		"key expiry": func(value *protocol.Message) { value.AssistanceKeyExpiresAt++ },
		"Viewer exchange key": func(value *protocol.Message) {
			value.AssistanceViewerKey = base64.RawURLEncoding.EncodeToString(replacementViewer.PublicKey().Bytes())
		},
		"ciphertext": func(value *protocol.Message) {
			decoded, decodeErr := base64.RawURLEncoding.DecodeString(value.AssistanceCiphertext)
			if decodeErr != nil {
				t.Fatal(decodeErr)
			}
			decoded[len(decoded)-1] ^= 1
			value.AssistanceCiphertext = base64.RawURLEncoding.EncodeToString(decoded)
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			changed := message
			changed.Capabilities = append([]string(nil), message.Capabilities...)
			mutate(&changed)
			if code, err := exchange.Open(changed); err == nil {
				t.Fatalf("tampered exchange opened code %q", code)
			}
		})
	}
}

func TestExchangeRejectsInvalidCodesAndKeys(t *testing.T) {
	if _, err := New("", "identity", 1, testSigner{}); err == nil {
		t.Fatal("empty device ID created an exchange")
	}
	if _, _, err := Seal(protocol.Message{AssistanceKey: "invalid", AssistanceKeyExpiresAt: 1}, "482631"); err == nil {
		t.Fatal("invalid Agent key was accepted")
	}
	if _, _, err := Seal(protocol.Message{AssistanceKey: "invalid", AssistanceKeyExpiresAt: 1}, "123"); err == nil {
		t.Fatal("invalid assistance code was accepted")
	}
}

func assistanceMessage(t *testing.T, exchange *Exchange) protocol.Message {
	t.Helper()
	viewerPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	return protocol.Message{
		Type: "assistance_challenge", SessionID: "session-one", DeviceID: "studio-mac",
		ViewerID: "viewer-one", PublicKey: base64.RawURLEncoding.EncodeToString(viewerPublic),
		Authorization: protocol.AuthorizationAssistance, Mode: "watch", Capabilities: protocol.AssistanceCapabilities(false),
		GrantNonce:    base64.RawURLEncoding.EncodeToString(nonce),
		AssistanceKey: exchange.PublicKey(), AssistanceKeyExpiresAt: exchange.ExpiresAt(),
	}
}
