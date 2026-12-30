package auditexport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

func TestAgentPolicyReceiptPreservesAgentSignatureAndRequiresWitnessTrust(t *testing.T) {
	signer, trust := testApprovalReceiptSigner(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 30, 1, 2, 3, 0, time.UTC)
	digest := sha256.Sum256([]byte("team-policy-signer"))
	ack := protocol.TeamTrustPolicyAck{Version: 2, DeviceID: "ofd-agent-proof", Revision: 9,
		PolicyKeyID: "ed25519-" + base64.RawURLEncoding.EncodeToString(digest[:]), PolicyExpiresAt: now.Add(time.Hour).Unix(),
		EffectiveMaxTrustLease: "7d", EffectiveMaxSessionDuration: "1h", EffectiveCapabilities: []string{"screen", "control"},
		State: "enforced", AcceptedAt: now.Unix()}
	agentSignature := ed25519.Sign(privateKey, protocol.TeamTrustPolicyAckPayload(ack))
	source := AgentPolicyReceiptSource{InstanceID: "default", Acknowledgement: ack, AgentPublicKey: publicKey,
		AgentSignature: agentSignature, RecordedAt: now.Add(time.Second)}
	first, signed, err := signer.SignAgentPolicyReceipt(source)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := signer.SignAgentPolicyReceipt(source)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("deterministic=%v err=%v", bytes.Equal(first, second), err)
	}
	if !bytes.Contains(first, []byte(base64.RawURLEncoding.EncodeToString(agentSignature))) || !signed.AgentSignatureVerified ||
		!signed.ServerWitnessTrusted || signed.CurrentComplianceProven || signed.AgentKeyIndependentlyPinned {
		t.Fatalf("signed=%+v", signed)
	}
	verified, err := VerifyAgentPolicyReceipt(first, signed.FileDigestSHA256, []TrustKey{trust}, signed.AgentKeyFingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if !verified.AgentKeyIndependentlyPinned || verified.DeviceID != ack.DeviceID || verified.Revision != ack.Revision {
		t.Fatalf("verified=%+v", verified)
	}
	if _, err := VerifyAgentPolicyReceipt(first, "", nil, ""); err == nil || !strings.Contains(err.Error(), "independently trusted") {
		t.Fatalf("missing trust err=%v", err)
	}
	if _, err := VerifyAgentPolicyReceipt(first, "", []TrustKey{trust}, "SHA256:wrong"); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("wrong pin err=%v", err)
	}
	tampered := bytes.Replace(first, []byte(`"revision":9`), []byte(`"revision":8`), 1)
	if _, err := VerifyAgentPolicyReceipt(tampered, "", []TrustKey{trust}, ""); err == nil {
		t.Fatal("tampered receipt verified")
	}
	nonCanonical := append([]byte{'{', ' '}, first[1:]...)
	if _, err := VerifyAgentPolicyReceipt(nonCanonical, "", []TrustKey{trust}, ""); err == nil || !strings.Contains(err.Error(), "canonical") {
		t.Fatalf("noncanonical outer envelope err=%v", err)
	}
	duplicate := bytes.Replace(first, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)
	if _, err := VerifyAgentPolicyReceipt(duplicate, "", []TrustKey{trust}, ""); err == nil {
		t.Fatal("duplicate outer field verified")
	}
}

func TestAgentPolicyReceiptRejectsForgedAgentSignatureAndNonCanonicalExecution(t *testing.T) {
	signer, _ := testApprovalReceiptSigner(t)
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 30, 2, 0, 0, 0, time.UTC)
	digest := sha256.Sum256([]byte("policy"))
	base := AgentPolicyReceiptSource{InstanceID: "default", AgentPublicKey: publicKey, AgentSignature: make([]byte, ed25519.SignatureSize), RecordedAt: now.Add(time.Second),
		Acknowledgement: protocol.TeamTrustPolicyAck{Version: 2, DeviceID: "ofd-forged", Revision: 1,
			PolicyKeyID: "ed25519-" + base64.RawURLEncoding.EncodeToString(digest[:]), PolicyExpiresAt: now.Add(time.Hour).Unix(),
			EffectiveMaxTrustLease: "7d", EffectiveMaxSessionDuration: "1h", EffectiveCapabilities: []string{"control", "screen"}, State: "enforced", AcceptedAt: now.Unix()}}
	if _, _, err := signer.SignAgentPolicyReceipt(base); err == nil {
		t.Fatal("forged/noncanonical Agent evidence signed")
	}
}
