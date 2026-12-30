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

func TestPolicyComplianceObservationVerifiesStatusesSignaturesAndFreshness(t *testing.T) {
	signer, trust := testApprovalReceiptSigner(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Date(2026, 7, 30, 10, 0, 0, 0, time.UTC)
	keyDigest := sha256.Sum256([]byte("policy-compliance-key"))
	keyID := "ed25519-" + base64.RawURLEncoding.EncodeToString(keyDigest[:])
	receipt := func(deviceID string, revision int64) *AgentPolicyReceiptSource {
		ack := protocol.TeamTrustPolicyAck{Version: 2, DeviceID: deviceID, Revision: revision, PolicyKeyID: keyID,
			PolicyExpiresAt: observed.Add(time.Hour).Unix(), EffectiveMaxTrustLease: "8h",
			EffectiveMaxSessionDuration: "30m", EffectiveCapabilities: []string{"screen"}, State: "enforced", AcceptedAt: observed.Unix()}
		return &AgentPolicyReceiptSource{InstanceID: "default", Acknowledgement: ack, AgentPublicKey: publicKey,
			AgentSignature: ed25519.Sign(privateKey, protocol.TeamTrustPolicyAckPayload(ack)), RecordedAt: observed}
	}
	source := PolicyComplianceObservationSource{InstanceID: "default", SampleStartedAt: observed.Add(-time.Second),
		ObservedAt: observed, ValidUntil: observed.Add(MaxPolicyComplianceObservationValidity), Targets: []PolicyComplianceObservationTargetSource{
			{DeviceID: "compliance-a", Configured: true, Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen", "control"}, Revision: 2, Online: true, Receipt: receipt("compliance-a", 2)},
			{DeviceID: "compliance-b", Configured: true, Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen", "control"}, Revision: 3, Online: true, Receipt: receipt("compliance-b", 2)},
			{DeviceID: "compliance-c", Revision: 1, AllowedCapabilities: []string{}, Online: true},
			{DeviceID: "compliance-d", Revision: 1, AllowedCapabilities: []string{}},
		}}
	first, signed, err := signer.SignPolicyComplianceObservation(source)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := signer.SignPolicyComplianceObservation(source)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("deterministic=%v err=%v", bytes.Equal(first, second), err)
	}
	if signed.ActiveDeviceCount != 4 || signed.MatchedCount != 1 || signed.MismatchCount != 1 || signed.AwaitingAckCount != 1 ||
		signed.OfflineCount != 1 || signed.AgentSignaturesVerified != 2 || signed.FreshnessEvaluated || signed.TrustedTimeProven ||
		signed.RemoteAttestationProven || signed.ContinuedComplianceProven {
		t.Fatalf("signed=%+v", signed)
	}
	freshAt := observed.Add(30 * time.Second)
	verified, err := VerifyPolicyComplianceObservation(first, signed.FileDigestSHA256, []TrustKey{trust},
		map[string]string{"compliance-a": agentPolicyFingerprint(publicKey)}, &freshAt)
	if err != nil {
		t.Fatal(err)
	}
	if !verified.FreshnessEvaluated || !verified.FreshAtEvaluation || verified.AgentKeysIndependentlyPinned != 1 {
		t.Fatalf("verified=%+v", verified)
	}
	staleAt := observed.Add(61 * time.Second)
	stale, err := VerifyPolicyComplianceObservation(first, "", []TrustKey{trust}, nil, &staleAt)
	if err != nil || !stale.FreshnessEvaluated || stale.FreshAtEvaluation {
		t.Fatalf("stale=%+v err=%v", stale, err)
	}
	if _, err := VerifyPolicyComplianceObservation(first, "", nil, nil, nil); err == nil || !strings.Contains(err.Error(), "independently trusted") {
		t.Fatalf("missing trust err=%v", err)
	}
	if _, err := VerifyPolicyComplianceObservation(first, "", []TrustKey{trust}, map[string]string{"compliance-d": agentPolicyFingerprint(publicKey)}, nil); err == nil || !strings.Contains(err.Error(), "acknowledged") {
		t.Fatalf("offline pin err=%v", err)
	}
	tampered := bytes.Replace(first, []byte(`"status":"matched"`), []byte(`"status":"mismatch"`), 1)
	if _, err := VerifyPolicyComplianceObservation(tampered, "", []TrustKey{trust}, nil, nil); err == nil {
		t.Fatal("tampered observation verified")
	}
}

func TestPolicyComplianceObservationRejectsExpiredOrInvalidSource(t *testing.T) {
	signer, _ := testApprovalReceiptSigner(t)
	observed := time.Date(2026, 7, 30, 10, 0, 0, 0, time.UTC)
	for name, source := range map[string]PolicyComplianceObservationSource{
		"long validity":          {InstanceID: "default", SampleStartedAt: observed, ObservedAt: observed, ValidUntil: observed.Add(61 * time.Second)},
		"long sampling":          {InstanceID: "default", SampleStartedAt: observed.Add(-31 * time.Second), ObservedAt: observed, ValidUntil: observed.Add(time.Second)},
		"invalid virtual policy": {InstanceID: "default", SampleStartedAt: observed, ObservedAt: observed, ValidUntil: observed.Add(time.Second), Targets: []PolicyComplianceObservationTargetSource{{DeviceID: "bad", Revision: 2, AllowedCapabilities: []string{}}}},
		"offline receipt":        {InstanceID: "default", SampleStartedAt: observed, ObservedAt: observed, ValidUntil: observed.Add(time.Second), Targets: []PolicyComplianceObservationTargetSource{{DeviceID: "bad", Revision: 1, AllowedCapabilities: []string{}, Receipt: &AgentPolicyReceiptSource{}}}},
	} {
		if _, _, err := signer.SignPolicyComplianceObservation(source); err == nil {
			t.Errorf("%s source accepted", name)
		}
	}
}
