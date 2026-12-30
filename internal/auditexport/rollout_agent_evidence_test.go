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

func TestRolloutAgentEvidenceVerifiesPlanAgentAndServerBindings(t *testing.T) {
	signer, trust := testApprovalReceiptSigner(t)
	source, fingerprint := testRolloutAgentEvidenceSource(t)
	first, signed, err := signer.SignRolloutAgentEvidence(source)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := signer.SignRolloutAgentEvidence(source)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("deterministic=%v err=%v", bytes.Equal(first, second), err)
	}
	if signed.TargetCount != 2 || signed.MatchedCount != 1 || signed.MissingCount != 1 || signed.AllTargetsMatched ||
		signed.AgentSignaturesVerified != 1 || signed.CurrentComplianceProven || signed.DeliveryEvidenceIncluded {
		t.Fatalf("signed=%+v", signed)
	}
	verified, err := VerifyRolloutAgentEvidence(first, signed.FileDigestSHA256, []TrustKey{trust}, map[string]string{"rollout-evidence-a": fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	if verified.AgentKeysIndependentlyPinned != 1 || verified.ReceiptSigningKeyID != trust.KeyID {
		t.Fatalf("verified=%+v", verified)
	}
	if _, err := VerifyRolloutAgentEvidence(first, "", nil, nil); err == nil || !strings.Contains(err.Error(), "independently trusted") {
		t.Fatalf("missing trust err=%v", err)
	}
	if _, err := VerifyRolloutAgentEvidence(first, "", []TrustKey{trust}, map[string]string{"rollout-evidence-a": "SHA256:wrong"}); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("wrong Agent pin err=%v", err)
	}
	tampered := bytes.Replace(first, []byte(`"appliedRevision":2`), []byte(`"appliedRevision":3`), 1)
	if _, err := VerifyRolloutAgentEvidence(tampered, "", []TrustKey{trust}, nil); err == nil {
		t.Fatal("tampered rollout Agent evidence verified")
	}
}

func TestRolloutAgentEvidenceRejectsRelaxedExecutionAndInvalidTiming(t *testing.T) {
	signer, _ := testApprovalReceiptSigner(t)
	for name, mutate := range map[string]func(*RolloutAgentEvidenceSource){
		"relaxed lease": func(source *RolloutAgentEvidenceSource) {
			source.Targets[0].Receipt.Acknowledgement.EffectiveMaxTrustLease = "manual"
		},
		"changed preexisting": func(source *RolloutAgentEvidenceSource) {
			source.Targets[0].EvidenceTiming = "preexisting_acceptance"
			source.Targets[0].Receipt.RecordedAt = source.CompletedAt.Add(-time.Second)
		},
		"wrong plan digest": func(source *RolloutAgentEvidenceSource) { source.PoliciesSHA256 = strings.Repeat("0", 64) },
		"future witness": func(source *RolloutAgentEvidenceSource) {
			source.Targets[0].Receipt.RecordedAt = source.ObservedAt.Add(time.Second)
		},
	} {
		source, _ := testRolloutAgentEvidenceSource(t)
		mutate(&source)
		if _, _, err := signer.SignRolloutAgentEvidence(source); err == nil {
			t.Errorf("%s source accepted", name)
		}
	}
}

func testRolloutAgentEvidenceSource(t *testing.T) (RolloutAgentEvidenceSource, string) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	completedAt := time.Date(2026, 7, 30, 9, 0, 0, 0, time.UTC)
	policyDigest := sha256.Sum256([]byte("rollout-evidence-policy-key"))
	ack := protocol.TeamTrustPolicyAck{Version: 2, DeviceID: "rollout-evidence-a", Revision: 2,
		PolicyKeyID:     "ed25519-" + base64.RawURLEncoding.EncodeToString(policyDigest[:]),
		PolicyExpiresAt: completedAt.Add(time.Hour).Unix(), EffectiveMaxTrustLease: "8h",
		EffectiveMaxSessionDuration: "30m", EffectiveCapabilities: []string{"screen"}, State: "enforced",
		AcceptedAt: completedAt.Unix()}
	targets := []RolloutAgentEvidenceTargetSource{
		{DeviceID: "rollout-evidence-a", Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h",
			AllowedCapabilities: []string{"screen", "control"}, PreviousRevision: 1, AppliedRevision: 2, Changed: true,
			EvidenceTiming: "post_rollout_acceptance", Receipt: &AgentPolicyReceiptSource{InstanceID: "default",
				Acknowledgement: ack, AgentPublicKey: publicKey, AgentSignature: ed25519.Sign(privateKey, protocol.TeamTrustPolicyAckPayload(ack)),
				RecordedAt: completedAt.Add(time.Second)}},
		{DeviceID: "rollout-evidence-b", Enforced: false, AllowedCapabilities: []string{}, PreviousRevision: 4, AppliedRevision: 4},
	}
	digestTargets := []RolloutAgentEvidenceTarget{
		{DeviceID: targets[0].DeviceID, DesiredPolicy: RolloutAgentEvidenceDesiredPolicy{Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen", "control"}}, PreviousRevision: 1},
		{DeviceID: targets[1].DeviceID, DesiredPolicy: RolloutAgentEvidenceDesiredPolicy{AllowedCapabilities: []string{}}, PreviousRevision: 4},
	}
	policiesSHA256, revisionsSHA256, err := rolloutEvidencePlanDigests(digestTargets)
	if err != nil {
		t.Fatal(err)
	}
	fileDigest := sha256.Sum256([]byte("rollout-evidence-plan"))
	source := RolloutAgentEvidenceSource{InstanceID: "default", RolloutID: "policy-rollout-AbCdEf0123456789",
		ApprovalID: "policy-approval-AbCdEf0123456789", FileSHA256: base64ToHex(fileDigest[:]),
		PoliciesSHA256: policiesSHA256, RevisionsSHA256: revisionsSHA256, CompletedAt: completedAt,
		ObservedAt: completedAt.Add(2 * time.Second), Targets: targets}
	return source, agentPolicyFingerprint(publicKey)
}

func base64ToHex(value []byte) string {
	const digits = "0123456789abcdef"
	result := make([]byte, len(value)*2)
	for index, item := range value {
		result[index*2], result[index*2+1] = digits[item>>4], digits[item&15]
	}
	return string(result)
}
