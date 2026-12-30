package auditexport

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestRolloutReceiptIsDeterministicPrivateAndTransitionOnly(t *testing.T) {
	signer, trust := testApprovalReceiptSigner(t)
	source := testRolloutReceiptSource()
	first, signed, err := signer.SignRolloutReceipt(source)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := signer.SignRolloutReceipt(source)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("immutable rollout produced different receipt bytes")
	}
	for _, forbidden := range []string{source.InstanceID, source.PreparedBy, source.ApprovedBy, source.ScheduledBy, source.TerminalBy, "deliveryStatus", "deliveryAttempts", "deviceId"} {
		if bytes.Contains(first, []byte(forbidden)) {
			t.Fatalf("receipt leaked %q: %s", forbidden, first)
		}
	}
	if !signed.DistinctApprover || !signed.PlanSignatureBound || !signed.ServerTransitionOnly ||
		signed.RolloutID != source.RolloutID || signed.Status != "failed" || signed.FailureCode != "stale_revision" ||
		signed.TerminalActorKind != "local_scheduler" || signed.TerminalActorDigest != "" ||
		signed.ReceiptSigningKeyID != trust.KeyID || !signed.SignatureVerified || !signed.SignatureTrusted {
		t.Fatalf("signed=%+v", signed)
	}
	verified, err := VerifyRolloutReceipt(first, signed.FileDigestSHA256, []TrustKey{trust})
	if err != nil {
		t.Fatal(err)
	}
	signed.ExpectedFileSHA256 = signed.FileDigestSHA256
	if verified != signed {
		t.Fatalf("verified=%+v signed=%+v", verified, signed)
	}
	if _, err := VerifyRolloutReceipt(first, "", nil); err == nil || !strings.Contains(err.Error(), "independently trusted") {
		t.Fatalf("missing trust err=%v", err)
	}
}

func TestRolloutReceiptRejectsTamperAndOtherSignatureDomains(t *testing.T) {
	signer, trust := testApprovalReceiptSigner(t)
	receipt, _, err := signer.SignRolloutReceipt(testRolloutReceiptSource())
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(receipt, []byte(`"targetCount":2`), []byte(`"targetCount":3`), 1)
	if _, err := VerifyRolloutReceipt(tampered, "", []TrustKey{trust}); err == nil || !strings.Contains(err.Error(), "payload digest") {
		t.Fatalf("tamper err=%v", err)
	}
	approval, _, err := signer.SignApprovalReceipt(testApprovalReceiptSource())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRolloutReceipt(approval, "", []TrustKey{trust}); err == nil {
		t.Fatal("approval receipt signature domain was accepted as rollout receipt")
	}
	if _, err := VerifyApprovalReceipt(receipt, "", []TrustKey{trust}); err == nil {
		t.Fatal("rollout receipt signature domain was accepted as approval receipt")
	}
}

func TestRolloutReceiptAcceptsTerminalStatesAndRejectsInvalidEvidence(t *testing.T) {
	signer, trust := testApprovalReceiptSigner(t)
	for _, status := range []string{"applied", "failed", "expired", "cancelled"} {
		source := testRolloutReceiptSource()
		source.Status = status
		source.FailureCode = ""
		if status == "failed" {
			source.FailureCode = "invalid_binding"
		}
		if status == "expired" {
			source.CompletedAt = source.ApprovalExpiresAt
		}
		if status == "cancelled" {
			source.CompletedAt = source.CreatedAt
		}
		receipt, _, err := signer.SignRolloutReceipt(source)
		if err != nil {
			t.Fatalf("%s: %v", status, err)
		}
		if _, err := VerifyRolloutReceipt(receipt, "", []TrustKey{trust}); err != nil {
			t.Fatalf("verify %s: %v", status, err)
		}
	}
	for name, mutate := range map[string]func(*RolloutReceiptSource){
		"scheduled":           func(source *RolloutReceiptSource) { source.Status = "scheduled" },
		"same approver":       func(source *RolloutReceiptSource) { source.ApprovedBy = source.PreparedBy },
		"missing failure":     func(source *RolloutReceiptSource) { source.FailureCode = "" },
		"unknown failure":     func(source *RolloutReceiptSource) { source.FailureCode = "network" },
		"late completion":     func(source *RolloutReceiptSource) { source.CompletedAt = source.ApprovalExpiresAt },
		"early execution":     func(source *RolloutReceiptSource) { source.CompletedAt = source.ScheduledFor.Add(-time.Second) },
		"subsecond":           func(source *RolloutReceiptSource) { source.CompletedAt = source.CompletedAt.Add(time.Nanosecond) },
		"partial signature":   func(source *RolloutReceiptSource) { source.PlanSigningKeyID = "" },
		"nonterminal failure": func(source *RolloutReceiptSource) { source.Status = "applied" },
		"missing canceller": func(source *RolloutReceiptSource) {
			source.Status, source.FailureCode, source.TerminalBy = "cancelled", "", ""
		},
	} {
		source := testRolloutReceiptSource()
		mutate(&source)
		if _, _, err := signer.SignRolloutReceipt(source); err == nil {
			t.Errorf("%s source accepted", name)
		}
	}
	receipt, _, err := signer.SignRolloutReceipt(testRolloutReceiptSource())
	if err != nil {
		t.Fatal(err)
	}
	pretty := bytes.Replace(receipt, []byte(`,"signature":`), []byte(",\n  \"signature\":"), 1)
	duplicate := bytes.Replace(receipt, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)
	noNewline := bytes.TrimSuffix(receipt, []byte("\n"))
	for name, candidate := range map[string][]byte{"pretty": pretty, "duplicate": duplicate, "no newline": noNewline} {
		if _, err := VerifyRolloutReceipt(candidate, "", []TrustKey{trust}); err == nil {
			t.Errorf("%s receipt accepted", name)
		}
	}
}

func testRolloutReceiptSource() RolloutReceiptSource {
	preparedAt := time.Date(2026, 7, 25, 2, 0, 0, 0, time.UTC)
	return RolloutReceiptSource{
		InstanceID: "instance-secret", RolloutID: "policy-rollout-AbCdEf0123456789", ApprovalID: "policy-approval-AbCdEf0123456789",
		Status: "failed", FailureCode: "stale_revision", FileSHA256: strings.Repeat("1", 64),
		PoliciesSHA256: strings.Repeat("2", 64), RevisionsSHA256: strings.Repeat("3", 64), TargetCount: 2,
		PreparedBy: "user-preparer", PreparedAt: preparedAt, ApprovalExpiresAt: preparedAt.Add(15 * time.Minute),
		ApprovedBy: "user-approver", ApprovedAt: preparedAt.Add(time.Minute), ScheduledBy: "user-scheduler", TerminalBy: "user-canceller",
		CreatedAt: preparedAt.Add(2 * time.Minute), ScheduledFor: preparedAt.Add(3 * time.Minute), CompletedAt: preparedAt.Add(3 * time.Minute),
		PlanSignatureSHA256: strings.Repeat("4", 64), PlanSigningKeyID: "ed25519-" + strings.Repeat("A", 43),
		PlanSignatureExpiresAt: preparedAt.Add(20 * time.Minute),
	}
}
