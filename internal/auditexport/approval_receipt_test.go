package auditexport

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestApprovalReceiptIsDeterministicPrivateAndTrusted(t *testing.T) {
	signer, trust := testApprovalReceiptSigner(t)
	source := testApprovalReceiptSource()
	first, signed, err := signer.SignApprovalReceipt(source)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := signer.SignApprovalReceipt(source)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("immutable approval produced different receipt bytes")
	}
	for _, forbidden := range []string{source.InstanceID, source.PreparedBy, source.ApprovedBy, source.AppliedBy, "privateSeed", "publicKey"} {
		if bytes.Contains(first, []byte(forbidden)) {
			t.Fatalf("receipt leaked %q: %s", forbidden, first)
		}
	}
	if !signed.DistinctApprover || !signed.PlanSignatureBound || signed.TargetCount != source.TargetCount ||
		signed.ReceiptSigningKeyID != trust.KeyID || !signed.SignatureVerified || !signed.SignatureTrusted {
		t.Fatalf("signed=%+v", signed)
	}
	verified, err := VerifyApprovalReceipt(first, signed.FileDigestSHA256, []TrustKey{trust})
	if err != nil {
		t.Fatal(err)
	}
	signed.ExpectedFileSHA256 = signed.FileDigestSHA256
	if verified != signed {
		t.Fatalf("verified=%+v signed=%+v", verified, signed)
	}
	if _, err := VerifyApprovalReceipt(first, "", nil); err == nil || !strings.Contains(err.Error(), "independently trusted") {
		t.Fatalf("missing trust err=%v", err)
	}
}

func TestApprovalReceiptRejectsTamperWrongKeyAndWrongDomain(t *testing.T) {
	signer, trust := testApprovalReceiptSigner(t)
	receipt, _, err := signer.SignApprovalReceipt(testApprovalReceiptSource())
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(receipt, []byte(`"targetCount":2`), []byte(`"targetCount":3`), 1)
	if bytes.Equal(receipt, tampered) {
		t.Fatal("test did not tamper receipt")
	}
	if _, err := VerifyApprovalReceipt(tampered, "", []TrustKey{trust}); err == nil || !strings.Contains(err.Error(), "payload digest") {
		t.Fatalf("tamper err=%v", err)
	}
	other, otherTrust := testApprovalReceiptSignerAt(t, time.Date(2026, 7, 26, 1, 2, 3, 0, time.UTC))
	_ = other
	if _, err := VerifyApprovalReceipt(receipt, "", []TrustKey{otherTrust}); err == nil || !strings.Contains(err.Error(), "no trusted") {
		t.Fatalf("wrong trust err=%v", err)
	}
	auditPayload := bytes.TrimSpace(encodeTestDocument(t, ptrTestDocument(testDocument("global"))))
	auditEnvelope, err := signer.Wrap(auditPayload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyApprovalReceipt(auditEnvelope, "", []TrustKey{trust}); err == nil {
		t.Fatal("audit-export signature domain was accepted as approval receipt")
	}
	if _, err := VerifyWithTrust(receipt, "", []TrustKey{trust}); err == nil {
		t.Fatal("approval-receipt signature domain was accepted as audit export")
	}
}

func TestApprovalReceiptRejectsInvalidSourceAndNonCanonicalFiles(t *testing.T) {
	signer, trust := testApprovalReceiptSigner(t)
	for name, mutate := range map[string]func(*ApprovalReceiptSource){
		"not applied":       func(source *ApprovalReceiptSource) { source.Status = "approved" },
		"same account":      func(source *ApprovalReceiptSource) { source.ApprovedBy = source.PreparedBy },
		"late approval":     func(source *ApprovalReceiptSource) { source.ApprovedAt = source.ApprovalExpiresAt.Add(time.Second) },
		"partial signature": func(source *ApprovalReceiptSource) { source.PlanSigningKeyID = "" },
		"subsecond":         func(source *ApprovalReceiptSource) { source.AppliedAt = source.AppliedAt.Add(time.Nanosecond) },
	} {
		source := testApprovalReceiptSource()
		mutate(&source)
		if _, _, err := signer.SignApprovalReceipt(source); err == nil {
			t.Errorf("%s source accepted", name)
		}
	}
	receipt, _, err := signer.SignApprovalReceipt(testApprovalReceiptSource())
	if err != nil {
		t.Fatal(err)
	}
	pretty := bytes.Replace(receipt, []byte(`,"signature":`), []byte(",\n  \"signature\":"), 1)
	duplicate := bytes.Replace(receipt, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)
	noNewline := bytes.TrimSuffix(receipt, []byte("\n"))
	for name, candidate := range map[string][]byte{"pretty": pretty, "duplicate": duplicate, "no newline": noNewline} {
		if _, err := VerifyApprovalReceipt(candidate, "", []TrustKey{trust}); err == nil {
			t.Errorf("%s receipt accepted", name)
		}
	}
}

func testApprovalReceiptSigner(t *testing.T) (*Signer, TrustKey) {
	t.Helper()
	return testApprovalReceiptSignerAt(t, time.Date(2026, 7, 25, 1, 2, 3, 0, time.UTC))
}

func testApprovalReceiptSignerAt(t *testing.T, createdAt time.Time) (*Signer, TrustKey) {
	t.Helper()
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "audit-private.json")
	publicPath := filepath.Join(directory, "audit-public.json")
	if _, err := GenerateSigningKeyPair(privatePath, publicPath, createdAt); err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := ReadTrustKey(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(privatePath); err != nil {
		t.Fatal(err)
	}
	return signer, trust
}

func testApprovalReceiptSource() ApprovalReceiptSource {
	preparedAt := time.Date(2026, 7, 25, 2, 0, 0, 0, time.UTC)
	return ApprovalReceiptSource{
		InstanceID: "instance-secret", ApprovalID: "policy-approval-AbCdEf0123456789", Status: "applied",
		FileSHA256: strings.Repeat("1", 64), PoliciesSHA256: strings.Repeat("2", 64), RevisionsSHA256: strings.Repeat("3", 64), TargetCount: 2,
		PreparedBy: "user-preparer", PreparedAt: preparedAt, ApprovalExpiresAt: preparedAt.Add(15 * time.Minute),
		ApprovedBy: "user-approver", ApprovedAt: preparedAt.Add(time.Minute), AppliedBy: "user-applier", AppliedAt: preparedAt.Add(2 * time.Minute),
		PlanSignatureSHA256: strings.Repeat("4", 64), PlanSigningKeyID: "ed25519-" + strings.Repeat("A", 43),
		PlanSignatureExpiresAt: preparedAt.Add(20 * time.Minute),
	}
}

func ptrTestDocument(value Document) *Document { return &value }
