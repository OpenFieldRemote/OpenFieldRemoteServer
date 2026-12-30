package auditexport

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestSecurityResetApprovalReceiptIsDeterministicPrivateAndTrusted(t *testing.T) {
	signer, trust := testApprovalReceiptSigner(t)
	source := testSecurityResetApprovalReceiptSource()
	first, signed, err := signer.SignSecurityResetApprovalReceipt(source)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := signer.SignSecurityResetApprovalReceipt(source)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("immutable security reset approval produced different receipt bytes")
	}
	for _, forbidden := range []string{source.InstanceID, source.TargetUserID, source.ResetID, source.PreparedBy, source.ApprovedBy, "username", "displayName", "remoteIp", "bearer"} {
		if bytes.Contains(first, []byte(forbidden)) {
			t.Fatalf("receipt leaked %q: %s", forbidden, first)
		}
	}
	if !signed.DistinctAccounts || signed.PreparedAuthenticationMethod != "passkey" || signed.ApprovedAuthenticationMethod != "totp" ||
		signed.ResetLifetimeSeconds != 3600 || signed.ReceiptSigningKeyID != trust.KeyID || !signed.SignatureVerified || !signed.SignatureTrusted {
		t.Fatalf("signed=%+v", signed)
	}
	verified, err := VerifySecurityResetApprovalReceipt(first, signed.FileDigestSHA256, []TrustKey{trust})
	if err != nil {
		t.Fatal(err)
	}
	signed.ExpectedFileSHA256 = signed.FileDigestSHA256
	if verified != signed {
		t.Fatalf("verified=%+v signed=%+v", verified, signed)
	}
	if _, err := VerifySecurityResetApprovalReceipt(first, "", nil); err == nil || !strings.Contains(err.Error(), "independently trusted") {
		t.Fatalf("missing trust err=%v", err)
	}
}

func TestSecurityResetApprovalReceiptRejectsTamperWrongKeyAndWrongDomain(t *testing.T) {
	signer, trust := testApprovalReceiptSigner(t)
	receipt, _, err := signer.SignSecurityResetApprovalReceipt(testSecurityResetApprovalReceiptSource())
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(receipt, []byte(`"lifetimeSeconds":3600`), []byte(`"lifetimeSeconds":7200`), 1)
	if bytes.Equal(receipt, tampered) {
		t.Fatal("test did not tamper receipt")
	}
	if _, err := VerifySecurityResetApprovalReceipt(tampered, "", []TrustKey{trust}); err == nil || !strings.Contains(err.Error(), "payload digest") {
		t.Fatalf("tamper err=%v", err)
	}
	_, otherTrust := testApprovalReceiptSignerAt(t, time.Date(2026, 7, 27, 1, 2, 3, 0, time.UTC))
	if _, err := VerifySecurityResetApprovalReceipt(receipt, "", []TrustKey{otherTrust}); err == nil || !strings.Contains(err.Error(), "no trusted") {
		t.Fatalf("wrong trust err=%v", err)
	}
	if _, err := VerifyApprovalReceipt(receipt, "", []TrustKey{trust}); err == nil {
		t.Fatal("security reset receipt was accepted as team policy approval receipt")
	}
}

func TestSecurityResetApprovalReceiptRejectsInvalidSourceAndNonCanonicalFiles(t *testing.T) {
	signer, trust := testApprovalReceiptSigner(t)
	for name, mutate := range map[string]func(*SecurityResetApprovalReceiptSource){
		"not issued":      func(source *SecurityResetApprovalReceiptSource) { source.Status = "pending" },
		"same actor":      func(source *SecurityResetApprovalReceiptSource) { source.ApprovedBy = source.PreparedBy },
		"actor is target": func(source *SecurityResetApprovalReceiptSource) { source.ApprovedBy = source.TargetUserID },
		"weak prepare":    func(source *SecurityResetApprovalReceiptSource) { source.PreparedAuthenticationMethod = "password" },
		"weak approval":   func(source *SecurityResetApprovalReceiptSource) { source.ApprovedAuthenticationMethod = "oidc" },
		"late approval": func(source *SecurityResetApprovalReceiptSource) {
			source.ApprovedAt = source.ApprovalExpiresAt.Add(time.Second)
		},
		"invalid lifetime": func(source *SecurityResetApprovalReceiptSource) { source.ResetLifetimeSeconds = 1 },
		"subsecond": func(source *SecurityResetApprovalReceiptSource) {
			source.ApprovedAt = source.ApprovedAt.Add(time.Nanosecond)
		},
	} {
		source := testSecurityResetApprovalReceiptSource()
		mutate(&source)
		if _, _, err := signer.SignSecurityResetApprovalReceipt(source); err == nil {
			t.Errorf("%s source accepted", name)
		}
	}
	receipt, _, err := signer.SignSecurityResetApprovalReceipt(testSecurityResetApprovalReceiptSource())
	if err != nil {
		t.Fatal(err)
	}
	pretty := bytes.Replace(receipt, []byte(`,"signature":`), []byte(",\n  \"signature\":"), 1)
	duplicate := bytes.Replace(receipt, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)
	noNewline := bytes.TrimSuffix(receipt, []byte("\n"))
	for name, candidate := range map[string][]byte{"pretty": pretty, "duplicate": duplicate, "no newline": noNewline} {
		if _, err := VerifySecurityResetApprovalReceipt(candidate, "", []TrustKey{trust}); err == nil {
			t.Errorf("%s receipt accepted", name)
		}
	}
}

func testSecurityResetApprovalReceiptSource() SecurityResetApprovalReceiptSource {
	preparedAt := time.Date(2026, 7, 26, 2, 0, 0, 0, time.UTC)
	return SecurityResetApprovalReceiptSource{
		InstanceID: "private-reset-instance", ApprovalID: "reset-approval-AbCdEf0123456789", Status: "issued",
		TargetUserID: "private-reset-target", ResetID: "private-reset-id", ResetLifetimeSeconds: 3600,
		PreparedBy: "private-reset-preparer", PreparedAuthenticationMethod: "passkey",
		PreparedAt: preparedAt, ApprovalExpiresAt: preparedAt.Add(15 * time.Minute),
		ApprovedBy: "private-reset-approver", ApprovedAuthenticationMethod: "totp", ApprovedAt: preparedAt.Add(time.Minute),
	}
}
