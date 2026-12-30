package auditexport

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestAccountErasureReceiptIsDeterministicPrivateAndTrusted(t *testing.T) {
	signer, trust := testApprovalReceiptSigner(t)
	source := testAccountErasureReceiptSource()
	first, signed, err := signer.SignAccountErasureReceipt(source)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := signer.SignAccountErasureReceipt(source)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("deterministic=%v err=%v", bytes.Equal(first, second), err)
	}
	for _, forbidden := range []string{source.InstanceID, source.TargetUserID, source.PreparedBy, source.ApprovedBy, source.TombstoneUsername, "username", "displayName", "remoteIp"} {
		if bytes.Contains(first, []byte(forbidden)) {
			t.Fatalf("receipt leaked %q: %s", forbidden, first)
		}
	}
	if !signed.DistinctAccounts || !signed.SignatureVerified || !signed.SignatureTrusted || signed.ReceiptSigningKeyID != trust.KeyID ||
		signed.RowsErased != 7 || signed.RowsPseudonymized != 4 || signed.RowsRetained != 3 {
		t.Fatalf("signed=%+v", signed)
	}
	verified, err := VerifyAccountErasureReceipt(first, signed.FileDigestSHA256, []TrustKey{trust})
	if err != nil {
		t.Fatal(err)
	}
	signed.ExpectedFileSHA256 = signed.FileDigestSHA256
	if verified != signed {
		t.Fatalf("verified=%+v signed=%+v", verified, signed)
	}
	tampered := bytes.Replace(first, []byte(`"rowsErased":7`), []byte(`"rowsErased":8`), 1)
	if _, err := VerifyAccountErasureReceipt(tampered, "", []TrustKey{trust}); err == nil || !strings.Contains(err.Error(), "payload digest") {
		t.Fatalf("tamper err=%v", err)
	}
}

func TestAccountErasureReceiptRejectsUnsafeSource(t *testing.T) {
	signer, _ := testApprovalReceiptSigner(t)
	for name, mutate := range map[string]func(*AccountErasureReceiptSource){
		"pending":    func(source *AccountErasureReceiptSource) { source.Status = "pending" },
		"same actor": func(source *AccountErasureReceiptSource) { source.ApprovedBy = source.PreparedBy },
		"target prepares": func(source *AccountErasureReceiptSource) {
			source.PreparedBy = source.TargetUserID
		},
		"target approves": func(source *AccountErasureReceiptSource) {
			source.ApprovedBy = source.TargetUserID
		},
		"weak prepare":  func(source *AccountErasureReceiptSource) { source.PreparedAuthenticationMethod = "password" },
		"weak approval": func(source *AccountErasureReceiptSource) { source.ApprovedAuthenticationMethod = "oidc" },
		"late approval": func(source *AccountErasureReceiptSource) {
			source.ApprovedAt = source.ApprovalExpiresAt.Add(time.Second)
		},
		"subsecond":    func(source *AccountErasureReceiptSource) { source.ApprovedAt = source.ApprovedAt.Add(time.Nanosecond) },
		"no tombstone": func(source *AccountErasureReceiptSource) { source.TombstoneUsername = "" },
	} {
		source := testAccountErasureReceiptSource()
		mutate(&source)
		if _, _, err := signer.SignAccountErasureReceipt(source); err == nil {
			t.Errorf("%s source accepted", name)
		}
	}
}

func testAccountErasureReceiptSource() AccountErasureReceiptSource {
	prepared := time.Date(2026, 7, 30, 9, 0, 0, 0, time.UTC)
	return AccountErasureReceiptSource{
		InstanceID: "default", ApprovalID: "erasure-approval-ABCDEFGHIJKLMNOP", Status: "applied",
		TargetUserID: "user-private-target", StateToken: "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		SchemaVersion: 36, RetentionPolicyID: "sha256-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
		RetentionDisclosureVersion: 3, RowsErased: 7, RowsPseudonymized: 4, RowsRetained: 3,
		PreparedBy: "user-private-preparer", PreparedAuthenticationMethod: "passkey", PreparedAt: prepared,
		ApprovalExpiresAt: prepared.Add(15 * time.Minute), ApprovedBy: "user-private-approver",
		ApprovedAuthenticationMethod: "totp", ApprovedAt: prepared.Add(time.Minute), TombstoneUsername: "erased-private-tombstone",
	}
}
