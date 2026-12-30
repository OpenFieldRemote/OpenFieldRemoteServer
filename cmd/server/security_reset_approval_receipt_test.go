package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestAccountSecurityResetApprovalReceiptRequiresRecentAdminAndExportsPrivateOfflineProof(t *testing.T) {
	ctx := context.Background()
	databasePath := filepath.Join(t.TempDir(), "openfield.db")
	database, err := store.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	instance, _, err := database.EnsureInstance(ctx, "Security Reset Receipt Test")
	if err != nil {
		t.Fatal(err)
	}
	ownerPassword, adminPassword := "reset receipt owner password", "reset receipt admin password"
	owner, _ := identity.DeriveOwnerCredential(ownerPassword)
	admin, _ := identity.DeriveCredential("user-reset-receipt-admin", "reset.receipt.admin", "Reset Receipt Admin", "admin", adminPassword)
	member, _ := identity.DeriveCredential("user-reset-receipt-target", "reset.receipt.target", "Private Reset Target", "member", "reset receipt member password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	for _, credential := range []identity.Credential{admin, member} {
		if _, err := database.CreateUser(ctx, credential, false); err != nil {
			t.Fatal(err)
		}
	}
	approval, err := database.PrepareAccountSecurityResetApproval(ctx, owner.UserID, "passkey", member.UserID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	secret, reset, issued, err := database.ApproveAccountSecurityResetApproval(ctx, approval.ID, admin.UserID, "totp")
	if err != nil || secret == "" {
		t.Fatalf("issue reset secret_present=%t reset=%+v issued=%+v err=%v", secret != "", reset, issued, err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, admin, member})
	if err != nil {
		t.Fatal(err)
	}
	ownerIP, adminIP := "127.0.0.41", "127.0.0.42"
	ownerToken, _, err := directory.AuthenticateUser(owner.Username, ownerPassword, ownerIP, "Reset Receipt Owner")
	if err != nil {
		t.Fatal(err)
	}
	adminToken, _, err := directory.AuthenticateUser(admin.Username, adminPassword, adminIP, "Reset Receipt Admin")
	if err != nil {
		t.Fatal(err)
	}
	keyDirectory := t.TempDir()
	privatePath := filepath.Join(keyDirectory, "audit-signing.json")
	publicPath := filepath.Join(keyDirectory, "audit-trust.json")
	if _, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := auditexport.ReadTrustKey(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := accountSecurityResetApprovalReceiptHandler(logger, directory, database, signer)
	request := func(path, token, remoteIP string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler(response, trustRequest(http.MethodGet, path, "", token, remoteIP))
		return response
	}
	listed := request("/api/v1/account-security-reset-approval-receipts", adminToken, adminIP)
	var listing struct {
		Approvals      []store.AccountSecurityResetApproval `json:"approvals"`
		MaxReceipts    int                                  `json:"maxReceipts"`
		SignedReceipts bool                                 `json:"signedReceipts"`
		SignatureKeyID string                               `json:"signatureKeyId"`
	}
	if listed.Code != http.StatusOK || json.Unmarshal(listed.Body.Bytes(), &listing) != nil || len(listing.Approvals) != 1 ||
		listing.Approvals[0].ID != issued.ID || listing.MaxReceipts != store.MaxIssuedAccountSecurityResetApprovalReceipts ||
		!listing.SignedReceipts || listing.SignatureKeyID != signer.KeyID() {
		t.Fatalf("listing status=%d value=%+v body=%s", listed.Code, listing, listed.Body.String())
	}
	unsigned := httptest.NewRecorder()
	accountSecurityResetApprovalReceiptHandler(logger, directory, database, nil)(unsigned,
		trustRequest(http.MethodGet, "/api/v1/account-security-reset-approval-receipts?approvalId="+issued.ID, "", ownerToken, ownerIP))
	if unsigned.Code != http.StatusServiceUnavailable || !strings.Contains(unsigned.Body.String(), "security_reset_approval_receipt_signing_unavailable") {
		t.Fatalf("unsigned status=%d body=%s", unsigned.Code, unsigned.Body.String())
	}
	nonRecent := request("/api/v1/account-security-reset-approval-receipts?approvalId="+issued.ID, ownerToken, ownerIP)
	if nonRecent.Code != http.StatusPreconditionRequired || !strings.Contains(nonRecent.Body.String(), "recent_authentication_required") {
		t.Fatalf("non-recent status=%d body=%s", nonRecent.Code, nonRecent.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, ownerIP, identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	badQuery := request("/api/v1/account-security-reset-approval-receipts?approvalId="+issued.ID+"&approvalId="+issued.ID, ownerToken, ownerIP)
	if badQuery.Code != http.StatusBadRequest {
		t.Fatalf("bad query status=%d body=%s", badQuery.Code, badQuery.Body.String())
	}
	crossOriginRequest := trustRequest(http.MethodGet, "/api/v1/account-security-reset-approval-receipts?approvalId="+issued.ID, "", ownerToken, ownerIP)
	crossOriginRequest.Header.Set("Origin", "https://evil.example")
	crossOrigin := httptest.NewRecorder()
	handler(crossOrigin, crossOriginRequest)
	if crossOrigin.Code != http.StatusForbidden {
		t.Fatalf("cross origin status=%d body=%s", crossOrigin.Code, crossOrigin.Body.String())
	}
	exported := request("/api/v1/account-security-reset-approval-receipts?approvalId="+issued.ID, ownerToken, ownerIP)
	if exported.Code != http.StatusOK || !strings.HasPrefix(exported.Header().Get("Content-Type"), "application/vnd.openfield.account-security-reset-approval-receipt-signed+json") ||
		!strings.Contains(exported.Header().Get("Content-Disposition"), ".receipt.signed.json") ||
		exported.Header().Get("X-OpenField-Security-Reset-Approval-Id") != issued.ID {
		t.Fatalf("export status=%d headers=%v body=%s", exported.Code, exported.Header(), exported.Body.String())
	}
	verified, err := auditexport.VerifySecurityResetApprovalReceipt(exported.Body.Bytes(), exported.Header().Get("Content-Digest"), []auditexport.TrustKey{trust})
	if err != nil || verified.ApprovalID != issued.ID || !verified.DistinctAccounts || verified.PreparedAuthenticationMethod != "passkey" ||
		verified.ApprovedAuthenticationMethod != "totp" || verified.ResetLifetimeSeconds != 3600 || verified.ReceiptSigningKeyID != signer.KeyID() {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	for _, privateValue := range []string{instance.ID, owner.UserID, admin.UserID, member.UserID, member.Username, reset.ID, secret} {
		if bytes.Contains(exported.Body.Bytes(), []byte(privateValue)) {
			t.Fatalf("receipt disclosed %q: %s", privateValue, exported.Body.String())
		}
	}
	events, err := database.ListAudit(ctx, 1)
	if err != nil || len(events) != 1 || events[0].Action != "team.user.security_reset_approval.receipt_export" ||
		events[0].TargetID != issued.ID || events[0].Metadata["receiptSha256"] != verified.FileDigestSHA256 {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	raw, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.ExecContext(ctx, `CREATE TRIGGER reject_security_reset_receipt_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='team.user.security_reset_approval.receipt_export' BEGIN SELECT RAISE(ABORT, 'receipt audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	failure := request("/api/v1/account-security-reset-approval-receipts?approvalId="+issued.ID, ownerToken, ownerIP)
	if failure.Code != http.StatusInternalServerError || !strings.Contains(failure.Body.String(), "unable to record security reset approval receipt export") ||
		failure.Header().Get("Content-Disposition") != "" || failure.Header().Get("Content-Digest") != "" {
		t.Fatalf("audit failure status=%d headers=%v body=%s", failure.Code, failure.Header(), failure.Body.String())
	}
}
