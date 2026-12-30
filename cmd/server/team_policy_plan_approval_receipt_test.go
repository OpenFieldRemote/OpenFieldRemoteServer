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
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicyplan"
)

func TestTeamHostPolicyPlanApprovalReceiptRequiresRecentAdminAndExportsOfflineProof(t *testing.T) {
	ctx := context.Background()
	databasePath := filepath.Join(t.TempDir(), "openfield.db")
	database, err := store.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	instance, _, err := database.EnsureInstance(ctx, "Approval Receipt Test")
	if err != nil {
		t.Fatal(err)
	}
	ownerPassword, adminPassword := "receipt owner password", "receipt admin password"
	owner, _ := identity.DeriveOwnerCredential(ownerPassword)
	admin, _ := identity.DeriveCredential("user-receipt-admin", "receipt.admin", "Receipt Admin", "admin", adminPassword)
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, admin, false); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeDevice(ctx, store.Device{ID: "private-receipt-host", Name: "Private Receipt Host", Platform: "linux", Version: "test", PublicKey: []byte("receipt-key")}, "", true); err != nil {
		t.Fatal(err)
	}
	plan, verification, err := teampolicyplan.Build(instance.ID, []teampolicyplan.Policy{{
		DeviceID: "private-receipt-host", Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	_ = plan
	targets := []store.DeviceTrustPolicyPlanTarget{{
		Policy:           store.DeviceTrustPolicyPlanEntry{DeviceID: "private-receipt-host", Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen"}},
		ExpectedRevision: 1,
	}}
	approval, _, err := database.PrepareTeamHostPolicyPlanApproval(ctx, verification.FileSHA256, verification.PoliciesSHA256, targets, owner.UserID, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ApproveTeamHostPolicyPlanApproval(ctx, approval.ID, verification.FileSHA256, verification.PoliciesSHA256, targets, admin.UserID); err != nil {
		t.Fatal(err)
	}
	applied, _, err := database.ApplyApprovedTeamHostPolicyPlan(ctx, approval.ID, verification.FileSHA256, verification.PoliciesSHA256, targets, admin.UserID)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, admin})
	if err != nil {
		t.Fatal(err)
	}
	ownerIP, adminIP := "127.0.0.31", "127.0.0.32"
	ownerToken, _, err := directory.AuthenticateUser(owner.Username, ownerPassword, ownerIP, "Receipt Owner")
	if err != nil {
		t.Fatal(err)
	}
	adminToken, _, err := directory.AuthenticateUser(admin.Username, adminPassword, adminIP, "Receipt Admin")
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
	handler := teamHostPolicyPlanApprovalReceiptHandler(logger, directory, database, signer)
	request := func(path, token, remoteIP string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler(response, trustRequest(http.MethodGet, path, "", token, remoteIP))
		return response
	}
	listed := request("/api/v1/team-host-policy-plan-approval-receipts", adminToken, adminIP)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), applied.ID) ||
		strings.Contains(listed.Body.String(), "private-receipt-host") || !strings.Contains(listed.Body.String(), signer.KeyID()) {
		t.Fatalf("list status=%d body=%s", listed.Code, listed.Body.String())
	}
	var listing struct {
		Approvals      []store.TeamHostPolicyPlanApproval `json:"approvals"`
		MaxReceipts    int                                `json:"maxReceipts"`
		SignedReceipts bool                               `json:"signedReceipts"`
		SignatureKeyID string                             `json:"signatureKeyId"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &listing); err != nil || len(listing.Approvals) != 1 ||
		listing.MaxReceipts != store.MaxAppliedTeamHostPolicyPlanApprovalReceipts || !listing.SignedReceipts || listing.SignatureKeyID != signer.KeyID() {
		t.Fatalf("listing=%+v err=%v", listing, err)
	}
	unsignedHandler := teamHostPolicyPlanApprovalReceiptHandler(logger, directory, database, nil)
	unsigned := httptest.NewRecorder()
	unsignedHandler(unsigned, trustRequest(http.MethodGet, "/api/v1/team-host-policy-plan-approval-receipts?approvalId="+applied.ID, "", ownerToken, ownerIP))
	if unsigned.Code != http.StatusServiceUnavailable || !strings.Contains(unsigned.Body.String(), "approval_receipt_signing_unavailable") {
		t.Fatalf("unsigned status=%d body=%s", unsigned.Code, unsigned.Body.String())
	}
	nonRecent := request("/api/v1/team-host-policy-plan-approval-receipts?approvalId="+applied.ID, ownerToken, ownerIP)
	if nonRecent.Code != http.StatusPreconditionRequired || !strings.Contains(nonRecent.Body.String(), "recent_authentication_required") {
		t.Fatalf("non-recent status=%d body=%s", nonRecent.Code, nonRecent.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, ownerIP, identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	badQuery := request("/api/v1/team-host-policy-plan-approval-receipts?approvalId="+applied.ID+"&approvalId="+applied.ID, ownerToken, ownerIP)
	if badQuery.Code != http.StatusBadRequest {
		t.Fatalf("bad query status=%d body=%s", badQuery.Code, badQuery.Body.String())
	}
	crossOriginRequest := trustRequest(http.MethodGet, "/api/v1/team-host-policy-plan-approval-receipts?approvalId="+applied.ID, "", ownerToken, ownerIP)
	crossOriginRequest.Header.Set("Origin", "https://evil.example")
	crossOrigin := httptest.NewRecorder()
	handler(crossOrigin, crossOriginRequest)
	if crossOrigin.Code != http.StatusForbidden {
		t.Fatalf("cross origin status=%d body=%s", crossOrigin.Code, crossOrigin.Body.String())
	}
	exported := request("/api/v1/team-host-policy-plan-approval-receipts?approvalId="+applied.ID, ownerToken, ownerIP)
	if exported.Code != http.StatusOK || !strings.HasPrefix(exported.Header().Get("Content-Type"), "application/vnd.openfield.team-host-policy-plan-approval-receipt-signed+json") ||
		!strings.Contains(exported.Header().Get("Content-Disposition"), ".receipt.signed.json") || exported.Header().Get("X-OpenField-Approval-Id") != applied.ID {
		t.Fatalf("export status=%d headers=%v body=%s", exported.Code, exported.Header(), exported.Body.String())
	}
	verified, err := auditexport.VerifyApprovalReceipt(exported.Body.Bytes(), exported.Header().Get("Content-Digest"), []auditexport.TrustKey{trust})
	if err != nil || verified.ApprovalID != applied.ID || verified.TargetCount != 1 || !verified.DistinctApprover ||
		verified.ReceiptSigningKeyID != signer.KeyID() || verified.PlanSignatureBound {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	for _, privateValue := range []string{instance.ID, owner.UserID, admin.UserID, "private-receipt-host"} {
		if bytes.Contains(exported.Body.Bytes(), []byte(privateValue)) {
			t.Fatalf("receipt disclosed %q: %s", privateValue, exported.Body.String())
		}
	}
	events, err := database.ListAudit(ctx, 1)
	if err != nil || len(events) != 1 || events[0].Action != "device.trust_policy.plan_approval.receipt_export" ||
		events[0].TargetID != applied.ID || events[0].Metadata["receiptSha256"] != verified.FileDigestSHA256 {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	raw, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if _, err := raw.ExecContext(ctx, `CREATE TRIGGER reject_approval_receipt_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='device.trust_policy.plan_approval.receipt_export' BEGIN SELECT RAISE(ABORT, 'receipt audit unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	failure := request("/api/v1/team-host-policy-plan-approval-receipts?approvalId="+applied.ID, ownerToken, ownerIP)
	if failure.Code != http.StatusInternalServerError || !strings.Contains(failure.Body.String(), "unable to record approval receipt export") ||
		failure.Header().Get("Content-Disposition") != "" || failure.Header().Get("Content-Digest") != "" {
		t.Fatalf("audit failure status=%d headers=%v body=%s", failure.Code, failure.Header(), failure.Body.String())
	}
}
