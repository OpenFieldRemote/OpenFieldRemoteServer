package main

import (
	"bytes"
	"context"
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

func TestTeamHostPolicyRolloutReceiptExportsTerminalServerEvidenceOnly(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "rollout-receipt.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	instance, _, err := database.EnsureInstance(ctx, "Rollout Receipt Test")
	if err != nil {
		t.Fatal(err)
	}
	ownerPassword, adminPassword := "rollout receipt owner password", "rollout receipt admin password"
	owner, _ := identity.DeriveOwnerCredential(ownerPassword)
	admin, _ := identity.DeriveCredential("user-rollout-receipt-admin", "rollout.receipt.admin", "Rollout Receipt Admin", "admin", adminPassword)
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, admin, false); err != nil {
		t.Fatal(err)
	}
	const deviceID = "private-rollout-receipt-host"
	if _, err := database.AuthorizeDevice(ctx, store.Device{ID: deviceID, Name: "Private Rollout Host", Platform: "linux", Version: "test", PublicKey: []byte("private-rollout-key")}, "", true); err != nil {
		t.Fatal(err)
	}
	_, verification, err := teampolicyplan.Build(instance.ID, []teampolicyplan.Policy{{
		DeviceID: deviceID, Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	targets := []store.DeviceTrustPolicyPlanTarget{{
		Policy:           store.DeviceTrustPolicyPlanEntry{DeviceID: deviceID, Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen"}},
		ExpectedRevision: 1,
	}}
	approval, _, err := database.PrepareTeamHostPolicyPlanApproval(ctx, verification.FileSHA256, verification.PoliciesSHA256, targets, owner.UserID, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ApproveTeamHostPolicyPlanApproval(ctx, approval.ID, verification.FileSHA256, verification.PoliciesSHA256, targets, admin.UserID); err != nil {
		t.Fatal(err)
	}
	scheduledFor := time.Now().UTC().Truncate(time.Second).Add(10 * time.Second)
	rollout, err := database.ScheduleTeamHostPolicyRollout(ctx, approval.ID, verification.FileSHA256, verification.PoliciesSHA256, targets, admin.UserID, scheduledFor)
	if err != nil {
		t.Fatal(err)
	}
	cancelled, err := database.CancelTeamHostPolicyRollout(ctx, rollout.ID, owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, admin})
	if err != nil {
		t.Fatal(err)
	}
	ownerIP := "127.0.0.41"
	ownerToken, _, err := directory.AuthenticateUser(owner.Username, ownerPassword, ownerIP, "Rollout Receipt Owner")
	if err != nil {
		t.Fatal(err)
	}
	keyDirectory := t.TempDir()
	privatePath, publicPath := filepath.Join(keyDirectory, "audit-signing.json"), filepath.Join(keyDirectory, "audit-trust.json")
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
	handler := teamHostPolicyRolloutReceiptHandler(logger, directory, database, signer)
	request := func(path string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler(response, trustRequest(http.MethodGet, path, "", ownerToken, ownerIP))
		return response
	}
	listed := request("/api/v1/team-host-policy-rollout-receipts")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), cancelled.ID) ||
		!strings.Contains(listed.Body.String(), `"evidenceScope":"server_transition_only"`) ||
		!strings.Contains(listed.Body.String(), `"agentExecutionProven":false`) || strings.Contains(listed.Body.String(), deviceID) {
		t.Fatalf("list status=%d body=%s", listed.Code, listed.Body.String())
	}
	nonRecent := request("/api/v1/team-host-policy-rollout-receipts?rolloutId=" + cancelled.ID)
	if nonRecent.Code != http.StatusPreconditionRequired || !strings.Contains(nonRecent.Body.String(), "recent_authentication_required") {
		t.Fatalf("non-recent status=%d body=%s", nonRecent.Code, nonRecent.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, ownerIP, identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	exported := request("/api/v1/team-host-policy-rollout-receipts?rolloutId=" + cancelled.ID)
	if exported.Code != http.StatusOK || !strings.HasPrefix(exported.Header().Get("Content-Type"), "application/vnd.openfield.team-host-policy-rollout-transition-receipt-signed+json") ||
		exported.Header().Get("X-OpenField-Rollout-Id") != cancelled.ID || exported.Header().Get("X-OpenField-Evidence-Scope") != "server-transition-only" {
		t.Fatalf("export status=%d headers=%v body=%s", exported.Code, exported.Header(), exported.Body.String())
	}
	verified, err := auditexport.VerifyRolloutReceipt(exported.Body.Bytes(), exported.Header().Get("Content-Digest"), []auditexport.TrustKey{trust})
	if err != nil || verified.RolloutID != cancelled.ID || verified.ApprovalID != approval.ID || verified.Status != "cancelled" ||
		verified.TargetCount != 1 || verified.TerminalActorKind != "cancelling_account" || verified.TerminalActorDigest == "" ||
		!verified.ServerTransitionOnly || !verified.DistinctApprover || verified.PlanSignatureBound {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	for _, privateValue := range []string{instance.ID, owner.UserID, admin.UserID, deviceID} {
		if bytes.Contains(exported.Body.Bytes(), []byte(privateValue)) {
			t.Fatalf("receipt disclosed %q: %s", privateValue, exported.Body.String())
		}
	}
	events, err := database.ListAudit(ctx, 1)
	if err != nil || len(events) != 1 || events[0].Action != "device.trust_policy.rollout.receipt_export" ||
		events[0].TargetID != cancelled.ID || events[0].Metadata["serverTransitionOnly"] != true {
		t.Fatalf("events=%+v err=%v", events, err)
	}
}

func TestTeamHostPolicyRolloutReceiptSourceRejectsStatusAndBindingDrift(t *testing.T) {
	now := time.Date(2026, 7, 30, 1, 2, 3, 0, time.UTC)
	completed := now.Add(time.Minute)
	approved := now.Add(-time.Minute)
	rollout := store.TeamHostPolicyRollout{
		ID: "policy-rollout-AbCdEf0123456789", ApprovalID: "policy-approval-AbCdEf0123456789",
		FileSHA256: strings.Repeat("1", 64), PoliciesSHA256: strings.Repeat("2", 64), RevisionsSHA256: strings.Repeat("3", 64), TargetCount: 1,
		Status: "failed", FailureCode: "stale_revision", ScheduledBy: "scheduler", CreatedAt: now,
		ScheduledFor: now.Add(30 * time.Second), CompletedAt: &completed,
	}
	approval := store.TeamHostPolicyPlanApproval{
		ID: rollout.ApprovalID, FileSHA256: rollout.FileSHA256, PoliciesSHA256: rollout.PoliciesSHA256,
		RevisionsSHA256: rollout.RevisionsSHA256, TargetCount: 1, Status: "superseded",
		PreparedBy: "preparer", PreparedAt: now.Add(-2 * time.Minute), ExpiresAt: now.Add(10 * time.Minute),
		ApprovedBy: "approver", ApprovedAt: &approved,
	}
	if _, err := teamHostPolicyRolloutReceiptSource("instance", rollout, approval); err != nil {
		t.Fatal(err)
	}
	approval.Status = "applied"
	if _, err := teamHostPolicyRolloutReceiptSource("instance", rollout, approval); err == nil {
		t.Fatal("approval status drift accepted")
	}
	approval.Status = "superseded"
	rollout.RevisionsSHA256 = strings.Repeat("4", 64)
	if _, err := teamHostPolicyRolloutReceiptSource("instance", rollout, approval); err == nil {
		t.Fatal("plan binding drift accepted")
	}
	rollout.RevisionsSHA256 = approval.RevisionsSHA256
	rollout.Status, rollout.FailureCode = "applied", ""
	approval.Status, approval.AppliedBy = "applied", rollout.ScheduledBy
	if _, err := teamHostPolicyRolloutReceiptSource("instance", rollout, approval); err == nil {
		t.Fatal("missing applied transition time accepted")
	}
	approval.AppliedAt = &completed
	if _, err := teamHostPolicyRolloutReceiptSource("instance", rollout, approval); err != nil {
		t.Fatalf("matching applied transition rejected: %v", err)
	}
}
