package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicy"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicyplan"
)

func teamHostPolicyPlanApprovalBody(t *testing.T, mode, approvalID string, plan []byte, digest string, expected []store.DeviceTrustPolicyBatchTarget) string {
	t.Helper()
	request := teamHostPolicyPlanApprovalRequest{Mode: mode, ApprovalID: approvalID, FileSHA256: digest, ExpectedRevisions: expected}
	if len(plan) != 0 {
		request.Plan = base64.RawURLEncoding.EncodeToString(plan)
	}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestTeamHostPolicyPlanApprovalRequiresDistinctRecentAccountsAndConsumesAtomically(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	instance, _, err := database.EnsureInstance(ctx, "Approval Test")
	if err != nil {
		t.Fatal(err)
	}
	ownerPassword, adminPassword := "approval owner password", "approval admin password"
	owner, _ := identity.DeriveOwnerCredential(ownerPassword)
	admin, _ := identity.DeriveCredential("user-plan-approver", "plan.approver", "Plan Approver", "admin", adminPassword)
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, admin, false); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, admin})
	if err != nil {
		t.Fatal(err)
	}
	ownerIP, adminIP := "127.0.0.10", "127.0.0.11"
	ownerToken, _, err := directory.AuthenticateUser(owner.Username, ownerPassword, ownerIP, "Owner Browser")
	if err != nil {
		t.Fatal(err)
	}
	adminToken, _, err := directory.AuthenticateUser(admin.Username, adminPassword, adminIP, "Admin Browser")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"approval-host-a", "approval-host-b"} {
		if _, err := database.AuthorizeDevice(ctx, store.Device{ID: id, Name: id, Platform: "darwin", Version: "test", PublicKey: []byte("key-" + id)}, "", true); err != nil {
			t.Fatal(err)
		}
	}
	privatePath := filepath.Join(t.TempDir(), "approval-policy-private.json")
	bundlePath := filepath.Join(t.TempDir(), "approval-policy-trust.json")
	if _, err := teampolicy.GenerateKeyPair(privatePath, bundlePath, time.Unix(1785000000, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	signer, err := teampolicy.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	authorizer := &storeAgentAuthorizer{database: database, logger: slog.Default(), teamPolicySigner: signer, teamPolicyTTL: teampolicy.DefaultPolicyTTL}
	hub := relay.NewWithAuthorizer("", authorizer)
	hub.SetTeamTrustPolicyProvider(authorizer)
	planHandler := teamHostPolicyPlanHandler(slog.Default(), database, hub, directory)
	approvalHandler := teamHostPolicyPlanApprovalHandler(slog.Default(), database, hub, directory)
	planPath, approvalPath := "/api/v1/team-host-policy-plan", "/api/v1/team-host-policy-plan-approvals"
	plan, verification, err := teampolicyplan.Build(instance.ID, []teampolicyplan.Policy{
		{DeviceID: "approval-host-a", Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen", "control"}},
		{DeviceID: "approval-host-b", AllowedCapabilities: []string{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	previewRecorder := httptest.NewRecorder()
	planHandler(previewRecorder, trustRequest(http.MethodPost, planPath, teamHostPolicyPlanBody(t, "preview", plan, verification.FileSHA256, nil), ownerToken, ownerIP))
	var preview struct {
		RevisionsSHA256 string                   `json:"revisionsSha256"`
		Results         []teamHostPolicyPlanItem `json:"results"`
	}
	if previewRecorder.Code != http.StatusOK || json.Unmarshal(previewRecorder.Body.Bytes(), &preview) != nil || len(preview.Results) != 2 || len(preview.RevisionsSHA256) != 64 {
		t.Fatalf("preview status=%d body=%s", previewRecorder.Code, previewRecorder.Body.String())
	}
	expected := make([]store.DeviceTrustPolicyBatchTarget, 0, len(preview.Results))
	for _, item := range preview.Results {
		expected = append(expected, store.DeviceTrustPolicyBatchTarget{DeviceID: item.DeviceID, ExpectedRevision: item.PreviousRevision})
	}

	nonRecent := httptest.NewRecorder()
	approvalHandler(nonRecent, trustRequest(http.MethodPost, approvalPath, teamHostPolicyPlanApprovalBody(t, "prepare", "", plan, verification.FileSHA256, expected), ownerToken, ownerIP))
	if nonRecent.Code != http.StatusPreconditionRequired || !strings.Contains(nonRecent.Body.String(), "recent_authentication_required") {
		t.Fatalf("non-recent prepare status=%d body=%s", nonRecent.Code, nonRecent.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, ownerIP, identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	preparedRecorder := httptest.NewRecorder()
	approvalHandler(preparedRecorder, trustRequest(http.MethodPost, approvalPath, teamHostPolicyPlanApprovalBody(t, "prepare", "", plan, verification.FileSHA256, expected), ownerToken, ownerIP))
	var prepared struct {
		Mode            string                           `json:"mode"`
		RevisionsSHA256 string                           `json:"revisionsSha256"`
		Approval        store.TeamHostPolicyPlanApproval `json:"approval"`
	}
	if preparedRecorder.Code != http.StatusOK || json.Unmarshal(preparedRecorder.Body.Bytes(), &prepared) != nil || prepared.Mode != "prepare" || prepared.Approval.Status != "pending" || prepared.Approval.PreparedBy != owner.UserID || prepared.RevisionsSHA256 != preview.RevisionsSHA256 {
		t.Fatalf("prepare status=%d parsed=%+v body=%s", preparedRecorder.Code, prepared, preparedRecorder.Body.String())
	}
	listedRecorder := httptest.NewRecorder()
	approvalHandler(listedRecorder, trustRequest(http.MethodGet, approvalPath, "", adminToken, adminIP))
	if listedRecorder.Code != http.StatusOK || strings.Contains(listedRecorder.Body.String(), "approval-host-a") || !strings.Contains(listedRecorder.Body.String(), prepared.Approval.ID) {
		t.Fatalf("list status=%d body=%s", listedRecorder.Code, listedRecorder.Body.String())
	}
	selfApproval := httptest.NewRecorder()
	approvalHandler(selfApproval, trustRequest(http.MethodPost, approvalPath, teamHostPolicyPlanApprovalBody(t, "approve", prepared.Approval.ID, plan, verification.FileSHA256, expected), ownerToken, ownerIP))
	if selfApproval.Code != http.StatusConflict || !strings.Contains(selfApproval.Body.String(), "distinct_approver_required") {
		t.Fatalf("self approval status=%d body=%s", selfApproval.Code, selfApproval.Body.String())
	}
	adminNonRecent := httptest.NewRecorder()
	approvalHandler(adminNonRecent, trustRequest(http.MethodPost, approvalPath, teamHostPolicyPlanApprovalBody(t, "approve", prepared.Approval.ID, plan, verification.FileSHA256, expected), adminToken, adminIP))
	if adminNonRecent.Code != http.StatusPreconditionRequired {
		t.Fatalf("admin non-recent status=%d body=%s", adminNonRecent.Code, adminNonRecent.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(adminToken, adminIP, identity.AuthenticationMethodPasskey); err != nil {
		t.Fatal(err)
	}
	approvedRecorder := httptest.NewRecorder()
	approvalHandler(approvedRecorder, trustRequest(http.MethodPost, approvalPath, teamHostPolicyPlanApprovalBody(t, "approve", prepared.Approval.ID, plan, verification.FileSHA256, expected), adminToken, adminIP))
	if approvedRecorder.Code != http.StatusOK || !strings.Contains(approvedRecorder.Body.String(), `"status":"approved"`) || !strings.Contains(approvedRecorder.Body.String(), admin.UserID) {
		t.Fatalf("approve status=%d body=%s", approvedRecorder.Code, approvedRecorder.Body.String())
	}
	appliedRecorder := httptest.NewRecorder()
	approvalHandler(appliedRecorder, trustRequest(http.MethodPost, approvalPath, teamHostPolicyPlanApprovalBody(t, "apply", prepared.Approval.ID, plan, verification.FileSHA256, expected), adminToken, adminIP))
	if appliedRecorder.Code != http.StatusOK || !strings.Contains(appliedRecorder.Body.String(), `"status":"applied"`) || !strings.Contains(appliedRecorder.Body.String(), `"changedCount":1`) || !strings.Contains(appliedRecorder.Body.String(), `"next_connect":1`) {
		t.Fatalf("apply status=%d body=%s", appliedRecorder.Code, appliedRecorder.Body.String())
	}
	first, err := database.DeviceTrustPolicy(ctx, "approval-host-a")
	if err != nil || !first.Enforced || first.Revision != 2 || first.UpdatedBy != admin.UserID {
		t.Fatalf("first=%+v err=%v", first, err)
	}
	replay := httptest.NewRecorder()
	approvalHandler(replay, trustRequest(http.MethodPost, approvalPath, teamHostPolicyPlanApprovalBody(t, "apply", prepared.Approval.ID, plan, verification.FileSHA256, expected), adminToken, adminIP))
	if replay.Code != http.StatusConflict || !strings.Contains(replay.Body.String(), "approval_state_changed") {
		t.Fatalf("replay status=%d body=%s", replay.Code, replay.Body.String())
	}
	events, err := database.ListAudit(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	assertAuditOutcome(t, events, owner.UserID, "device.trust_policy.plan_approval.prepare", "success")
	assertAuditOutcome(t, events, owner.UserID, "device.trust_policy.plan_approval.approve", "denied")
	assertAuditOutcome(t, events, admin.UserID, "device.trust_policy.plan_approval.approve", "success")
	assertAuditOutcome(t, events, admin.UserID, "device.trust_policy.plan_approval.apply", "success")
}

func TestTeamHostPolicyPlanApprovedApplyRejectsStaleRevisionWithoutPartialWrite(t *testing.T) {
	database, directory, owner, ownerToken := newTrustMutationTest(t)
	ctx := context.Background()
	instance, _, err := database.EnsureInstance(ctx, "Stale Approval")
	if err != nil {
		t.Fatal(err)
	}
	adminPassword := "stale approval admin password"
	admin, _ := identity.DeriveCredential("user-stale-approver", "stale.approver", "Stale Approver", "admin", adminPassword)
	if _, err := database.CreateUser(ctx, admin, false); err != nil {
		t.Fatal(err)
	}
	directory, err = identity.NewDirectory([]identity.Credential{owner, admin})
	if err != nil {
		t.Fatal(err)
	}
	ownerToken, _, err = directory.AuthenticateUser(owner.Username, "trust mutation owner password", "127.0.0.20", "Owner")
	if err != nil {
		t.Fatal(err)
	}
	adminToken, _, err := directory.AuthenticateUser(admin.Username, adminPassword, "127.0.0.21", "Admin")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"stale-approval-a", "stale-approval-b"} {
		if _, err := database.AuthorizeDevice(ctx, store.Device{ID: id, Name: id, Platform: "linux", Version: "test", PublicKey: []byte("key-" + id)}, "", true); err != nil {
			t.Fatal(err)
		}
	}
	privatePath := filepath.Join(t.TempDir(), "stale-private.json")
	bundlePath := filepath.Join(t.TempDir(), "stale-trust.json")
	if _, err := teampolicy.GenerateKeyPair(privatePath, bundlePath, time.Unix(1785000000, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	signer, _ := teampolicy.LoadSigner(privatePath)
	authorizer := &storeAgentAuthorizer{database: database, logger: slog.Default(), teamPolicySigner: signer, teamPolicyTTL: teampolicy.DefaultPolicyTTL}
	hub := relay.NewWithAuthorizer("", authorizer)
	hub.SetTeamTrustPolicyProvider(authorizer)
	planHandler := teamHostPolicyPlanHandler(slog.Default(), database, hub, directory)
	approvalHandler := teamHostPolicyPlanApprovalHandler(slog.Default(), database, hub, directory)
	plan, verification, err := teampolicyplan.Build(instance.ID, []teampolicyplan.Policy{
		{DeviceID: "stale-approval-a", Enforced: true, MaxTrustLease: "8h", MaxSessionDuration: "30m", AllowedCapabilities: []string{"screen"}},
		{DeviceID: "stale-approval-b", Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen", "control"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	previewRecorder := httptest.NewRecorder()
	planHandler(previewRecorder, trustRequest(http.MethodPost, "/api/v1/team-host-policy-plan", teamHostPolicyPlanBody(t, "preview", plan, verification.FileSHA256, nil), ownerToken, "127.0.0.20"))
	var preview struct {
		Results []teamHostPolicyPlanItem `json:"results"`
	}
	if previewRecorder.Code != http.StatusOK || json.Unmarshal(previewRecorder.Body.Bytes(), &preview) != nil || len(preview.Results) != 2 {
		t.Fatalf("preview status=%d body=%s", previewRecorder.Code, previewRecorder.Body.String())
	}
	expected := []store.DeviceTrustPolicyBatchTarget{
		{DeviceID: preview.Results[0].DeviceID, ExpectedRevision: preview.Results[0].PreviousRevision},
		{DeviceID: preview.Results[1].DeviceID, ExpectedRevision: preview.Results[1].PreviousRevision},
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, "127.0.0.20", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	preparedRecorder := httptest.NewRecorder()
	approvalHandler(preparedRecorder, trustRequest(http.MethodPost, "/api/v1/team-host-policy-plan-approvals", teamHostPolicyPlanApprovalBody(t, "prepare", "", plan, verification.FileSHA256, expected), ownerToken, "127.0.0.20"))
	var prepared struct {
		Approval store.TeamHostPolicyPlanApproval `json:"approval"`
	}
	if preparedRecorder.Code != http.StatusOK || json.Unmarshal(preparedRecorder.Body.Bytes(), &prepared) != nil {
		t.Fatalf("prepare status=%d body=%s", preparedRecorder.Code, preparedRecorder.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(adminToken, "127.0.0.21", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	approvedRecorder := httptest.NewRecorder()
	approvalHandler(approvedRecorder, trustRequest(http.MethodPost, "/api/v1/team-host-policy-plan-approvals", teamHostPolicyPlanApprovalBody(t, "approve", prepared.Approval.ID, plan, verification.FileSHA256, expected), adminToken, "127.0.0.21"))
	if approvedRecorder.Code != http.StatusOK {
		t.Fatalf("approve status=%d body=%s", approvedRecorder.Code, approvedRecorder.Body.String())
	}
	if _, changed, err := database.UpdateDeviceTrustPolicy(ctx, "stale-approval-b", owner.UserID, true, "30d", store.DevicePolicyCeilings{MaxSessionDuration: "4h", AllowedCapabilities: []string{"screen"}}); err != nil || !changed {
		t.Fatalf("concurrent mutation changed=%v err=%v", changed, err)
	}
	conflict := httptest.NewRecorder()
	approvalHandler(conflict, trustRequest(http.MethodPost, "/api/v1/team-host-policy-plan-approvals", teamHostPolicyPlanApprovalBody(t, "apply", prepared.Approval.ID, plan, verification.FileSHA256, expected), adminToken, "127.0.0.21"))
	if conflict.Code != http.StatusConflict || !strings.Contains(conflict.Body.String(), "policy_revision_changed") {
		t.Fatalf("stale apply status=%d body=%s", conflict.Code, conflict.Body.String())
	}
	if first, err := database.DeviceTrustPolicy(ctx, "stale-approval-a"); err != nil || first.Configured || first.Revision != 1 {
		t.Fatalf("stale apply partially changed first=%+v err=%v", first, err)
	}
	open, err := database.ListOpenTeamHostPolicyPlanApprovals(ctx)
	if err != nil || len(open) != 1 || open[0].ID != prepared.Approval.ID || open[0].Status != "approved" {
		t.Fatalf("stale approval open=%+v err=%v", open, err)
	}
}
