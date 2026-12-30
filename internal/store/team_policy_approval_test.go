package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicyplan"
	_ "modernc.org/sqlite"
)

func TestTeamHostPolicyPlanApprovalRequiresTwoUsersAndAppliesAtomically(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("owner policy approval password")
	admin, _ := identity.DeriveCredential("user-policy-admin", "policy.admin", "Policy Admin", "admin", "admin policy approval password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, admin, false); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"approval-a", "approval-b"} {
		if _, err := database.AuthorizeDevice(ctx, Device{ID: id, Name: id, Platform: "darwin", Version: "test", PublicKey: []byte("key-" + id)}, "", true); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 7, 25, 9, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	entries := []DeviceTrustPolicyPlanEntry{
		{DeviceID: "approval-a", Enforced: true, MaxTrustLease: "8h", MaxSessionDuration: "30m", AllowedCapabilities: []string{"screen"}},
		{DeviceID: "approval-b", AllowedCapabilities: []string{}},
	}
	targets := []DeviceTrustPolicyPlanTarget{
		{Policy: entries[0], ExpectedRevision: 1},
		{Policy: entries[1], ExpectedRevision: 1},
	}
	planBytes, planVerification, err := teampolicyplan.Build("default", []teampolicyplan.Policy{
		{DeviceID: "approval-a", Enforced: true, MaxTrustLease: "8h", MaxSessionDuration: "30m", AllowedCapabilities: []string{"screen"}},
		{DeviceID: "approval-b", AllowedCapabilities: []string{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	policiesSHA256, fileSHA256 := planVerification.PoliciesSHA256, teampolicyplan.FileDigest(planBytes)
	approval, preview, err := database.PrepareTeamHostPolicyPlanApproval(ctx, fileSHA256, policiesSHA256, targets, owner.UserID, 15*time.Minute)
	if err != nil || approval.Status != "pending" || approval.PreparedBy != owner.UserID || approval.TargetCount != 2 || len(preview) != 2 || !preview[0].Changed || preview[1].Changed {
		t.Fatalf("approval=%+v preview=%+v err=%v", approval, preview, err)
	}
	encoded, _ := json.Marshal(approval)
	var summary map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &summary); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"deviceId", "policies", "maxTrustLease", "maxSessionDuration", "allowedCapabilities", "expectedRevision"} {
		if _, present := summary[forbidden]; present {
			t.Fatalf("approval summary leaked plan field %q: %s", forbidden, encoded)
		}
	}
	if _, err := database.ApproveTeamHostPolicyPlanApproval(ctx, approval.ID, fileSHA256, policiesSHA256, targets, owner.UserID); !errors.Is(err, ErrTeamHostPolicyPlanApprovalSelf) {
		t.Fatalf("self approval err=%v", err)
	}
	wrongDigest := strings.Repeat("0", 64)
	if _, err := database.ApproveTeamHostPolicyPlanApproval(ctx, approval.ID, wrongDigest, policiesSHA256, targets, admin.UserID); !errors.Is(err, ErrTeamHostPolicyPlanApproval) {
		t.Fatalf("wrong digest approval err=%v", err)
	}
	approved, err := database.ApproveTeamHostPolicyPlanApproval(ctx, approval.ID, fileSHA256, policiesSHA256, targets, admin.UserID)
	if err != nil || approved.Status != "approved" || approved.ApprovedBy != admin.UserID || approved.ApprovedAt == nil {
		t.Fatalf("approved=%+v err=%v", approved, err)
	}
	open, err := database.ListOpenTeamHostPolicyPlanApprovals(ctx)
	if err != nil || len(open) != 1 || open[0].ID != approval.ID || open[0].Status != "approved" {
		t.Fatalf("open=%+v err=%v", open, err)
	}

	if _, changed, err := database.UpdateDeviceTrustPolicy(ctx, "approval-b", owner.UserID, true, "7d", DevicePolicyCeilings{MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen"}}); err != nil || !changed {
		t.Fatalf("concurrent policy changed=%v err=%v", changed, err)
	}
	if _, _, err := database.ApplyApprovedTeamHostPolicyPlan(ctx, approval.ID, fileSHA256, policiesSHA256, targets, admin.UserID); !errors.Is(err, ErrDeviceTrustPolicyConflict) {
		t.Fatalf("stale approved apply err=%v", err)
	}
	if current, err := database.DeviceTrustPolicy(ctx, "approval-a"); err != nil || current.Configured || current.Revision != 1 {
		t.Fatalf("stale apply partially wrote first policy=%+v err=%v", current, err)
	}
	var persistedStatus string
	if err := database.db.QueryRowContext(ctx, `SELECT status FROM team_host_policy_plan_approvals WHERE id=?`, approval.ID).Scan(&persistedStatus); err != nil || persistedStatus != "approved" {
		t.Fatalf("stale apply consumed approval status=%q err=%v", persistedStatus, err)
	}
	if cancelled, err := database.CancelTeamHostPolicyPlanApproval(ctx, approval.ID, admin.UserID); err != nil || cancelled.Status != "cancelled" {
		t.Fatalf("cancelled=%+v err=%v", cancelled, err)
	}

	currentB, err := database.DeviceTrustPolicy(ctx, "approval-b")
	if err != nil {
		t.Fatal(err)
	}
	targets[1].ExpectedRevision = currentB.Revision
	second, _, err := database.PrepareTeamHostPolicyPlanApproval(ctx, fileSHA256, policiesSHA256, targets, owner.UserID, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ApproveTeamHostPolicyPlanApproval(ctx, second.ID, fileSHA256, policiesSHA256, targets, admin.UserID); err != nil {
		t.Fatal(err)
	}
	appliedApproval, results, err := database.ApplyApprovedTeamHostPolicyPlan(ctx, second.ID, fileSHA256, policiesSHA256, targets, admin.UserID)
	if err != nil || appliedApproval.Status != "applied" || appliedApproval.AppliedBy != admin.UserID || appliedApproval.AppliedAt == nil || len(results) != 2 || !results[0].Changed || !results[1].Changed {
		t.Fatalf("applied approval=%+v results=%+v err=%v", appliedApproval, results, err)
	}
	if _, _, err := database.ApplyApprovedTeamHostPolicyPlan(ctx, second.ID, fileSHA256, policiesSHA256, targets, admin.UserID); !errors.Is(err, ErrTeamHostPolicyPlanApprovalState) {
		t.Fatalf("approval replay err=%v", err)
	}
	if open, err := database.ListOpenTeamHostPolicyPlanApprovals(ctx); err != nil || len(open) != 0 {
		t.Fatalf("open after apply=%+v err=%v", open, err)
	}
	loaded, err := database.GetTeamHostPolicyPlanApproval(ctx, second.ID)
	if err != nil || loaded.ID != appliedApproval.ID || loaded.Status != "applied" || loaded.AppliedAt == nil || !loaded.AppliedAt.Equal(*appliedApproval.AppliedAt) {
		t.Fatalf("loaded applied approval=%+v err=%v", loaded, err)
	}
	receipts, err := database.ListAppliedTeamHostPolicyPlanApprovals(ctx)
	if err != nil || len(receipts) != 1 || receipts[0].ID != appliedApproval.ID || receipts[0].Status != "applied" {
		t.Fatalf("applied receipt records=%+v err=%v", receipts, err)
	}
	if _, err := database.GetTeamHostPolicyPlanApproval(ctx, "bad"); !errors.Is(err, ErrTeamHostPolicyPlanApproval) {
		t.Fatalf("invalid approval lookup err=%v", err)
	}
	var schema string
	if err := database.db.QueryRowContext(ctx, `SELECT sql FROM sqlite_schema WHERE type='table' AND name='team_host_policy_plan_approvals'`).Scan(&schema); err != nil || strings.Contains(schema, "revisions_json") {
		t.Fatalf("approval schema stores raw revision bindings: %q err=%v", schema, err)
	}
}

func TestTeamHostPolicyPlanApprovalExpiresAndRejectsPolicyDigestMismatch(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("owner approval expiry password")
	admin, _ := identity.DeriveCredential("user-expiry-admin", "expiry.admin", "Expiry Admin", "admin", "admin approval expiry password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, admin, false); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeDevice(ctx, Device{ID: "expiry-host", Name: "Expiry", Platform: "linux", Version: "test", PublicKey: []byte("expiry-key")}, "", true); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 25, 11, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	entries := []DeviceTrustPolicyPlanEntry{{DeviceID: "expiry-host", Enforced: true, MaxTrustLease: "30d", MaxSessionDuration: "4h", AllowedCapabilities: []string{"screen", "control"}}}
	targets := []DeviceTrustPolicyPlanTarget{{Policy: entries[0], ExpectedRevision: 1}}
	policiesSHA256, _ := teamHostPolicyPlanPoliciesDigest(entries)
	fileDigest := sha256.Sum256([]byte("expiry-plan"))
	fileSHA256 := hex.EncodeToString(fileDigest[:])
	if _, _, err := database.PrepareTeamHostPolicyPlanApproval(ctx, fileSHA256, strings.Repeat("1", 64), targets, owner.UserID, 15*time.Minute); !errors.Is(err, ErrTeamHostPolicyPlanApproval) {
		t.Fatalf("mismatched policy digest err=%v", err)
	}
	approval, _, err := database.PrepareTeamHostPolicyPlanApproval(ctx, fileSHA256, policiesSHA256, targets, owner.UserID, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(15 * time.Minute)
	if _, err := database.ApproveTeamHostPolicyPlanApproval(ctx, approval.ID, fileSHA256, policiesSHA256, targets, admin.UserID); !errors.Is(err, ErrTeamHostPolicyPlanApprovalExpired) {
		t.Fatalf("expired approval err=%v", err)
	}
	if open, err := database.ListOpenTeamHostPolicyPlanApprovals(ctx); err != nil || len(open) != 0 {
		t.Fatalf("expired open=%+v err=%v", open, err)
	}
}

func TestTeamHostPolicyPlanApprovalLimitsOpenRecordsAndSupersedesExactDuplicates(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("owner duplicate approval password")
	admin, _ := identity.DeriveCredential("user-duplicate-admin", "duplicate.admin", "Duplicate Admin", "admin", "admin duplicate approval password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, admin, false); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeDevice(ctx, Device{ID: "duplicate-host", Name: "Duplicate", Platform: "linux", Version: "test", PublicKey: []byte("duplicate-key")}, "", true); err != nil {
		t.Fatal(err)
	}
	entry := DeviceTrustPolicyPlanEntry{
		DeviceID: "duplicate-host", Enforced: true, MaxTrustLease: "8h", MaxSessionDuration: "30m", AllowedCapabilities: []string{"screen"},
	}
	targets := []DeviceTrustPolicyPlanTarget{{Policy: entry, ExpectedRevision: 1}}
	policiesSHA256, err := teamHostPolicyPlanPoliciesDigest([]DeviceTrustPolicyPlanEntry{entry})
	if err != nil {
		t.Fatal(err)
	}
	fileDigest := sha256.Sum256([]byte("duplicate-plan"))
	fileSHA256 := hex.EncodeToString(fileDigest[:])
	approvals := make([]TeamHostPolicyPlanApproval, 0, MaxOpenTeamHostPolicyPlanApprovals)
	for index := 0; index < MaxOpenTeamHostPolicyPlanApprovals; index++ {
		approval, _, err := database.PrepareTeamHostPolicyPlanApproval(ctx, fileSHA256, policiesSHA256, targets, owner.UserID, 15*time.Minute)
		if err != nil {
			t.Fatalf("prepare %d: %v", index, err)
		}
		approvals = append(approvals, approval)
	}
	if _, _, err := database.PrepareTeamHostPolicyPlanApproval(ctx, fileSHA256, policiesSHA256, targets, owner.UserID, 15*time.Minute); !errors.Is(err, ErrTeamHostPolicyPlanApprovalLimit) {
		t.Fatalf("open approval limit err=%v", err)
	}
	selected := approvals[len(approvals)-1]
	if _, err := database.ApproveTeamHostPolicyPlanApproval(ctx, selected.ID, fileSHA256, policiesSHA256, targets, admin.UserID); err != nil {
		t.Fatal(err)
	}
	if _, results, err := database.ApplyApprovedTeamHostPolicyPlan(ctx, selected.ID, fileSHA256, policiesSHA256, targets, admin.UserID); err != nil || len(results) != 1 || !results[0].Changed {
		t.Fatalf("apply results=%+v err=%v", results, err)
	}
	var applied, superseded int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM team_host_policy_plan_approvals WHERE status='applied'`).Scan(&applied); err != nil {
		t.Fatal(err)
	}
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM team_host_policy_plan_approvals WHERE status='superseded'`).Scan(&superseded); err != nil {
		t.Fatal(err)
	}
	if applied != 1 || superseded != MaxOpenTeamHostPolicyPlanApprovals-1 {
		t.Fatalf("applied=%d superseded=%d", applied, superseded)
	}
	if open, err := database.ListOpenTeamHostPolicyPlanApprovals(ctx); err != nil || len(open) != 0 {
		t.Fatalf("open after supersede=%+v err=%v", open, err)
	}
}
