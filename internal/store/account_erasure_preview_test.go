package store

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountretention"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestAccountErasurePreviewIsConsistentCountOnlyAndNeverExecutable(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	base := time.Date(2026, 7, 30, 8, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return base }
	owner, _ := identity.DeriveOwnerCredential("owner erasure preview password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	credential, _ := identity.DeriveCredential("user-erasure-preview", "erasure.preview", "Erasure Preview", "member", "member erasure preview password")
	member, err := database.CreateUser(ctx, credential, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `INSERT INTO user_recovery_codes(id, user_id, batch_id, secret_hash, created_at) VALUES(?, ?, ?, ?, ?)`,
		"recovery-erasure-preview", member.ID, "batch-erasure-preview", make([]byte, 32), base.Unix()); err != nil {
		t.Fatal(err)
	}
	created, _, err := database.RegisterViewerIdentityForUser(ctx, member.ID, ViewerIdentity{
		ID: "viewer-erasure-preview", Name: "Erasure Browser", PublicKey: []byte("01234567890123456789012345678901"),
	})
	if err != nil || !created {
		t.Fatalf("register viewer created=%v err=%v", created, err)
	}
	device := Device{ID: "device-erasure-preview", Name: "Erasure Host", Platform: "linux", Version: "test", PublicKey: []byte("erasure-preview-device-key")}
	if _, err := database.AuthorizeDevice(ctx, device, "", true); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserDeviceAccess(ctx, member.ID, device.ID, AccessView, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordAudit(ctx, AuditEvent{ActorType: "user", ActorID: member.ID, Action: "account.preview.fixture", TargetType: "account", TargetID: member.ID, Outcome: "success"}); err != nil {
		t.Fatal(err)
	}

	active, err := database.AccountErasurePreview(ctx, member.ID)
	if err != nil {
		t.Fatal(err)
	}
	if active.Version != AccountErasurePreviewVersion || active.SchemaVersion < 1 || active.RetentionPolicyID != accountretention.PolicyID(accountretention.Policy{}) ||
		active.RetentionVersion != accountretention.Version || active.RetentionReady || active.ExecutionAvailable || active.AccountStateEligible ||
		active.RowsToErase != 4 || active.RowsToPseudonymize != 2 || active.RowsRetained != 1 || len(active.StateToken) != 50 {
		t.Fatalf("active preview=%+v", active)
	}
	wantCategories := []AccountErasureCategory{
		{Key: "account-profile", Disposition: "pseudonymize", RecordCount: 1},
		{Key: "authentication-material", Disposition: "erase", RecordCount: 1},
		{Key: "account-authorization", Disposition: "erase", RecordCount: 3},
		{Key: "recovery-workflow", Disposition: "erase", RecordCount: 0},
		{Key: "audit-history", Disposition: "retain-pseudonymized", RecordCount: 1},
		{Key: "governance-references", Disposition: "retain-pseudonymized", RecordCount: 0},
	}
	if !reflect.DeepEqual(active.Categories, wantCategories) || !reflect.DeepEqual(active.BlockingReasons, []string{"account-must-be-disabled", "recovery-workflow-retention-not-configured"}) {
		t.Fatalf("categories=%+v blockers=%v", active.Categories, active.BlockingReasons)
	}
	changedPolicy := active
	changedPolicy.RetentionPolicyID = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	changedPolicyToken, err := accountErasurePreviewStateToken(changedPolicy)
	if err != nil || changedPolicyToken == active.StateToken {
		t.Fatalf("retention policy is not bound token=%q err=%v", changedPolicyToken, err)
	}

	database.now = func() time.Time { return base.Add(time.Minute) }
	disabled, err := database.UpdateUserCAS(ctx, member.ID, member.DisplayName, member.Role, true, member.DisplayName, member.Role, false, false)
	if err != nil || !disabled.Disabled {
		t.Fatalf("disabled=%+v err=%v", disabled, err)
	}
	policy := accountretention.Policy{RecoveryWorkflowRetentionDays: accountretention.MinimumRecoveryWorkflowRetentionDays}
	preview, err := database.AccountErasurePreview(ctx, member.ID, policy)
	if err != nil {
		t.Fatal(err)
	}
	if !preview.AccountStateEligible || !preview.RetentionReady || !preview.ExecutionAvailable || len(preview.BlockingReasons) != 0 || preview.StateToken == active.StateToken {
		t.Fatalf("disabled preview=%+v", preview)
	}
	if preview.User.Username != member.Username || preview.User.DisplayName != member.DisplayName || preview.User.Disabled != true {
		t.Fatalf("preview user=%+v", preview.User)
	}
	var recoveryCount int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_recovery_codes WHERE user_id=?`, member.ID).Scan(&recoveryCount); err != nil || recoveryCount != 1 {
		t.Fatalf("preview mutated recovery rows count=%d err=%v", recoveryCount, err)
	}
}

func TestAccountErasurePreviewOwnerAndMissingBoundaries(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("owner erasure boundary password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	preview, err := database.AccountErasurePreview(ctx, owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if preview.AccountStateEligible || preview.ExecutionAvailable || !reflect.DeepEqual(preview.BlockingReasons,
		[]string{"owner-account-not-erasable", "account-must-be-disabled", "recovery-workflow-retention-not-configured"}) {
		t.Fatalf("owner preview=%+v", preview)
	}
	if _, err := database.AccountErasurePreview(ctx, "user-missing-erasure"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing preview err=%v", err)
	}
	if _, err := database.AccountErasurePreview(ctx, ""); !errors.Is(err, ErrTeamValidation) {
		t.Fatalf("empty preview err=%v", err)
	}
}
