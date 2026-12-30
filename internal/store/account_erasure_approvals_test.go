package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountretention"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestAccountErasureApprovalAppliesAtomicTombstone(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	base := time.Date(2026, 7, 30, 9, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return base }
	owner, admin, member := createAccountErasureActors(t, database)
	created, viewer, err := database.RegisterViewerIdentityForUser(ctx, member.ID, ViewerIdentity{
		ID: "viewer-erasure-apply", Name: "Erasure Viewer", PublicKey: []byte("01234567890123456789012345678901"),
	})
	if err != nil || !created {
		t.Fatalf("viewer=%+v created=%v err=%v", viewer, created, err)
	}
	device := Device{ID: "device-erasure-apply", Name: "Erasure Host", Platform: "linux", Version: "test", PublicKey: []byte("erasure-apply-device-key")}
	if _, err := database.AuthorizeDevice(ctx, device, "", true); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserDeviceAccess(ctx, member.ID, device.ID, AccessControl, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `INSERT INTO user_recovery_codes(id, user_id, batch_id, secret_hash, created_at) VALUES(?, ?, ?, ?, ?)`,
		"recovery-erasure-apply", member.ID, "batch-erasure-apply", make([]byte, 32), base.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `INSERT INTO team_invitations(id, secret_hash, username, display_name, role, expires_at, created_at, created_by, consumed_at, accepted_user_id)
		VALUES(?, ?, ?, ?, 'member', ?, ?, ?, ?, ?)`, "invite-erasure-apply", bytesWithValue(32, 1), member.Username,
		member.DisplayName, base.Add(time.Hour).Unix(), base.Add(-time.Hour).Unix(), owner.UserID, base.Add(-30*time.Minute).Unix(), member.ID); err != nil {
		t.Fatal(err)
	}
	member = disableAccountErasureTarget(t, database, member)
	policy := accountretention.Policy{RecoveryWorkflowRetentionDays: accountretention.MinimumRecoveryWorkflowRetentionDays}
	preview, err := database.AccountErasurePreview(ctx, member.ID, policy)
	if err != nil || !preview.ExecutionAvailable {
		t.Fatalf("preview=%+v err=%v", preview, err)
	}
	approval, err := database.PrepareAccountErasureApproval(ctx, owner.UserID, "passkey", member.ID, preview.StateToken, member.Username, "127.0.0.1", policy)
	if err != nil || approval.Status != "pending" || approval.StateToken != preview.StateToken {
		t.Fatalf("approval=%+v err=%v", approval, err)
	}
	database.now = func() time.Time { return base.Add(time.Minute) }
	applied, err := database.ApplyAccountErasureApproval(ctx, approval.ID, admin.ID, "totp", approval.StateToken, member.Username, "127.0.0.2", policy)
	if err != nil || applied.Status != "applied" || applied.ApprovedBy != admin.ID || !strings.HasPrefix(applied.TombstoneUsername, "erased-") {
		t.Fatalf("applied=%+v err=%v", applied, err)
	}
	if _, err := database.User(ctx, member.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("erased account remains a mutable user: %v", err)
	}
	if _, err := database.UserCredentialByUsername(ctx, member.Username); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old username remains authenticatable: %v", err)
	}
	for table, query := range map[string]string{
		"recovery":         `SELECT COUNT(*) FROM user_recovery_codes WHERE user_id=?`,
		"viewer ownership": `SELECT COUNT(*) FROM viewer_identity_owners WHERE user_id=?`,
		"viewer":           `SELECT COUNT(*) FROM viewer_identities WHERE id='viewer-erasure-apply'`,
		"device access":    `SELECT COUNT(*) FROM user_device_access WHERE user_id=?`,
	} {
		var count int
		argument := any(member.ID)
		if table == "viewer" {
			if err := database.db.QueryRowContext(ctx, query).Scan(&count); err != nil {
				t.Fatal(err)
			}
		} else if err := database.db.QueryRowContext(ctx, query, argument).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("%s count=%d", table, count)
		}
	}
	var username, displayName, role, erasureID string
	var disabled, resetRequired int
	var erasedAt int64
	if err := database.db.QueryRowContext(ctx, `SELECT username, display_name, role, disabled, security_reset_required, erased_at, erasure_approval_id FROM users WHERE id=?`, member.ID).
		Scan(&username, &displayName, &role, &disabled, &resetRequired, &erasedAt, &erasureID); err != nil {
		t.Fatal(err)
	}
	if username != applied.TombstoneUsername || displayName != "Erased account" || role != "member" || disabled != 1 || resetRequired != 1 || erasedAt != base.Add(time.Minute).Unix() || erasureID != approval.ID {
		t.Fatalf("tombstone username=%q display=%q role=%q disabled=%d reset=%d erased=%d approval=%q", username, displayName, role, disabled, resetRequired, erasedAt, erasureID)
	}
	var invitationUsername, invitationDisplayName string
	if err := database.db.QueryRowContext(ctx, `SELECT username, display_name FROM team_invitations WHERE accepted_user_id=?`, member.ID).
		Scan(&invitationUsername, &invitationDisplayName); err != nil || invitationUsername != username || invitationDisplayName != "Erased account" {
		t.Fatalf("invitation username=%q display=%q err=%v", invitationUsername, invitationDisplayName, err)
	}
	if _, err := database.db.ExecContext(ctx, `UPDATE users SET display_name='revived' WHERE id=?`, member.ID); err == nil {
		t.Fatal("erased tombstone accepted direct update")
	}
	var auditCount int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action IN ('team.user.erasure_prepare', 'team.user.erasure_apply')`).Scan(&auditCount); err != nil || auditCount != 2 {
		t.Fatalf("audit count=%d err=%v", auditCount, err)
	}
	var auditTargetType, auditTargetID, auditMetadata string
	if err := database.db.QueryRowContext(ctx, `SELECT target_type, target_id, metadata_json FROM audit_events WHERE action='team.user.erasure_apply'`).
		Scan(&auditTargetType, &auditTargetID, &auditMetadata); err != nil {
		t.Fatal(err)
	}
	if auditTargetType != "user" || auditTargetID != member.ID || !strings.Contains(auditMetadata, approval.ID) || strings.Contains(auditMetadata, "targetUserId") {
		t.Fatalf("erasure audit target=%s/%s metadata=%s", auditTargetType, auditTargetID, auditMetadata)
	}
}

func TestAccountErasureApprovalRejectsDriftDistinctActorAndAuditFailure(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	base := time.Date(2026, 7, 30, 10, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return base }
	owner, admin, member := createAccountErasureActors(t, database)
	member = disableAccountErasureTarget(t, database, member)
	policy := accountretention.Policy{RecoveryWorkflowRetentionDays: accountretention.MinimumRecoveryWorkflowRetentionDays}
	preview, err := database.AccountErasurePreview(ctx, member.ID, policy)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := database.PrepareAccountErasureApproval(ctx, owner.UserID, "totp", member.ID, preview.StateToken, member.Username, "", policy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ApplyAccountErasureApproval(ctx, approval.ID, owner.UserID, "passkey", approval.StateToken, member.Username, "", policy); !errors.Is(err, ErrAccountErasureDistinctApprover) {
		t.Fatalf("same actor err=%v", err)
	}
	if _, err := database.db.ExecContext(ctx, `INSERT INTO user_recovery_codes(id, user_id, batch_id, secret_hash, created_at) VALUES(?, ?, ?, ?, ?)`,
		"recovery-erasure-drift", member.ID, "batch-erasure-drift", bytesWithValue(32, 2), base.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ApplyAccountErasureApproval(ctx, approval.ID, admin.ID, "passkey", approval.StateToken, member.Username, "", policy); !errors.Is(err, ErrAccountErasureStateChanged) {
		t.Fatalf("drift err=%v", err)
	}
	if _, err := database.db.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id=?`, member.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `CREATE TRIGGER reject_erasure_apply_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='team.user.erasure_apply' BEGIN SELECT RAISE(ABORT, 'test audit failure'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ApplyAccountErasureApproval(ctx, approval.ID, admin.ID, "passkey", approval.StateToken, member.Username, "", policy); err == nil || !strings.Contains(err.Error(), "audit account erasure application") {
		t.Fatalf("audit failure err=%v", err)
	}
	user, err := database.User(ctx, member.ID)
	if err != nil || !user.Disabled || user.Username != member.Username {
		t.Fatalf("rollback user=%+v err=%v", user, err)
	}
	loaded, err := database.GetAccountErasureApproval(ctx, approval.ID)
	if err != nil || loaded.Status != "pending" {
		t.Fatalf("rollback approval=%+v err=%v", loaded, err)
	}
}

func TestAccountErasureApprovalStrongTriggersAndExpiry(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	base := time.Date(2026, 7, 30, 11, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return base }
	owner, _, member := createAccountErasureActors(t, database)
	member = disableAccountErasureTarget(t, database, member)
	policy := accountretention.Policy{RecoveryWorkflowRetentionDays: accountretention.MinimumRecoveryWorkflowRetentionDays}
	preview, err := database.AccountErasurePreview(ctx, member.ID, policy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `INSERT INTO account_erasure_approvals(
		id, user_id, state_token, schema_version, retention_policy_id, retention_disclosure_version,
		rows_to_erase, rows_to_pseudonymize, rows_retained, status, prepared_by, prepared_authentication_method, prepared_at, expires_at)
		VALUES('erasure-approval-AAAAAAAAAAAAAAAA', ?, ?, 36, ?, 2, 0, 1, 0, 'pending', ?, 'password', ?, ?)`,
		member.ID, preview.StateToken, preview.RetentionPolicyID, owner.UserID, base.Unix(), base.Add(time.Minute).Unix()); err == nil {
		t.Fatal("weak direct preparation bypassed trigger")
	}
	approval, err := database.PrepareAccountErasureApproval(ctx, owner.UserID, "totp", member.ID, preview.StateToken, member.Username, "", policy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `UPDATE account_erasure_approvals SET state_token=? WHERE id=?`, strings.Replace(approval.StateToken, "A", "B", 1), approval.ID); err == nil {
		t.Fatal("approval binding accepted direct mutation")
	}
	database.now = func() time.Time { return base.Add(AccountErasureApprovalLifetime) }
	items, err := database.ListOpenAccountErasureApprovals(ctx)
	if err != nil || len(items) != 0 {
		t.Fatalf("open=%+v err=%v", items, err)
	}
	loaded, err := database.GetAccountErasureApproval(ctx, approval.ID)
	if err != nil || loaded.Status != "expired" {
		t.Fatalf("expired=%+v err=%v", loaded, err)
	}
}

func createAccountErasureActors(t *testing.T, database *Store) (identity.Credential, User, User) {
	t.Helper()
	ctx := context.Background()
	owner, err := identity.DeriveOwnerCredential("account erasure owner password")
	if err != nil || database.CreateOwner(ctx, owner) != nil {
		t.Fatalf("owner err=%v", err)
	}
	adminCredential, err := identity.DeriveCredential("user-erasure-admin", "erasure.admin", "Erasure Admin", "admin", "account erasure admin password")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := database.CreateUser(ctx, adminCredential, false)
	if err != nil {
		t.Fatal(err)
	}
	memberCredential, err := identity.DeriveCredential("user-erasure-member", "erasure.member", "Erasure Member", "member", "account erasure member password")
	if err != nil {
		t.Fatal(err)
	}
	member, err := database.CreateUser(ctx, memberCredential, false)
	if err != nil {
		t.Fatal(err)
	}
	return owner, admin, member
}

func disableAccountErasureTarget(t *testing.T, database *Store, member User) User {
	t.Helper()
	updated, err := database.UpdateUserCAS(context.Background(), member.ID, member.DisplayName, member.Role, true,
		member.DisplayName, member.Role, false, false)
	if err != nil {
		t.Fatal(err)
	}
	return updated
}

func bytesWithValue(size int, value byte) []byte {
	result := make([]byte, size)
	for index := range result {
		result[index] = value
	}
	return result
}
