package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountretention"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestAccountRecoveryRetentionDeletesOnlyTerminalOldRowsAndAuditsAtomically(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, 7, 31, 8, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	owner, _ := identity.DeriveOwnerCredential("retention owner password")
	admin, _ := identity.DeriveCredential("user-retention-admin", "retention.admin", "Retention Admin", "admin", "retention admin password")
	member, _ := identity.DeriveCredential("user-retention-member", "retention.member", "Retention Member", "member", "retention member password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, admin, false); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-100 * 24 * time.Hour).Unix()
	recent := now.Add(-10 * 24 * time.Hour).Unix()
	insertReset := func(id string, terminal int64, column string) {
		t.Helper()
		query := `INSERT INTO account_security_resets(id,user_id,secret_hash,created_at,expires_at,created_by` + column + `) VALUES(?,?,?,?,?,?` + func() string {
			if column == "" {
				return ""
			}
			return ",?"
		}() + `)`
		args := []any{id, member.UserID, retentionDigest(id), terminal - 3600, terminal, admin.UserID}
		if column != "" {
			args = append(args, terminal)
		}
		if _, err := database.db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	insertReset("reset-retention-issued-old", old, ",consumed_at")
	insertReset("reset-retention-old-unreferenced", old, ",revoked_at")
	insertReset("reset-retention-recent", recent, ",revoked_at")
	insertApproval := func(id, status string, prepared, expires int64, resetID any, cancelledAt any) {
		t.Helper()
		if _, err := database.db.ExecContext(ctx, `INSERT INTO account_security_reset_approvals
			(id,user_id,status,reset_lifetime_seconds,prepared_by,prepared_authentication_method,prepared_at,expires_at,
			 approved_by,approved_authentication_method,approved_at,cancelled_by,cancelled_at,reset_id)
			VALUES(?,?,?,?,?,'totp',?,?,?,?,?,?,?,?)`, id, member.UserID, status, 3600, admin.UserID, prepared, expires,
			func() any {
				if status == "issued" {
					return owner.UserID
				}
				return nil
			}(),
			func() any {
				if status == "issued" {
					return "passkey"
				}
				return nil
			}(),
			func() any {
				if status == "issued" {
					return prepared + 60
				}
				return nil
			}(),
			func() any {
				if status == "cancelled" {
					return owner.UserID
				}
				return nil
			}(), cancelledAt, resetID); err != nil {
			t.Fatal(err)
		}
	}
	insertApproval("reset-approval-retention-expired-old", "expired", old-900, old, nil, nil)
	insertApproval("reset-approval-retention-cancelled-old", "cancelled", old-900, old+900, nil, old)
	insertApproval("reset-approval-retention-issued-old", "issued", old-900, old+900, "reset-retention-issued-old", nil)
	insertApproval("reset-approval-retention-expired-recent", "expired", recent-900, recent, nil, nil)
	insertApproval("reset-approval-retention-pending-old", "pending", old-900, old, nil, nil)

	policy := accountretention.Policy{RecoveryWorkflowRetentionDays: 90}
	result, err := database.EnforceAccountRecoveryRetention(ctx, policy)
	if err != nil || result.DeletedApprovals != 4 || result.DeletedResets != 2 || !result.Cutoff.Equal(now.Add(-90*24*time.Hour)) {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	var approvals, resets int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_security_reset_approvals`).Scan(&approvals); err != nil || approvals != 1 {
		t.Fatalf("approvals=%d err=%v", approvals, err)
	}
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_security_resets`).Scan(&resets); err != nil || resets != 1 {
		t.Fatalf("resets=%d err=%v", resets, err)
	}
	events, err := database.ListAudit(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if event.Action != "account.retention.recovery_workflows" {
			continue
		}
		found = event.ActorID == "retention-worker" && event.Outcome == "success" && event.Metadata["policyId"] == accountretention.PolicyID(policy) &&
			event.Metadata["deletedApprovals"] == float64(4) && event.Metadata["deletedResets"] == float64(2)
	}
	if !found {
		t.Fatalf("retention audit missing events=%+v", events)
	}
	second, err := database.EnforceAccountRecoveryRetention(ctx, policy)
	if err != nil || second.DeletedApprovals != 0 || second.DeletedResets != 0 {
		t.Fatalf("second=%+v err=%v", second, err)
	}
}

func TestAccountRecoveryRetentionRollsBackWhenRequiredAuditFails(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, 7, 31, 8, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	owner, _ := identity.DeriveOwnerCredential("retention rollback owner password")
	admin, _ := identity.DeriveCredential("user-retention-rollback-admin", "retention.rollback.admin", "Retention Rollback Admin", "admin", "retention rollback admin password")
	member, _ := identity.DeriveCredential("user-retention-rollback-member", "retention.rollback.member", "Retention Rollback Member", "member", "retention rollback member password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, admin, false); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-100 * 24 * time.Hour).Unix()
	if _, err := database.db.ExecContext(ctx, `INSERT INTO account_security_resets(id,user_id,secret_hash,created_at,expires_at,created_by) VALUES(?,?,?,?,?,?)`,
		"reset-retention-rollback", member.UserID, retentionDigest("rollback"), old-3600, old, admin.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `CREATE TRIGGER reject_retention_audit BEFORE INSERT ON audit_events WHEN NEW.action='account.retention.recovery_workflows' BEGIN SELECT RAISE(ABORT, 'blocked retention audit'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.EnforceAccountRecoveryRetention(ctx, accountretention.Policy{RecoveryWorkflowRetentionDays: 90}); err == nil {
		t.Fatal("retention succeeded without required audit")
	}
	var resets int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_security_resets WHERE id='reset-retention-rollback'`).Scan(&resets); err != nil || resets != 1 {
		t.Fatalf("rollback resets=%d err=%v", resets, err)
	}
	if _, err := database.EnforceAccountRecoveryRetention(ctx, accountretention.Policy{}); !errors.Is(err, ErrAccountRetentionPolicy) {
		t.Fatalf("disabled policy err=%v", err)
	}
}

func retentionDigest(value string) []byte {
	encoded, _ := json.Marshal(value)
	digest := make([]byte, 32)
	copy(digest, encoded)
	return digest
}
