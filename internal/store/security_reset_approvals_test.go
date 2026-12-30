package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestAccountSecurityResetApprovalRequiresTwoActorsBeforeLockAndSecret(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, 7, 26, 12, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	owner, _ := identity.DeriveOwnerCredential("reset approval owner password")
	admin, _ := identity.DeriveCredential("user-reset-approval-admin", "reset.admin", "Reset Admin", "admin", "reset approval admin password")
	member, _ := identity.DeriveCredential("user-reset-approval-member", "reset.member", "Reset Member", "member", "reset approval member password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	for _, credential := range []identity.Credential{admin, member} {
		if _, err := database.CreateUser(ctx, credential, false); err != nil {
			t.Fatal(err)
		}
	}
	approval, err := database.PrepareAccountSecurityResetApproval(ctx, ownerID, "passkey", member.UserID, time.Hour)
	if err != nil || approval.Status != "pending" || approval.PreparedBy != ownerID || approval.PreparedAuthenticationMethod != "passkey" ||
		approval.ExpiresAt.Sub(approval.PreparedAt) != 15*time.Minute {
		t.Fatalf("approval=%+v err=%v", approval, err)
	}
	if user, err := database.User(ctx, member.UserID); err != nil || user.SecurityResetRequired {
		t.Fatalf("prepare locked target user=%+v err=%v", user, err)
	}
	if _, err := database.UserCredentialByUsername(ctx, member.Username); err != nil {
		t.Fatalf("prepare revoked old password lookup: %v", err)
	}
	var resetRows int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_security_resets WHERE user_id=?`, member.UserID).Scan(&resetRows); err != nil || resetRows != 0 {
		t.Fatalf("prepare created reset credential rows=%d err=%v", resetRows, err)
	}
	if _, _, _, err := database.ApproveAccountSecurityResetApproval(ctx, approval.ID, ownerID, "totp"); !errors.Is(err, ErrSecurityResetDistinctApprover) {
		t.Fatalf("self approval err=%v", err)
	}
	if _, err := database.PrepareAccountSecurityResetApproval(ctx, admin.UserID, "totp", member.UserID, time.Hour); !errors.Is(err, ErrSecurityResetApprovalConflict) {
		t.Fatalf("parallel prepare err=%v", err)
	}
	secret, reset, issued, err := database.ApproveAccountSecurityResetApproval(ctx, approval.ID, admin.UserID, "totp")
	if err != nil || secret == "" || reset.UserID != member.UserID || issued.Status != "issued" || issued.ApprovedBy != admin.UserID ||
		issued.ApprovedAuthenticationMethod != "totp" || issued.ResetID != reset.ID {
		t.Fatalf("secret_present=%v reset=%+v issued=%+v err=%v", secret != "", reset, issued, err)
	}
	if user, err := database.User(ctx, member.UserID); err != nil || !user.SecurityResetRequired {
		t.Fatalf("approval did not lock target user=%+v err=%v", user, err)
	}
	if loaded, err := database.AccountSecurityResetBySecret(ctx, secret); err != nil || loaded.ID != reset.ID {
		t.Fatalf("approved reset=%+v err=%v", loaded, err)
	}
	if _, _, _, err := database.ApproveAccountSecurityResetApproval(ctx, approval.ID, admin.UserID, "totp"); !errors.Is(err, ErrSecurityResetApproval) {
		t.Fatalf("approval replay err=%v", err)
	}
	if items, err := database.ListOpenAccountSecurityResetApprovals(ctx); err != nil || len(items) != 0 {
		t.Fatalf("open approvals=%+v err=%v", items, err)
	}
	loadedApproval, err := database.GetAccountSecurityResetApproval(ctx, approval.ID)
	if err != nil || loadedApproval.Status != "issued" || loadedApproval.ResetID != reset.ID ||
		loadedApproval.PreparedAuthenticationMethod != "passkey" || loadedApproval.ApprovedAuthenticationMethod != "totp" {
		t.Fatalf("loaded receipt approval=%+v err=%v", loadedApproval, err)
	}
	receipts, err := database.ListIssuedAccountSecurityResetApprovals(ctx)
	if err != nil || len(receipts) != 1 || receipts[0].ID != approval.ID {
		t.Fatalf("issued receipt approvals=%+v err=%v", receipts, err)
	}
	if _, err := database.GetAccountSecurityResetApproval(ctx, "invalid"); !errors.Is(err, ErrSecurityResetApproval) {
		t.Fatalf("invalid receipt approval lookup err=%v", err)
	}
}

func TestAccountSecurityResetApprovalExpiryCancelAndOwnerBreakGlass(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, 7, 26, 13, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	owner, _ := identity.DeriveOwnerCredential("break glass owner password")
	adminOne, _ := identity.DeriveCredential("user-break-glass-admin-one", "break.admin.one", "Break Admin One", "admin", "break glass admin one password")
	adminTwo, _ := identity.DeriveCredential("user-break-glass-admin-two", "break.admin.two", "Break Admin Two", "admin", "break glass admin two password")
	member, _ := identity.DeriveCredential("user-break-glass-member", "break.member", "Break Member", "member", "break glass member password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	for _, credential := range []identity.Credential{adminOne, adminTwo, member} {
		if _, err := database.CreateUser(ctx, credential, false); err != nil {
			t.Fatal(err)
		}
	}
	expiring, err := database.PrepareAccountSecurityResetApproval(ctx, ownerID, "totp", member.UserID, 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(15 * time.Minute)
	if _, _, _, err := database.ApproveAccountSecurityResetApproval(ctx, expiring.ID, adminOne.UserID, "passkey"); !errors.Is(err, ErrSecurityResetApprovalExpired) {
		t.Fatalf("expired approval err=%v", err)
	}
	now = now.Add(time.Second)
	cancellable, err := database.PrepareAccountSecurityResetApproval(ctx, ownerID, "totp", member.UserID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if cancelled, err := database.CancelAccountSecurityResetApproval(ctx, cancellable.ID, adminOne.UserID); err != nil || cancelled.Status != "cancelled" {
		t.Fatalf("cancelled=%+v err=%v", cancelled, err)
	}
	if _, _, _, err := database.ApproveAccountSecurityResetApproval(ctx, cancellable.ID, adminTwo.UserID, "passkey"); !errors.Is(err, ErrSecurityResetApproval) {
		t.Fatalf("cancelled approval was issued err=%v", err)
	}
	ownerApproval, err := database.PrepareAccountSecurityResetApproval(ctx, adminOne.UserID, "passkey", ownerID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := database.ApproveAccountSecurityResetApproval(ctx, ownerApproval.ID, ownerID, "totp"); !errors.Is(err, ErrSecurityResetDistinctApprover) {
		t.Fatalf("owner approved own reset err=%v", err)
	}
	secret, reset, issued, err := database.ApproveAccountSecurityResetApproval(ctx, ownerApproval.ID, adminTwo.UserID, "totp")
	if err != nil || secret == "" || reset.Role != "owner" || issued.Status != "issued" {
		t.Fatalf("owner reset secret_present=%v reset=%+v issued=%+v err=%v", secret != "", reset, issued, err)
	}
	newOwner, _ := identity.DeriveOwnerCredential("break glass replacement owner password")
	user, codes, _, err := database.CompleteAccountSecurityReset(ctx, secret, newOwner, make([]byte, 49), 1)
	if err != nil || user.Role != "owner" || len(codes) != 10 {
		t.Fatalf("completed owner=%+v codes=%d err=%v", user, len(codes), err)
	}
	if current, err := database.User(ctx, ownerID); err != nil || current.SecurityResetRequired {
		t.Fatalf("owner remained locked user=%+v err=%v", current, err)
	}
}

func TestAccountSecurityResetApprovalOwnerRequiresTwoAdmins(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("owner approval role password")
	admin, _ := identity.DeriveCredential("user-owner-reset-admin", "owner.reset.admin", "Owner Reset Admin", "admin", "owner reset admin password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, admin, false); err != nil {
		t.Fatal(err)
	}
	if _, err := database.PrepareAccountSecurityResetApproval(ctx, ownerID, "passkey", admin.UserID, time.Hour); err != nil {
		t.Fatalf("owner preparing admin reset: %v", err)
	}
	if _, err := database.PrepareAccountSecurityResetApproval(ctx, ownerID, "passkey", ownerID, time.Hour); !errors.Is(err, ErrSecurityResetApproval) {
		t.Fatalf("owner self prepare err=%v", err)
	}
	member, _ := identity.DeriveCredential("user-owner-reset-member", "owner.reset.member", "Owner Reset Member", "member", "owner reset member password")
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	if _, err := database.PrepareAccountSecurityResetApproval(ctx, member.UserID, "totp", ownerID, time.Hour); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("member owner prepare err=%v", err)
	}
}

func TestAccountSecurityResetApprovalRejectsWeakOrUnknownAuthenticationEvidence(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("reset approval evidence owner password")
	admin, _ := identity.DeriveCredential("user-reset-evidence-admin", "reset.evidence.admin", "Reset Evidence Admin", "admin", "reset evidence admin password")
	member, _ := identity.DeriveCredential("user-reset-evidence-member", "reset.evidence.member", "Reset Evidence Member", "member", "reset evidence member password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	for _, credential := range []identity.Credential{admin, member} {
		if _, err := database.CreateUser(ctx, credential, false); err != nil {
			t.Fatal(err)
		}
	}
	for _, method := range []string{"", "password", "oidc", "PASSKEY", "recovery_code"} {
		if _, err := database.PrepareAccountSecurityResetApproval(ctx, ownerID, method, member.UserID, time.Hour); !errors.Is(err, ErrSecurityResetApproval) {
			t.Fatalf("prepare method=%q err=%v", method, err)
		}
	}
	approval, err := database.PrepareAccountSecurityResetApproval(ctx, ownerID, "passkey", member.UserID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"", "password", "oidc", "TOTP", "recovery_code"} {
		if _, _, _, err := database.ApproveAccountSecurityResetApproval(ctx, approval.ID, admin.UserID, method); !errors.Is(err, ErrSecurityResetApproval) {
			t.Fatalf("approve method=%q err=%v", method, err)
		}
	}
	if _, err := database.db.ExecContext(ctx, `INSERT INTO account_security_reset_approvals
		(id, user_id, status, reset_lifetime_seconds, prepared_by, prepared_authentication_method, prepared_at, expires_at)
		VALUES('reset-approval-direct-weak', ?, 'pending', 3600, ?, 'password', 1, 2)`, member.UserID, ownerID); err == nil || !strings.Contains(err.Error(), "strong preparation authentication required") {
		t.Fatalf("direct weak preparation err=%v", err)
	}
	if _, err := database.db.ExecContext(ctx, `UPDATE account_security_reset_approvals SET prepared_authentication_method='totp' WHERE id=?`, approval.ID); err == nil || !strings.Contains(err.Error(), "preparation authentication method is immutable") {
		t.Fatalf("mutated preparation evidence err=%v", err)
	}
	if _, err := database.db.ExecContext(ctx, `UPDATE account_security_reset_approvals SET status='issued' WHERE id=?`, approval.ID); err == nil || !strings.Contains(err.Error(), "strong approval authentication required") {
		t.Fatalf("direct weak issuance err=%v", err)
	}
	if user, err := database.User(ctx, member.UserID); err != nil || user.SecurityResetRequired {
		t.Fatalf("weak evidence locked target user=%+v err=%v", user, err)
	}
}

func TestAccountSecurityResetApprovalEnforcesGlobalPendingLimit(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("reset approval limit owner password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 26, 14, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	for index := 0; index <= MaxOpenAccountSecurityResetApprovals; index++ {
		userID := fmt.Sprintf("user-reset-limit-%02d", index)
		username := fmt.Sprintf("reset.limit.%02d", index)
		if _, err := database.db.ExecContext(ctx, `INSERT INTO users
			(id, username, display_name, role, password_salt, password_digest, password_iterations, created_at, updated_at)
			VALUES(?, ?, ?, 'member', ?, ?, 1, ?, ?)`, userID, username, username, make([]byte, 16), make([]byte, 32), now.Unix(), now.Unix()); err != nil {
			t.Fatalf("insert target %d: %v", index, err)
		}
		_, err := database.PrepareAccountSecurityResetApproval(ctx, ownerID, "passkey", userID, time.Hour)
		if index < MaxOpenAccountSecurityResetApprovals && err != nil {
			t.Fatalf("prepare %d: %v", index, err)
		}
		if index == MaxOpenAccountSecurityResetApprovals && !errors.Is(err, ErrSecurityResetApprovalLimit) {
			t.Fatalf("overflow prepare err=%v", err)
		}
	}
	if items, err := database.ListOpenAccountSecurityResetApprovals(ctx); err != nil || len(items) != MaxOpenAccountSecurityResetApprovals {
		t.Fatalf("open approvals=%d err=%v", len(items), err)
	}
}
