package store

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestAccountDataSnapshotIsConsistentSecretFreeAndRelationshipComplete(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, 7, 30, 13, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	if _, _, err := database.EnsureInstance(ctx, "Account Data"); err != nil {
		t.Fatal(err)
	}
	owner, _ := identity.DeriveOwnerCredential("owner account data password")
	memberCredential, _ := identity.DeriveCredential("user-account-data", "account.data", "Account Data", "member", "member account data password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	member, err := database.CreateUser(ctx, memberCredential, false)
	if err != nil {
		t.Fatal(err)
	}
	secretHash := []byte("01234567890123456789012345678901")
	if _, err := database.db.ExecContext(ctx, `INSERT INTO user_recovery_codes(id, user_id, batch_id, secret_hash, created_at)
		VALUES(?, ?, ?, ?, ?)`, "recovery-account-data", member.ID, "batch-account-data", secretHash, now.Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `INSERT INTO enrollment_tokens(id, secret_hash, created_at, expires_at, max_uses, uses, created_by)
		VALUES(?, ?, ?, ?, 1, 0, ?)`, "enrollment-account-data", []byte("abcdefghijklmnopqrstuvwxyzABCDEF"), now.Unix(), now.Add(time.Hour).Unix(), member.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `INSERT INTO account_security_resets(id, user_id, secret_hash, created_at, expires_at, created_by)
		VALUES(?, ?, ?, ?, ?, ?)`, "reset-account-data", member.ID, []byte("ZYXWVUTSRQPONMLKJIHGFEDCBA987654"), now.Unix(), now.Add(time.Hour).Unix(), owner.UserID); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordAudit(ctx, AuditEvent{
		ActorType: "user", ActorID: member.ID, Action: "account.data.self", TargetType: "device", TargetID: "private-device-id",
		Outcome: "success", RemoteIP: "192.0.2.20", Metadata: map[string]any{"secret": "must-not-export"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordAudit(ctx, AuditEvent{
		ActorType: "user", ActorID: owner.UserID, Action: "account.data.target", TargetType: "account", TargetID: member.ID,
		Outcome: "success", RemoteIP: "192.0.2.99", Metadata: map[string]any{"other": "must-not-export"},
	}); err != nil {
		t.Fatal(err)
	}

	snapshot, err := database.AccountDataSnapshot(ctx, member.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.GeneratedAt != now || snapshot.SchemaVersion < 1 || snapshot.AuditHighWaterSequence < 2 || snapshot.Security.User.ID != member.ID {
		t.Fatalf("snapshot header=%+v", snapshot)
	}
	if len(snapshot.AuthenticationHistory) != 1 || snapshot.AuthenticationHistory[0].Kind != "recovery-code" ||
		!strings.HasPrefix(snapshot.AuthenticationHistory[0].RecordDigest, "sha256-") || snapshot.AuthenticationHistory[0].GroupDigest == "" {
		t.Fatalf("authentication history=%+v", snapshot.AuthenticationHistory)
	}
	if len(snapshot.Lifecycle) != 1 || snapshot.Lifecycle[0].Kind != "security-reset" || snapshot.Lifecycle[0].State != "active" ||
		len(snapshot.Lifecycle[0].ActorRelationships) != 1 || snapshot.Lifecycle[0].ActorRelationships[0] != "other-account:creator" {
		t.Fatalf("lifecycle=%+v", snapshot.Lifecycle)
	}
	if len(snapshot.AuditActivities) != 2 || snapshot.AuditActivities[0].ActorRelation != "self" ||
		snapshot.AuditActivities[0].RemoteIP != "192.0.2.20" || snapshot.AuditActivities[0].TargetRelation != "other-resource" ||
		snapshot.AuditActivities[0].TargetDigest == "" || snapshot.AuditActivities[1].ActorRelation != "other-account" ||
		snapshot.AuditActivities[1].RemoteIP != "" || snapshot.AuditActivities[1].TargetRelation != "self" {
		t.Fatalf("audit=%+v", snapshot.AuditActivities)
	}
	if len(snapshot.GovernanceRelationships) != 1 || snapshot.GovernanceRelationships[0].Source != "enrollment-token" ||
		snapshot.GovernanceRelationships[0].Relation != "creator" || snapshot.GovernanceRelationships[0].State != "active" {
		t.Fatalf("governance=%+v", snapshot.GovernanceRelationships)
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"must-not-export", "private-device-id", "192.0.2.99", string(secretHash), "reset-account-data", "enrollment-account-data"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("snapshot leaked %q: %s", forbidden, encoded)
		}
	}
}

func TestAccountDataSnapshotRejectsDisabledOrMissingAccount(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, _, err := database.EnsureInstance(ctx, "Disabled Account Data"); err != nil {
		t.Fatal(err)
	}
	owner, _ := identity.DeriveOwnerCredential("owner disabled data password")
	credential, _ := identity.DeriveCredential("user-disabled-data", "disabled.data", "Disabled Data", "member", "disabled data password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	member, err := database.CreateUser(ctx, credential, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.UpdateUserCAS(ctx, member.ID, member.DisplayName, member.Role, true,
		member.DisplayName, member.Role, false, false); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AccountDataSnapshot(ctx, member.ID); err != ErrAccessDenied {
		t.Fatalf("disabled account err=%v", err)
	}
	if _, err := database.AccountDataSnapshot(ctx, "user-missing-data"); err != ErrAccessDenied {
		t.Fatalf("missing account err=%v", err)
	}
}
