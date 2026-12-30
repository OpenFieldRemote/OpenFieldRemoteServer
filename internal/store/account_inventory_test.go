package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestAccountInventorySnapshotIsScopedAndSecretFree(t *testing.T) {
	ctx := context.Background()
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, _, err := s.EnsureInstance(ctx, "Inventory"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateOwner(ctx, identity.Credential{UserID: "owner", Username: "local-admin", DisplayName: "Owner", Role: "owner", Salt: make([]byte, 16), Digest: make([]byte, 32), Iterations: 1}); err != nil {
		t.Fatal(err)
	}
	credential := identity.Credential{UserID: "user-inventory", Username: "inventory", DisplayName: "Inventory User", Role: "member", Salt: make([]byte, 16), Digest: make([]byte, 32), Iterations: 1}
	if _, err := s.CreateUser(ctx, credential, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ReplaceUserRecoveryCodes(ctx, credential.UserID); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDeviceAccess(ctx, credential.UserID, "missing-device", "view", "owner"); err == nil {
		t.Fatal("grant to missing device unexpectedly succeeded")
	}
	snapshot, err := s.AccountInventorySnapshot(ctx, credential.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.User.ID != credential.UserID || snapshot.User.Role != "member" || !snapshot.RecoveryCodes.Configured || snapshot.RecoveryCodes.Remaining != 10 {
		t.Fatalf("unexpected inventory snapshot: %+v", snapshot)
	}
	if snapshot.TOTP.Configured || len(snapshot.Passkeys) != 0 || len(snapshot.ViewerIdentities) != 0 || len(snapshot.OIDCSubjects) != 0 {
		t.Fatalf("unexpected credential inventory: %+v", snapshot)
	}
	if snapshot.Instance.Name != "Inventory" || snapshot.Instance.CreatedAt.After(time.Now().UTC()) {
		t.Fatalf("unexpected instance: %+v", snapshot.Instance)
	}
}

func TestAccountInventorySnapshotBoundsCorruptPasskeyCardinality(t *testing.T) {
	ctx := context.Background()
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, _, err := s.EnsureInstance(ctx, "Inventory"); err != nil {
		t.Fatal(err)
	}
	credential := identity.Credential{UserID: "owner", Username: "local-admin", DisplayName: "Owner", Role: "owner", Salt: make([]byte, 16), Digest: make([]byte, 32), Iterations: 1}
	if err := s.CreateOwner(ctx, credential); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PasskeyUserHandle(ctx, credential.UserID); err != nil {
		t.Fatal(err)
	}
	for index := 0; index <= passkeyLimitPerUser; index++ {
		if _, err := s.db.ExecContext(ctx, `INSERT INTO passkey_credentials(id, user_id, rp_id, credential_id, name, public_key, algorithm, sign_count, transports_json, backup_eligible, backup_state, created_at)
			VALUES(?, ?, ?, ?, ?, ?, -7, 0, '[]', 0, 0, ?)`,
			fmt.Sprintf("passkey-%02d", index), credential.UserID, "relay.example", []byte{byte(index + 1)}, "Passkey", []byte{1}, time.Now().UTC().Unix()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AccountInventorySnapshot(ctx, credential.UserID); err == nil {
		t.Fatal("oversized stored passkey collection passed")
	}
}

func TestAccountInventorySnapshotRejectsDisabledUser(t *testing.T) {
	ctx := context.Background()
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, _, err := s.EnsureInstance(ctx, "Inventory"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateOwner(ctx, identity.Credential{UserID: "owner", Username: "local-admin", DisplayName: "Owner", Role: "owner", Salt: make([]byte, 16), Digest: make([]byte, 32), Iterations: 1}); err != nil {
		t.Fatal(err)
	}
	credential := identity.Credential{UserID: "user-disabled", Username: "disabled", DisplayName: "Disabled", Role: "member", Salt: make([]byte, 16), Digest: make([]byte, 32), Iterations: 1}
	if _, err := s.CreateUser(ctx, credential, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AccountInventorySnapshot(ctx, credential.UserID); err == nil {
		t.Fatal("disabled user inventory passed")
	}
}
