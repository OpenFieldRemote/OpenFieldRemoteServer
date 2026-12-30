package store

import (
	"context"
	"crypto/sha256"
	"fmt"
	"reflect"
	"testing"
)

// Compare the optimized read with the canonical per-device decisions,
// including overlapping grants and role changes.
func TestDeviceDirectoryAgreesWithSessionAccess(t *testing.T) {
	db, _ := emailAuthTestStore(t)
	ctx := context.Background()
	member := resumeTestMember(t, db)
	for _, id := range []string{"alpha", "beta", "gamma", "delta", "hidden"} {
		key := sha256.Sum256([]byte(id))
		if _, err := db.AuthorizeDevice(ctx, Device{ID: id, Name: id, PublicKey: key[:]}, "", true); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetUserDeviceAccess(ctx, member, "alpha", AccessView, ownerID); err != nil {
		t.Fatal(err)
	}
	if err := db.SetUserDeviceAccess(ctx, member, "beta", AccessControl, ownerID); err != nil {
		t.Fatal(err)
	}
	if err := db.SetUserDeviceAccess(ctx, member, "gamma", AccessView, ownerID); err != nil {
		t.Fatal(err)
	}
	group, err := db.CreateDeviceGroup(ctx, "test", "", ownerID)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetUserGroupAccess(ctx, member, group.ID, AccessControl, ownerID); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"alpha", "delta"} {
		if _, err := db.SetDeviceGroupMembership(ctx, group.ID, id, ownerID, true); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := db.UpdateDeviceTrustPolicy(ctx, "alpha", ownerID, true, "8h"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateDeviceSettings(ctx, "beta", DeviceSettings{Alias: "first", Favorite: true}); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		items, err := db.DeviceDirectory(ctx, member, false)
		if err != nil || len(items) != want {
			t.Fatalf("got %d, want %d devices: %v", len(items), want, err)
		}
		if want > 0 && items[0].ID != "beta" {
			t.Error("favorite is not first")
		}
		for _, item := range items {
			access, err := db.EffectiveDeviceAccess(ctx, member, item.ID)
			if err != nil || access.Access != item.Access {
				t.Errorf("%s: access %s, want %s (%v)", item.ID, item.Access, access.Access, err)
			}
			policy, err := db.DeviceTrustPolicy(ctx, item.ID)
			if err != nil || !reflect.DeepEqual(item.Policy, policy) {
				t.Errorf("%s: policy differs (%v)", item.ID, err)
			}
			if len(item.Receipts) > 0 {
				t.Error("member received admin-only evidence")
			}
		}
	}
	check(4)
	if _, err := db.RevokeDevice(ctx, "delta"); err != nil {
		t.Fatal(err)
	}
	check(3)
	for _, update := range []struct {
		sql  string
		want int
	}{
		{"role='auditor'", 3}, {"disabled=1", 0}, {"disabled=0,security_reset_required=1", 0},
	} {
		if _, err := db.db.ExecContext(ctx, "UPDATE users SET "+update.sql+" WHERE id=?", member); err != nil {
			t.Fatal(err)
		}
		check(update.want)
	}
}

func TestDeviceDirectoryBatchesAndBoundsContinuity(t *testing.T) {
	db, _ := emailAuthTestStore(t)
	ctx := context.Background()
	for i := 0; i < 401; i++ {
		id := fmt.Sprintf("host-%03d", i)
		key := sha256.Sum256([]byte(id))
		if _, err := db.AuthorizeDevice(ctx, Device{ID: id, Name: id, PublicKey: key[:]}, "", true); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"host-000", "host-400"} {
		for seq := 1; seq <= 33; seq++ {
			key := sha256.Sum256([]byte(fmt.Sprintf("%s-%d", id, seq)))
			if _, err := db.db.ExecContext(ctx, `INSERT INTO device_key_rotations(device_id,sequence,previous_public_key,public_key,signature,rotated_at)
    VALUES(?,?,zeroblob(32),?,zeroblob(64),?)`, id, seq, key[:], seq); err != nil {
				t.Fatal(err)
			}
		}
	}
	items, err := db.DeviceDirectory(ctx, ownerID, true)
	if err != nil || len(items) != 401 {
		t.Fatalf("%d devices: %v", len(items), err)
	}
	for _, i := range []int{0, 400} {
		chain, err := db.ListDeviceKeyRotations(ctx, items[i].ID, 32)
		if err != nil || len(chain) != 32 || !reflect.DeepEqual(chain, items[i].Rotations) {
			t.Fatalf("wrong continuity chain at %d: %v", i, err)
		}
	}
}
