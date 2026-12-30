package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

// Running the server must not be a way to open other people's screens.
func TestServerOwnerCannotOpenOtherAccountsDevices(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	users := map[string]User{}
	for _, name := range []string{"alice", "second"} {
		credential, _ := identity.DeriveCredential("user-owner-test-"+name, name+"@example.org", name, "member", "a long test password")
		if users[name], err = database.CreateUser(ctx, credential, false); err != nil {
			t.Fatal(err)
		}
	}
	alice, second := users["alice"], users["second"]
	for id, user := range map[string]string{"alice-mac": alice.ID, "owner-mac": ownerID} {
		if err := addOwnDevice(ctx, database, user, Device{ID: id, Name: id, Platform: "darwin", Version: "test", PublicKey: []byte("key-" + id)}); err != nil {
			t.Fatal(err)
		}
	}
	denied := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("%s: err=%v", what, err)
		}
	}

	_, err = database.EffectiveDeviceAccess(ctx, ownerID, "alice-mac")
	denied("owner role", err)
	_, err = database.MutateUserDeviceAccessCAS(ctx, second.ID, "alice-mac", "", AccessView, ownerID)
	denied("direct grant", err)

	group, err := database.CreateDeviceGroup(ctx, "Group", "", ownerID)
	if err != nil {
		t.Fatal(err)
	}
	token := func() string {
		t.Helper()
		tx, err := database.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		value, err := deviceGroupStateTokenWithTx(ctx, tx, group.ID)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	_, err = database.MutateDeviceGroupMembershipCAS(ctx, group.ID, "alice-mac", ownerID, token(), false, true)
	denied("group membership", err)
	// A group that already holds a foreign device cannot be shared either.
	if _, err := database.SetDeviceGroupMembership(ctx, group.ID, "alice-mac", ownerID, true); err != nil {
		t.Fatal(err)
	}
	_, err = database.MutateUserGroupAccessCAS(ctx, second.ID, group.ID, "", AccessView, token(), ownerID)
	denied("group grant", err)
	_, _, err = database.CreateTeamInvitationWithAccess(ctx, ownerID, "third", "Third", "member", time.Hour, []InvitationAccess{{ResourceID: "alice-mac", Access: AccessView}}, nil)
	denied("device invitation", err)
	_, _, err = database.CreateTeamInvitationWithAccess(ctx, ownerID, "third", "Third", "member", time.Hour, nil, []InvitationAccess{{ResourceID: group.ID, Access: AccessView}})
	denied("group invitation", err)

	denied("email takeover", database.ReplaceLoginEmail(ctx, ownerID, alice, "owner-alias@example.org", "", ""))
	_, err = database.CreateOIDCSubjectMapping(ctx, ownerID, alice.ID, make([]byte, 32))
	denied("external identity", err)

	// What remains allowed: sharing an own device, changing one's own email,
	// and helping an account that has no devices.
	if _, err := database.MutateUserDeviceAccessCAS(ctx, second.ID, "owner-mac", "", AccessView, ownerID); err != nil {
		t.Fatal(err)
	}
	denied("shared access is not ownership", func() error {
		_, err := database.MutateUserDeviceAccessCAS(ctx, alice.ID, "owner-mac", "", AccessView, second.ID)
		return err
	}())
	if err := database.ReplaceLoginEmail(ctx, alice.ID, alice, "alice2@example.org", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := database.RemoveAccountDevice(ctx, alice.ID, "alice-mac"); err != nil {
		t.Fatal(err)
	}
	alice, err = database.User(ctx, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.ReplaceLoginEmail(ctx, ownerID, alice, "alice3@example.org", "", ""); err != nil {
		t.Fatal(err)
	}
}
