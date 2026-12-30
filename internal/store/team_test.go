package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestTeamDeviceGroupsAndRoleCappedAccess(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ownerCredential, err := identity.DeriveOwnerCredential("correct horse battery staple")
	if err != nil || database.CreateOwner(ctx, ownerCredential) != nil {
		t.Fatalf("create owner credential err=%v", err)
	}
	memberCredential, err := identity.DeriveCredential("user-operator-one", "operator.one", "值班操作员", "member", "operator password 2026")
	if err != nil {
		t.Fatal(err)
	}
	member, err := database.CreateUser(ctx, memberCredential, false)
	if err != nil || member.Username != "operator.one" || member.Role != "member" {
		t.Fatalf("member=%+v err=%v", member, err)
	}
	auditorCredential, err := identity.DeriveCredential("user-auditor-one", "audit.one", "审计员", "auditor", "auditor password 2026")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, auditorCredential, false); err != nil {
		t.Fatal(err)
	}
	invalidOwner, _ := identity.DeriveCredential("user-second-owner", "second.owner", "Second Owner", "owner", "second owner password")
	if _, err := database.CreateUser(ctx, invalidOwner, false); !errors.Is(err, ErrTeamValidation) {
		t.Fatalf("second owner creation err=%v", err)
	}
	device := Device{ID: "finance-mac", Name: "Finance Mac", Platform: "darwin", Version: "test", PublicKey: []byte("finance-device-public-key")}
	if _, err := database.AuthorizeDevice(ctx, device, "", true); err != nil {
		t.Fatal(err)
	}
	if _, err := database.EffectiveDeviceAccess(ctx, member.ID, device.ID); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("unscoped member access err=%v", err)
	}
	group, err := database.CreateDeviceGroup(ctx, " 新加坡财务 ", "仅限财务终端", ownerID)
	if err != nil || group.Name != "新加坡财务" {
		t.Fatalf("group=%+v err=%v", group, err)
	}
	if _, err := database.CreateDeviceGroup(ctx, "新加坡财务", "duplicate", ownerID); !errors.Is(err, ErrTeamConflict) {
		t.Fatalf("duplicate group err=%v", err)
	}
	if added, err := database.SetDeviceGroupMembership(ctx, group.ID, device.ID, ownerID, true); err != nil || !added {
		t.Fatalf("add membership=%v err=%v", added, err)
	}
	if err := database.SetUserGroupAccess(ctx, member.ID, group.ID, AccessView, ownerID); err != nil {
		t.Fatal(err)
	}
	access, err := database.EffectiveDeviceAccess(ctx, member.ID, device.ID)
	if err != nil || access.Access != AccessView || access.Source != "group" || access.SourceID != group.ID {
		t.Fatalf("group view access=%+v err=%v", access, err)
	}
	if err := database.SetUserDeviceAccess(ctx, member.ID, device.ID, AccessControl, ownerID); err != nil {
		t.Fatal(err)
	}
	if changed, err := database.SetUserDeviceAccessIfChanged(ctx, member.ID, device.ID, AccessControl, "user-other-admin"); err != nil || changed {
		t.Fatalf("identical device grant changed=%v err=%v", changed, err)
	}
	if changed, err := database.SetUserDeviceAccessIfChanged(ctx, member.ID, device.ID, AccessView, ownerID); err != nil || !changed {
		t.Fatalf("device grant downgrade changed=%v err=%v", changed, err)
	}
	if changed, err := database.SetUserDeviceAccessIfChanged(ctx, member.ID, device.ID, AccessControl, ownerID); err != nil || !changed {
		t.Fatalf("device grant restore changed=%v err=%v", changed, err)
	}
	access, err = database.EffectiveDeviceAccess(ctx, member.ID, device.ID)
	if err != nil || access.Access != AccessControl || access.Source != "device" {
		t.Fatalf("direct control access=%+v err=%v", access, err)
	}
	if err := database.SetUserGroupAccess(ctx, auditorCredential.UserID, group.ID, AccessControl, ownerID); !errors.Is(err, ErrTeamValidation) {
		t.Fatalf("auditor control grant err=%v", err)
	}
	if err := database.SetUserGroupAccess(ctx, auditorCredential.UserID, group.ID, AccessView, ownerID); err != nil {
		t.Fatal(err)
	}
	if changed, err := database.SetUserGroupAccessIfChanged(ctx, auditorCredential.UserID, group.ID, AccessView, "user-other-admin"); err != nil || changed {
		t.Fatalf("identical group grant changed=%v err=%v", changed, err)
	}
	access, err = database.EffectiveDeviceAccess(ctx, auditorCredential.UserID, device.ID)
	if err != nil || access.Access != AccessView {
		t.Fatalf("auditor view access=%+v err=%v", access, err)
	}
	// No role grants implicit access to devices an account did not add.
	if access, err = database.EffectiveDeviceAccess(ctx, ownerID, device.ID); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("owner implicit access=%+v err=%v", access, err)
	}
	if deleted, err := database.DeleteDeviceGroup(ctx, group.ID); err != nil || !deleted {
		t.Fatalf("delete group=%v err=%v", deleted, err)
	}
	if _, err := database.EffectiveDeviceAccess(ctx, auditorCredential.UserID, device.ID); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("deleted group retained auditor access err=%v", err)
	}
	access, err = database.EffectiveDeviceAccess(ctx, member.ID, device.ID)
	if err != nil || access.Access != AccessControl || access.Source != "device" {
		t.Fatalf("group deletion removed direct access=%+v err=%v", access, err)
	}
	groups, err := database.ListDeviceGroups(ctx)
	if err != nil || len(groups) != 0 {
		t.Fatalf("groups=%+v err=%v", groups, err)
	}
}

func TestScopeMutationCASUsesEffectiveAccessAcrossOverlappingGrants(t *testing.T) {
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
	credential, _ := identity.DeriveCredential("user-scope-cas", "scope.cas", "Scope CAS", "member", "scope cas password")
	member, err := database.CreateUser(ctx, credential, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, deviceID := range []string{"scope-cas-a", "scope-cas-b"} {
		if err := addOwnDevice(ctx, database, owner.UserID, Device{ID: deviceID, Name: deviceID, Platform: "linux", Version: "test", PublicKey: []byte("key-" + deviceID)}); err != nil {
			t.Fatal(err)
		}
	}
	group, err := database.CreateDeviceGroup(ctx, "CAS Group", "", owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
	for _, deviceID := range []string{"scope-cas-a", "scope-cas-b"} {
		if changed, err := database.SetDeviceGroupMembership(ctx, group.ID, deviceID, owner.UserID, true); err != nil || !changed {
			t.Fatalf("membership device=%s changed=%v err=%v", deviceID, changed, err)
		}
	}
	if err := database.SetUserGroupAccess(ctx, member.ID, group.ID, AccessView, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserDeviceAccess(ctx, member.ID, "scope-cas-a", AccessControl, owner.UserID); err != nil {
		t.Fatal(err)
	}

	groupStateToken, err := database.DeviceGroupStateToken(ctx, group.ID)
	if err != nil {
		t.Fatal(err)
	}
	result, err := database.MutateUserGroupAccessCAS(ctx, member.ID, group.ID, AccessView, AccessControl, groupStateToken, owner.UserID)
	if err != nil || !result.Changed || !result.EffectiveChanged || result.EffectiveDevicesChanged != 1 {
		t.Fatalf("overlapped group upgrade result=%+v err=%v", result, err)
	}
	groupStateToken = result.GroupStateToken
	result, err = database.MutateUserDeviceAccessCAS(ctx, member.ID, "scope-cas-a", AccessControl, AccessView, owner.UserID)
	if err != nil || !result.Changed || result.EffectiveChanged || result.EffectiveDevicesChanged != 0 {
		t.Fatalf("overlapped direct downgrade result=%+v err=%v", result, err)
	}
	result, err = database.MutateUserGroupAccessCAS(ctx, member.ID, group.ID, AccessControl, AccessView, groupStateToken, owner.UserID)
	if err != nil || !result.Changed || !result.EffectiveChanged || result.EffectiveDevicesChanged != 2 {
		t.Fatalf("effective group downgrade result=%+v err=%v", result, err)
	}
	groupStateToken = result.GroupStateToken
	result, err = database.MutateUserGroupAccessCAS(ctx, member.ID, group.ID, AccessView, AccessView, groupStateToken, owner.UserID)
	if err != nil || result.Changed || result.EffectiveChanged || result.EffectiveDevicesChanged != 0 {
		t.Fatalf("exact no-op result=%+v err=%v", result, err)
	}
	groupStateToken = result.GroupStateToken
	result, err = database.MutateUserGroupAccessCAS(ctx, member.ID, group.ID, AccessView, "", groupStateToken, owner.UserID)
	if err != nil || !result.Changed || !result.EffectiveChanged || result.EffectiveDevicesChanged != 1 {
		t.Fatalf("overlapped group removal result=%+v err=%v", result, err)
	}
	groupStateToken = result.GroupStateToken
	if _, err := database.MutateUserGroupAccessCAS(ctx, member.ID, group.ID, AccessView, AccessControl, groupStateToken, owner.UserID); !errors.Is(err, ErrTeamConflict) {
		t.Fatalf("stale expected access err=%v", err)
	}
}

func TestScopeMutationCASAllowsOnlyOneConcurrentWriter(t *testing.T) {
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
	credential, _ := identity.DeriveCredential("user-scope-race", "scope.race", "Scope Race", "member", "scope race password")
	member, err := database.CreateUser(ctx, credential, false)
	if err != nil {
		t.Fatal(err)
	}
	device := Device{ID: "scope-race-host", Name: "Scope Race Host", Platform: "linux", Version: "test", PublicKey: []byte("scope-race-key")}
	if err := addOwnDevice(ctx, database, owner.UserID, device); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserDeviceAccess(ctx, member.ID, device.ID, AccessView, owner.UserID); err != nil {
		t.Fatal(err)
	}

	type outcome struct {
		result ScopeMutationResult
		err    error
	}
	start := make(chan struct{})
	outcomes := make(chan outcome, 2)
	var wait sync.WaitGroup
	for _, desired := range []string{AccessControl, ""} {
		wait.Add(1)
		go func(desired string) {
			defer wait.Done()
			<-start
			result, err := database.MutateUserDeviceAccessCAS(ctx, member.ID, device.ID, AccessView, desired, owner.UserID)
			outcomes <- outcome{result: result, err: err}
		}(desired)
	}
	close(start)
	wait.Wait()
	close(outcomes)
	successes, conflicts := 0, 0
	for item := range outcomes {
		switch {
		case item.err == nil:
			successes++
			if !item.result.Changed || !item.result.EffectiveChanged || item.result.EffectiveDevicesChanged != 1 {
				t.Fatalf("successful concurrent result=%+v", item.result)
			}
		case errors.Is(item.err, ErrTeamConflict):
			conflicts++
		default:
			t.Fatalf("unexpected concurrent err=%v", item.err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("successes=%d conflicts=%d", successes, conflicts)
	}
	access, err := database.EffectiveDeviceAccess(ctx, member.ID, device.ID)
	if err == nil && access.Access != AccessControl {
		t.Fatalf("unexpected final access=%+v", access)
	}
	if err != nil && !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("unexpected final access err=%v", err)
	}
}

func TestGroupMembershipCASUsesGroupTokenAndEffectiveUserDelta(t *testing.T) {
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
	credential, _ := identity.DeriveCredential("user-membership-cas", "membership.cas", "Membership CAS", "member", "membership cas password")
	member, err := database.CreateUser(ctx, credential, false)
	if err != nil {
		t.Fatal(err)
	}
	device := Device{ID: "membership-cas-host", Name: "Membership CAS Host", Platform: "linux", Version: "test", PublicKey: []byte("membership-cas-key")}
	if err := addOwnDevice(ctx, database, owner.UserID, device); err != nil {
		t.Fatal(err)
	}
	group, err := database.CreateDeviceGroup(ctx, "Membership CAS Group", "", owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserGroupAccess(ctx, member.ID, group.ID, AccessView, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserDeviceAccess(ctx, member.ID, device.ID, AccessView, owner.UserID); err != nil {
		t.Fatal(err)
	}
	token, err := database.DeviceGroupStateToken(ctx, group.ID)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := database.TeamAuthorization(ctx)
	if err != nil || len(snapshot.Groups) != 1 || snapshot.Groups[0].StateToken != token || len(snapshot.GroupAccess) != 1 || len(snapshot.Memberships) != 0 {
		t.Fatalf("authorization snapshot=%+v token=%q err=%v", snapshot, token, err)
	}
	result, err := database.MutateDeviceGroupMembershipCAS(ctx, group.ID, device.ID, owner.UserID, token, false, true)
	if err != nil || !result.Changed || result.EffectiveChanged || result.EffectiveUsersChanged != 0 || result.EffectiveDevicesChanged != 0 || len(result.AffectedUserIDs) != 0 || result.StateToken == token {
		t.Fatalf("overlapped membership add result=%+v err=%v", result, err)
	}
	currentToken := result.StateToken
	if _, err := database.MutateUserGroupAccessCAS(ctx, member.ID, group.ID, AccessView, AccessControl, token, owner.UserID); !errors.Is(err, ErrTeamConflict) {
		t.Fatalf("group scope accepted stale topology token err=%v", err)
	}
	noOp, err := database.MutateDeviceGroupMembershipCAS(ctx, group.ID, device.ID, owner.UserID, currentToken, true, true)
	if err != nil || noOp.Changed || noOp.EffectiveChanged || noOp.StateToken != currentToken {
		t.Fatalf("membership no-op result=%+v err=%v", noOp, err)
	}
	if _, err := database.MutateDeviceGroupMembershipCAS(ctx, group.ID, device.ID, owner.UserID, token, true, false); !errors.Is(err, ErrTeamConflict) {
		t.Fatalf("stale membership token err=%v", err)
	}
	if removed, err := database.RemoveUserDeviceAccess(ctx, member.ID, device.ID); err != nil || !removed {
		t.Fatalf("remove overlapping direct grant=%v err=%v", removed, err)
	}
	result, err = database.MutateDeviceGroupMembershipCAS(ctx, group.ID, device.ID, owner.UserID, currentToken, true, false)
	if err != nil || !result.Changed || !result.EffectiveChanged || result.EffectiveUsersChanged != 1 || result.EffectiveDevicesChanged != 1 ||
		len(result.AffectedUserIDs) != 1 || result.AffectedUserIDs[0] != member.ID {
		t.Fatalf("effective membership removal result=%+v err=%v", result, err)
	}

	currentToken = result.StateToken
	type membershipOutcome struct {
		result GroupTopologyMutationResult
		err    error
	}
	start := make(chan struct{})
	outcomes := make(chan membershipOutcome, 2)
	var wait sync.WaitGroup
	for range []int{0, 1} {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			result, err := database.MutateDeviceGroupMembershipCAS(ctx, group.ID, device.ID, owner.UserID, currentToken, false, true)
			outcomes <- membershipOutcome{result: result, err: err}
		}()
	}
	close(start)
	wait.Wait()
	close(outcomes)
	successes, conflicts := 0, 0
	for outcome := range outcomes {
		if outcome.err == nil {
			successes++
			if !outcome.result.Changed || !outcome.result.EffectiveChanged {
				t.Fatalf("concurrent membership success=%+v", outcome.result)
			}
		} else if errors.Is(outcome.err, ErrTeamConflict) {
			conflicts++
		} else {
			t.Fatalf("concurrent membership err=%v", outcome.err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("membership successes=%d conflicts=%d", successes, conflicts)
	}
}

func TestDeleteDeviceGroupCASProtectsWholeGraphAndRevokesOnlyEffectiveUsers(t *testing.T) {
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
	memberOneCredential, _ := identity.DeriveCredential("user-delete-overlap", "delete.overlap", "Delete Overlap", "member", "delete overlap password")
	memberTwoCredential, _ := identity.DeriveCredential("user-delete-effective", "delete.effective", "Delete Effective", "member", "delete effective password")
	memberOne, err := database.CreateUser(ctx, memberOneCredential, false)
	if err != nil {
		t.Fatal(err)
	}
	memberTwo, err := database.CreateUser(ctx, memberTwoCredential, false)
	if err != nil {
		t.Fatal(err)
	}
	deviceIDs := []string{"delete-group-a", "delete-group-b"}
	for _, deviceID := range deviceIDs {
		if err := addOwnDevice(ctx, database, owner.UserID, Device{ID: deviceID, Name: deviceID, Platform: "linux", Version: "test", PublicKey: []byte("key-" + deviceID)}); err != nil {
			t.Fatal(err)
		}
	}
	group, err := database.CreateDeviceGroup(ctx, "Delete CAS Group", "topology protected", owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
	for _, deviceID := range deviceIDs {
		if changed, err := database.SetDeviceGroupMembership(ctx, group.ID, deviceID, owner.UserID, true); err != nil || !changed {
			t.Fatalf("membership device=%s changed=%v err=%v", deviceID, changed, err)
		}
		if err := database.SetUserDeviceAccess(ctx, memberOne.ID, deviceID, AccessView, owner.UserID); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.SetUserGroupAccess(ctx, memberOne.ID, group.ID, AccessView, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserGroupAccess(ctx, memberTwo.ID, group.ID, AccessControl, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserDeviceAccess(ctx, memberTwo.ID, deviceIDs[0], AccessControl, owner.UserID); err != nil {
		t.Fatal(err)
	}
	firstSecret, _, err := database.CreateTeamInvitationWithAccess(ctx, owner.UserID, "delete.invite.one", "Delete Invite One", "member", time.Hour, nil,
		[]InvitationAccess{{ResourceID: group.ID, Access: AccessView}})
	if err != nil {
		t.Fatal(err)
	}
	staleToken, err := database.DeviceGroupStateToken(ctx, group.ID)
	if err != nil {
		t.Fatal(err)
	}
	secondSecret, _, err := database.CreateTeamInvitationWithAccess(ctx, owner.UserID, "delete.invite.two", "Delete Invite Two", "member", time.Hour, nil,
		[]InvitationAccess{{ResourceID: group.ID, Access: AccessView}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.DeleteDeviceGroupCAS(ctx, group.ID, staleToken); !errors.Is(err, ErrTeamConflict) {
		t.Fatalf("delete with stale invitation graph token err=%v", err)
	}
	currentToken, err := database.DeviceGroupStateToken(ctx, group.ID)
	if err != nil || currentToken == staleToken {
		t.Fatalf("current token=%q stale=%q err=%v", currentToken, staleToken, err)
	}
	result, err := database.DeleteDeviceGroupCAS(ctx, group.ID, currentToken)
	if err != nil || !result.Changed || !result.EffectiveChanged || result.EffectiveUsersChanged != 1 || result.EffectiveDevicesChanged != 1 ||
		len(result.AffectedUserIDs) != 1 || result.AffectedUserIDs[0] != memberTwo.ID || result.StateToken != "" {
		t.Fatalf("delete group result=%+v err=%v", result, err)
	}
	if _, err := database.DeviceGroupStateToken(ctx, group.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted group token err=%v", err)
	}
	for _, secret := range []string{firstSecret, secondSecret} {
		invitation, err := database.TeamInvitationBySecret(ctx, secret)
		if err != nil || len(invitation.GroupAccess) != 0 {
			t.Fatalf("invitation after group delete=%+v err=%v", invitation, err)
		}
	}
}

func TestUpdateUserProtectsOwnerAndPersistsNonOwnerState(t *testing.T) {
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
	member, _ := identity.DeriveCredential("user-update-member", "update.member", "Update Member", "member", "update member password")
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	updated, err := database.UpdateUser(ctx, member.UserID, "Updated Auditor", "auditor", true)
	if err != nil || updated.Role != "auditor" || !updated.Disabled || updated.DisplayName != "Updated Auditor" || updated.Username != member.Username {
		t.Fatalf("updated=%+v err=%v", updated, err)
	}
	if _, err := database.UpdateUser(ctx, ownerID, "Changed Owner", "admin", false); !errors.Is(err, ErrTeamValidation) {
		t.Fatalf("owner update err=%v", err)
	}
}

func TestUpdateUserCASRejectsStaleLifecycleState(t *testing.T) {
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
	member, _ := identity.DeriveCredential("user-update-cas", "update.cas", "CAS Member", "member", "update cas password")
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	updated, err := database.UpdateUserCAS(ctx, member.UserID, member.DisplayName, "auditor", false,
		member.DisplayName, "member", false, false)
	if err != nil || updated.Role != "auditor" || updated.Disabled {
		t.Fatalf("updated=%+v err=%v", updated, err)
	}
	if _, err := database.UpdateUserCAS(ctx, member.UserID, member.DisplayName, "admin", true,
		member.DisplayName, "member", false, false); !errors.Is(err, ErrTeamConflict) {
		t.Fatalf("stale update err=%v", err)
	}
	stored, err := database.User(ctx, member.UserID)
	if err != nil || stored.Role != "auditor" || stored.Disabled {
		t.Fatalf("stale update changed state: stored=%+v err=%v", stored, err)
	}
	if _, err := database.db.ExecContext(ctx, `UPDATE users SET security_reset_required=1 WHERE id=?`, member.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.UpdateUserCAS(ctx, member.UserID, member.DisplayName, "admin", false,
		member.DisplayName, "auditor", false, false); !errors.Is(err, ErrTeamConflict) {
		t.Fatalf("stale security-reset update err=%v", err)
	}
	stored, err = database.User(ctx, member.UserID)
	if err != nil || stored.Role != "auditor" || !stored.SecurityResetRequired {
		t.Fatalf("stale security-reset update changed state: stored=%+v err=%v", stored, err)
	}
}

func TestAcceptTeamInvitationAtomicallyCreatesPasswordTOTPAndRecoveryAccount(t *testing.T) {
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
	device := Device{ID: "invited-finance-mac", Name: "Invited Finance Mac", Platform: "darwin", Version: "test", PublicKey: []byte("invited-finance-key")}
	if err := addOwnDevice(ctx, database, owner.UserID, device); err != nil {
		t.Fatal(err)
	}
	group, err := database.CreateDeviceGroup(ctx, "Invited Support", "Initial invitation group", ownerID)
	if err != nil {
		t.Fatal(err)
	}
	secret, invitation, err := database.CreateTeamInvitationWithAccess(ctx, ownerID, "accepted.member", "Accepted Member", "member", time.Hour,
		[]InvitationAccess{{ResourceID: device.ID, Access: AccessControl}}, []InvitationAccess{{ResourceID: group.ID, Access: AccessView}})
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := database.TeamInvitationBySecret(ctx, secret)
	if err != nil || loaded.ID != invitation.ID || len(loaded.DeviceAccess) != 1 || loaded.DeviceAccess[0].Access != AccessControl || len(loaded.GroupAccess) != 1 {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
	credential, _ := identity.DeriveCredential("user-accepted-member", invitation.Username, invitation.DisplayName, invitation.Role, "accepted member password")
	sealed := make([]byte, 49)
	sealed[0] = 2
	user, codes, err := database.AcceptTeamInvitation(ctx, secret, credential, sealed, 300)
	if err != nil || user.ID != credential.UserID || len(codes) != 10 {
		t.Fatalf("user=%+v codes=%d err=%v", user, len(codes), err)
	}
	access, err := database.EffectiveDeviceAccess(ctx, user.ID, device.ID)
	if err != nil || access.Access != AccessControl || access.Source != "device" {
		t.Fatalf("initial device access=%+v err=%v", access, err)
	}
	deviceGrants, deviceErr := database.ListUserDeviceAccess(ctx)
	groupGrants, groupErr := database.ListUserGroupAccess(ctx)
	if deviceErr != nil || groupErr != nil || len(deviceGrants) != 2 || deviceGrants[1].UserID != user.ID || len(groupGrants) != 1 || groupGrants[0].SourceID != group.ID {
		t.Fatalf("device grants=%+v err=%v group grants=%+v err=%v", deviceGrants, deviceErr, groupGrants, groupErr)
	}
	if _, _, err := database.AcceptTeamInvitation(ctx, secret, credential, sealed, 301); !errors.Is(err, ErrInvitationInvalid) {
		t.Fatalf("replayed invitation err=%v", err)
	}
	if valid, err := database.ConsumeUserRecoveryCode(ctx, user.ID, codes[0]); err != nil || !valid {
		t.Fatalf("recovery valid=%v err=%v", valid, err)
	}
	configured, err := database.UserTOTP(ctx, user.ID)
	if err != nil || configured.LastUsedStep != 300 || string(configured.SecretCiphertext) != string(sealed) {
		t.Fatalf("TOTP=%+v err=%v", configured, err)
	}
	items, err := database.ListTeamInvitations(ctx)
	if err != nil || len(items) != 1 || items[0].ConsumedAt == nil || items[0].AcceptedUserID != user.ID || len(items[0].DeviceAccess) != 1 || len(items[0].GroupAccess) != 1 {
		t.Fatalf("invitations=%+v err=%v", items, err)
	}
}

func TestTeamInvitationInitialAccessValidationAndResourceDeletion(t *testing.T) {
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
	device := Device{ID: "invite-validation-host", Name: "Invite Validation", Platform: "linux", Version: "test", PublicKey: []byte("invite-validation-key")}
	if err := addOwnDevice(ctx, database, owner.UserID, device); err != nil {
		t.Fatal(err)
	}
	group, err := database.CreateDeviceGroup(ctx, "Invite Validation Group", "", ownerID)
	if err != nil {
		t.Fatal(err)
	}
	validDevice := []InvitationAccess{{ResourceID: device.ID, Access: AccessView}}
	validGroup := []InvitationAccess{{ResourceID: group.ID, Access: AccessView}}
	for name, testCase := range map[string]struct {
		role    string
		devices []InvitationAccess
		groups  []InvitationAccess
	}{
		"admin grant":      {role: "admin", devices: validDevice},
		"auditor control":  {role: "auditor", devices: []InvitationAccess{{ResourceID: device.ID, Access: AccessControl}}},
		"duplicate device": {role: "member", devices: []InvitationAccess{{ResourceID: device.ID, Access: AccessView}, {ResourceID: device.ID, Access: AccessControl}}},
		"missing group":    {role: "member", groups: []InvitationAccess{{ResourceID: "group-missing", Access: AccessView}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := database.CreateTeamInvitationWithAccess(ctx, ownerID, "invalid."+strings.ReplaceAll(name, " ", "."), "Invalid", testCase.role, time.Hour, testCase.devices, testCase.groups); !errors.Is(err, ErrTeamValidation) {
				t.Fatalf("error=%v", err)
			}
		})
	}
	secret, invitation, err := database.CreateTeamInvitationWithAccess(ctx, ownerID, "resource.deleted", "Resource Deleted", "member", time.Hour, validDevice, validGroup)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `DELETE FROM devices WHERE id=?`, device.ID); err != nil {
		t.Fatal(err)
	}
	if deleted, err := database.DeleteDeviceGroup(ctx, group.ID); err != nil || !deleted {
		t.Fatalf("delete group=%v err=%v", deleted, err)
	}
	loaded, err := database.TeamInvitationBySecret(ctx, secret)
	if err != nil || loaded.ID != invitation.ID || len(loaded.DeviceAccess) != 0 || len(loaded.GroupAccess) != 0 {
		t.Fatalf("loaded after resource deletion=%+v err=%v", loaded, err)
	}
}

func TestTeamInvitationGrantFailureRollsBackAccountAndConsumption(t *testing.T) {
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
	device := Device{ID: "invite-rollback-host", Name: "Invite Rollback", Platform: "linux", Version: "test", PublicKey: []byte("invite-rollback-key")}
	if err := addOwnDevice(ctx, database, owner.UserID, device); err != nil {
		t.Fatal(err)
	}
	secret, invitation, err := database.CreateTeamInvitationWithAccess(ctx, ownerID, "rollback.member", "Rollback Member", "member", time.Hour,
		[]InvitationAccess{{ResourceID: device.ID, Access: AccessView}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `CREATE TRIGGER block_invitation_grant BEFORE INSERT ON user_device_access BEGIN SELECT RAISE(ABORT, 'blocked invitation grant'); END`); err != nil {
		t.Fatal(err)
	}
	credential, _ := identity.DeriveCredential("user-rollback-member", invitation.Username, invitation.DisplayName, invitation.Role, "rollback member password")
	sealed := make([]byte, 49)
	sealed[0] = 3
	if _, _, err := database.AcceptTeamInvitation(ctx, secret, credential, sealed, 500); err == nil {
		t.Fatal("grant failure unexpectedly accepted invitation")
	}
	if _, err := database.UserCredentialByUsername(ctx, invitation.Username); !errors.Is(err, ErrNotFound) {
		t.Fatalf("partial user survived rollback err=%v", err)
	}
	var recoveryCodes, totpRows int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_recovery_codes WHERE user_id=?`, credential.UserID).Scan(&recoveryCodes); err != nil {
		t.Fatal(err)
	}
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_totp WHERE user_id=?`, credential.UserID).Scan(&totpRows); err != nil {
		t.Fatal(err)
	}
	if recoveryCodes != 0 || totpRows != 0 {
		t.Fatalf("partial authentication material survived rollback recovery=%d totp=%d", recoveryCodes, totpRows)
	}
	if loaded, err := database.TeamInvitationBySecret(ctx, secret); err != nil || loaded.ID != invitation.ID {
		t.Fatalf("invitation was consumed after rollback loaded=%+v err=%v", loaded, err)
	}
	if _, err := database.db.ExecContext(ctx, `DROP TRIGGER block_invitation_grant`); err != nil {
		t.Fatal(err)
	}
	user, _, err := database.AcceptTeamInvitation(ctx, secret, credential, sealed, 501)
	if err != nil {
		t.Fatal(err)
	}
	if access, err := database.EffectiveDeviceAccess(ctx, user.ID, device.ID); err != nil || access.Access != AccessView {
		t.Fatalf("access after retry=%+v err=%v", access, err)
	}
}

func TestTeamInvitationsStoreOnlyDigestsAndEnforceOneOpenUsername(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ownerCredential, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	if err := database.CreateOwner(ctx, ownerCredential); err != nil {
		t.Fatal(err)
	}
	existingCredential, _ := identity.DeriveCredential("user-existing-one", "existing.one", "Existing", "member", "existing user password")
	if _, err := database.CreateUser(ctx, existingCredential, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.CreateTeamInvitation(ctx, ownerID, "existing.one", "Existing", "member", time.Hour); !errors.Is(err, ErrTeamConflict) {
		t.Fatalf("invitation for existing user err=%v", err)
	}
	clock := time.Date(2026, 7, 20, 10, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return clock }
	secret, invitation, err := database.CreateTeamInvitation(ctx, ownerID, " Operator.One ", " 值班操作员 ", "member", 24*time.Hour)
	if err != nil || len(secret) < 40 || invitation.Username != "operator.one" || invitation.DisplayName != "值班操作员" {
		t.Fatalf("secret length=%d invitation=%+v err=%v", len(secret), invitation, err)
	}
	var plaintextMatches int
	if err := database.db.QueryRow(`SELECT COUNT(*) FROM team_invitations WHERE CAST(secret_hash AS TEXT)=?`, secret).Scan(&plaintextMatches); err != nil || plaintextMatches != 0 {
		t.Fatalf("plaintext matches=%d err=%v", plaintextMatches, err)
	}
	if _, _, err := database.CreateTeamInvitation(ctx, ownerID, "operator.one", "Duplicate", "member", time.Hour); !errors.Is(err, ErrTeamConflict) {
		t.Fatalf("duplicate open invitation err=%v", err)
	}
	listed, err := database.ListTeamInvitations(ctx)
	if err != nil || len(listed) != 1 || listed[0].ID != invitation.ID || listed[0].ConsumedAt != nil || listed[0].RevokedAt != nil {
		t.Fatalf("listed=%+v err=%v", listed, err)
	}
	if revoked, err := database.RevokeTeamInvitation(ctx, invitation.ID); err != nil || !revoked {
		t.Fatalf("revoke=%v err=%v", revoked, err)
	}
	if _, replacement, err := database.CreateTeamInvitation(ctx, ownerID, "operator.one", "Replacement", "auditor", time.Hour); err != nil || replacement.ID == invitation.ID {
		t.Fatalf("replacement=%+v err=%v", replacement, err)
	}
}

func TestViewerIdentitiesAreBoundToOneEnabledUser(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ownerCredential, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	if err := database.CreateOwner(ctx, ownerCredential); err != nil {
		t.Fatal(err)
	}
	memberCredential, _ := identity.DeriveCredential("user-viewer-member", "viewer.member", "Viewer Member", "member", "viewer member password")
	if _, err := database.CreateUser(ctx, memberCredential, false); err != nil {
		t.Fatal(err)
	}
	ownerViewer := ViewerIdentity{ID: "viewer-owner-browser", Name: "Owner Browser", PublicKey: make([]byte, 32)}
	ownerViewer.PublicKey[0] = 1
	if created, _, err := database.RegisterViewerIdentity(ctx, ownerViewer); err != nil || !created {
		t.Fatalf("owner viewer created=%v err=%v", created, err)
	}
	if _, _, err := database.RegisterViewerIdentityForUser(ctx, memberCredential.UserID, ownerViewer); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("member claimed owner viewer err=%v", err)
	}
	memberViewer := ViewerIdentity{ID: "viewer-member-browser", Name: "Member Browser", PublicKey: make([]byte, 32)}
	memberViewer.PublicKey[0] = 2
	if created, _, err := database.RegisterViewerIdentityForUser(ctx, memberCredential.UserID, memberViewer); err != nil || !created {
		t.Fatalf("member viewer created=%v err=%v", created, err)
	}
	if _, err := database.AuthorizeViewerIdentityForUser(ctx, ownerID, memberViewer.ID, memberViewer.PublicKey); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("owner borrowed member viewer err=%v", err)
	}
	if authorized, err := database.AuthorizeViewerIdentityForUser(ctx, memberCredential.UserID, memberViewer.ID, memberViewer.PublicKey); err != nil || authorized.ID != memberViewer.ID {
		t.Fatalf("member authorize viewer=%+v err=%v", authorized, err)
	}
	ownerItems, err := database.ListViewerIdentitiesForUser(ctx, ownerID)
	if err != nil || len(ownerItems) != 1 || ownerItems[0].ID != ownerViewer.ID {
		t.Fatalf("owner viewers=%+v err=%v", ownerItems, err)
	}
	memberItems, err := database.ListViewerIdentitiesForUser(ctx, memberCredential.UserID)
	if err != nil || len(memberItems) != 1 || memberItems[0].ID != memberViewer.ID {
		t.Fatalf("member viewers=%+v err=%v", memberItems, err)
	}
	if revoked, err := database.RevokeViewerIdentityForUser(ctx, ownerID, memberViewer.ID); err != nil || revoked {
		t.Fatalf("owner revoked member viewer=%v err=%v", revoked, err)
	}
	if revoked, err := database.RevokeViewerIdentityForUser(ctx, memberCredential.UserID, memberViewer.ID); err != nil || !revoked {
		t.Fatalf("member revoked own viewer=%v err=%v", revoked, err)
	}
}

// addOwnDevice adds the device the way signing in on that computer does.
func addOwnDevice(ctx context.Context, database *Store, userID string, device Device) error {
	token, _, err := database.CreateLoginEnrollmentToken(ctx, userID, "", time.Minute)
	if err != nil {
		return err
	}
	_, err = database.AuthorizeDevice(ctx, device, token, false)
	return err
}
