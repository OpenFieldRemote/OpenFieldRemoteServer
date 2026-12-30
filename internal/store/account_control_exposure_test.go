package store

import (
	"context"
	"testing"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestAccountControlExposureIsScopedAggregateOnly(t *testing.T) {
	ctx := context.Background()
	database, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner := identity.Credential{UserID: "owner", Username: "local-admin", DisplayName: "Owner", Role: "owner", Salt: make([]byte, 16), Digest: make([]byte, 32), Iterations: 1}
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	member := identity.Credential{UserID: "user-control-exposure", Username: "control.exposure", DisplayName: "Control Exposure", Role: "member", Salt: make([]byte, 16), Digest: make([]byte, 32), Iterations: 1}
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	other := identity.Credential{UserID: "user-control-other", Username: "control.other", DisplayName: "Other", Role: "member", Salt: make([]byte, 16), Digest: make([]byte, 32), Iterations: 1}
	if _, err := database.CreateUser(ctx, other, false); err != nil {
		t.Fatal(err)
	}
	device := Device{ID: "exposure-private-device", Name: "Private Device Name", PublicKey: []byte("private-device-public-key")}
	if _, err := database.AuthorizeDevice(ctx, device, "", true); err != nil {
		t.Fatal(err)
	}
	group, err := database.CreateDeviceGroup(ctx, "Private Group Name", "", owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserDeviceAccess(ctx, member.UserID, device.ID, AccessControl, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserGroupAccess(ctx, member.UserID, group.ID, AccessView, owner.UserID); err != nil {
		t.Fatal(err)
	}
	for index, status := range []string{"active", "revoked"} {
		viewer := ViewerIdentity{ID: "viewer-private-" + status, Name: "Private Viewer " + status, PublicKey: make([]byte, 32)}
		viewer.PublicKey[0] = byte(index + 1)
		if _, _, err := database.RegisterViewerIdentityForUser(ctx, member.UserID, viewer); err != nil {
			t.Fatal(err)
		}
		if status == "revoked" {
			if changed, err := database.RevokeViewerIdentityForUser(ctx, member.UserID, viewer.ID); err != nil || !changed {
				t.Fatalf("revoke changed=%v err=%v", changed, err)
			}
		}
	}
	otherViewer := ViewerIdentity{ID: "viewer-private-other", Name: "Other Private Viewer", PublicKey: make([]byte, 32)}
	otherViewer.PublicKey[0] = 9
	if _, _, err := database.RegisterViewerIdentityForUser(ctx, other.UserID, otherViewer); err != nil {
		t.Fatal(err)
	}

	exposure, err := database.AccountControlExposure(ctx, member.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if exposure.Role != "member" || exposure.ActiveViewerIdentities != 1 || exposure.RevokedViewerIdentities != 1 ||
		exposure.DirectViewGrants != 0 || exposure.DirectControlGrants != 1 || exposure.GroupViewGrants != 1 || exposure.GroupControlGrants != 0 {
		t.Fatalf("unexpected account control exposure: %+v", exposure)
	}
	if _, err := database.UpdateUser(ctx, member.UserID, member.DisplayName, "auditor", false); err != nil {
		t.Fatal(err)
	}
	auditorExposure, err := database.AccountControlExposure(ctx, member.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if auditorExposure.Role != "auditor" || auditorExposure.DirectViewGrants != 1 || auditorExposure.DirectControlGrants != 0 ||
		auditorExposure.GroupViewGrants != 1 || auditorExposure.GroupControlGrants != 0 {
		t.Fatalf("auditor exposure did not apply the effective view cap: %+v", auditorExposure)
	}
	ownerExposure, err := database.AccountControlExposure(ctx, owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if ownerExposure.Role != "owner" || ownerExposure.ActiveViewerIdentities != 0 || ownerExposure.DirectControlGrants != 0 {
		t.Fatalf("unexpected owner exposure: %+v", ownerExposure)
	}
}

func TestAccountControlExposureRejectsInactiveOrUnknownAccount(t *testing.T) {
	ctx := context.Background()
	database, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner := identity.Credential{UserID: "owner", Username: "local-admin", DisplayName: "Owner", Role: "owner", Salt: make([]byte, 16), Digest: make([]byte, 32), Iterations: 1}
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	disabled := identity.Credential{UserID: "user-control-disabled", Username: "control.disabled", DisplayName: "Disabled", Role: "member", Salt: make([]byte, 16), Digest: make([]byte, 32), Iterations: 1}
	if _, err := database.CreateUser(ctx, disabled, true); err != nil {
		t.Fatal(err)
	}
	for _, userID := range []string{"", "user-missing", disabled.UserID} {
		if _, err := database.AccountControlExposure(ctx, userID); err == nil {
			t.Fatalf("account %q unexpectedly produced control exposure", userID)
		}
	}
}
