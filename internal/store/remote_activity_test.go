package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/remoteactivity"
)

func TestListRemoteActivityScopesByCurrentGrantAndMinimizesAuditData(t *testing.T) {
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
	member, _ := identity.DeriveCredential("user-remote-activity-member", "remote.member", "Remote Member", "member", "correct horse battery staple")
	other, _ := identity.DeriveCredential("user-remote-activity-other", "remote.other", "Remote Other", "member", "correct horse battery staple")
	for _, credential := range []identity.Credential{member, other} {
		if _, err := database.CreateUser(ctx, credential, false); err != nil {
			t.Fatal(err)
		}
	}
	registerDevice := func(id, name string) {
		if _, err := database.AuthorizeDevice(ctx, Device{ID: id, Name: name, Platform: "darwin", Version: "test", PublicKey: make([]byte, 32)}, "", true); err != nil {
			t.Fatal(err)
		}
	}
	registerDevice("visible-host", "主机原名")
	registerDevice("hidden-host", "不可见主机")
	if _, err := database.UpdateDeviceSettings(ctx, "visible-host", DeviceSettings{Alias: "工作室电脑"}); err != nil {
		t.Fatal(err)
	}
	registerViewer := func(userID, id string, marker byte) {
		key := make([]byte, 32)
		for index := range key {
			key[index] = marker
		}
		if _, _, err := database.RegisterViewerIdentityForUser(ctx, userID, ViewerIdentity{ID: id, Name: "不得出现在响应中的控制端名称", PublicKey: key}); err != nil {
			t.Fatal(err)
		}
	}
	registerViewer(member.UserID, "member-viewer", 1)
	registerViewer(other.UserID, "other-viewer", 2)

	base := time.Date(2026, 7, 22, 16, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return base.Add(-10 * time.Minute) }
	if err := database.SetUserDeviceAccess(ctx, member.UserID, "visible-host", AccessView, owner.UserID); err != nil {
		t.Fatal(err)
	}
	database.now = func() time.Time { return base }
	record := func(event AuditEvent) {
		event.RemoteIP = "203.0.113.91"
		if err := database.RecordAudit(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	metadata := func(sessionID, authorization, mode string, guest bool, capabilities []string) map[string]any {
		return map[string]any{
			"sessionId": sessionID, "authorization": authorization, "mode": mode, "guest": guest,
			"capabilities": capabilities, "viewerId": "private-viewer", "viewerName": "private-name",
		}
	}
	record(AuditEvent{OccurredAt: base, ActorType: "viewer", ActorID: "unknown-viewer", Action: "session.authorize", TargetType: "device", TargetID: "visible-host", Outcome: "denied", Metadata: metadata("", protocol.AuthorizationAssistance, "control", false, nil)})
	record(AuditEvent{OccurredAt: base.Add(-time.Minute), ActorType: "viewer", ActorID: "member-viewer", Action: "session.end", TargetType: "device", TargetID: "visible-host", Outcome: "success", Metadata: metadata("session-self", protocol.AuthorizationDeviceTrust, "watch", false, protocol.AssistanceCapabilities(false))})
	record(AuditEvent{OccurredAt: base.Add(-2 * time.Minute), ActorType: "viewer", ActorID: "member-viewer", Action: "session.start", TargetType: "device", TargetID: "visible-host", Outcome: "success", Metadata: metadata("session-self", protocol.AuthorizationDeviceTrust, "watch", false, protocol.AssistanceCapabilities(false))})
	record(AuditEvent{OccurredAt: base.Add(-3 * time.Minute), ActorType: "viewer", ActorID: "other-viewer", Action: "session.start", TargetType: "device", TargetID: "visible-host", Outcome: "success", Metadata: metadata("session-other", protocol.AuthorizationAssistance, "control", false, protocol.AssistanceCapabilities(true))})
	record(AuditEvent{OccurredAt: base.Add(-4 * time.Minute), ActorType: "viewer", ActorID: "guest-viewer", Action: "session.start", TargetType: "device", TargetID: "visible-host", Outcome: "success", Metadata: metadata("session-guest", protocol.AuthorizationAssistance, "watch", true, protocol.AssistanceCapabilities(false))})
	record(AuditEvent{OccurredAt: base.Add(-5 * time.Minute), ActorType: "viewer", ActorID: "member-viewer", Action: "session.start", TargetType: "device", TargetID: "hidden-host", Outcome: "success", Metadata: metadata("hidden-session", protocol.AuthorizationDeviceTrust, "watch", false, protocol.AssistanceCapabilities(false))})
	record(AuditEvent{OccurredAt: base.Add(-20 * time.Minute), ActorType: "viewer", ActorID: "member-viewer", Action: "session.start", TargetType: "device", TargetID: "visible-host", Outcome: "success", Metadata: metadata("before-grant", protocol.AuthorizationDeviceTrust, "watch", false, protocol.AssistanceCapabilities(false))})

	items, err := database.ListRemoteActivity(ctx, member.UserID, 6)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 4 {
		t.Fatalf("items=%+v", items)
	}
	if items[0].Kind != remoteactivity.KindAttempt || items[0].ControllerRelation != "unassigned_controller" || items[0].DeviceName != "工作室电脑" {
		t.Fatalf("denied attempt=%+v", items[0])
	}
	if items[1].ControllerRelation != "self" || items[1].EndedAt == nil || items[1].EndedAt.Unix() != base.Add(-time.Minute).Unix() {
		t.Fatalf("self session=%+v", items[1])
	}
	if items[2].ControllerRelation != "other_account" || items[3].ControllerRelation != "guest" {
		t.Fatalf("relations=%+v", items)
	}
	for _, item := range items {
		if item.DeviceName == "不可见主机" {
			t.Fatalf("out-of-scope device leaked: %+v", item)
		}
	}
	if changed, err := database.RemoveUserDeviceAccess(ctx, member.UserID, "visible-host"); err != nil || !changed {
		t.Fatalf("remove scope changed=%t err=%v", changed, err)
	}
	items, err = database.ListRemoteActivity(ctx, member.UserID, 6)
	if err != nil || len(items) != 0 {
		t.Fatalf("revoked scope items=%+v err=%v", items, err)
	}
}

func TestListRemoteActivityGroupScopeStartsAtLatestGrantBoundary(t *testing.T) {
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
	member, _ := identity.DeriveCredential("user-remote-activity-group", "remote.group", "Remote Group Member", "member", "correct horse battery staple")
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeDevice(ctx, Device{ID: "group-host", Name: "Group Host", Platform: "linux", Version: "test", PublicKey: make([]byte, 32)}, "", true); err != nil {
		t.Fatal(err)
	}

	base := time.Date(2026, 7, 22, 17, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return base.Add(-20 * time.Minute) }
	group, err := database.CreateDeviceGroup(ctx, "Remote Activity Group", "", owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
	database.now = func() time.Time { return base.Add(-10 * time.Minute) }
	if err := database.SetUserGroupAccess(ctx, member.UserID, group.ID, AccessView, owner.UserID); err != nil {
		t.Fatal(err)
	}
	database.now = func() time.Time { return base.Add(-5 * time.Minute) }
	if changed, err := database.SetDeviceGroupMembership(ctx, group.ID, "group-host", owner.UserID, true); err != nil || !changed {
		t.Fatalf("add group membership changed=%t err=%v", changed, err)
	}

	metadata := map[string]any{
		"sessionId": "group-visible-session", "authorization": protocol.AuthorizationDeviceTrust,
		"mode": "watch", "guest": false, "capabilities": protocol.AssistanceCapabilities(false),
	}
	if err := database.RecordAudit(ctx, AuditEvent{OccurredAt: base.Add(-4 * time.Minute), ActorType: "viewer", ActorID: "group-viewer", Action: "session.start", TargetType: "device", TargetID: "group-host", Outcome: "success", Metadata: metadata}); err != nil {
		t.Fatal(err)
	}
	metadata["sessionId"] = "before-group-membership"
	if err := database.RecordAudit(ctx, AuditEvent{OccurredAt: base.Add(-7 * time.Minute), ActorType: "viewer", ActorID: "group-viewer", Action: "session.start", TargetType: "device", TargetID: "group-host", Outcome: "success", Metadata: metadata}); err != nil {
		t.Fatal(err)
	}

	items, err := database.ListRemoteActivity(ctx, member.UserID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || !items[0].OccurredAt.Equal(base.Add(-4*time.Minute)) {
		t.Fatalf("group-scoped items=%+v", items)
	}
	if changed, err := database.SetDeviceGroupMembership(ctx, group.ID, "group-host", owner.UserID, false); err != nil || !changed {
		t.Fatalf("remove group membership changed=%t err=%v", changed, err)
	}
	items, err = database.ListRemoteActivity(ctx, member.UserID, 20)
	if err != nil || len(items) != 0 {
		t.Fatalf("removed group membership items=%+v err=%v", items, err)
	}
}

func TestListRemoteActivityRejectsInvalidSubjectsBoundsAndCorruptMetadata(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeDevice(ctx, Device{ID: "corrupt-host", Name: "Corrupt Host", Platform: "linux", Version: "test", PublicKey: make([]byte, 32)}, "", true); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `INSERT INTO audit_events(id, occurred_at, actor_type, actor_id, action, target_type, target_id, outcome, remote_ip, metadata_json)
		VALUES('corrupt-remote-activity', ?, 'viewer', 'unknown', 'session.start', 'device', 'corrupt-host', 'success', '', '{')`, time.Now().UTC().Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ListRemoteActivity(ctx, owner.UserID, 20); err == nil {
		t.Fatal("corrupt metadata was accepted")
	}
	if _, err := database.ListRemoteActivity(ctx, "missing", 20); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("missing user err=%v", err)
	}
	if _, err := database.ListRemoteActivity(ctx, owner.UserID, 0); !errors.Is(err, ErrRemoteActivityQuery) {
		t.Fatalf("zero limit err=%v", err)
	}
	if _, err := database.ListRemoteActivity(ctx, owner.UserID, remoteactivity.MaxEvents+2); !errors.Is(err, ErrRemoteActivityQuery) {
		t.Fatalf("large limit err=%v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ListRemoteActivity(ctx, owner.UserID, 20); err == nil || errors.Is(err, ErrAccessDenied) {
		t.Fatalf("closed database err=%v", err)
	}
}
