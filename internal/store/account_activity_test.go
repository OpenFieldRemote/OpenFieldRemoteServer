package store

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestListAccountAuditActionsIsExactAndDataMinimized(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, err := identity.DeriveOwnerCredential("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	member, err := identity.DeriveCredential("user-account-activity-member", "activity.member", "Activity Member", "member", "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	record := func(event AuditEvent) {
		event.RemoteIP = "203.0.113.90"
		event.Metadata = map[string]any{"sessionId": "secret-session", "credentialId": "secret-credential"}
		if err := database.RecordAudit(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	record(AuditEvent{OccurredAt: now, ActorType: "user", ActorID: member.UserID, Action: "auth.login", TargetType: "instance", TargetID: "default", Outcome: "success"})
	record(AuditEvent{OccurredAt: now.Add(-time.Minute), ActorType: "user", ActorID: owner.UserID, Action: "team.user.security_reset_create", TargetType: "user", TargetID: member.UserID, Outcome: "success"})
	record(AuditEvent{OccurredAt: now.Add(-2 * time.Minute), ActorType: "user", ActorID: member.UserID, Action: "device.connect", TargetType: "device", TargetID: "hidden-device", Outcome: "success"})
	record(AuditEvent{OccurredAt: now.Add(-3 * time.Minute), ActorType: "user", ActorID: owner.UserID, Action: "auth.login", TargetType: "instance", TargetID: "default", Outcome: "success"})
	record(AuditEvent{OccurredAt: now.Add(-4 * time.Minute), ActorType: "user", ActorID: member.UserID, Action: "team.user.security_reset_create", TargetType: "user", TargetID: owner.UserID, Outcome: "success"})

	items, err := database.ListAccountAuditActions(ctx, member.UserID, []string{"auth.login"}, []string{"team.user.security_reset_create"}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[0].Action != "auth.login" || items[1].Action != "team.user.security_reset_create" ||
		!items[0].NewSinceReview || !items[1].NewSinceReview {
		t.Fatalf("items=%+v", items)
	}
	typeOfItem := reflect.TypeOf(AccountAuditAction{})
	wantFields := []string{"OccurredAt", "Action", "Outcome", "NewSinceReview"}
	if typeOfItem.NumField() != len(wantFields) {
		t.Fatalf("account activity fact fields=%d", typeOfItem.NumField())
	}
	for index, name := range wantFields {
		if typeOfItem.Field(index).Name != name {
			t.Fatalf("account activity fact field[%d]=%s", index, typeOfItem.Field(index).Name)
		}
	}
}

func TestListAccountAuditActionsRejectsInvalidOrUnavailableSubjects(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, err := identity.DeriveOwnerCredential("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ListAccountAuditActions(ctx, owner.UserID, nil, []string{"team.user.update"}, 20); !errors.Is(err, ErrAccountActivityQuery) {
		t.Fatalf("empty actions err=%v", err)
	}
	if _, err := database.ListAccountAuditActions(ctx, owner.UserID, []string{"auth.login"}, []string{"auth.login"}, 20); !errors.Is(err, ErrAccountActivityQuery) {
		t.Fatalf("duplicate actions err=%v", err)
	}
	if _, err := database.ListAccountAuditActions(ctx, "missing", []string{"auth.login"}, []string{"team.user.update"}, 20); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("missing user err=%v", err)
	}
}
