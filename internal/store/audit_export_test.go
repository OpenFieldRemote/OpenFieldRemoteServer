package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestAuditExportIsFilteredBoundedChronologicalAndLossless(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	base := time.Date(2026, 7, 20, 1, 2, 3, 0, time.UTC)
	for index := 0; index < 4; index++ {
		if err := database.RecordAudit(ctx, AuditEvent{
			ID: "audit-export-" + string(rune('a'+index)), OccurredAt: base.Add(time.Duration(index) * time.Minute),
			ActorType: "user", ActorID: "owner", Action: "test.export", TargetType: "instance", TargetID: "default",
			Outcome: "success", RemoteIP: "192.0.2.10", Metadata: map[string]any{"sequence": float64(index)},
		}); err != nil {
			t.Fatal(err)
		}
	}
	from, until := base.Add(time.Minute), base.Add(4*time.Minute)
	result, err := database.ExportAudit(ctx, AuditExportQuery{From: &from, Until: &until, Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Truncated || len(result.Events) != 2 || result.Events[0].ID != "audit-export-c" || result.Events[1].ID != "audit-export-d" {
		t.Fatalf("bounded result=%+v", result)
	}
	if result.Events[0].RemoteIP != "192.0.2.10" || result.Events[0].Metadata["sequence"] != float64(2) {
		t.Fatalf("global details were not preserved: %+v", result.Events[0])
	}
	result, err = database.ExportAudit(ctx, AuditExportQuery{From: &from, Until: &until, Limit: 3})
	if err != nil || result.Truncated || len(result.Events) != 3 || result.Events[0].ID != "audit-export-b" || result.Events[2].ID != "audit-export-d" {
		t.Fatalf("full result=%+v err=%v", result, err)
	}
	if _, err := database.ExportAudit(ctx, AuditExportQuery{From: &until, Until: &from, Limit: 1}); !errors.Is(err, ErrAuditExportQueryInvalid) {
		t.Fatalf("reverse range err=%v", err)
	}
	if _, err := database.ExportAudit(ctx, AuditExportQuery{Limit: MaxAuditExportEvents + 1}); !errors.Is(err, ErrAuditExportQueryInvalid) {
		t.Fatalf("oversize limit err=%v", err)
	}
	fractionalFrom := base.Add(500 * time.Millisecond)
	result, err = database.ExportAudit(ctx, AuditExportQuery{From: &fractionalFrom, Until: &until, Limit: 10})
	if err != nil || len(result.Events) != 3 || result.Events[0].ID != "audit-export-b" {
		t.Fatalf("fractional from result=%+v err=%v", result, err)
	}
}

func TestScopedAuditExportReusesCurrentScopeAndRedaction(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("owner audit export password")
	member, _ := identity.DeriveCredential("user-audit-export-member", "audit.export.member", "Audit Export Member", "member", "member audit export password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	device := Device{ID: "audit-export-device", Name: "Audit Export Device", PublicKey: []byte("audit-export-device-key")}
	if _, err := database.AuthorizeDevice(ctx, device, "", true); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserDeviceAccess(ctx, member.UserID, device.ID, AccessView, owner.UserID); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 7, 20, 2, 0, 0, 0, time.UTC)
	for _, event := range []AuditEvent{
		{ID: "audit-scoped-own", OccurredAt: base, ActorType: "user", ActorID: member.UserID, Action: "member.own", TargetType: "account", TargetID: member.UserID, Outcome: "success", RemoteIP: "203.0.113.1", Metadata: map[string]any{"secret": "own"}},
		{ID: "audit-scoped-device", OccurredAt: base.Add(time.Minute), ActorType: "viewer", ActorID: "viewer-other", Action: "device.shared", TargetType: "device", TargetID: device.ID, Outcome: "success", RemoteIP: "203.0.113.2", Metadata: map[string]any{"sessionId": "private"}},
		{ID: "audit-scoped-global", OccurredAt: base.Add(2 * time.Minute), ActorType: "user", ActorID: owner.UserID, Action: "global.only", TargetType: "enrollment_token", TargetID: "enroll-private", Outcome: "success", RemoteIP: "203.0.113.3"},
	} {
		if err := database.RecordAudit(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	until := base.Add(3 * time.Minute)
	result, err := database.ExportAuditForUser(ctx, member.UserID, AuditExportQuery{Until: &until, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if result.Truncated || len(result.Events) != 2 || result.Events[0].ID != "audit-scoped-own" || result.Events[1].ID != "audit-scoped-device" {
		t.Fatalf("scoped result=%+v", result)
	}
	for _, event := range result.Events {
		if event.RemoteIP != "" || event.Metadata != nil {
			t.Fatalf("scoped export leaked details: %+v", event)
		}
	}
	if result.Events[0].ActorID != member.UserID || result.Events[1].ActorID != "" {
		t.Fatalf("scoped actors=%+v", result.Events)
	}
}
