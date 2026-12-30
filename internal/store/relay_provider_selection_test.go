package store

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestRelayProviderSelectionPersistsCASAndBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "openfield.db")
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	database.now = func() time.Time { return time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC) }
	ctx := context.Background()
	if _, _, err := database.EnsureInstance(ctx, "OpenFieldRemote"); err != nil {
		t.Fatal(err)
	}
	available := []string{"primary", "standby"}
	selection, err := database.EnsureRelayProviderSelection(ctx, available, "primary")
	if err != nil || selection != (RelayProviderSelection{ProviderID: "primary", Revision: 1}) {
		t.Fatalf("initial selection=%+v err=%v", selection, err)
	}
	selection, changed, err := database.CompareAndSwapRelayProviderSelectionWithAudit(ctx, available, "standby", 1, "owner-user", "127.0.0.1", "instance-1")
	if err != nil || !changed || selection != (RelayProviderSelection{ProviderID: "standby", Revision: 2}) {
		t.Fatalf("changed selection=%+v changed=%v err=%v", selection, changed, err)
	}
	selection, changed, err = database.CompareAndSwapRelayProviderSelectionWithAudit(ctx, available, "standby", 2, "owner-user", "127.0.0.1", "instance-1")
	if err != nil || changed || selection.Revision != 2 {
		t.Fatalf("idempotent selection=%+v changed=%v err=%v", selection, changed, err)
	}
	if _, _, err := database.CompareAndSwapRelayProviderSelection(ctx, available, "primary", 1, "owner-user"); !errors.Is(err, ErrRelayProviderSelectionConflict) {
		t.Fatalf("stale selection err=%v", err)
	}
	if _, _, err := database.CompareAndSwapRelayProviderSelection(ctx, available, "missing", 2, "owner-user"); !errors.Is(err, ErrRelayProviderSelectionUnavailable) {
		t.Fatalf("unknown selection err=%v", err)
	}
	audits, err := database.ListAudit(ctx, 10)
	if err != nil || len(audits) != 2 {
		t.Fatalf("selection audits=%+v err=%v", audits, err)
	}
	changedAudits := 0
	for _, event := range audits {
		if event.ActorType != "user" || event.ActorID != "owner-user" || event.Action != "provider.relay_selection" ||
			event.TargetType != "instance" || event.TargetID != "instance-1" || event.Outcome != "success" ||
			event.RemoteIP != "127.0.0.1" || len(event.Metadata) != 2 || event.Metadata["revision"] != float64(2) {
			t.Fatalf("selection audit=%+v", event)
		}
		if value, ok := event.Metadata["changed"].(bool); !ok {
			t.Fatalf("selection audit changed=%#v", event.Metadata["changed"])
		} else if value {
			changedAudits++
		}
	}
	if changedAudits != 1 {
		t.Fatalf("changed selection audits=%d", changedAudits)
	}
	backup := filepath.Join(t.TempDir(), "backup.db")
	if _, err := database.Backup(ctx, backup); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if selection, err := reopened.EnsureRelayProviderSelection(ctx, available, "primary"); err != nil || selection.ProviderID != "standby" || selection.Revision != 2 {
		t.Fatalf("reopened selection=%+v err=%v", selection, err)
	}
	if _, err := reopened.EnsureRelayProviderSelection(ctx, []string{"primary"}, "primary"); !errors.Is(err, ErrRelayProviderSelectionUnavailable) {
		t.Fatalf("removed active selection err=%v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}

	backupStore, err := Open(backup)
	if err != nil {
		t.Fatal(err)
	}
	defer backupStore.Close()
	if selection, err := backupStore.EnsureRelayProviderSelection(ctx, available, "primary"); err != nil || selection.ProviderID != "standby" || selection.Revision != 2 {
		t.Fatalf("backup selection=%+v err=%v", selection, err)
	}
}

func TestRelayProviderSelectionAuditFailureRollsBackCAS(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	available := []string{"primary", "standby"}
	if _, err := database.EnsureRelayProviderSelection(ctx, available, "primary"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `CREATE TRIGGER reject_relay_selection_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='provider.relay_selection' BEGIN SELECT RAISE(ABORT, 'audit rejected'); END`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.CompareAndSwapRelayProviderSelectionWithAudit(
		ctx, available, "standby", 1, "owner-user", "127.0.0.1", "instance-1",
	); err == nil {
		t.Fatal("selection succeeded without its required audit")
	}
	selection, err := database.EnsureRelayProviderSelection(ctx, available, "primary")
	if err != nil || selection != (RelayProviderSelection{ProviderID: "primary", Revision: 1}) {
		t.Fatalf("selection after audit rollback=%+v err=%v", selection, err)
	}
}

func TestRelayProviderSelectionConcurrentCASHasOneWinner(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	available := []string{"primary", "secondary", "standby"}
	if _, err := database.EnsureRelayProviderSelection(context.Background(), available, "primary"); err != nil {
		t.Fatal(err)
	}
	targets := []string{"secondary", "standby"}
	errorsByTarget := make([]error, len(targets))
	var wait sync.WaitGroup
	for index, target := range targets {
		wait.Add(1)
		go func(index int, target string) {
			defer wait.Done()
			_, _, errorsByTarget[index] = database.CompareAndSwapRelayProviderSelection(
				context.Background(), available, target, 1, "owner-user",
			)
		}(index, target)
	}
	wait.Wait()
	successes, conflicts := 0, 0
	for _, err := range errorsByTarget {
		if err == nil {
			successes++
		} else if errors.Is(err, ErrRelayProviderSelectionConflict) {
			conflicts++
		} else {
			t.Fatalf("unexpected CAS error: %v", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("successes=%d conflicts=%d errors=%+v", successes, conflicts, errorsByTarget)
	}
}

func TestRelayProviderSelectionRejectsMalformedInputsAndStoredState(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	invalidSets := [][]string{nil, {"standby", "primary"}, {"primary", "primary"}, {"Primary"}}
	for _, available := range invalidSets {
		if _, err := database.EnsureRelayProviderSelection(ctx, available, "primary"); !errors.Is(err, ErrRelayProviderSelectionUnavailable) {
			t.Errorf("available=%+v err=%v", available, err)
		}
	}
	available := []string{"primary", "standby"}
	if _, err := database.EnsureRelayProviderSelection(ctx, available, "primary"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.CompareAndSwapRelayProviderSelection(ctx, available, "standby", 1, " owner "); !errors.Is(err, ErrRelayProviderSelectionUnavailable) {
		t.Fatalf("invalid actor err=%v", err)
	}
	if _, _, err := database.CompareAndSwapRelayProviderSelectionWithAudit(ctx, available, "standby", 1, "owner", "", " bad "); !errors.Is(err, ErrRelayProviderSelectionUnavailable) {
		t.Fatalf("invalid audit target err=%v", err)
	}
	if _, err := database.db.ExecContext(ctx, `UPDATE relay_provider_selections SET updated_by=' '`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.EnsureRelayProviderSelection(ctx, available, "primary"); !errors.Is(err, ErrRelayProviderSelectionUnavailable) {
		t.Fatalf("malformed stored selection err=%v", err)
	}
}

func TestRelayProviderSelectionOfflineInspectionRepairAuditAndBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "openfield.db")
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, _, err := database.EnsureInstance(ctx, "OpenFieldRemote"); err != nil {
		t.Fatal(err)
	}
	database.now = func() time.Time { return time.Date(2026, 7, 30, 8, 0, 0, 0, time.UTC) }
	if selection, err := database.EnsureRelayProviderSelection(ctx, []string{"legacy", "primary"}, "legacy"); err != nil ||
		selection != (RelayProviderSelection{ProviderID: "legacy", Revision: 1}) {
		t.Fatalf("initial selection=%+v err=%v", selection, err)
	}
	currentPool := []string{"primary", "standby"}
	inspection, err := database.InspectRelayProviderSelection(ctx, currentPool)
	if err != nil || inspection.Available || inspection.ProviderID != "legacy" || inspection.Revision != 1 {
		t.Fatalf("removed inspection=%+v err=%v", inspection, err)
	}
	next, err := database.RepairRemovedRelayProviderSelection(ctx, currentPool, "standby", "legacy", 1)
	if err != nil || next != (RelayProviderSelection{ProviderID: "standby", Revision: 2}) {
		t.Fatalf("repair selection=%+v err=%v", next, err)
	}
	inspection, err = database.InspectRelayProviderSelection(ctx, currentPool)
	if err != nil || !inspection.Available || inspection.ProviderID != "standby" || inspection.Revision != 2 {
		t.Fatalf("ready inspection=%+v err=%v", inspection, err)
	}
	audits, err := database.ListAudit(ctx, 10)
	if err != nil || len(audits) != 1 {
		t.Fatalf("repair audits=%+v err=%v", audits, err)
	}
	event := audits[0]
	if event.ActorType != "system" || event.ActorID != relayProviderSelectionRepairActor ||
		event.Action != relayProviderSelectionRepairAction || event.TargetType != "instance" ||
		event.TargetID != "default" || event.Outcome != "success" || event.RemoteIP != "" || len(event.Metadata) != 3 ||
		event.Metadata["changed"] != true || event.Metadata["reason"] != "removed_active" ||
		event.Metadata["revision"] != float64(2) {
		t.Fatalf("repair audit=%+v", event)
	}
	if _, leaked := event.Metadata["providerId"]; leaked {
		t.Fatalf("repair audit leaked provider: %+v", event.Metadata)
	}
	backup := filepath.Join(t.TempDir(), "backup.db")
	if _, err := database.Backup(ctx, backup); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []string{path, backup} {
		reopened, err := Open(candidate)
		if err != nil {
			t.Fatal(err)
		}
		inspection, inspectErr := reopened.InspectRelayProviderSelection(ctx, currentPool)
		closeErr := reopened.Close()
		if inspectErr != nil || closeErr != nil || !inspection.Available || inspection.ProviderID != "standby" || inspection.Revision != 2 {
			t.Fatalf("reopened %s inspection=%+v inspectErr=%v closeErr=%v", candidate, inspection, inspectErr, closeErr)
		}
	}
}

func TestRelayProviderSelectionOfflineRepairRejectsBypassConflictAndMalformedState(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	if _, _, err := database.EnsureInstance(ctx, "OpenFieldRemote"); err != nil {
		t.Fatal(err)
	}
	oldPool := []string{"legacy", "primary"}
	if _, err := database.EnsureRelayProviderSelection(ctx, oldPool, "legacy"); err != nil {
		t.Fatal(err)
	}
	currentPool := []string{"primary", "standby"}
	for name, call := range map[string]func() error{
		"wrong current": func() error {
			_, err := database.RepairRemovedRelayProviderSelection(ctx, currentPool, "primary", "other", 1)
			return err
		},
		"wrong revision": func() error {
			_, err := database.RepairRemovedRelayProviderSelection(ctx, currentPool, "primary", "legacy", 2)
			return err
		},
	} {
		if err := call(); !errors.Is(err, ErrRelayProviderSelectionConflict) {
			t.Fatalf("%s err=%v", name, err)
		}
	}
	if _, err := database.RepairRemovedRelayProviderSelection(ctx, currentPool, "missing", "legacy", 1); !errors.Is(err, ErrRelayProviderSelectionUnavailable) {
		t.Fatalf("missing target err=%v", err)
	}
	if _, err := database.RepairRemovedRelayProviderSelection(ctx, oldPool, "primary", "legacy", 1); !errors.Is(err, ErrRelayProviderSelectionUnavailable) {
		t.Fatalf("online bypass err=%v", err)
	}
	if _, err := database.db.ExecContext(ctx, `UPDATE relay_provider_selections SET revision=?`, relayProviderSelectionMaximumRevision); err != nil {
		t.Fatal(err)
	}
	if _, err := database.RepairRemovedRelayProviderSelection(ctx, currentPool, "primary", "legacy", relayProviderSelectionMaximumRevision); !errors.Is(err, ErrRelayProviderSelectionUnavailable) {
		t.Fatalf("maximum revision err=%v", err)
	}
	if _, err := database.db.ExecContext(ctx, `UPDATE relay_provider_selections SET updated_by=' '`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.InspectRelayProviderSelection(ctx, currentPool); !errors.Is(err, ErrRelayProviderSelectionUnavailable) {
		t.Fatalf("malformed inspection err=%v", err)
	}
}

func TestRelayProviderSelectionOfflineRepairAuditFailureRollsBack(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	if _, _, err := database.EnsureInstance(ctx, "OpenFieldRemote"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.EnsureRelayProviderSelection(ctx, []string{"legacy", "primary"}, "legacy"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `CREATE TRIGGER reject_relay_selection_repair_audit BEFORE INSERT ON audit_events
		WHEN NEW.action='provider.relay_selection_repair' BEGIN SELECT RAISE(ABORT, 'audit rejected'); END`); err != nil {
		t.Fatal(err)
	}
	currentPool := []string{"primary", "standby"}
	if _, err := database.RepairRemovedRelayProviderSelection(ctx, currentPool, "primary", "legacy", 1); err == nil {
		t.Fatal("offline repair succeeded without its required audit")
	}
	inspection, err := database.InspectRelayProviderSelection(ctx, currentPool)
	if err != nil || inspection.Available || inspection.ProviderID != "legacy" || inspection.Revision != 1 {
		t.Fatalf("selection after audit rollback=%+v err=%v", inspection, err)
	}
}

func TestRelayProviderSelectionOfflineInspectionDoesNotCreateMissingState(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	if _, _, err := database.EnsureInstance(ctx, "OpenFieldRemote"); err != nil {
		t.Fatal(err)
	}
	available := []string{"primary", "standby"}
	if _, err := database.InspectRelayProviderSelection(ctx, available); !errors.Is(err, ErrRelayProviderSelectionUnavailable) {
		t.Fatalf("missing inspection err=%v", err)
	}
	if _, err := database.RepairRemovedRelayProviderSelection(ctx, available, "primary", "legacy", 1); !errors.Is(err, ErrRelayProviderSelectionUnavailable) {
		t.Fatalf("missing repair err=%v", err)
	}
	var selections, audits int
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM relay_provider_selections`).Scan(&selections); err != nil {
		t.Fatal(err)
	}
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events`).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if selections != 0 || audits != 0 {
		t.Fatalf("inspection created state selections=%d audits=%d", selections, audits)
	}
}
