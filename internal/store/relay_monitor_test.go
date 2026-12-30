package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestRelayMonitorConfigHasExplicitBoundedBudgetAndTarget(t *testing.T) {
	valid := RelayMonitorConfig{Interval: 5 * time.Minute, DailyBudget: 288, SLOTargetBPS: 9900}
	if err := ValidateRelayMonitorConfig(valid); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []RelayMonitorConfig{
		{},
		{Interval: 5*time.Minute - time.Second, DailyBudget: 1, SLOTargetBPS: 9900},
		{Interval: 24*time.Hour + time.Second, DailyBudget: 1, SLOTargetBPS: 9900},
		{Interval: 5*time.Minute + time.Millisecond, DailyBudget: 1, SLOTargetBPS: 9900},
		{Interval: time.Hour, DailyBudget: 0, SLOTargetBPS: 9900},
		{Interval: time.Hour, DailyBudget: 289, SLOTargetBPS: 9900},
		{Interval: time.Hour, DailyBudget: 24, SLOTargetBPS: 8999},
		{Interval: time.Hour, DailyBudget: 24, SLOTargetBPS: 10001},
	} {
		if ValidateRelayMonitorConfig(invalid) == nil {
			t.Fatalf("invalid config accepted: %+v", invalid)
		}
	}
}

func TestRelayMonitorReservationBudgetSurvivesReopenAndCompletionIsOneTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "openfield.db")
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 29, 20, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	config := RelayMonitorConfig{Interval: time.Hour, DailyBudget: 2, SLOTargetBPS: 9900}
	first, err := database.ReserveRelayMonitorSample(context.Background(), 1, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteRelayMonitorSample(context.Background(), first, "passed", "complete"); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteRelayMonitorSample(context.Background(), first, "passed", "complete"); !errors.Is(err, ErrRelayMonitorSampleConflict) {
		t.Fatalf("replay err=%v", err)
	}
	second, err := database.ReserveRelayMonitorSample(context.Background(), 1, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteRelayMonitorSample(context.Background(), second, "failed", "allocation"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ReserveRelayMonitorSample(context.Background(), 1, config); !errors.Is(err, ErrRelayMonitorBudgetExhausted) {
		t.Fatalf("budget err=%v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	reopened.now = func() time.Time { return now }
	if _, err := reopened.ReserveRelayMonitorSample(context.Background(), 1, config); !errors.Is(err, ErrRelayMonitorBudgetExhausted) {
		t.Fatalf("reopened budget err=%v", err)
	}
	now = now.Add(24*time.Hour + time.Second)
	if _, err := reopened.ReserveRelayMonitorSample(context.Background(), 1, config); err != nil {
		t.Fatalf("renewed budget err=%v", err)
	}
}

func TestRelayMonitorExpiresInterruptedReservationAndKeepsItOutOfAvailability(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, 7, 29, 20, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	config := RelayMonitorConfig{Interval: time.Hour, DailyBudget: 24, SLOTargetBPS: 9900}
	if _, err := database.ReserveRelayMonitorSample(context.Background(), 3, config); err != nil {
		t.Fatal(err)
	}
	now = now.Add(relayMonitorReservationTimeout + time.Second)
	snapshot, err := database.RelayMonitorSnapshot(context.Background(), 3, config, RelayMonitorMaximumEvents)
	if err != nil {
		t.Fatal(err)
	}
	window := snapshot.Windows[0]
	if snapshot.BudgetUsed24H != 1 || window.Reservations != 1 || window.Pending != 0 || window.Suppressed != 1 ||
		window.Conclusive != 0 || window.AvailabilityBPS != 0 || window.SLOState != "insufficient" || len(snapshot.Events) != 1 ||
		snapshot.Events[0].Outcome != "suppressed" || snapshot.Events[0].Stage != "interrupted" {
		t.Fatalf("snapshot=%+v", snapshot)
	}
}

func TestRelayMonitorSnapshotSeparatesSourceRevisionAndRequiresCoverage(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	base := time.Date(2026, 7, 28, 21, 0, 0, 0, time.UTC)
	now := base
	database.now = func() time.Time { return now }
	config := RelayMonitorConfig{Interval: time.Hour, DailyBudget: 24, SLOTargetBPS: 9600}
	for index := 0; index < 20; index++ {
		now = base.Add(time.Duration(index) * time.Hour)
		id, err := database.ReserveRelayMonitorSample(context.Background(), 7, config)
		if err != nil {
			t.Fatal(err)
		}
		outcome, stage := "passed", "complete"
		if index == 19 {
			outcome, stage = "failed", "echo"
		}
		if err := database.CompleteRelayMonitorSample(context.Background(), id, outcome, stage); err != nil {
			t.Fatal(err)
		}
	}
	now = base.Add(20 * time.Hour)
	other, err := database.ReserveRelayMonitorSample(context.Background(), 8, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteRelayMonitorSample(context.Background(), other, "passed", "complete"); err != nil {
		t.Fatal(err)
	}
	snapshot, err := database.RelayMonitorSnapshot(context.Background(), 7, config, 5)
	if err != nil {
		t.Fatal(err)
	}
	window := snapshot.Windows[0]
	if snapshot.SourceRevision != 7 || snapshot.BudgetUsed24H != 21 || len(snapshot.Windows) != 3 || len(snapshot.Events) != 5 ||
		window.Hours != 24 || window.ExpectedSlots != 24 || window.Reservations != 20 || window.Passed != 19 || window.Failed != 1 ||
		window.Suppressed != 0 || window.Conclusive != 20 || window.AvailabilityBPS != 9500 || window.CoverageBPS != 8333 || window.SLOState != "missing" {
		t.Fatalf("snapshot=%+v", snapshot)
	}
	config.SLOTargetBPS = 9500
	meeting, err := database.RelayMonitorSnapshot(context.Background(), 7, config, RelayMonitorMaximumEvents)
	if err != nil {
		t.Fatal(err)
	}
	if meeting.Windows[0].SLOState != "meeting" {
		t.Fatalf("meeting=%+v", meeting.Windows[0])
	}
	otherSnapshot, err := database.RelayMonitorSnapshot(context.Background(), 8, config, RelayMonitorMaximumEvents)
	if err != nil {
		t.Fatal(err)
	}
	if otherSnapshot.Windows[0].Reservations != 1 || otherSnapshot.Windows[0].Passed != 1 || otherSnapshot.Windows[0].SLOState != "insufficient" {
		t.Fatalf("other=%+v", otherSnapshot)
	}
}

func TestRelayMonitorSnapshotSeparatesScheduleRevisionWithoutResettingBudget(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, 7, 29, 20, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	oldConfig := RelayMonitorConfig{Interval: time.Hour, DailyBudget: 24, SLOTargetBPS: 9900}
	oldID, err := database.ReserveRelayMonitorSample(context.Background(), 5, oldConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteRelayMonitorSample(context.Background(), oldID, "passed", "complete"); err != nil {
		t.Fatal(err)
	}
	newConfig := RelayMonitorConfig{Interval: 30 * time.Minute, DailyBudget: 48, SLOTargetBPS: 9900}
	newID, err := database.ReserveRelayMonitorSample(context.Background(), 5, newConfig)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteRelayMonitorSample(context.Background(), newID, "failed", "allocation"); err != nil {
		t.Fatal(err)
	}
	snapshot, err := database.RelayMonitorSnapshot(context.Background(), 5, newConfig, RelayMonitorMaximumEvents)
	if err != nil {
		t.Fatal(err)
	}
	window := snapshot.Windows[0]
	if snapshot.BudgetUsed24H != 2 || window.Reservations != 1 || window.Passed != 0 || window.Failed != 1 || len(snapshot.Events) != 1 ||
		snapshot.Events[0].Outcome != "failed" {
		t.Fatalf("new schedule snapshot=%+v", snapshot)
	}
	oldSnapshot, err := database.RelayMonitorSnapshot(context.Background(), 5, oldConfig, RelayMonitorMaximumEvents)
	if err != nil {
		t.Fatal(err)
	}
	if oldSnapshot.BudgetUsed24H != 2 || oldSnapshot.Windows[0].Reservations != 1 || oldSnapshot.Windows[0].Passed != 1 || len(oldSnapshot.Events) != 1 {
		t.Fatalf("old schedule snapshot=%+v", oldSnapshot)
	}
}

func TestRelayMonitorAlertStateMachineIsDurableDeduplicatedAndReadOnly(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	base := time.Date(2026, 7, 28, 20, 0, 0, 0, time.UTC)
	now := base
	database.now = func() time.Time { return now }
	config := RelayMonitorConfig{Interval: time.Hour, DailyBudget: 24, SLOTargetBPS: 9500}
	for index := 0; index < 20; index++ {
		now = base.Add(time.Duration(index) * time.Hour)
		id, err := database.ReserveRelayMonitorSample(context.Background(), 41, config)
		if err != nil {
			t.Fatal(err)
		}
		outcome, stage := "passed", "complete"
		if index == 19 {
			outcome, stage = "failed", "echo"
		}
		if err := database.CompleteRelayMonitorSample(context.Background(), id, outcome, stage); err != nil {
			t.Fatal(err)
		}
	}
	now = base.Add(20 * time.Hour)
	baseline, err := database.ReconcileRelayMonitorAlert(context.Background(), 41, config)
	if err != nil || baseline.CurrentSLOState != "meeting" || baseline.Active != nil || len(baseline.Recent) != 0 {
		t.Fatalf("meeting baseline=%+v err=%v", baseline, err)
	}
	config.SLOTargetBPS = 9600
	missing, err := database.ReconcileRelayMonitorAlert(context.Background(), 41, config)
	if err != nil || missing.CurrentSLOState != "missing" || missing.Active == nil || missing.Active.Kind != "slo_missing" || len(missing.Recent) != 1 {
		t.Fatalf("missing=%+v err=%v", missing, err)
	}
	duplicate, err := database.ReconcileRelayMonitorAlert(context.Background(), 41, config)
	if err != nil || len(duplicate.Recent) != 1 || duplicate.Active == nil || duplicate.Active.OpenedAt != missing.Active.OpenedAt {
		t.Fatalf("duplicate=%+v err=%v", duplicate, err)
	}
	config.SLOTargetBPS = 9500
	recovered, err := database.ReconcileRelayMonitorAlert(context.Background(), 41, config)
	if err != nil || recovered.CurrentSLOState != "meeting" || recovered.Active != nil || len(recovered.Recent) != 1 || recovered.Recent[0].Resolution != "meeting" {
		t.Fatalf("recovered=%+v err=%v", recovered, err)
	}
	config.SLOTargetBPS = 9600
	reopened, err := database.ReconcileRelayMonitorAlert(context.Background(), 41, config)
	if err != nil || reopened.CurrentSLOState != "missing" || reopened.Active == nil || len(reopened.Recent) != 2 || reopened.Recent[0].Status != "open" {
		t.Fatalf("reopened=%+v err=%v", reopened, err)
	}
	now = now.Add(25 * time.Hour)
	readOnly, err := database.RelayMonitorAlerts(context.Background(), 41, config, RelayMonitorMaximumAlerts)
	if err != nil || readOnly.CurrentSLOState != "missing" || readOnly.Active == nil || len(readOnly.Recent) != 2 {
		t.Fatalf("read-only snapshot=%+v err=%v", readOnly, err)
	}
	insufficient, err := database.ReconcileRelayMonitorAlert(context.Background(), 41, config)
	if err != nil || insufficient.CurrentSLOState != "insufficient" || insufficient.Active == nil ||
		insufficient.Active.Kind != "evidence_insufficient" || len(insufficient.Recent) != 3 {
		t.Fatalf("insufficient=%+v err=%v", insufficient, err)
	}
	resolutions := map[string]int{}
	for _, alert := range insufficient.Recent[1:] {
		resolutions[alert.Resolution]++
	}
	if resolutions["meeting"] != 1 || resolutions["superseded"] != 1 {
		t.Fatalf("insufficient resolutions=%v snapshot=%+v", resolutions, insufficient)
	}
	newSource, err := database.ReconcileRelayMonitorAlert(context.Background(), 42, config)
	if err != nil || newSource.CurrentSLOState != "insufficient" || newSource.Active != nil || len(newSource.Recent) != 0 {
		t.Fatalf("new source=%+v err=%v", newSource, err)
	}
	var sourceChanged int
	if err := database.db.QueryRow(`SELECT COUNT(*) FROM relay_monitor_alerts WHERE resolution='source_changed'`).Scan(&sourceChanged); err != nil || sourceChanged != 1 {
		t.Fatalf("source_changed=%d err=%v", sourceChanged, err)
	}
	var eventCount, openCount, resolvedCount int
	if err := database.db.QueryRow(`SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN event_kind='open' THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN event_kind='resolved' THEN 1 ELSE 0 END),0)
		FROM relay_monitor_alert_events`).Scan(&eventCount, &openCount, &resolvedCount); err != nil || eventCount != 6 || openCount != 3 || resolvedCount != 3 {
		t.Fatalf("alert events=%d open=%d resolved=%d err=%v", eventCount, openCount, resolvedCount, err)
	}
	var finalResolution, finalState string
	if err := database.db.QueryRow(`SELECT resolution, slo_state FROM relay_monitor_alert_events ORDER BY sequence DESC LIMIT 1`).
		Scan(&finalResolution, &finalState); err != nil || finalResolution != "source_changed" || finalState != "unknown" {
		t.Fatalf("final event resolution=%q state=%q err=%v", finalResolution, finalState, err)
	}
}

func TestRelayMonitorFirstMissingOpensAlertAndScheduleChangeIsNewScope(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	base := time.Date(2026, 7, 28, 20, 0, 0, 0, time.UTC)
	now := base
	database.now = func() time.Time { return now }
	config := RelayMonitorConfig{Interval: time.Hour, DailyBudget: 24, SLOTargetBPS: 9900}
	for index := 0; index < 20; index++ {
		now = base.Add(time.Duration(index) * time.Hour)
		id, err := database.ReserveRelayMonitorSample(context.Background(), 8, config)
		if err != nil {
			t.Fatal(err)
		}
		outcome, stage := "passed", "complete"
		if index == 19 {
			outcome, stage = "failed", "allocation"
		}
		if err := database.CompleteRelayMonitorSample(context.Background(), id, outcome, stage); err != nil {
			t.Fatal(err)
		}
	}
	now = base.Add(20 * time.Hour)
	first, err := database.ReconcileRelayMonitorAlert(context.Background(), 8, config)
	if err != nil || first.CurrentSLOState != "missing" || first.Active == nil || first.Active.Kind != "slo_missing" {
		t.Fatalf("first=%+v err=%v", first, err)
	}
	changed := RelayMonitorConfig{Interval: 30 * time.Minute, DailyBudget: 48, SLOTargetBPS: 9900}
	newScope, err := database.ReconcileRelayMonitorAlert(context.Background(), 8, changed)
	if err != nil || newScope.CurrentSLOState != "insufficient" || newScope.Active != nil || len(newScope.Recent) != 0 {
		t.Fatalf("new scope=%+v err=%v", newScope, err)
	}
}

func TestRelayMonitorRejectsTornMissingStateWithoutActiveAlert(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, 7, 29, 20, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	config := RelayMonitorConfig{Interval: time.Hour, DailyBudget: 24, SLOTargetBPS: 9900}
	if _, err := database.ReconcileRelayMonitorAlert(context.Background(), 1, config); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.Exec(`UPDATE relay_monitor_alert_state SET last_slo_state='missing', active_alert_id=NULL`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.RelayMonitorAlerts(context.Background(), 1, config, RelayMonitorMaximumAlerts); err == nil {
		t.Fatal("read accepted missing state without an active SLO alert")
	}
	if _, err := database.ReconcileRelayMonitorAlert(context.Background(), 1, config); err == nil {
		t.Fatal("reconcile accepted missing state without an active SLO alert")
	}
}
