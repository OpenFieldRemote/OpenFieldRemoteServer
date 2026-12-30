package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSchemaV31RejectsMissingViewerRelayMonitorTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.db")
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DROP TABLE relay_viewer_monitor_samples`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "relay_viewer_monitor_samples") {
		t.Fatalf("malformed schema err=%v", err)
	}
}

func TestRelayViewerMonitorEnforcesIndependentIntervalBudgetAndPrivacy(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Unix(1784430000, 0).UTC()
	database.now = func() time.Time { return now }
	config := RelayMonitorConfig{Interval: time.Hour, DailyBudget: 2, SLOTargetBPS: 9900}
	first, err := database.ReserveRelayViewerMonitorSample(context.Background(), 9, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteRelayViewerMonitorSample(context.Background(), first, "passed", "complete"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Minute)
	if _, err := database.ReserveRelayViewerMonitorSample(context.Background(), 9, config); !errors.Is(err, ErrRelayMonitorInterval) {
		t.Fatalf("interval err=%v", err)
	}
	now = now.Add(30 * time.Minute)
	second, err := database.ReserveRelayViewerMonitorSample(context.Background(), 9, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteRelayViewerMonitorSample(context.Background(), second, "suppressed", "visibility"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	if _, err := database.ReserveRelayViewerMonitorSample(context.Background(), 9, config); !errors.Is(err, ErrRelayMonitorBudgetExhausted) {
		t.Fatalf("budget err=%v", err)
	}
	snapshot, err := database.RelayViewerMonitorSnapshot(context.Background(), 9, config, 20)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.BudgetUsed24H != 2 || len(snapshot.Events) != 2 || snapshot.Events[0].Stage != "visibility" ||
		snapshot.Windows[0].Passed != 1 || snapshot.Windows[0].Suppressed != 1 {
		t.Fatalf("snapshot=%+v", snapshot)
	}
	rows, err := database.db.Query(`PRAGMA table_info(relay_viewer_monitor_samples)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	columns := make([]string, 0, 8)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			t.Fatal(err)
		}
		columns = append(columns, name)
	}
	expected := []string{"id", "source_revision", "schedule_interval_seconds", "schedule_daily_budget", "reserved_at", "completed_at", "outcome", "stage"}
	if len(columns) != len(expected) {
		t.Fatalf("columns=%v", columns)
	}
	for index := range expected {
		if columns[index] != expected[index] {
			t.Fatalf("columns=%v", columns)
		}
	}
}

func TestRelayViewerMonitorExpiresAbandonedReservation(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Unix(1784430000, 0).UTC()
	database.now = func() time.Time { return now }
	config := RelayMonitorConfig{Interval: 5 * time.Minute, DailyBudget: 24, SLOTargetBPS: 9900}
	if _, err := database.ReserveRelayViewerMonitorSample(context.Background(), 11, config); err != nil {
		t.Fatal(err)
	}
	now = now.Add(relayMonitorReservationTimeout + time.Second)
	snapshot, err := database.RelayViewerMonitorSnapshot(context.Background(), 11, config, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Events) != 1 || snapshot.Events[0].Outcome != "suppressed" || snapshot.Events[0].Stage != "interrupted" || snapshot.Windows[0].Pending != 0 {
		t.Fatalf("snapshot=%+v", snapshot)
	}
}
