package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestRelayAgentMonitorPersistsIndependentPrivacyMinimalEvidence(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Unix(1784430000, 0).UTC()
	database.now = func() time.Time { return now }
	config := RelayMonitorConfig{Interval: time.Hour, DailyBudget: 2, SLOTargetBPS: 9900}
	first, err := database.ReserveRelayAgentMonitorSample(context.Background(), 7, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteRelayAgentMonitorSample(context.Background(), first, "passed", "complete"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	second, err := database.ReserveRelayAgentMonitorSample(context.Background(), 7, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteRelayAgentMonitorSample(context.Background(), second, "suppressed", "local_budget"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	if _, err := database.ReserveRelayAgentMonitorSample(context.Background(), 7, config); !errors.Is(err, ErrRelayMonitorBudgetExhausted) {
		t.Fatalf("budget err=%v", err)
	}
	snapshot, err := database.RelayAgentMonitorSnapshot(context.Background(), 7, config, 20)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.BudgetUsed24H != 2 || len(snapshot.Events) != 2 || snapshot.Events[0].Stage != "local_budget" || snapshot.Windows[0].Passed != 1 || snapshot.Windows[0].Suppressed != 1 {
		t.Fatalf("snapshot=%+v", snapshot)
	}
	rows, err := database.db.Query(`PRAGMA table_info(relay_agent_monitor_samples)`)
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
