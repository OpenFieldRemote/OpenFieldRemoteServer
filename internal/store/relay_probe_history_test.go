package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestRelayProbeHistoryProjectsFixedSamplesAcrossWindows(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, 7, 29, 12, 34, 56, 0, time.UTC)
	database.now = func() time.Time { return now }
	ctx := context.Background()
	events := []AuditEvent{
		{OccurredAt: now.Add(-time.Hour), ActorType: "user", ActorID: "owner", Action: relayProbeDataPlaneAction, TargetType: "instance", TargetID: "default", Outcome: "success", RemoteIP: "203.0.113.7", Metadata: map[string]any{"outcome": "passed", "stage": "complete"}},
		{OccurredAt: now.Add(-2 * time.Hour), ActorType: "user", ActorID: "admin-secret", Action: relayProbeInterfaceAction, TargetType: "instance", TargetID: "default", Outcome: "suppressed", Metadata: map[string]any{"agentDefaults": "passed", "issue": "suppressed"}},
		{OccurredAt: now.Add(-8 * 24 * time.Hour), ActorType: "user", ActorID: "owner", Action: relayProbeDataPlaneAction, TargetType: "instance", TargetID: "default", Outcome: "failed", Metadata: map[string]any{"outcome": "failed", "stage": "echo"}},
		{OccurredAt: now.Add(-31 * 24 * time.Hour), ActorType: "user", ActorID: "owner", Action: relayProbeDataPlaneAction, TargetType: "instance", TargetID: "default", Outcome: "failed", Metadata: map[string]any{"outcome": "failed", "stage": "allocation"}},
		{OccurredAt: now.Add(time.Minute), ActorType: "user", ActorID: "owner", Action: relayProbeInterfaceAction, TargetType: "instance", TargetID: "default", Outcome: "success", Metadata: map[string]any{"agentDefaults": "passed", "issue": "passed"}},
	}
	for _, event := range events {
		if err := database.RecordAudit(ctx, event); err != nil {
			t.Fatal(err)
		}
	}

	history, err := database.RelayProbeHistory(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Windows) != 2 || history.Windows[0].Days != 7 || history.Windows[1].Days != 30 {
		t.Fatalf("windows=%+v", history.Windows)
	}
	if got := history.Windows[0]; got.Interface.Samples != 1 || got.Interface.Suppressed != 1 || got.DataPlane.Samples != 1 || got.DataPlane.Passed != 1 {
		t.Fatalf("7-day window=%+v", got)
	}
	if got := history.Windows[1]; got.Interface.Samples != 1 || got.DataPlane.Samples != 2 || got.DataPlane.Passed != 1 || got.DataPlane.Failed != 1 {
		t.Fatalf("30-day window=%+v", got)
	}
	if len(history.Events) != 3 {
		t.Fatalf("events=%+v", history.Events)
	}
	if got := history.Events[0]; got.Kind != "data_plane" || got.Outcome != "passed" || got.Stage != "complete" || got.OccurredAt.Format(time.RFC3339) != "2026-07-29T11:34:00Z" {
		t.Fatalf("first event=%+v", got)
	}
	if got := history.Events[1]; got.Kind != "interface" || got.Outcome != "suppressed" || got.Stage != "credentials" {
		t.Fatalf("second event=%+v", got)
	}
	if got := history.Events[2]; got.Kind != "data_plane" || got.Outcome != "failed" || got.Stage != "echo" {
		t.Fatalf("third event=%+v", got)
	}
}

func TestRelayProbeHistoryIncludesExactWindowBoundaries(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	events := []AuditEvent{
		{OccurredAt: now.Add(-7 * 24 * time.Hour), ActorType: "user", ActorID: "owner", Action: relayProbeInterfaceAction, TargetType: "instance", TargetID: "default", Outcome: "failed", Metadata: map[string]any{"agentDefaults": "failed", "issue": "passed"}},
		{OccurredAt: now.Add(-30 * 24 * time.Hour), ActorType: "user", ActorID: "owner", Action: relayProbeDataPlaneAction, TargetType: "instance", TargetID: "default", Outcome: "failed", Metadata: map[string]any{"outcome": "failed", "stage": "allocation"}},
	}
	for _, event := range events {
		if err := database.RecordAudit(context.Background(), event); err != nil {
			t.Fatal(err)
		}
	}
	history, err := database.RelayProbeHistory(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	if history.Windows[0].Interface.Failed != 1 || history.Windows[0].DataPlane.Samples != 0 ||
		history.Windows[1].Interface.Failed != 1 || history.Windows[1].DataPlane.Failed != 1 || len(history.Events) != 2 {
		t.Fatalf("boundary history=%+v", history)
	}
}

func TestRelayProbeHistoryRejectsInconsistentRecentAuditMetadata(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.now = func() time.Time { return time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC) }
	if err := database.RecordAudit(context.Background(), AuditEvent{
		ActorType: "user", ActorID: "owner", Action: relayProbeDataPlaneAction, TargetType: "instance", TargetID: "default",
		Outcome: "success", Metadata: map[string]any{"outcome": "failed", "stage": "allocation", "endpoint": "turn:private"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := database.RelayProbeHistory(context.Background(), 20); err == nil {
		t.Fatal("malformed probe history metadata was accepted")
	}
}

func TestNormalizeRelayProbeHistoryEventRejectsAmbiguousJSON(t *testing.T) {
	metadata := []string{
		`{"outcome":"passed","outcome":"failed","stage":"complete"}`,
		`{"outcome":"passed","stage":"complete","endpoint":"turn:private"}`,
		`{"outcome":"passed","stage":"complete"} {}`,
		`{"outcome":true,"stage":"complete"}`,
	}
	for _, value := range metadata {
		if _, err := normalizeRelayProbeHistoryEvent(relayProbeDataPlaneAction, "success", value); err == nil {
			t.Errorf("ambiguous metadata was accepted: %s", value)
		}
	}
}

func TestRelayProbeHistoryNormalizesInterfaceFailures(t *testing.T) {
	tests := []struct {
		defaults, issue, outcome, stage string
	}{
		{"rejected", "passed", "passed", "complete"},
		{"failed", "passed", "failed", "agent_defaults"},
		{"passed", "failed", "failed", "credentials"},
		{"failed", "failed", "failed", "multiple"},
		{"suppressed", "suppressed", "suppressed", "multiple"},
	}
	for _, test := range tests {
		outcome, stage := relayInterfaceProbeAggregate(test.defaults, test.issue)
		if outcome != test.outcome || stage != test.stage {
			t.Errorf("aggregate(%q,%q)=(%q,%q), want (%q,%q)", test.defaults, test.issue, outcome, stage, test.outcome, test.stage)
		}
	}
}
