package operationsnotify

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestBuildProducesDeterministicEndpointScopedPrivacyMinimumEvent(t *testing.T) {
	source := store.RelayOperationsEvent{
		Sequence: 12, AlertID: strings.Repeat("Q", 22), SourceRevision: 92,
		ScheduleIntervalSeconds: 3600, ScheduleDailyBudget: 24,
		EventKind: "resolved", AlertKind: "slo_missing", SLOState: "meeting",
		OccurredAt: time.Date(2026, 7, 29, 10, 17, 49, 0, time.UTC), Resolution: "meeting",
	}
	key := bytes.Repeat([]byte{3}, 32)
	event, body, err := Build("default", key, source)
	if err != nil {
		t.Fatal(err)
	}
	duplicate, duplicateBody, err := Build("default", key, source)
	if err != nil || event != duplicate || !bytes.Equal(body, duplicateBody) {
		t.Fatalf("non-deterministic event=%+v duplicate=%+v err=%v", event, duplicate, err)
	}
	if event.OccurredAt.Second() != 0 || event.OccurredAt.Minute() != 17 || event.Event != "resolved" || event.Resolution != "meeting" {
		t.Fatalf("event=%+v", event)
	}
	for _, forbidden := range []string{source.AlertID, `"sourceRevision"`, `"scheduleIntervalSeconds"`, `"scheduleDailyBudget"`} {
		if bytes.Contains(body, []byte(forbidden)) {
			t.Fatalf("wire leaked %q: %s", forbidden, body)
		}
	}
	other, _, err := Build("default", bytes.Repeat([]byte{4}, 32), source)
	if err != nil {
		t.Fatal(err)
	}
	if other.DeliveryID == event.DeliveryID || other.AlertRef == event.AlertRef || other.SourceRef == event.SourceRef || other.InstanceRef == event.InstanceRef {
		t.Fatalf("endpoint keys did not isolate pseudonyms: first=%+v other=%+v", event, other)
	}
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil || len(decoded) != 12 {
		t.Fatalf("wire fields=%v err=%v", decoded, err)
	}
}

func TestBuildRejectsInconsistentRelayAlertTransition(t *testing.T) {
	_, _, err := Build("default", bytes.Repeat([]byte{1}, 32), store.RelayOperationsEvent{
		Sequence: 1, AlertID: strings.Repeat("Z", 22), SourceRevision: 1,
		ScheduleIntervalSeconds: 3600, ScheduleDailyBudget: 24,
		EventKind: "open", AlertKind: "slo_missing", SLOState: "meeting",
		OccurredAt: time.Now().UTC(),
	})
	if err == nil {
		t.Fatal("accepted inconsistent open transition")
	}
}
