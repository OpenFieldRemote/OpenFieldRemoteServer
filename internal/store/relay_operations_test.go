package store

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRelayOperationsOutboxStartsAtHeadRetriesCompletesAndRetiresEndpoint(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, 7, 29, 10, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	insertRelayOperationsTestEvent(t, database, now.Add(-time.Hour), "open", "slo_missing", "missing", "")
	endpointA := strings.Repeat("a", 64)
	cursor, created, err := database.EnsureRelayOperationsCursor(ctx, endpointA)
	if err != nil || !created || cursor.EventSequence != 1 || len(cursor.PseudonymKey) != 32 {
		t.Fatalf("cursor=%+v created=%v err=%v", cursor, created, err)
	}
	if _, err := database.NextRelayOperationsEvent(ctx, cursor.EventSequence); !errors.Is(err, ErrNotFound) {
		t.Fatalf("new endpoint replayed history: %v", err)
	}
	insertRelayOperationsTestEvent(t, database, now, "resolved", "slo_missing", "meeting", "meeting")
	event, err := database.NextRelayOperationsEvent(ctx, cursor.EventSequence)
	if err != nil || event.Sequence != 2 || event.EventKind != "resolved" {
		t.Fatalf("event=%+v err=%v", event, err)
	}
	deliveryID := "hmac-sha256-" + strings.Repeat("A", 43)
	delivery, err := database.StageRelayOperationsDelivery(ctx, endpointA, cursor.EventSequence, event, deliveryID, []byte(`{"safe":true}`))
	if err != nil || delivery.Status != "pending" || delivery.Attempts != 0 || delivery.EventSequence != event.Sequence {
		t.Fatalf("staged=%+v err=%v", delivery, err)
	}
	if _, err := database.StageRelayOperationsDelivery(ctx, endpointA, cursor.EventSequence, event, deliveryID, []byte(`{"safe":true}`)); !errors.Is(err, ErrRelayOperationsCursorConflict) {
		t.Fatalf("stale cursor err=%v", err)
	}
	due, err := database.DueRelayOperationsDelivery(ctx, endpointA)
	if err != nil || due.DeliveryID != deliveryID {
		t.Fatalf("due=%+v err=%v", due, err)
	}
	retryAt := now.Add(time.Minute)
	delivery, err = database.FailRelayOperationsDelivery(ctx, endpointA, event.Sequence, 0, "transport_error", retryAt)
	if err != nil || delivery.Status != "pending" || delivery.Attempts != 1 || delivery.LastErrorCode != "transport_error" {
		t.Fatalf("failed=%+v err=%v", delivery, err)
	}
	if _, err := database.DueRelayOperationsDelivery(ctx, endpointA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("future retry became due: %v", err)
	}
	snapshot, err := database.RelayOperationsDeliverySnapshot(ctx, endpointA)
	if err != nil || snapshot.Pending != 1 || snapshot.LastOutcome != "retrying" || snapshot.NextAttemptAt == nil {
		t.Fatalf("retry snapshot=%+v err=%v", snapshot, err)
	}
	now = retryAt
	due, err = database.DueRelayOperationsDelivery(ctx, endpointA)
	if err != nil || due.Attempts != 1 {
		t.Fatalf("retry due=%+v err=%v", due, err)
	}
	delivery, err = database.CompleteRelayOperationsDelivery(ctx, endpointA, event.Sequence, 1)
	if err != nil || delivery.Status != "delivered" || delivery.Attempts != 2 || delivery.DeliveredAt == nil {
		t.Fatalf("completed=%+v err=%v", delivery, err)
	}
	snapshot, err = database.RelayOperationsDeliverySnapshot(ctx, endpointA)
	if err != nil || snapshot.Delivered != 1 || snapshot.Pending != 0 || snapshot.LastOutcome != "delivered" || snapshot.LastSuccessAt == nil {
		t.Fatalf("delivered snapshot=%+v err=%v", snapshot, err)
	}

	insertRelayOperationsTestEvent(t, database, now.Add(time.Minute), "open", "evidence_insufficient", "insufficient", "")
	cursor, _, err = database.EnsureRelayOperationsCursor(ctx, endpointA)
	if err != nil {
		t.Fatal(err)
	}
	event, err = database.NextRelayOperationsEvent(ctx, cursor.EventSequence)
	if err != nil {
		t.Fatal(err)
	}
	deliveryID = "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(bytesOf(2, 32))
	if _, err := database.StageRelayOperationsDelivery(ctx, endpointA, cursor.EventSequence, event, deliveryID, []byte(`{"safe":true}`)); err != nil {
		t.Fatal(err)
	}
	endpointB := strings.Repeat("b", 64)
	secondCursor, created, err := database.EnsureRelayOperationsCursor(ctx, endpointB)
	if err != nil || !created || secondCursor.EventSequence != event.Sequence {
		t.Fatalf("second cursor=%+v created=%v err=%v", secondCursor, created, err)
	}
	snapshot, err = database.RelayOperationsDeliverySnapshot(ctx, endpointA)
	if err != nil || snapshot.Dead != 1 || snapshot.LastOutcome != "dead" {
		t.Fatalf("retired snapshot=%+v err=%v", snapshot, err)
	}
}

func TestRelayOperationsEighthFailureBecomesDeadWithoutBlockingNextEvent(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Date(2026, 7, 29, 13, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	endpoint := strings.Repeat("c", 64)
	cursor, _, err := database.EnsureRelayOperationsCursor(ctx, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	insertRelayOperationsTestEvent(t, database, now, "open", "slo_missing", "missing", "")
	event, err := database.NextRelayOperationsEvent(ctx, cursor.EventSequence)
	if err != nil {
		t.Fatal(err)
	}
	deliveryID := "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(bytesOf(3, 32))
	delivery, err := database.StageRelayOperationsDelivery(ctx, endpoint, cursor.EventSequence, event, deliveryID, []byte(`{"safe":true}`))
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < RelayOperationsMaximumAttempts; attempt++ {
		next := now.Add(time.Minute)
		delivery, err = database.FailRelayOperationsDelivery(ctx, endpoint, event.Sequence, attempt, "receiver_rejected", next)
		if err != nil {
			t.Fatalf("attempt=%d err=%v", attempt+1, err)
		}
		now = next
	}
	if delivery.Status != "dead" || delivery.Attempts != RelayOperationsMaximumAttempts || delivery.LastErrorCode != "receiver_rejected" {
		t.Fatalf("dead delivery=%+v", delivery)
	}
	if _, err := database.DueRelayOperationsDelivery(ctx, endpoint); !errors.Is(err, ErrNotFound) {
		t.Fatalf("dead delivery remained due: %v", err)
	}
	insertRelayOperationsTestEvent(t, database, now, "resolved", "slo_missing", "meeting", "meeting")
	cursor, _, err = database.EnsureRelayOperationsCursor(ctx, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	nextEvent, err := database.NextRelayOperationsEvent(ctx, cursor.EventSequence)
	if err != nil || nextEvent.Sequence <= event.Sequence {
		t.Fatalf("next event=%+v err=%v", nextEvent, err)
	}
	if _, err := database.StageRelayOperationsDelivery(ctx, endpoint, cursor.EventSequence, nextEvent,
		"hmac-sha256-"+base64.RawURLEncoding.EncodeToString(bytesOf(4, 32)), []byte(`{"safe":true}`)); err != nil {
		t.Fatalf("dead delivery blocked next event: %v", err)
	}
}

func bytesOf(value byte, count int) []byte {
	result := make([]byte, count)
	for index := range result {
		result[index] = value
	}
	return result
}

func insertRelayOperationsTestEvent(t *testing.T, database *Store, occurredAt time.Time, eventKind, alertKind, sloState, resolution string) {
	t.Helper()
	var count int
	if err := database.db.QueryRow(`SELECT COUNT(*) FROM relay_monitor_alert_events`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	rawID := make([]byte, 16)
	for index := range rawID {
		rawID[index] = byte(count + 1)
	}
	alertID := base64.RawURLEncoding.EncodeToString(rawID)
	if _, err := database.db.Exec(`INSERT INTO relay_monitor_alert_events(
		alert_id, source_revision, schedule_interval_seconds, schedule_daily_budget, event_kind, alert_kind, slo_state, occurred_at, resolution)
		VALUES(?, 7, 3600, 24, ?, ?, ?, ?, ?)`, alertID, eventKind, alertKind, sloState, occurredAt.Unix(), resolution); err != nil {
		t.Fatal(err)
	}
}
