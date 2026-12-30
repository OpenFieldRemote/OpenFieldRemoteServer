package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSecurityNotificationCursorStartsAtHeadResumesAndAdvancesByCAS(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	base := time.Date(2026, 7, 27, 10, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return base }
	for index := 0; index < 2; index++ {
		if err := database.RecordAudit(ctx, AuditEvent{ID: fmt.Sprintf("before-%d", index), ActorType: "system", Action: "fixture.before", Outcome: "success"}); err != nil {
			t.Fatal(err)
		}
	}
	endpoint := securityNotificationEndpointFixture("https://notify.example/one")
	cursor, created, err := database.EnsureSecurityNotificationCursor(ctx, endpoint)
	if err != nil || !created || len(cursor.PseudonymKey) != 32 || cursor.AuditSequence != 2 || cursor.ConsecutiveFailures != 0 || cursor.LastSuccessAt != nil {
		t.Fatalf("initial cursor=%+v created=%v err=%v", cursor, created, err)
	}
	resumed, created, err := database.EnsureSecurityNotificationCursor(ctx, endpoint)
	if err != nil || created || resumed.AuditSequence != 2 || !resumed.InitializedAt.Equal(base) {
		t.Fatalf("resumed cursor=%+v created=%v err=%v", resumed, created, err)
	}
	if err := database.RecordAudit(ctx, AuditEvent{ID: "after", ActorType: "user", ActorID: "owner", Action: "auth.recovery_login", TargetType: "user", TargetID: "owner", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	database.now = func() time.Time { return base.Add(time.Minute) }
	nextRetry := base.Add(time.Minute + 5*time.Second)
	failed, err := database.RecordSecurityNotificationFailure(ctx, endpoint, 2, "transport-error", nextRetry)
	if err != nil || failed.AuditSequence != 2 || failed.ConsecutiveFailures != 1 || failed.LastErrorCode != "transport-error" || !failed.NextAttemptAt.Equal(nextRetry) {
		t.Fatalf("failed cursor=%+v err=%v", failed, err)
	}
	delivered := base.Add(2 * time.Minute)
	database.now = func() time.Time { return delivered }
	advanced, err := database.AdvanceSecurityNotificationCursor(ctx, endpoint, 2, 3, &delivered)
	if err != nil || advanced.AuditSequence != 3 || advanced.ConsecutiveFailures != 0 || advanced.LastErrorCode != "" || advanced.LastSuccessAt == nil || !advanced.LastSuccessAt.Equal(delivered) {
		t.Fatalf("advanced cursor=%+v err=%v", advanced, err)
	}
	if _, err := database.AdvanceSecurityNotificationCursor(ctx, endpoint, 2, 3, nil); !errors.Is(err, ErrSecurityNotificationCursorConflict) {
		t.Fatalf("stale CAS err=%v", err)
	}
	if _, err := database.AdvanceSecurityNotificationCursor(ctx, endpoint, 3, 4, nil); !errors.Is(err, ErrAuditArchiveSequence) {
		t.Fatalf("future cursor err=%v", err)
	}
}

func TestSecurityNotificationCursorNewEndpointDoesNotReplayAndLimitIsBounded(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.RecordAudit(ctx, AuditEvent{ID: "existing", ActorType: "system", Action: "fixture", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < MaxSecurityNotificationEndpoints; index++ {
		endpoint := securityNotificationEndpointFixture(fmt.Sprintf("https://notify.example/%d", index))
		cursor, created, err := database.EnsureSecurityNotificationCursor(ctx, endpoint)
		if err != nil || !created || cursor.AuditSequence != 1 {
			t.Fatalf("endpoint %d cursor=%+v created=%v err=%v", index, cursor, created, err)
		}
	}
	if _, _, err := database.EnsureSecurityNotificationCursor(ctx, securityNotificationEndpointFixture("https://notify.example/overflow")); !errors.Is(err, ErrSecurityNotificationEndpointLimit) {
		t.Fatalf("endpoint limit err=%v", err)
	}
	if _, _, err := database.EnsureSecurityNotificationCursor(ctx, strings.Repeat("g", 64)); !errors.Is(err, ErrSecurityNotificationEndpoint) {
		t.Fatalf("malformed endpoint err=%v", err)
	}
}

func securityNotificationEndpointFixture(value string) string {
	digest := sha256.Sum256([]byte(value))
	return fmt.Sprintf("%x", digest[:])
}
