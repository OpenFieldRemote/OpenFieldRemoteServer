package securitynotify

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

type recordingPublisher struct {
	err      error
	bodies   [][]byte
	batchIDs []string
}

func (p *recordingPublisher) ProviderDescriptor() provider.Descriptor {
	return provider.Descriptor{
		SchemaVersion: 1, ID: "test.notification", ProtocolVersion: 1,
		Classes: []provider.Class{provider.ClassNotification},
	}
}

func (p *recordingPublisher) Deliver(_ context.Context, delivery provider.NotificationDelivery) error {
	p.bodies = append(p.bodies, append([]byte(nil), delivery.Body...))
	p.batchIDs = append(p.batchIDs, delivery.DeliveryID)
	return p.err
}

type crashAfterPublishStore struct {
	*store.Store
	failNextAdvance bool
}

func (s *crashAfterPublishStore) AdvanceSecurityNotificationCursor(ctx context.Context, endpointID string, expected, next int64, deliveredAt *time.Time) (store.SecurityNotificationCursor, error) {
	if s.failNextAdvance && deliveredAt != nil {
		s.failNextAdvance = false
		return store.SecurityNotificationCursor{}, errors.New("simulated crash before cursor commit")
	}
	return s.Store.AdvanceSecurityNotificationCursor(ctx, endpointID, expected, next, deliveredAt)
}

func TestDispatcherSkipsUnlistedRetriesAndRedeliversSameBatchAfterCommitFailure(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	wrapper := &crashAfterPublishStore{Store: database}
	publisher := &recordingPublisher{}
	endpointID := stringsOf("a", 64)
	dispatcher, err := NewDispatcher(wrapper, publisher, endpointID, "default")
	if err != nil {
		t.Fatal(err)
	}
	// Keep the injected delivery clock after the real initialization clock so
	// the freshly-created cursor is immediately eligible in this black-box test.
	now := time.Date(2030, 7, 27, 10, 0, 0, 0, time.UTC)
	dispatcher.now = func() time.Time { return now }
	if progressed, err := dispatcher.RunOnce(ctx); err != nil || progressed {
		t.Fatalf("initial progressed=%v err=%v", progressed, err)
	}
	if err := database.RecordAudit(ctx, store.AuditEvent{ID: "unlisted", OccurredAt: now, ActorType: "system", Action: "fixture.unlisted", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	if progressed, err := dispatcher.RunOnce(ctx); err != nil || !progressed || len(publisher.bodies) != 0 {
		t.Fatalf("skip progressed=%v publications=%d err=%v", progressed, len(publisher.bodies), err)
	}
	if err := database.RecordAudit(ctx, store.AuditEvent{ID: "notify", OccurredAt: now.Add(time.Second), ActorType: "user", ActorID: "owner", Action: "auth.recovery_login", TargetType: "user", TargetID: "owner", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	publisher.err = ErrTransport
	if progressed, err := dispatcher.RunOnce(ctx); err != nil || !progressed || len(publisher.bodies) != 1 {
		t.Fatalf("failure progressed=%v publications=%d err=%v", progressed, len(publisher.bodies), err)
	}
	cursor, err := database.SecurityNotificationCursor(ctx, endpointID)
	if err != nil || cursor.AuditSequence != 1 || cursor.ConsecutiveFailures != 1 || cursor.LastErrorCode != "transport-error" || !cursor.NextAttemptAt.Equal(now.Add(5*time.Second)) {
		t.Fatalf("retry cursor=%+v err=%v", cursor, err)
	}
	if progressed, err := dispatcher.RunOnce(ctx); err != nil || progressed || len(publisher.bodies) != 1 {
		t.Fatalf("backoff progressed=%v publications=%d err=%v", progressed, len(publisher.bodies), err)
	}
	now = now.Add(5 * time.Second)
	publisher.err = nil
	wrapper.failNextAdvance = true
	if progressed, err := dispatcher.RunOnce(ctx); err == nil || !progressed || len(publisher.bodies) != 2 {
		t.Fatalf("crash progressed=%v publications=%d err=%v", progressed, len(publisher.bodies), err)
	}
	if progressed, err := dispatcher.RunOnce(ctx); err != nil || !progressed || len(publisher.bodies) != 3 {
		t.Fatalf("redelivery progressed=%v publications=%d err=%v", progressed, len(publisher.bodies), err)
	}
	if publisher.batchIDs[0] != publisher.batchIDs[1] || publisher.batchIDs[1] != publisher.batchIDs[2] {
		t.Fatalf("batch ids=%v", publisher.batchIDs)
	}
	cursor, err = database.SecurityNotificationCursor(ctx, endpointID)
	if err != nil || cursor.AuditSequence != 2 || cursor.ConsecutiveFailures != 0 || cursor.LastSuccessAt == nil || !cursor.LastSuccessAt.Equal(now) {
		t.Fatalf("delivered cursor=%+v err=%v", cursor, err)
	}
}

func TestDispatcherRunRetriesAfterTransientCommitFailure(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	endpointID := stringsOf("b", 64)
	if _, _, err := database.EnsureSecurityNotificationCursor(ctx, endpointID); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2031, 7, 27, 10, 0, 0, 0, time.UTC)
	if err := database.RecordAudit(ctx, store.AuditEvent{
		ID: "notify-run", OccurredAt: now, ActorType: "user", ActorID: "owner",
		Action: "auth.recovery_login", TargetType: "user", TargetID: "owner", Outcome: "success",
	}); err != nil {
		t.Fatal(err)
	}
	wrapper := &crashAfterPublishStore{Store: database, failNextAdvance: true}
	publisher := &recordingPublisher{}
	dispatcher, err := NewDispatcher(wrapper, publisher, endpointID, "default")
	if err != nil {
		t.Fatal(err)
	}
	dispatcher.now = func() time.Time { return now }
	dispatcher.pollInterval = time.Millisecond
	runContext, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	if err := dispatcher.Run(runContext); err != nil {
		t.Fatal(err)
	}
	if len(publisher.batchIDs) != 2 || publisher.batchIDs[0] != publisher.batchIDs[1] {
		t.Fatalf("retry batch ids=%v", publisher.batchIDs)
	}
	cursor, err := database.SecurityNotificationCursor(ctx, endpointID)
	if err != nil || cursor.AuditSequence != 1 || cursor.LastSuccessAt == nil || !cursor.LastSuccessAt.Equal(now) {
		t.Fatalf("delivered cursor=%+v err=%v", cursor, err)
	}
}

func TestDispatcherRetriesPrivacyMinimumAccountErasureWithoutLeakingAuditDetails(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	publisher := &recordingPublisher{err: ErrTransport}
	endpointID := stringsOf("c", 64)
	dispatcher, err := NewDispatcher(database, publisher, endpointID, "default")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2032, 7, 30, 10, 0, 0, 0, time.UTC)
	dispatcher.now = func() time.Time { return now }
	if progressed, err := dispatcher.RunOnce(ctx); err != nil || progressed {
		t.Fatalf("initial progressed=%v err=%v", progressed, err)
	}
	if err := database.RecordAudit(ctx, store.AuditEvent{
		ID: "private-audit-id", OccurredAt: now, ActorType: "user", ActorID: "private-admin-id",
		Action: "team.user.erasure_apply", TargetType: "user", TargetID: "private-erased-id", Outcome: "success",
		Metadata: map[string]any{"approvalId": "private-approval-id", "stateToken": "private-state-token"},
	}); err != nil {
		t.Fatal(err)
	}
	if progressed, err := dispatcher.RunOnce(ctx); err != nil || !progressed || len(publisher.bodies) != 1 {
		t.Fatalf("failure progressed=%v publications=%d err=%v", progressed, len(publisher.bodies), err)
	}
	cursor, err := database.SecurityNotificationCursor(ctx, endpointID)
	if err != nil || cursor.AuditSequence != 0 || cursor.ConsecutiveFailures != 1 || !cursor.NextAttemptAt.Equal(now.Add(5*time.Second)) {
		t.Fatalf("retry cursor=%+v err=%v", cursor, err)
	}
	var delivered Batch
	if err := json.Unmarshal(publisher.bodies[0], &delivered); err != nil {
		t.Fatal(err)
	}
	if len(delivered.Events) != 1 || delivered.Events[0].Scope != "account" || delivered.Events[0].Category != "lifecycle" ||
		delivered.Events[0].Code != "account_erasure_applied" || delivered.Events[0].Outcome != "success" {
		t.Fatalf("delivered=%+v", delivered)
	}
	for _, secret := range []string{"private-audit-id", "private-admin-id", "private-erased-id", "private-approval-id", "private-state-token"} {
		if strings.Contains(string(publisher.bodies[0]), secret) {
			t.Fatalf("delivery exposed %q in %s", secret, publisher.bodies[0])
		}
	}

	now = now.Add(5 * time.Second)
	publisher.err = nil
	if progressed, err := dispatcher.RunOnce(ctx); err != nil || !progressed || len(publisher.bodies) != 2 {
		t.Fatalf("retry progressed=%v publications=%d err=%v", progressed, len(publisher.bodies), err)
	}
	if publisher.batchIDs[0] != publisher.batchIDs[1] || string(publisher.bodies[0]) != string(publisher.bodies[1]) {
		t.Fatalf("retry changed batch: ids=%v", publisher.batchIDs)
	}
	cursor, err = database.SecurityNotificationCursor(ctx, endpointID)
	if err != nil || cursor.AuditSequence != 1 || cursor.ConsecutiveFailures != 0 || cursor.LastSuccessAt == nil || !cursor.LastSuccessAt.Equal(now) {
		t.Fatalf("delivered cursor=%+v err=%v", cursor, err)
	}
}

func stringsOf(value string, count int) string {
	result := ""
	for index := 0; index < count; index++ {
		result += value
	}
	return result
}
