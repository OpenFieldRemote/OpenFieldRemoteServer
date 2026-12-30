package operationsnotify

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

type operationsRecordingPublisher struct {
	err        error
	deliveries []provider.OperationsNotificationDelivery
}

func (p *operationsRecordingPublisher) ProviderDescriptor() provider.Descriptor {
	return provider.Descriptor{SchemaVersion: 1, ID: "test.operations", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassOperationsNotification}}
}

func (p *operationsRecordingPublisher) DeliverOperations(_ context.Context, delivery provider.OperationsNotificationDelivery) error {
	p.deliveries = append(p.deliveries, provider.CloneOperationsNotificationDelivery(delivery))
	return p.err
}

type operationsMemoryStore struct {
	cursor       store.RelayOperationsCursor
	event        store.RelayOperationsEvent
	delivery     *store.RelayOperationsDelivery
	now          time.Time
	failComplete bool
}

func (s *operationsMemoryStore) EnsureRelayOperationsCursor(context.Context, string) (store.RelayOperationsCursor, bool, error) {
	return s.cursor, false, nil
}

func (s *operationsMemoryStore) NextRelayOperationsEvent(_ context.Context, after int64) (store.RelayOperationsEvent, error) {
	if s.event.Sequence <= after {
		return store.RelayOperationsEvent{}, store.ErrNotFound
	}
	return s.event, nil
}

func (s *operationsMemoryStore) StageRelayOperationsDelivery(_ context.Context, endpointID string, expected int64,
	event store.RelayOperationsEvent, deliveryID string, body []byte,
) (store.RelayOperationsDelivery, error) {
	if expected != s.cursor.EventSequence || event != s.event {
		return store.RelayOperationsDelivery{}, store.ErrRelayOperationsCursorConflict
	}
	s.cursor.EventSequence = event.Sequence
	value := store.RelayOperationsDelivery{
		EndpointID: endpointID, EventSequence: event.Sequence, DeliveryID: deliveryID, Body: append([]byte(nil), body...),
		Status: "pending", NextAttemptAt: s.now,
	}
	s.delivery = &value
	return value, nil
}

func (s *operationsMemoryStore) DueRelayOperationsDelivery(context.Context, string) (store.RelayOperationsDelivery, error) {
	if s.delivery == nil || s.delivery.Status != "pending" || s.now.Before(s.delivery.NextAttemptAt) {
		return store.RelayOperationsDelivery{}, store.ErrNotFound
	}
	return *s.delivery, nil
}

func (s *operationsMemoryStore) CompleteRelayOperationsDelivery(_ context.Context, _ string, _ int64, expected int) (store.RelayOperationsDelivery, error) {
	if s.failComplete {
		s.failComplete = false
		return store.RelayOperationsDelivery{}, errors.New("commit unavailable")
	}
	if s.delivery == nil || s.delivery.Attempts != expected {
		return store.RelayOperationsDelivery{}, store.ErrRelayOperationsDeliveryConflict
	}
	s.delivery.Status = "delivered"
	s.delivery.Attempts++
	return *s.delivery, nil
}

func (s *operationsMemoryStore) FailRelayOperationsDelivery(_ context.Context, _ string, _ int64, expected int, code string, next time.Time) (store.RelayOperationsDelivery, error) {
	if s.delivery == nil || s.delivery.Attempts != expected {
		return store.RelayOperationsDelivery{}, store.ErrRelayOperationsDeliveryConflict
	}
	s.delivery.Attempts++
	s.delivery.LastErrorCode = code
	s.delivery.NextAttemptAt = next
	return *s.delivery, nil
}

func TestDispatcherPersistsExactBodyBeforeRetryAndRedeliversAfterCommitFailure(t *testing.T) {
	now := time.Date(2026, 7, 29, 11, 0, 0, 0, time.UTC)
	memory := &operationsMemoryStore{
		now:    now,
		cursor: store.RelayOperationsCursor{EndpointID: strings.Repeat("a", 64), PseudonymKey: make([]byte, 32)},
		event: store.RelayOperationsEvent{
			Sequence: 1, AlertID: "AQEBAQEBAQEBAQEBAQEBAQ", SourceRevision: 1,
			ScheduleIntervalSeconds: 3600, ScheduleDailyBudget: 24,
			EventKind: "open", AlertKind: "slo_missing", SLOState: "missing", OccurredAt: now,
		},
	}
	publisher := &operationsRecordingPublisher{err: provider.ErrUnavailable}
	dispatcher, err := NewDispatcher(memory, publisher, memory.cursor.EndpointID, "default")
	if err != nil {
		t.Fatal(err)
	}
	dispatcher.now = func() time.Time { return memory.now }
	if progressed, err := dispatcher.RunOnce(context.Background()); err != nil || !progressed || memory.delivery == nil || memory.delivery.Attempts != 1 || memory.delivery.LastErrorCode != "transport_error" {
		t.Fatalf("failure progressed=%v delivery=%+v err=%v", progressed, memory.delivery, err)
	}
	if len(publisher.deliveries) != 1 || string(publisher.deliveries[0].Body) != string(memory.delivery.Body) {
		t.Fatalf("initial delivery=%+v staged=%+v", publisher.deliveries, memory.delivery)
	}
	if progressed, err := dispatcher.RunOnce(context.Background()); err != nil || progressed {
		t.Fatalf("backoff progressed=%v err=%v", progressed, err)
	}
	memory.now = memory.delivery.NextAttemptAt
	publisher.err = nil
	memory.failComplete = true
	if progressed, err := dispatcher.RunOnce(context.Background()); err == nil || !progressed || len(publisher.deliveries) != 2 {
		t.Fatalf("commit failure progressed=%v publications=%d err=%v", progressed, len(publisher.deliveries), err)
	}
	if progressed, err := dispatcher.RunOnce(context.Background()); err != nil || !progressed || len(publisher.deliveries) != 3 || memory.delivery.Status != "delivered" {
		t.Fatalf("redelivery progressed=%v publications=%d delivery=%+v err=%v", progressed, len(publisher.deliveries), memory.delivery, err)
	}
	for _, delivery := range publisher.deliveries[1:] {
		if delivery.DeliveryID != publisher.deliveries[0].DeliveryID || string(delivery.Body) != string(publisher.deliveries[0].Body) {
			t.Fatal("retry did not preserve exact delivery ID and body")
		}
	}
}

func TestDispatcherRejectsSecurityNotificationProviderClass(t *testing.T) {
	bad := &operationsRecordingPublisher{}
	badDescriptor := bad.ProviderDescriptor()
	badDescriptor.Classes = []provider.Class{provider.ClassNotification}
	wrapped := operationsDescriptorPublisher{operationsRecordingPublisher: bad, descriptor: badDescriptor}
	if _, err := NewDispatcher(&operationsMemoryStore{}, wrapped, strings.Repeat("a", 64), "default"); err == nil {
		t.Fatal("accepted security notification provider for operations delivery")
	}
}

type operationsDescriptorPublisher struct {
	*operationsRecordingPublisher
	descriptor provider.Descriptor
}

func (p operationsDescriptorPublisher) ProviderDescriptor() provider.Descriptor { return p.descriptor }
