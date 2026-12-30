package securitynotify

import (
	"context"
	"errors"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

type ArchiveStore interface {
	EnsureSecurityNotificationCursor(context.Context, string) (store.SecurityNotificationCursor, bool, error)
	SecurityNotificationCursor(context.Context, string) (store.SecurityNotificationCursor, error)
	ExportAuditArchive(context.Context, int64, int) (store.AuditArchiveResult, error)
	AdvanceSecurityNotificationCursor(context.Context, string, int64, int64, *time.Time) (store.SecurityNotificationCursor, error)
	RecordSecurityNotificationFailure(context.Context, string, int64, string, time.Time) (store.SecurityNotificationCursor, error)
}

type Dispatcher struct {
	store        ArchiveStore
	publisher    Publisher
	endpointID   string
	instanceID   string
	now          func() time.Time
	pollInterval time.Duration
}

func NewDispatcher(database ArchiveStore, publisher Publisher, endpointID, instanceID string) (*Dispatcher, error) {
	if database == nil || publisher == nil || len(endpointID) != 64 || instanceID == "" {
		return nil, errors.New("security notification dispatcher configuration is invalid")
	}
	if err := provider.ValidateProviderClass(publisher.ProviderDescriptor(), provider.ClassNotification); err != nil {
		return nil, errors.New("security notification provider descriptor is invalid")
	}
	return &Dispatcher{
		store: database, publisher: publisher, endpointID: endpointID, instanceID: instanceID,
		now: time.Now, pollInterval: defaultPollInterval,
	}, nil
}

func (d *Dispatcher) Run(ctx context.Context) error {
	if _, _, err := d.store.EnsureSecurityNotificationCursor(ctx, d.endpointID); err != nil {
		return err
	}
	for {
		progressed, err := d.RunOnce(ctx)
		if err != nil {
			// Once initialization succeeds, a transient archive read or cursor
			// commit failure must not permanently stop at-least-once delivery.
			// RunOnce remains directly testable and returns the exact internal
			// failure; the long-running worker retries after the same bounded
			// poll interval without exposing database details to the receiver.
			progressed = false
		}
		if progressed {
			continue
		}
		timer := time.NewTimer(d.pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

// RunOnce performs at most one bounded page. Delivery failures are persisted
// as retry state and are not returned with receiver-controlled details.
func (d *Dispatcher) RunOnce(ctx context.Context) (bool, error) {
	cursor, _, err := d.store.EnsureSecurityNotificationCursor(ctx, d.endpointID)
	if err != nil {
		return false, err
	}
	now := d.now().UTC().Truncate(time.Second)
	if now.Before(cursor.NextAttemptAt) {
		return false, nil
	}
	page, err := d.store.ExportAuditArchive(ctx, cursor.AuditSequence, maxDeliveryBatchSize)
	if err != nil {
		return false, err
	}
	if len(page.Entries) == 0 {
		return false, nil
	}
	batch, body, err := BuildBatch(d.instanceID, cursor.PseudonymKey, page.Entries)
	if err != nil {
		return false, err
	}
	next := page.Entries[len(page.Entries)-1].Sequence
	if len(batch.Events) == 0 {
		_, err := d.store.AdvanceSecurityNotificationCursor(ctx, d.endpointID, cursor.AuditSequence, next, nil)
		return true, err
	}
	delivery := provider.NotificationDelivery{
		SchemaVersion: provider.SchemaVersion, DeliveryID: batch.BatchID,
		ContentType: provider.NotificationContentType, Body: append([]byte(nil), body...),
	}
	if err := provider.ValidateNotificationDelivery(delivery); err != nil {
		return false, err
	}
	if err := d.publisher.Deliver(ctx, delivery); err != nil {
		code := "transport-error"
		if errors.Is(err, provider.ErrRejected) {
			code = "receiver-rejected"
		}
		_, recordErr := d.store.RecordSecurityNotificationFailure(ctx, d.endpointID, cursor.AuditSequence, code, now.Add(retryDelay(cursor.ConsecutiveFailures+1)))
		return true, recordErr
	}
	_, err = d.store.AdvanceSecurityNotificationCursor(ctx, d.endpointID, cursor.AuditSequence, next, &now)
	return true, err
}

func retryDelay(failure int) time.Duration {
	switch failure {
	case 1:
		return 5 * time.Second
	case 2:
		return 15 * time.Second
	case 3:
		return time.Minute
	case 4:
		return 5 * time.Minute
	default:
		return 15 * time.Minute
	}
}
