package operationsnotify

import (
	"context"
	"errors"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

type DeliveryStore interface {
	EnsureRelayOperationsCursor(context.Context, string) (store.RelayOperationsCursor, bool, error)
	NextRelayOperationsEvent(context.Context, int64) (store.RelayOperationsEvent, error)
	StageRelayOperationsDelivery(context.Context, string, int64, store.RelayOperationsEvent, string, []byte) (store.RelayOperationsDelivery, error)
	DueRelayOperationsDelivery(context.Context, string) (store.RelayOperationsDelivery, error)
	CompleteRelayOperationsDelivery(context.Context, string, int64, int) (store.RelayOperationsDelivery, error)
	FailRelayOperationsDelivery(context.Context, string, int64, int, string, time.Time) (store.RelayOperationsDelivery, error)
}

type Dispatcher struct {
	store        DeliveryStore
	publisher    Publisher
	endpointID   string
	instanceID   string
	now          func() time.Time
	pollInterval time.Duration
}

func NewDispatcher(database DeliveryStore, publisher Publisher, endpointID, instanceID string) (*Dispatcher, error) {
	if database == nil || publisher == nil || len(endpointID) != 64 || instanceID == "" {
		return nil, errors.New("Relay operations notification dispatcher configuration is invalid")
	}
	if err := provider.ValidateProviderClass(publisher.ProviderDescriptor(), provider.ClassOperationsNotification); err != nil {
		return nil, errors.New("Relay operations notification provider descriptor is invalid")
	}
	return &Dispatcher{
		store: database, publisher: publisher, endpointID: endpointID, instanceID: instanceID,
		now: time.Now, pollInterval: defaultPollInterval,
	}, nil
}

func (d *Dispatcher) Run(ctx context.Context) error {
	if _, _, err := d.store.EnsureRelayOperationsCursor(ctx, d.endpointID); err != nil {
		return err
	}
	for {
		progressed, err := d.RunOnce(ctx)
		if err != nil {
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

// RunOnce stages before publication and then attempts one exact durable body.
// Receiver-controlled details never enter the returned or persisted error.
func (d *Dispatcher) RunOnce(ctx context.Context) (bool, error) {
	cursor, _, err := d.store.EnsureRelayOperationsCursor(ctx, d.endpointID)
	if err != nil {
		return false, err
	}
	delivery, err := d.store.DueRelayOperationsDelivery(ctx, d.endpointID)
	if errors.Is(err, store.ErrNotFound) {
		event, eventErr := d.store.NextRelayOperationsEvent(ctx, cursor.EventSequence)
		if errors.Is(eventErr, store.ErrNotFound) {
			return false, nil
		}
		if eventErr != nil {
			return false, eventErr
		}
		projected, body, buildErr := Build(d.instanceID, cursor.PseudonymKey, event)
		if buildErr != nil {
			return false, buildErr
		}
		delivery, err = d.store.StageRelayOperationsDelivery(ctx, d.endpointID, cursor.EventSequence, event, projected.DeliveryID, body)
	}
	if err != nil {
		return false, err
	}
	wire := provider.OperationsNotificationDelivery{
		SchemaVersion: provider.SchemaVersion, DeliveryID: delivery.DeliveryID,
		ContentType: provider.OperationsNotificationContentType, Body: append([]byte(nil), delivery.Body...),
	}
	now := d.now().UTC().Truncate(time.Second)
	if validationErr := provider.ValidateOperationsNotificationDelivery(wire); validationErr != nil {
		_, recordErr := d.store.FailRelayOperationsDelivery(ctx, d.endpointID, delivery.EventSequence, delivery.Attempts,
			"provider_invalid", now.Add(retryDelay(delivery.Attempts+1)))
		return true, recordErr
	}
	if publishErr := d.publisher.DeliverOperations(ctx, wire); publishErr != nil {
		code := "transport_error"
		if errors.Is(publishErr, provider.ErrRejected) {
			code = "receiver_rejected"
		} else if errors.Is(publishErr, provider.ErrInvalid) {
			code = "provider_invalid"
		}
		_, recordErr := d.store.FailRelayOperationsDelivery(ctx, d.endpointID, delivery.EventSequence, delivery.Attempts,
			code, now.Add(retryDelay(delivery.Attempts+1)))
		return true, recordErr
	}
	_, err = d.store.CompleteRelayOperationsDelivery(ctx, d.endpointID, delivery.EventSequence, delivery.Attempts)
	return true, err
}

func retryDelay(attempt int) time.Duration {
	switch attempt {
	case 1:
		return 5 * time.Second
	case 2:
		return 15 * time.Second
	case 3:
		return time.Minute
	case 4:
		return 5 * time.Minute
	case 5:
		return 15 * time.Minute
	case 6:
		return 30 * time.Minute
	default:
		return time.Hour
	}
}
