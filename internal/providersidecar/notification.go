package providersidecar

import (
	"context"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

const (
	Mode                         = "privacy-minimum-provider-sidecar"
	maxNotificationResponseBytes = 4096
)

// NotificationProvider is an immutable verified runtime. The sidecar executes
// as the Server's OS user; this is a process boundary, not an OS sandbox.
type NotificationProvider struct {
	descriptor       provider.Descriptor
	executable       string
	executableSHA256 string
	resources        []ManifestResource
	timeout          time.Duration
	endpointID       string
	calls            chan struct{}
}

func LoadNotificationProvider(manifestPath, trustKeyPath string) (*NotificationProvider, error) {
	payload, endpointID, err := ReadAndVerifyManifest(manifestPath, trustKeyPath)
	if err != nil || validateNotificationDescriptor(payload.Descriptor) != nil || payload.Protocol != provider.NotificationSidecarProtocol {
		if err != nil {
			return nil, err
		}
		return nil, provider.ErrInvalid
	}
	return &NotificationProvider{
		descriptor: payload.Descriptor, executable: payload.Executable, executableSHA256: payload.ExecutableSHA256,
		resources: cloneManifestResources(payload.Resources),
		timeout:   time.Duration(payload.TimeoutMillis) * time.Millisecond, endpointID: endpointID, calls: make(chan struct{}, MaxConcurrentCalls),
	}, nil
}

func (p *NotificationProvider) ProviderDescriptor() provider.Descriptor {
	if p == nil {
		return provider.Descriptor{}
	}
	result := p.descriptor
	result.Classes = append([]provider.Class(nil), result.Classes...)
	return result
}

func (p *NotificationProvider) EndpointID() string {
	if p == nil {
		return ""
	}
	return p.endpointID
}

func (p *NotificationProvider) Deliver(ctx context.Context, delivery provider.NotificationDelivery) error {
	if p == nil || errInvalidNotificationRuntime(p) || provider.ValidateNotificationDelivery(delivery) != nil {
		return provider.ErrInvalid
	}
	request := provider.NotificationSidecarRequest{
		SchemaVersion: provider.SchemaVersion, Operation: provider.NotificationSidecarOperation,
		Delivery: provider.CloneNotificationDelivery(delivery),
	}
	if err := provider.ValidateNotificationSidecarRequest(request); err != nil {
		return provider.ErrInvalid
	}
	var response provider.NotificationSidecarResponse
	if err := executeSidecar(
		ctx, p.executable, p.executableSHA256, provider.NotificationSidecarProtocol,
		p.resources,
		p.timeout, p.calls, request, &response, maxNotificationResponseBytes,
	); err != nil {
		return err
	}
	if provider.ValidateNotificationSidecarResponse(response) != nil {
		return provider.ErrInvalid
	}
	switch response.Status {
	case provider.SidecarStatusAccepted:
		return nil
	case provider.SidecarStatusRejected:
		return provider.ErrRejected
	case provider.SidecarStatusUnavailable:
		return provider.ErrUnavailable
	default:
		return provider.ErrInvalid
	}
}

func errInvalidNotificationRuntime(p *NotificationProvider) bool {
	if p.executable == "" || p.executableSHA256 == "" || len(p.endpointID) != 64 || p.timeout < MinTimeout || p.timeout > MaxTimeout || p.calls == nil ||
		validateManifestResources(p.resources, p.executable) != nil {
		return true
	}
	return validateNotificationDescriptor(p.descriptor) != nil
}

var _ provider.NotificationProvider = (*NotificationProvider)(nil)
