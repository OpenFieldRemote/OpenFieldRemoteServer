package providersidecar

import (
	"context"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

type OperationsNotificationProvider struct {
	descriptor       provider.Descriptor
	executable       string
	executableSHA256 string
	resources        []ManifestResource
	timeout          time.Duration
	endpointID       string
	calls            chan struct{}
}

func LoadOperationsNotificationProvider(manifestPath, trustKeyPath string) (*OperationsNotificationProvider, error) {
	payload, endpointID, err := ReadAndVerifyManifest(manifestPath, trustKeyPath)
	if err != nil || validateOperationsNotificationDescriptor(payload.Descriptor) != nil || payload.Protocol != provider.OperationsNotificationSidecarProtocol {
		if err != nil {
			return nil, err
		}
		return nil, provider.ErrInvalid
	}
	return &OperationsNotificationProvider{
		descriptor: payload.Descriptor, executable: payload.Executable, executableSHA256: payload.ExecutableSHA256,
		resources: cloneManifestResources(payload.Resources), timeout: time.Duration(payload.TimeoutMillis) * time.Millisecond,
		endpointID: endpointID, calls: make(chan struct{}, MaxConcurrentCalls),
	}, nil
}

func (p *OperationsNotificationProvider) ProviderDescriptor() provider.Descriptor {
	if p == nil {
		return provider.Descriptor{}
	}
	result := p.descriptor
	result.Classes = append([]provider.Class(nil), result.Classes...)
	return result
}

func (p *OperationsNotificationProvider) EndpointID() string {
	if p == nil {
		return ""
	}
	return p.endpointID
}

func (p *OperationsNotificationProvider) DeliverOperations(ctx context.Context, delivery provider.OperationsNotificationDelivery) error {
	if p == nil || p.invalid() || provider.ValidateOperationsNotificationDelivery(delivery) != nil {
		return provider.ErrInvalid
	}
	request := provider.OperationsNotificationSidecarRequest{
		SchemaVersion: provider.SchemaVersion, Operation: provider.OperationsNotificationSidecarOperation,
		Delivery: provider.CloneOperationsNotificationDelivery(delivery),
	}
	if provider.ValidateOperationsNotificationSidecarRequest(request) != nil {
		return provider.ErrInvalid
	}
	var response provider.OperationsNotificationSidecarResponse
	if err := executeSidecar(ctx, p.executable, p.executableSHA256, provider.OperationsNotificationSidecarProtocol,
		p.resources, p.timeout, p.calls, request, &response, maxNotificationResponseBytes); err != nil {
		return err
	}
	if provider.ValidateOperationsNotificationSidecarResponse(response) != nil {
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

func (p *OperationsNotificationProvider) invalid() bool {
	return p.executable == "" || p.executableSHA256 == "" || len(p.endpointID) != 64 || p.timeout < MinTimeout || p.timeout > MaxTimeout || p.calls == nil ||
		validateManifestResources(p.resources, p.executable) != nil || validateOperationsNotificationDescriptor(p.descriptor) != nil
}

var _ provider.OperationsNotificationProvider = (*OperationsNotificationProvider)(nil)
