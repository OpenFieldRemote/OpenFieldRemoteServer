package providersidecar

import (
	"context"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

const maxRelayResponseBytes = 64 << 10

// RelayProvider runs signed, one-shot STUN/TURN providers outside the Server
// address space. It sees only the SDK's role, opaque endpoint reference, and
// whole-second request time; it never receives account or session IDs.
type RelayProvider struct {
	descriptor       provider.Descriptor
	executable       string
	executableSHA256 string
	resources        []ManifestResource
	timeout          time.Duration
	endpointID       string
	calls            chan struct{}
}

func LoadRelayProvider(manifestPath, trustKeyPath string) (*RelayProvider, error) {
	payload, endpointID, err := ReadAndVerifyManifest(manifestPath, trustKeyPath)
	if err != nil || validateRelayDescriptor(payload.Descriptor) != nil || payload.Protocol != provider.RelaySidecarProtocol {
		if err != nil {
			return nil, err
		}
		return nil, provider.ErrInvalid
	}
	return &RelayProvider{
		descriptor: payload.Descriptor, executable: payload.Executable, executableSHA256: payload.ExecutableSHA256,
		resources: cloneManifestResources(payload.Resources),
		timeout:   time.Duration(payload.TimeoutMillis) * time.Millisecond, endpointID: endpointID, calls: make(chan struct{}, MaxConcurrentCalls),
	}, nil
}

func (p *RelayProvider) ProviderDescriptor() provider.Descriptor {
	if p == nil {
		return provider.Descriptor{}
	}
	result := p.descriptor
	result.Classes = append([]provider.Class(nil), result.Classes...)
	return result
}

func (p *RelayProvider) EndpointID() string {
	if p == nil {
		return ""
	}
	return p.endpointID
}

func (p *RelayProvider) AgentDefaults(ctx context.Context) (provider.RelayResult, error) {
	if p == nil || errInvalidRelayRuntime(p) {
		return provider.RelayResult{}, provider.ErrInvalid
	}
	request := provider.RelayDefaultsSidecarRequest()
	result, err := p.call(ctx, request)
	if err != nil {
		return provider.RelayResult{}, err
	}
	if provider.ValidateRelayDefaults(result) != nil {
		return provider.RelayResult{}, provider.ErrInvalid
	}
	return provider.CloneRelayResult(result), nil
}

func (p *RelayProvider) Issue(ctx context.Context, request provider.RelayRequest) (provider.RelayResult, error) {
	if p == nil || errInvalidRelayRuntime(p) || provider.ValidateRelayRequest(request) != nil {
		return provider.RelayResult{}, provider.ErrInvalid
	}
	wireRequest := provider.RelayIssueSidecarRequest(request)
	result, err := p.call(ctx, wireRequest)
	if err != nil {
		return provider.RelayResult{}, err
	}
	// Validate again against the original (possibly sub-second) request time so
	// wire truncation can never lengthen an otherwise too-short credential TTL.
	if provider.ValidateRelayResult(request, result) != nil {
		return provider.RelayResult{}, provider.ErrInvalid
	}
	return provider.CloneRelayResult(result), nil
}

func (p *RelayProvider) call(ctx context.Context, request provider.RelaySidecarRequest) (provider.RelayResult, error) {
	if provider.ValidateRelaySidecarRequest(request) != nil {
		return provider.RelayResult{}, provider.ErrInvalid
	}
	var response provider.RelaySidecarResponse
	if err := executeSidecar(
		ctx, p.executable, p.executableSHA256, provider.RelaySidecarProtocol,
		p.resources,
		p.timeout, p.calls, request, &response, maxRelayResponseBytes,
	); err != nil {
		return provider.RelayResult{}, err
	}
	if provider.ValidateRelaySidecarResponse(request, response) != nil {
		return provider.RelayResult{}, provider.ErrInvalid
	}
	switch response.Status {
	case provider.SidecarStatusAccepted:
		return response.RelayResult(), nil
	case provider.SidecarStatusRejected:
		return provider.RelayResult{}, provider.ErrRejected
	case provider.SidecarStatusUnavailable:
		return provider.RelayResult{}, provider.ErrUnavailable
	default:
		return provider.RelayResult{}, provider.ErrInvalid
	}
}

func errInvalidRelayRuntime(p *RelayProvider) bool {
	if p.executable == "" || p.executableSHA256 == "" || len(p.endpointID) != 64 || p.timeout < MinTimeout || p.timeout > MaxTimeout || p.calls == nil ||
		validateManifestResources(p.resources, p.executable) != nil {
		return true
	}
	return validateRelayDescriptor(p.descriptor) != nil
}

var _ provider.RelayProvider = (*RelayProvider)(nil)
