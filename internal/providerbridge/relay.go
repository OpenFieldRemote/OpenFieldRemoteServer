// Package providerbridge adapts existing OpenField runtime implementations to
// the public Provider SDK without exposing internal identifiers or protocol
// structs across that boundary.
package providerbridge

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

const relayCallTimeout = 2 * time.Second

// SessionICESource is the compatibility boundary for the existing audited
// coturn REST issuers. endpoint already contains an opaque SDK reference; raw
// device, Viewer, session, and negotiation IDs never reach this interface.
type SessionICESource interface {
	AgentDefaults() []protocol.ICEServer
	ForEndpoint(endpoint string, now time.Time) ([]protocol.ICEServer, int64)
}

// RelayRuntime exposes an existing SessionICESource through the public SDK.
type RelayRuntime struct {
	descriptor provider.Descriptor
	source     SessionICESource
}

func NewRelayRuntime(descriptor provider.Descriptor, source SessionICESource) (*RelayRuntime, error) {
	if source == nil || provider.ValidateProviderClass(descriptor, provider.ClassRelay) != nil {
		return nil, errors.New("relay runtime provider configuration is invalid")
	}
	descriptor.Classes = append([]provider.Class(nil), descriptor.Classes...)
	return &RelayRuntime{descriptor: descriptor, source: source}, nil
}

func (runtime *RelayRuntime) ProviderDescriptor() provider.Descriptor {
	if runtime == nil {
		return provider.Descriptor{}
	}
	descriptor := runtime.descriptor
	descriptor.Classes = append([]provider.Class(nil), descriptor.Classes...)
	return descriptor
}

func (runtime *RelayRuntime) AgentDefaults(ctx context.Context) (provider.RelayResult, error) {
	if runtime == nil || runtime.source == nil {
		return provider.RelayResult{}, provider.ErrUnavailable
	}
	select {
	case <-ctx.Done():
		return provider.RelayResult{}, provider.ErrUnavailable
	default:
	}
	result := provider.RelayResult{SchemaVersion: provider.SchemaVersion, Servers: toProviderICEServers(runtime.source.AgentDefaults())}
	if err := provider.ValidateRelayDefaults(result); err != nil {
		return provider.RelayResult{}, err
	}
	return provider.CloneRelayResult(result), nil
}

func (runtime *RelayRuntime) Issue(ctx context.Context, request provider.RelayRequest) (provider.RelayResult, error) {
	if runtime == nil || runtime.source == nil {
		return provider.RelayResult{}, provider.ErrUnavailable
	}
	if err := provider.ValidateRelayRequest(request); err != nil {
		return provider.RelayResult{}, err
	}
	select {
	case <-ctx.Done():
		return provider.RelayResult{}, provider.ErrUnavailable
	default:
	}
	servers, expiresAt := runtime.source.ForEndpoint(request.EndpointRef, request.RequestedAt)
	if len(servers) == 0 || expiresAt <= 0 {
		return provider.RelayResult{}, provider.ErrUnavailable
	}
	result := provider.RelayResult{
		SchemaVersion: provider.SchemaVersion,
		Servers:       toProviderICEServers(servers),
		ExpiresAt:     time.Unix(expiresAt, 0).UTC(),
	}
	if err := provider.ValidateRelayResult(request, result); err != nil {
		return provider.RelayResult{}, err
	}
	return provider.CloneRelayResult(result), nil
}

// SessionICEAdapter projects the SDK interface back into Relay's established
// in-process call shape. A fresh process key pseudonymizes every raw endpoint
// before any provider code runs. Provider failures return an empty snapshot;
// callers retain the encrypted WebSocket Relay path and never use malformed or
// stale TURN credentials.
type SessionICEAdapter struct {
	runtime         provider.RelayProvider
	key             [32]byte
	timeout         time.Duration
	defaultsCircuit relayCircuit
	issueCircuit    relayCircuit
}

func NewSessionICEAdapter(runtime provider.RelayProvider) (*SessionICEAdapter, error) {
	return NewSessionICEAdapterWithObserver(runtime, nil)
}

// NewSessionICEAdapterWithObserver adds a bounded circuit-breaker observer.
// Events contain only fixed state/reason values and never Provider-controlled
// text or identifiers.
func NewSessionICEAdapterWithObserver(runtime provider.RelayProvider, observer RelayCircuitObserver) (*SessionICEAdapter, error) {
	if runtime == nil || provider.ValidateProviderClass(runtime.ProviderDescriptor(), provider.ClassRelay) != nil {
		return nil, errors.New("relay SDK adapter configuration is invalid")
	}
	adapter := &SessionICEAdapter{
		runtime: runtime, timeout: relayCallTimeout,
		defaultsCircuit: newRelayCircuit(RelayCircuitAgentDefaults, observer),
		issueCircuit:    newRelayCircuit(RelayCircuitIssue, observer),
	}
	if _, err := rand.Read(adapter.key[:]); err != nil {
		return nil, errors.New("initialize relay SDK reference key")
	}
	return adapter, nil
}

func (adapter *SessionICEAdapter) AgentDefaults() []protocol.ICEServer {
	if adapter == nil || adapter.runtime == nil {
		return nil
	}
	permit, allowed := adapter.defaultsCircuit.begin()
	if !allowed {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), adapter.timeout)
	defer cancel()
	result, err := adapter.runtime.AgentDefaults(ctx)
	if err == nil {
		err = provider.ValidateRelayDefaults(result)
	}
	adapter.defaultsCircuit.finish(permit, relayCallHealthy(err))
	if err != nil {
		return nil
	}
	return toProtocolICEServers(provider.CloneRelayResult(result).Servers)
}

func (adapter *SessionICEAdapter) ForEndpoint(endpoint string, now time.Time) ([]protocol.ICEServer, int64) {
	if adapter == nil || adapter.runtime == nil || now.IsZero() {
		return nil, 0
	}
	roleText, _, found := strings.Cut(endpoint, "\x00")
	role := provider.RelayRole(roleText)
	if !found || role != provider.RelayRoleAgent && role != provider.RelayRoleViewer {
		return nil, 0
	}
	permit, allowed := adapter.issueCircuit.begin()
	if !allowed {
		return nil, 0
	}
	request := provider.RelayRequest{
		SchemaVersion: provider.SchemaVersion,
		Role:          role,
		EndpointRef:   adapter.endpointReference(endpoint),
		RequestedAt:   now.UTC(),
	}
	ctx, cancel := context.WithTimeout(context.Background(), adapter.timeout)
	defer cancel()
	result, err := adapter.runtime.Issue(ctx, request)
	if err == nil {
		err = provider.ValidateRelayResult(request, result)
	}
	adapter.issueCircuit.finish(permit, relayCallHealthy(err))
	if err != nil {
		return nil, 0
	}
	result = provider.CloneRelayResult(result)
	return toProtocolICEServers(result.Servers), result.ExpiresAt.Unix()
}

func relayCallHealthy(err error) bool {
	return err == nil || errors.Is(err, provider.ErrRejected)
}

// RuntimeStatus returns a read-only, privacy-bounded circuit snapshot. It does
// not call the Provider or advance an open circuit into half-open.
func (adapter *SessionICEAdapter) RuntimeStatus() RelayRuntimeStatus {
	if adapter == nil || adapter.runtime == nil {
		return DisabledRelayRuntimeStatus()
	}
	status := RelayRuntimeStatus{
		SchemaVersion: RelayRuntimeStatusSchemaVersion,
		Configured:    true,
		AgentDefaults: adapter.defaultsCircuit.runtimeStatus(),
		Issue:         adapter.issueCircuit.runtimeStatus(),
	}
	return status
}

// RuntimeProbe performs one explicit, bounded synthetic call for each Relay
// operation through the same circuits used by real sessions. It discards all
// Provider output and credentials. The issue request uses a fresh random input
// before process-key pseudonymization so repeated checks are not linkable by a
// stable endpoint reference.
func (adapter *SessionICEAdapter) RuntimeProbe() RelayRuntimeProbeResult {
	result := RelayRuntimeProbeResult{SchemaVersion: RelayRuntimeProbeSchemaVersion}
	if adapter == nil || adapter.runtime == nil {
		result.AgentDefaults = RelayRuntimeProbeSuppressed
		result.Issue = RelayRuntimeProbeSuppressed
		return result
	}
	result.AgentDefaults = adapter.runtimeProbeAgentDefaults()
	result.Issue = adapter.runtimeProbeIssue()
	return result
}

func (adapter *SessionICEAdapter) runtimeProbeAgentDefaults() RelayRuntimeProbeOutcome {
	permit, allowed := adapter.defaultsCircuit.begin()
	if !allowed {
		return RelayRuntimeProbeSuppressed
	}
	ctx, cancel := context.WithTimeout(context.Background(), adapter.timeout)
	defer cancel()
	result, err := adapter.runtime.AgentDefaults(ctx)
	if err == nil {
		err = provider.ValidateRelayDefaults(result)
	}
	adapter.defaultsCircuit.finish(permit, relayCallHealthy(err))
	return relayRuntimeProbeOutcome(err)
}

func (adapter *SessionICEAdapter) runtimeProbeIssue() RelayRuntimeProbeOutcome {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return RelayRuntimeProbeFailed
	}
	permit, allowed := adapter.issueCircuit.begin()
	if !allowed {
		return RelayRuntimeProbeSuppressed
	}
	now := time.Now().UTC()
	request := provider.RelayRequest{
		SchemaVersion: provider.SchemaVersion,
		Role:          provider.RelayRoleViewer,
		EndpointRef:   adapter.endpointReference("viewer\x00relay-runtime-probe\x00" + base64.RawURLEncoding.EncodeToString(nonce[:])),
		RequestedAt:   now,
	}
	ctx, cancel := context.WithTimeout(context.Background(), adapter.timeout)
	defer cancel()
	result, err := adapter.runtime.Issue(ctx, request)
	if err == nil {
		err = provider.ValidateRelayResult(request, result)
	}
	adapter.issueCircuit.finish(permit, relayCallHealthy(err))
	return relayRuntimeProbeOutcome(err)
}

func relayRuntimeProbeOutcome(err error) RelayRuntimeProbeOutcome {
	if err == nil {
		return RelayRuntimeProbePassed
	}
	if errors.Is(err, provider.ErrRejected) {
		return RelayRuntimeProbeRejected
	}
	return RelayRuntimeProbeFailed
}

func (adapter *SessionICEAdapter) endpointReference(endpoint string) string {
	mac := hmac.New(sha256.New, adapter.key[:])
	_, _ = mac.Write([]byte("openfield-provider-relay-endpoint-v1\x00"))
	_, _ = mac.Write([]byte(endpoint))
	return "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func toProviderICEServers(servers []protocol.ICEServer) []provider.ICEServer {
	result := make([]provider.ICEServer, len(servers))
	for index, server := range servers {
		result[index] = provider.ICEServer{
			URLs: append([]string(nil), server.URLs...), Username: server.Username, Credential: server.Credential,
		}
	}
	return result
}

func toProtocolICEServers(servers []provider.ICEServer) []protocol.ICEServer {
	result := make([]protocol.ICEServer, len(servers))
	for index, server := range servers {
		result[index] = protocol.ICEServer{
			URLs: append([]string(nil), server.URLs...), Username: server.Username, Credential: server.Credential,
		}
	}
	return result
}
