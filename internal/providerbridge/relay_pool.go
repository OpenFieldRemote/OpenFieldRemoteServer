package providerbridge

import (
	"errors"
	"regexp"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

const (
	RelayProviderPoolMaximumEntries    = 4
	RelayProviderPoolMaximumGeneration = 1<<53 - 1
)

var relayProviderPoolIDPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9._-]{0,30}[a-z0-9])?$`)

var (
	ErrRelayProviderPoolSelectionConflict = errors.New("Relay Provider pool selection changed")
	ErrRelayProviderPoolUnknownSelection  = errors.New("Relay Provider pool selection is unavailable")
)

type RelayProviderPoolEntry struct {
	ID      string
	Runtime *SessionICEAdapter
}

type RelayProviderPoolSnapshot struct {
	ActiveID   string
	IDs        []string
	Generation uint64
	Available  bool
}

type EndpointICEIssuer func(endpoint string, now time.Time) ([]protocol.ICEServer, int64)

// RelayProviderPool is an immutable set of already-validated Relay runtimes
// with one explicit active selection. It never retries another entry after a
// failure. The read lock intentionally spans Provider calls so a manual switch
// cannot split one paired Agent/Viewer credential issuance across providers.
type RelayProviderPool struct {
	mu         sync.RWMutex
	entries    map[string]*SessionICEAdapter
	order      []string
	activeID   string
	generation uint64
	disabled   bool
}

func NewRelayProviderPool(entries []RelayProviderPoolEntry, activeID string) (*RelayProviderPool, error) {
	return NewRelayProviderPoolAtGeneration(entries, activeID, 1)
}

func NewRelayProviderPoolAtGeneration(entries []RelayProviderPoolEntry, activeID string, generation uint64) (*RelayProviderPool, error) {
	if len(entries) < 1 || len(entries) > RelayProviderPoolMaximumEntries || !ValidRelayProviderPoolID(activeID) ||
		generation < 1 || generation > RelayProviderPoolMaximumGeneration {
		return nil, errors.New("Relay Provider pool configuration is invalid")
	}
	pool := &RelayProviderPool{
		entries:    make(map[string]*SessionICEAdapter, len(entries)),
		order:      make([]string, 0, len(entries)),
		activeID:   activeID,
		generation: generation,
	}
	for _, entry := range entries {
		if !ValidRelayProviderPoolID(entry.ID) || entry.Runtime == nil {
			return nil, errors.New("Relay Provider pool entry is invalid")
		}
		if _, exists := pool.entries[entry.ID]; exists {
			return nil, errors.New("Relay Provider pool entry is duplicated")
		}
		pool.entries[entry.ID] = entry.Runtime
		pool.order = append(pool.order, entry.ID)
	}
	if pool.entries[activeID] == nil {
		return nil, ErrRelayProviderPoolUnknownSelection
	}
	return pool, nil
}

func ValidRelayProviderPoolID(value string) bool {
	return len(value) >= 1 && len(value) <= 32 && relayProviderPoolIDPattern.MatchString(value)
}

func (pool *RelayProviderPool) Snapshot() RelayProviderPoolSnapshot {
	if pool == nil {
		return RelayProviderPoolSnapshot{}
	}
	pool.mu.RLock()
	defer pool.mu.RUnlock()
	return RelayProviderPoolSnapshot{
		ActiveID:   pool.activeID,
		IDs:        append([]string(nil), pool.order...),
		Generation: pool.generation,
		Available:  !pool.disabled,
	}
}

// Select changes only the in-process selection and requires the caller's
// observed generation. Persistence and authorization remain Server concerns.
func (pool *RelayProviderPool) Select(providerID string, expectedGeneration uint64) (RelayProviderPoolSnapshot, bool, error) {
	if pool == nil || !ValidRelayProviderPoolID(providerID) {
		return RelayProviderPoolSnapshot{}, false, ErrRelayProviderPoolUnknownSelection
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if pool.disabled {
		return RelayProviderPoolSnapshot{}, false, ErrRelayProviderPoolUnknownSelection
	}
	if expectedGeneration != pool.generation {
		return RelayProviderPoolSnapshot{}, false, ErrRelayProviderPoolSelectionConflict
	}
	if pool.entries[providerID] == nil {
		return RelayProviderPoolSnapshot{}, false, ErrRelayProviderPoolUnknownSelection
	}
	changed := providerID != pool.activeID
	if changed {
		if pool.generation >= RelayProviderPoolMaximumGeneration {
			return RelayProviderPoolSnapshot{}, false, ErrRelayProviderPoolSelectionConflict
		}
		pool.activeID = providerID
		pool.generation++
	}
	return RelayProviderPoolSnapshot{
		ActiveID:   pool.activeID,
		IDs:        append([]string(nil), pool.order...),
		Generation: pool.generation,
		Available:  true,
	}, changed, nil
}

// Disable fails the runtime closed after an unexpected persistence/runtime
// divergence. It never chooses another entry and cannot be reversed without a
// process restart that reloads the persisted selection.
func (pool *RelayProviderPool) Disable() {
	if pool == nil {
		return
	}
	pool.mu.Lock()
	pool.disabled = true
	pool.mu.Unlock()
}

func (pool *RelayProviderPool) AgentDefaults() []protocol.ICEServer {
	if pool == nil {
		return nil
	}
	pool.mu.RLock()
	defer pool.mu.RUnlock()
	if pool.disabled {
		return nil
	}
	runtime := pool.entries[pool.activeID]
	if runtime == nil {
		return nil
	}
	return runtime.AgentDefaults()
}

func (pool *RelayProviderPool) ForEndpoint(endpoint string, now time.Time) ([]protocol.ICEServer, int64) {
	if pool == nil {
		return nil, 0
	}
	pool.mu.RLock()
	defer pool.mu.RUnlock()
	if pool.disabled {
		return nil, 0
	}
	runtime := pool.entries[pool.activeID]
	if runtime == nil {
		return nil, 0
	}
	return runtime.ForEndpoint(endpoint, now)
}

// ForEndpointPair issues both sides under one selection lock. A partial result
// is discarded in full; callers never receive credentials from only one side.
func (pool *RelayProviderPool) ForEndpointPair(agentEndpoint, viewerEndpoint string, now time.Time) (
	agentServers []protocol.ICEServer, agentExpiresAt int64,
	viewerServers []protocol.ICEServer, viewerExpiresAt int64,
) {
	if pool == nil {
		return nil, 0, nil, 0
	}
	pool.mu.RLock()
	defer pool.mu.RUnlock()
	if pool.disabled {
		return nil, 0, nil, 0
	}
	runtime := pool.entries[pool.activeID]
	if runtime == nil {
		return nil, 0, nil, 0
	}
	agentServers, agentExpiresAt = runtime.ForEndpoint(agentEndpoint, now)
	viewerServers, viewerExpiresAt = runtime.ForEndpoint(viewerEndpoint, now)
	if len(agentServers) == 0 || agentExpiresAt <= 0 || len(viewerServers) == 0 || viewerExpiresAt <= 0 {
		return nil, 0, nil, 0
	}
	return agentServers, agentExpiresAt, viewerServers, viewerExpiresAt
}

// WithActiveEndpointIssuer holds one selection across an entire multi-call
// consumer such as the TURN data-plane probe. A manual switch therefore cannot
// split its independently scoped credentials across providers.
func (pool *RelayProviderPool) WithActiveEndpointIssuer(run func(EndpointICEIssuer) error) error {
	if pool == nil || run == nil {
		return ErrRelayProviderPoolUnknownSelection
	}
	pool.mu.RLock()
	defer pool.mu.RUnlock()
	if pool.disabled {
		return ErrRelayProviderPoolUnknownSelection
	}
	runtime := pool.entries[pool.activeID]
	if runtime == nil {
		return ErrRelayProviderPoolUnknownSelection
	}
	return run(runtime.ForEndpoint)
}

// WithActiveEndpointIssuerAtGeneration binds a consumer to both one active
// runtime and the exact selection generation that supplied it. This lets
// durable health evidence be partitioned without a switch racing between the
// generation read and credential issuance.
func (pool *RelayProviderPool) WithActiveEndpointIssuerAtGeneration(run func(EndpointICEIssuer, uint64, RelayRuntimeStatus) error) error {
	if pool == nil || run == nil {
		return ErrRelayProviderPoolUnknownSelection
	}
	pool.mu.RLock()
	defer pool.mu.RUnlock()
	if pool.disabled {
		return ErrRelayProviderPoolUnknownSelection
	}
	runtime := pool.entries[pool.activeID]
	if runtime == nil {
		return ErrRelayProviderPoolUnknownSelection
	}
	return run(runtime.ForEndpoint, pool.generation, runtime.RuntimeStatus())
}

func (pool *RelayProviderPool) RuntimeStatus() RelayRuntimeStatus {
	if pool == nil {
		return DisabledRelayRuntimeStatus()
	}
	pool.mu.RLock()
	defer pool.mu.RUnlock()
	if pool.disabled {
		return DisabledRelayRuntimeStatus()
	}
	runtime := pool.entries[pool.activeID]
	if runtime == nil {
		return DisabledRelayRuntimeStatus()
	}
	return runtime.RuntimeStatus()
}

func (pool *RelayProviderPool) RuntimeProbe() RelayRuntimeProbeResult {
	if pool == nil {
		return RelayRuntimeProbeResult{SchemaVersion: RelayRuntimeProbeSchemaVersion, AgentDefaults: RelayRuntimeProbeSuppressed, Issue: RelayRuntimeProbeSuppressed}
	}
	pool.mu.RLock()
	defer pool.mu.RUnlock()
	if pool.disabled {
		return RelayRuntimeProbeResult{SchemaVersion: RelayRuntimeProbeSchemaVersion, AgentDefaults: RelayRuntimeProbeSuppressed, Issue: RelayRuntimeProbeSuppressed}
	}
	runtime := pool.entries[pool.activeID]
	if runtime == nil {
		return RelayRuntimeProbeResult{SchemaVersion: RelayRuntimeProbeSchemaVersion, AgentDefaults: RelayRuntimeProbeSuppressed, Issue: RelayRuntimeProbeSuppressed}
	}
	return runtime.RuntimeProbe()
}
