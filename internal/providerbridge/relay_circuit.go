package providerbridge

import (
	"errors"
	"sync"
	"time"
)

const (
	relayCircuitFailureThreshold = 3
	relayCircuitCooldown         = 30 * time.Second
)

// RelayCircuitState is a privacy-bounded operational state. It intentionally
// contains no Provider identity, endpoint, manifest path, or error text.
type RelayCircuitState string

const (
	RelayCircuitClosed   RelayCircuitState = "closed"
	RelayCircuitOpen     RelayCircuitState = "open"
	RelayCircuitHalfOpen RelayCircuitState = "half_open"
	RelayCircuitDisabled RelayCircuitState = "disabled"
)

const RelayRuntimeStatusSchemaVersion = 1

// RelayOperationRuntimeStatus is the bounded, non-identifying snapshot for one
// operation. It is observational only and never starts a Provider probe.
type RelayOperationRuntimeStatus struct {
	State             RelayCircuitState `json:"state"`
	FailureStreak     int               `json:"failureStreak"`
	RetryAfterSeconds int64             `json:"retryAfterSeconds"`
}

// RelayRuntimeStatus is safe for an authenticated operator UI. It contains no
// Provider identity, path, endpoint, credential, error, usage, or session data.
type RelayRuntimeStatus struct {
	SchemaVersion int                         `json:"schemaVersion"`
	Configured    bool                        `json:"configured"`
	AgentDefaults RelayOperationRuntimeStatus `json:"agentDefaults"`
	Issue         RelayOperationRuntimeStatus `json:"issue"`
}

func DisabledRelayRuntimeStatus() RelayRuntimeStatus {
	disabled := RelayOperationRuntimeStatus{State: RelayCircuitDisabled}
	return RelayRuntimeStatus{
		SchemaVersion: RelayRuntimeStatusSchemaVersion,
		AgentDefaults: disabled,
		Issue:         disabled,
	}
}

func ValidateRelayRuntimeStatus(status RelayRuntimeStatus) error {
	if status.SchemaVersion != RelayRuntimeStatusSchemaVersion {
		return errors.New("relay runtime status schema is invalid")
	}
	if !status.Configured {
		disabled := RelayOperationRuntimeStatus{State: RelayCircuitDisabled}
		if status.AgentDefaults != disabled || status.Issue != disabled {
			return errors.New("disabled relay runtime status is invalid")
		}
		return nil
	}
	if !validRelayOperationRuntimeStatus(status.AgentDefaults) || !validRelayOperationRuntimeStatus(status.Issue) {
		return errors.New("relay operation runtime status is invalid")
	}
	return nil
}

func validRelayOperationRuntimeStatus(status RelayOperationRuntimeStatus) bool {
	if status.FailureStreak < 0 || status.FailureStreak > relayCircuitFailureThreshold ||
		status.RetryAfterSeconds < 0 || status.RetryAfterSeconds > int64(relayCircuitCooldown/time.Second) {
		return false
	}
	switch status.State {
	case RelayCircuitClosed:
		return status.FailureStreak < relayCircuitFailureThreshold && status.RetryAfterSeconds == 0
	case RelayCircuitOpen:
		return status.FailureStreak == relayCircuitFailureThreshold
	case RelayCircuitHalfOpen:
		return status.FailureStreak == relayCircuitFailureThreshold && status.RetryAfterSeconds == 0
	default:
		return false
	}
}

// RelayCircuitOperation separates defaults discovery from credential issue;
// the two operations have different dependencies and failure domains.
type RelayCircuitOperation string

const (
	RelayCircuitAgentDefaults RelayCircuitOperation = "agent_defaults"
	RelayCircuitIssue         RelayCircuitOperation = "issue"
)

// RelayCircuitReason is a closed set suitable for structured operational logs.
type RelayCircuitReason string

const (
	RelayCircuitFailureThresholdReached RelayCircuitReason = "failure_threshold"
	RelayCircuitProbeStarted            RelayCircuitReason = "probe_started"
	RelayCircuitProbeSucceeded          RelayCircuitReason = "probe_succeeded"
	RelayCircuitProbeFailed             RelayCircuitReason = "probe_failed"
)

// RelayCircuitEvent reports only a state transition and a fixed reason.
// CooldownSeconds is non-zero only when the circuit opens.
type RelayCircuitEvent struct {
	Operation       RelayCircuitOperation
	State           RelayCircuitState
	Reason          RelayCircuitReason
	CooldownSeconds int64
}

// Valid reports whether the transition is one of the circuit's exact public
// shapes. Observers can use it to reject synthetic or future free-form input.
func (event RelayCircuitEvent) Valid() bool {
	if event.Operation != RelayCircuitAgentDefaults && event.Operation != RelayCircuitIssue {
		return false
	}
	switch event.State {
	case RelayCircuitOpen:
		return (event.Reason == RelayCircuitFailureThresholdReached || event.Reason == RelayCircuitProbeFailed) &&
			event.CooldownSeconds == int64(relayCircuitCooldown/time.Second)
	case RelayCircuitHalfOpen:
		return event.Reason == RelayCircuitProbeStarted && event.CooldownSeconds == 0
	case RelayCircuitClosed:
		return event.Reason == RelayCircuitProbeSucceeded && event.CooldownSeconds == 0
	default:
		return false
	}
}

// RelayCircuitObserver receives bounded transition events after the circuit
// lock is released. Implementations must not block Provider calls for long.
type RelayCircuitObserver func(RelayCircuitEvent)

type relayCircuitPermit struct {
	generation uint64
	probe      bool
}

type relayCircuit struct {
	mu         sync.Mutex
	clock      func() time.Time
	observer   RelayCircuitObserver
	operation  RelayCircuitOperation
	state      RelayCircuitState
	failures   int
	retryAt    time.Time
	generation uint64
}

func newRelayCircuit(operation RelayCircuitOperation, observer RelayCircuitObserver) relayCircuit {
	return relayCircuit{clock: time.Now, observer: observer, operation: operation, state: RelayCircuitClosed}
}

func (c *relayCircuit) begin() (relayCircuitPermit, bool) {
	if c == nil {
		return relayCircuitPermit{}, false
	}
	c.mu.Lock()
	now := c.nowLocked()
	permit := relayCircuitPermit{generation: c.generation}
	var event *RelayCircuitEvent
	switch c.state {
	case RelayCircuitClosed:
		// Closed calls may run concurrently. The generation prevents a late
		// completion from changing a circuit opened by newer evidence.
	case RelayCircuitOpen:
		if now.Before(c.retryAt) {
			c.mu.Unlock()
			return relayCircuitPermit{}, false
		}
		c.state = RelayCircuitHalfOpen
		permit.probe = true
		event = &RelayCircuitEvent{Operation: c.operation, State: RelayCircuitHalfOpen, Reason: RelayCircuitProbeStarted}
	case RelayCircuitHalfOpen:
		c.mu.Unlock()
		return relayCircuitPermit{}, false
	default:
		c.mu.Unlock()
		return relayCircuitPermit{}, false
	}
	observer := c.observer
	c.mu.Unlock()
	emitRelayCircuitEvent(observer, event)
	return permit, true
}

func (c *relayCircuit) finish(permit relayCircuitPermit, healthy bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if permit.generation != c.generation {
		c.mu.Unlock()
		return
	}
	now := c.nowLocked()
	var event *RelayCircuitEvent
	if healthy {
		c.failures = 0
		if c.state == RelayCircuitHalfOpen && permit.probe {
			c.state = RelayCircuitClosed
			c.retryAt = time.Time{}
			c.generation++
			event = &RelayCircuitEvent{Operation: c.operation, State: RelayCircuitClosed, Reason: RelayCircuitProbeSucceeded}
		}
	} else {
		switch c.state {
		case RelayCircuitClosed:
			c.failures++
			if c.failures >= relayCircuitFailureThreshold {
				c.openLocked(now)
				event = &RelayCircuitEvent{
					Operation: c.operation,
					State:     RelayCircuitOpen, Reason: RelayCircuitFailureThresholdReached,
					CooldownSeconds: int64(relayCircuitCooldown / time.Second),
				}
			}
		case RelayCircuitHalfOpen:
			if permit.probe {
				c.openLocked(now)
				event = &RelayCircuitEvent{
					Operation: c.operation,
					State:     RelayCircuitOpen, Reason: RelayCircuitProbeFailed,
					CooldownSeconds: int64(relayCircuitCooldown / time.Second),
				}
			}
		}
	}
	observer := c.observer
	c.mu.Unlock()
	emitRelayCircuitEvent(observer, event)
}

func (c *relayCircuit) openLocked(now time.Time) {
	c.state = RelayCircuitOpen
	c.failures = relayCircuitFailureThreshold
	c.retryAt = now.Add(relayCircuitCooldown)
	c.generation++
}

func (c *relayCircuit) nowLocked() time.Time {
	if c.clock == nil {
		return time.Now()
	}
	return c.clock()
}

func (c *relayCircuit) runtimeStatus() RelayOperationRuntimeStatus {
	if c == nil {
		return RelayOperationRuntimeStatus{State: RelayCircuitDisabled}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	status := RelayOperationRuntimeStatus{State: c.state, FailureStreak: c.failures}
	if c.state == RelayCircuitOpen {
		remaining := c.retryAt.Sub(c.nowLocked())
		if remaining > 0 {
			status.RetryAfterSeconds = int64((remaining + time.Second - 1) / time.Second)
		}
	}
	return status
}

func emitRelayCircuitEvent(observer RelayCircuitObserver, event *RelayCircuitEvent) {
	if observer != nil && event != nil && event.Valid() {
		observer(*event)
	}
}
