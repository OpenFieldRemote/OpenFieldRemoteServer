package providerbridge

import "errors"

const RelayRuntimeProbeSchemaVersion = 1

// RelayRuntimeProbeOutcome is a closed, non-identifying result for one
// operator-requested synthetic Provider call. It never contains Provider
// output, credentials, endpoints, timing, or error text.
type RelayRuntimeProbeOutcome string

const (
	RelayRuntimeProbePassed     RelayRuntimeProbeOutcome = "passed"
	RelayRuntimeProbeRejected   RelayRuntimeProbeOutcome = "rejected"
	RelayRuntimeProbeFailed     RelayRuntimeProbeOutcome = "failed"
	RelayRuntimeProbeSuppressed RelayRuntimeProbeOutcome = "suppressed"
)

// RelayRuntimeProbeResult reports only whether the two operation paths could
// be exercised. A passed issue validates credential issuance but does not
// allocate TURN transport or prove network/region/session health.
type RelayRuntimeProbeResult struct {
	SchemaVersion int                      `json:"schemaVersion"`
	AgentDefaults RelayRuntimeProbeOutcome `json:"agentDefaults"`
	Issue         RelayRuntimeProbeOutcome `json:"issue"`
}

func ValidateRelayRuntimeProbeResult(result RelayRuntimeProbeResult) error {
	if result.SchemaVersion != RelayRuntimeProbeSchemaVersion ||
		!validRelayRuntimeProbeOutcome(result.AgentDefaults) || !validRelayRuntimeProbeOutcome(result.Issue) {
		return errors.New("relay runtime probe result is invalid")
	}
	return nil
}

func validRelayRuntimeProbeOutcome(outcome RelayRuntimeProbeOutcome) bool {
	switch outcome {
	case RelayRuntimeProbePassed, RelayRuntimeProbeRejected, RelayRuntimeProbeFailed, RelayRuntimeProbeSuppressed:
		return true
	default:
		return false
	}
}
