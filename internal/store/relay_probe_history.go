package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	RelayProbeHistoryMaximumEvents = 20
	relayProbeHistoryMaximumDays   = 30
	relayProbeInterfaceAction      = "provider.relay_probe"
	relayProbeDataPlaneAction      = "provider.relay_data_plane_probe"
)

type RelayProbeSampleCounts struct {
	Samples    int64 `json:"samples"`
	Passed     int64 `json:"passed"`
	Suppressed int64 `json:"suppressed"`
	Failed     int64 `json:"failed"`
}

type RelayProbeHistoryWindow struct {
	Days      int64                  `json:"days"`
	Interface RelayProbeSampleCounts `json:"interface"`
	DataPlane RelayProbeSampleCounts `json:"dataPlane"`
}

type RelayProbeHistoryEvent struct {
	Kind       string    `json:"kind"`
	Outcome    string    `json:"outcome"`
	Stage      string    `json:"stage"`
	OccurredAt time.Time `json:"occurredAt"`
}

type RelayProbeHistory struct {
	Windows []RelayProbeHistoryWindow `json:"windows"`
	Events  []RelayProbeHistoryEvent  `json:"events"`
}

// RelayProbeHistory projects only fixed, privacy-minimal fields from the
// append-only audit log. It deliberately does not expose the actor, source
// address, instance identifier, Provider details, credentials, error text, or
// arbitrary metadata. Counts describe manually-triggered samples, not an SLO.
func (s *Store) RelayProbeHistory(ctx context.Context, limit int) (RelayProbeHistory, error) {
	if s == nil || s.db == nil {
		return RelayProbeHistory{}, errors.New("Relay probe history store is unavailable")
	}
	if limit < 1 || limit > RelayProbeHistoryMaximumEvents {
		limit = RelayProbeHistoryMaximumEvents
	}
	now := s.now().UTC()
	sevenStart := now.Add(-7 * 24 * time.Hour).Unix()
	thirtyStart := now.Add(-relayProbeHistoryMaximumDays * 24 * time.Hour).Unix()
	result := RelayProbeHistory{
		Windows: []RelayProbeHistoryWindow{{Days: 7}, {Days: relayProbeHistoryMaximumDays}},
		Events:  make([]RelayProbeHistoryEvent, 0),
	}

	rows, err := s.db.QueryContext(ctx, `SELECT action, outcome,
		SUM(CASE WHEN occurred_at>=? THEN 1 ELSE 0 END), COUNT(*)
		FROM audit_events
		WHERE actor_type='user' AND target_type='instance'
			AND action IN (?, ?) AND occurred_at>=? AND occurred_at<=?
		GROUP BY action, outcome ORDER BY action, outcome`,
		sevenStart, relayProbeInterfaceAction, relayProbeDataPlaneAction, thirtyStart, now.Unix())
	if err != nil {
		return RelayProbeHistory{}, fmt.Errorf("summarize Relay probe history: %w", err)
	}
	for rows.Next() {
		var action, outcome string
		var seven, thirty int64
		if err := rows.Scan(&action, &outcome, &seven, &thirty); err != nil {
			_ = rows.Close()
			return RelayProbeHistory{}, fmt.Errorf("read Relay probe history summary: %w", err)
		}
		if err := addRelayProbeHistoryCount(&result.Windows[0], action, outcome, seven); err != nil {
			_ = rows.Close()
			return RelayProbeHistory{}, err
		}
		if err := addRelayProbeHistoryCount(&result.Windows[1], action, outcome, thirty); err != nil {
			_ = rows.Close()
			return RelayProbeHistory{}, err
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return RelayProbeHistory{}, fmt.Errorf("iterate Relay probe history summary: %w", err)
	}
	if err := rows.Close(); err != nil {
		return RelayProbeHistory{}, fmt.Errorf("close Relay probe history summary: %w", err)
	}

	eventRows, err := s.db.QueryContext(ctx, `SELECT occurred_at, action, outcome, metadata_json
		FROM audit_events
		WHERE actor_type='user' AND target_type='instance'
			AND action IN (?, ?) AND occurred_at>=? AND occurred_at<=?
		ORDER BY occurred_at DESC, id DESC LIMIT ?`,
		relayProbeInterfaceAction, relayProbeDataPlaneAction, thirtyStart, now.Unix(), limit)
	if err != nil {
		return RelayProbeHistory{}, fmt.Errorf("list Relay probe history: %w", err)
	}
	defer eventRows.Close()
	for eventRows.Next() {
		var occurred int64
		var action, auditOutcome, metadata string
		if err := eventRows.Scan(&occurred, &action, &auditOutcome, &metadata); err != nil {
			return RelayProbeHistory{}, fmt.Errorf("read Relay probe history event: %w", err)
		}
		event, err := normalizeRelayProbeHistoryEvent(action, auditOutcome, metadata)
		if err != nil {
			return RelayProbeHistory{}, err
		}
		event.OccurredAt = time.Unix(occurred, 0).UTC().Truncate(time.Minute)
		result.Events = append(result.Events, event)
	}
	if err := eventRows.Err(); err != nil {
		return RelayProbeHistory{}, fmt.Errorf("iterate Relay probe history: %w", err)
	}
	return result, nil
}

func addRelayProbeHistoryCount(window *RelayProbeHistoryWindow, action, auditOutcome string, count int64) error {
	if count < 0 {
		return errors.New("Relay probe history count is invalid")
	}
	var counts *RelayProbeSampleCounts
	switch action {
	case relayProbeInterfaceAction:
		counts = &window.Interface
	case relayProbeDataPlaneAction:
		counts = &window.DataPlane
	default:
		return errors.New("Relay probe history action is invalid")
	}
	switch auditOutcome {
	case "success":
		counts.Passed += count
	case "suppressed":
		counts.Suppressed += count
	case "failed":
		counts.Failed += count
	default:
		return errors.New("Relay probe history outcome is invalid")
	}
	counts.Samples += count
	return nil
}

func normalizeRelayProbeHistoryEvent(action, auditOutcome, metadata string) (RelayProbeHistoryEvent, error) {
	switch action {
	case relayProbeInterfaceAction:
		raw, err := decodeRelayProbeHistoryMetadata(metadata, "agentDefaults", "issue")
		if err != nil {
			return RelayProbeHistoryEvent{}, errors.New("Relay interface probe history metadata is invalid")
		}
		defaults, issue := raw["agentDefaults"], raw["issue"]
		if !validRelayInterfaceProbeOutcome(defaults) || !validRelayInterfaceProbeOutcome(issue) {
			return RelayProbeHistoryEvent{}, errors.New("Relay interface probe history result is invalid")
		}
		outcome, stage := relayInterfaceProbeAggregate(defaults, issue)
		if relayProbeAuditOutcome(outcome) != auditOutcome {
			return RelayProbeHistoryEvent{}, errors.New("Relay interface probe history audit outcome is inconsistent")
		}
		return RelayProbeHistoryEvent{Kind: "interface", Outcome: outcome, Stage: stage}, nil
	case relayProbeDataPlaneAction:
		raw, err := decodeRelayProbeHistoryMetadata(metadata, "outcome", "stage")
		if err != nil {
			return RelayProbeHistoryEvent{}, errors.New("Relay data-plane probe history metadata is invalid")
		}
		outcome, stage := raw["outcome"], raw["stage"]
		if !validRelayDataPlaneProbeHistoryResult(outcome, stage) {
			return RelayProbeHistoryEvent{}, errors.New("Relay data-plane probe history result is invalid")
		}
		if relayProbeAuditOutcome(outcome) != auditOutcome {
			return RelayProbeHistoryEvent{}, errors.New("Relay data-plane probe history audit outcome is inconsistent")
		}
		return RelayProbeHistoryEvent{Kind: "data_plane", Outcome: outcome, Stage: stage}, nil
	default:
		return RelayProbeHistoryEvent{}, errors.New("Relay probe history action is invalid")
	}
}

func decodeRelayProbeHistoryMetadata(metadata string, expectedKeys ...string) (map[string]string, error) {
	decoder := json.NewDecoder(strings.NewReader(metadata))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, errors.New("Relay probe history metadata is not an object")
	}
	expected := make(map[string]struct{}, len(expectedKeys))
	for _, key := range expectedKeys {
		expected[key] = struct{}{}
	}
	values := make(map[string]string, len(expectedKeys))
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, ok := token.(string)
		if !ok {
			return nil, errors.New("Relay probe history metadata key is invalid")
		}
		if _, ok := expected[key]; !ok {
			return nil, errors.New("Relay probe history metadata key is unexpected")
		}
		if _, duplicate := values[key]; duplicate {
			return nil, errors.New("Relay probe history metadata key is duplicated")
		}
		var value string
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		values[key] = value
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') || len(values) != len(expected) {
		return nil, errors.New("Relay probe history metadata object is incomplete")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("Relay probe history metadata has trailing content")
	}
	return values, nil
}

func validRelayInterfaceProbeOutcome(value string) bool {
	return value == "passed" || value == "rejected" || value == "failed" || value == "suppressed"
}

func relayInterfaceProbeAggregate(defaults, issue string) (string, string) {
	for _, outcome := range []string{"failed", "suppressed"} {
		defaultsMatch, issueMatch := defaults == outcome, issue == outcome
		if defaultsMatch || issueMatch {
			stage := "agent_defaults"
			if defaultsMatch && issueMatch {
				stage = "multiple"
			} else if issueMatch {
				stage = "credentials"
			}
			return outcome, stage
		}
	}
	return "passed", "complete"
}

func validRelayDataPlaneProbeHistoryResult(outcome, stage string) bool {
	if outcome == "passed" {
		return stage == "complete"
	}
	if outcome == "suppressed" {
		return stage == "credentials"
	}
	return outcome == "failed" && (stage == "credentials" || stage == "allocation" || stage == "echo")
}

func relayProbeAuditOutcome(outcome string) string {
	if outcome == "passed" {
		return "success"
	}
	return outcome
}
