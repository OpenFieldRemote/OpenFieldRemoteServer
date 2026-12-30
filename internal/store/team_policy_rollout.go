package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	MaxOpenTeamHostPolicyRollouts            = 32
	MaxTerminalTeamHostPolicyRolloutReceipts = 32
	MinTeamHostPolicyRolloutDelay            = 5 * time.Second
	MaxTeamHostPolicyRolloutDelay            = 10 * time.Minute
)

var (
	ErrTeamHostPolicyRollout                         = errors.New("team Host policy rollout is invalid")
	ErrTeamHostPolicyRolloutState                    = errors.New("team Host policy rollout state does not permit this operation")
	ErrTeamHostPolicyRolloutLimit                    = errors.New("too many open team Host policy rollouts")
	ErrTeamHostPolicyRolloutHorizon                  = errors.New("team Host policy rollout is outside the approval window")
	ErrTeamHostPolicyRolloutAgentEvidenceUnavailable = errors.New("team Host policy rollout Agent evidence is unavailable")
)

// TeamHostPolicyRollout is a one-shot, restart-safe execution of one approved
// policy plan. Unlike the privacy-bounded approval summary, its durable row
// contains the exact device plan required to execute without a browser.
type TeamHostPolicyRollout struct {
	ID               string     `json:"id"`
	ApprovalID       string     `json:"approvalId"`
	FileSHA256       string     `json:"fileSha256"`
	PoliciesSHA256   string     `json:"policiesSha256"`
	RevisionsSHA256  string     `json:"revisionsSha256"`
	TargetCount      int        `json:"targetCount"`
	Status           string     `json:"status"`
	ScheduledFor     time.Time  `json:"scheduledFor"`
	ScheduledBy      string     `json:"scheduledBy"`
	CreatedAt        time.Time  `json:"createdAt"`
	CompletedAt      *time.Time `json:"completedAt,omitempty"`
	FailureCode      string     `json:"failureCode,omitempty"`
	DeliveryStatus   string     `json:"deliveryStatus"`
	DeliveryAttempts int        `json:"deliveryAttempts"`
	LastDeliveryAt   *time.Time `json:"lastDeliveryAt,omitempty"`
	DeliveredAt      *time.Time `json:"deliveredAt,omitempty"`
}

// TeamHostPolicyRolloutTransition is returned by the scheduler after one due
// rollout reaches a terminal database state. Results exist only for applied
// transitions and contain the device IDs needed for delivery and audit.
type TeamHostPolicyRolloutTransition struct {
	Rollout  TeamHostPolicyRollout
	Approval TeamHostPolicyPlanApproval
	Results  []DeviceTrustPolicyBatchResult
}

// TeamHostPolicyRolloutAppliedResult is the immutable per-device result saved
// in the same transaction as an applied rollout. Legacy rollout rows do not
// have this data and are intentionally ineligible for Agent evidence export.
type TeamHostPolicyRolloutAppliedResult struct {
	DeviceID         string `json:"deviceId"`
	PreviousRevision int64  `json:"previousRevision"`
	AppliedRevision  int64  `json:"appliedRevision"`
	Changed          bool   `json:"changed"`
}

// TeamHostPolicyRolloutAgentEvidenceTarget joins one exact persisted rollout
// result to the newest matching portable Agent acknowledgement, when present.
// Delivery state is deliberately absent.
type TeamHostPolicyRolloutAgentEvidenceTarget struct {
	Policy           DeviceTrustPolicyPlanEntry
	PreviousRevision int64
	AppliedRevision  int64
	Changed          bool
	EvidenceStatus   string
	EvidenceTiming   string
	Receipt          *DeviceTrustPolicyReceipt
}

type TeamHostPolicyRolloutAgentEvidence struct {
	Rollout TeamHostPolicyRollout
	Targets []TeamHostPolicyRolloutAgentEvidenceTarget
}

// ScheduleTeamHostPolicyRollout persists the exact approved plan for one
// future, one-shot execution. It rechecks every target revision in the same
// transaction and never changes device policy itself.
func (s *Store) ScheduleTeamHostPolicyRollout(ctx context.Context, approvalID, fileSHA256, policiesSHA256 string, targets []DeviceTrustPolicyPlanTarget, actorID string, scheduledFor time.Time, signatureBindings ...TeamHostPolicyPlanSignatureBinding) (TeamHostPolicyRollout, error) {
	entries, _, _, revisionsSHA256, err := teamHostPolicyPlanApprovalInputs(targets)
	if err != nil {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyRollout
	}
	computedPoliciesSHA256, err := teamHostPolicyPlanPoliciesDigest(entries)
	if err != nil || !constantTimeApprovalString(policiesSHA256, computedPoliciesSHA256) {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyRollout
	}
	if !validApprovalID(approvalID) || !validApprovalActor(actorID) || !validApprovalDigest(fileSHA256) || !validApprovalDigest(policiesSHA256) {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyRollout
	}
	now := s.now().UTC().Truncate(time.Second)
	scheduledFor = scheduledFor.UTC()
	if scheduledFor.Nanosecond() != 0 || scheduledFor.Before(now.Add(MinTeamHostPolicyRolloutDelay)) || scheduledFor.After(now.Add(MaxTeamHostPolicyRolloutDelay)) {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyRolloutHorizon
	}
	signature, err := normalizeTeamHostPolicyPlanSignatureBinding(signatureBindings, now, scheduledFor)
	if err != nil {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyRollout
	}
	encodedTargets, err := json.Marshal(targets)
	if err != nil || len(encodedTargets) > 1<<20 {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyRollout
	}
	id, err := randomID("policy-rollout")
	if err != nil {
		return TeamHostPolicyRollout{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TeamHostPolicyRollout{}, err
	}
	defer tx.Rollback()
	if err := expireTeamHostPolicyPlanApprovals(ctx, tx, now); err != nil {
		return TeamHostPolicyRollout{}, err
	}
	approval, err := teamHostPolicyPlanApprovalInTx(ctx, tx, approvalID)
	if err != nil {
		return TeamHostPolicyRollout{}, err
	}
	if approval.Status == "expired" {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyPlanApprovalExpired
	}
	if approval.Status != "approved" {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyPlanApprovalState
	}
	if !scheduledFor.Before(approval.ExpiresAt) || !approvalBindingMatches(approval, fileSHA256, policiesSHA256, revisionsSHA256, len(targets), signature) {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyRollout
	}
	var open int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM team_host_policy_rollouts WHERE status='scheduled'`).Scan(&open); err != nil {
		return TeamHostPolicyRollout{}, err
	}
	if open >= MaxOpenTeamHostPolicyRollouts {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyRolloutLimit
	}
	if _, err := deviceTrustPolicyPlanInTx(ctx, tx, entries, expectedRevisions(targets), "", false, now); err != nil {
		return TeamHostPolicyRollout{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO team_host_policy_rollouts(
		id, approval_id, file_sha256, policies_sha256, revisions_sha256, target_count, targets_json,
		status, scheduled_for, scheduled_by, created_at, delivery_status)
		VALUES(?, ?, ?, ?, ?, ?, ?, 'scheduled', ?, ?, ?, 'not_ready')`,
		id, approvalID, fileSHA256, policiesSHA256, revisionsSHA256, len(targets), string(encodedTargets), scheduledFor.Unix(), actorID, now.Unix())
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed: team_host_policy_rollouts.approval_id") {
			return TeamHostPolicyRollout{}, ErrTeamHostPolicyRolloutState
		}
		return TeamHostPolicyRollout{}, fmt.Errorf("schedule team Host policy rollout: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return TeamHostPolicyRollout{}, err
	}
	return TeamHostPolicyRollout{ID: id, ApprovalID: approvalID, FileSHA256: fileSHA256, PoliciesSHA256: policiesSHA256,
		RevisionsSHA256: revisionsSHA256, TargetCount: len(targets), Status: "scheduled", ScheduledFor: scheduledFor,
		ScheduledBy: actorID, CreatedAt: now, DeliveryStatus: "not_ready"}, nil
}

// CancelTeamHostPolicyRollout closes an unexecuted rollout and its approval in
// one transaction, so neither path can later consume the authorization.
func (s *Store) CancelTeamHostPolicyRollout(ctx context.Context, rolloutID, actorID string) (TeamHostPolicyRollout, error) {
	if !validRolloutID(rolloutID) || !validApprovalActor(actorID) {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyRollout
	}
	now := s.now().UTC().Truncate(time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TeamHostPolicyRollout{}, err
	}
	defer tx.Rollback()
	item, _, err := teamHostPolicyRolloutInTx(ctx, tx, rolloutID)
	if err != nil {
		return TeamHostPolicyRollout{}, err
	}
	if item.Status != "scheduled" {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyRolloutState
	}
	rolloutResult, err := tx.ExecContext(ctx, `UPDATE team_host_policy_rollouts SET status='cancelled', completed_at=? WHERE id=? AND status='scheduled'`, now.Unix(), rolloutID)
	if err != nil {
		return TeamHostPolicyRollout{}, err
	}
	if changed, _ := rolloutResult.RowsAffected(); changed != 1 {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyRolloutState
	}
	approvalResult, err := tx.ExecContext(ctx, `UPDATE team_host_policy_plan_approvals SET status='cancelled', cancelled_by=?, cancelled_at=? WHERE id=? AND status='approved'`, actorID, now.Unix(), item.ApprovalID)
	if err != nil {
		return TeamHostPolicyRollout{}, err
	}
	if changed, _ := approvalResult.RowsAffected(); changed != 1 {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyRolloutState
	}
	item.Status, item.CompletedAt = "cancelled", &now
	if err := tx.Commit(); err != nil {
		return TeamHostPolicyRollout{}, err
	}
	return item, nil
}

// ListTeamHostPolicyRollouts returns bounded summaries only; the stored plan
// body and device IDs are never exposed by this listing.
func (s *Store) ListTeamHostPolicyRollouts(ctx context.Context) ([]TeamHostPolicyRollout, error) {
	rows, err := s.db.QueryContext(ctx, rolloutSelect+` ORDER BY created_at DESC, id LIMIT ?`, MaxOpenTeamHostPolicyRollouts)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]TeamHostPolicyRollout, 0)
	for rows.Next() {
		item, err := scanTeamHostPolicyRollout(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// GetTeamHostPolicyRollout loads one exact durable rollout summary. Callers
// must enforce authorization and must not expose the separately stored target
// body or interpret delivery state as Agent execution evidence.
func (s *Store) GetTeamHostPolicyRollout(ctx context.Context, rolloutID string) (TeamHostPolicyRollout, error) {
	if !validRolloutID(rolloutID) {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyRollout
	}
	return s.getTeamHostPolicyRollout(ctx, rolloutID)
}

// ListTerminalTeamHostPolicyRollouts returns bounded immutable transition
// summaries eligible for portable receipt export. Delivery columns can change
// after transition and are present only for the local console summary; they
// are deliberately excluded from signed transition receipts.
func (s *Store) ListTerminalTeamHostPolicyRollouts(ctx context.Context) ([]TeamHostPolicyRollout, error) {
	rows, err := s.db.QueryContext(ctx, rolloutSelect+` WHERE status IN ('applied','failed','expired','cancelled')
		ORDER BY completed_at DESC, id LIMIT ?`, MaxTerminalTeamHostPolicyRolloutReceipts)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]TeamHostPolicyRollout, 0)
	for rows.Next() {
		item, err := scanTeamHostPolicyRollout(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// ProcessDueTeamHostPolicyRollouts atomically executes due plans. Each plan is
// all-or-nothing; a stale revision terminally fails the rollout and supersedes
// the approval without changing any device policy.
func (s *Store) ProcessDueTeamHostPolicyRollouts(ctx context.Context, limit int) ([]TeamHostPolicyRolloutTransition, error) {
	if limit < 1 || limit > MaxOpenTeamHostPolicyRollouts {
		return nil, ErrTeamHostPolicyRollout
	}
	transitions := make([]TeamHostPolicyRolloutTransition, 0)
	for len(transitions) < limit {
		transition, found, err := s.processNextDueTeamHostPolicyRollout(ctx)
		if err != nil {
			return transitions, err
		}
		if !found {
			break
		}
		transitions = append(transitions, transition)
	}
	return transitions, nil
}

func (s *Store) processNextDueTeamHostPolicyRollout(ctx context.Context) (TeamHostPolicyRolloutTransition, bool, error) {
	now := s.now().UTC().Truncate(time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TeamHostPolicyRolloutTransition{}, false, err
	}
	defer tx.Rollback()
	var id string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM team_host_policy_rollouts WHERE status='scheduled' AND scheduled_for<=? ORDER BY scheduled_for, id LIMIT 1`, now.Unix()).Scan(&id); errors.Is(err, sql.ErrNoRows) {
		return TeamHostPolicyRolloutTransition{}, false, nil
	} else if err != nil {
		return TeamHostPolicyRolloutTransition{}, false, err
	}
	rollout, targetsJSON, err := teamHostPolicyRolloutInTx(ctx, tx, id)
	if err != nil {
		return TeamHostPolicyRolloutTransition{}, false, err
	}
	approval, err := teamHostPolicyPlanApprovalInTx(ctx, tx, rollout.ApprovalID)
	if err != nil {
		return TeamHostPolicyRolloutTransition{}, false, err
	}
	transition := TeamHostPolicyRolloutTransition{Rollout: rollout, Approval: approval}
	if !now.Before(approval.ExpiresAt) || approval.Status == "expired" {
		if err := finishRolloutWithoutApply(ctx, tx, &transition, "expired", "", now); err != nil {
			return TeamHostPolicyRolloutTransition{}, false, err
		}
		_, _ = tx.ExecContext(ctx, `UPDATE team_host_policy_plan_approvals SET status='expired' WHERE id=? AND status='approved'`, approval.ID)
		if err := tx.Commit(); err != nil {
			return TeamHostPolicyRolloutTransition{}, false, err
		}
		transition.Approval.Status = "expired"
		return transition, true, nil
	}
	var targets []DeviceTrustPolicyPlanTarget
	if json.Unmarshal([]byte(targetsJSON), &targets) != nil {
		if err := finishRolloutWithoutApply(ctx, tx, &transition, "failed", "invalid_binding", now); err != nil {
			return TeamHostPolicyRolloutTransition{}, false, err
		}
		_, _ = tx.ExecContext(ctx, `UPDATE team_host_policy_plan_approvals SET status='superseded' WHERE id=? AND status='approved'`, approval.ID)
		if err := tx.Commit(); err != nil {
			return TeamHostPolicyRolloutTransition{}, false, err
		}
		transition.Approval.Status = "superseded"
		return transition, true, nil
	}
	entries, expected, _, revisionsSHA256, inputErr := teamHostPolicyPlanApprovalInputs(targets)
	policiesSHA256, digestErr := teamHostPolicyPlanPoliciesDigest(entries)
	valid := inputErr == nil && digestErr == nil && approval.Status == "approved" && len(targets) == rollout.TargetCount &&
		approvalBindingMatches(approval, rollout.FileSHA256, policiesSHA256, revisionsSHA256, len(targets), approvalSignatureBinding(approval)) &&
		constantTimeApprovalString(rollout.PoliciesSHA256, policiesSHA256) && constantTimeApprovalString(rollout.RevisionsSHA256, revisionsSHA256)
	if !valid {
		if err := finishRolloutWithoutApply(ctx, tx, &transition, "failed", "invalid_binding", now); err != nil {
			return TeamHostPolicyRolloutTransition{}, false, err
		}
		_, _ = tx.ExecContext(ctx, `UPDATE team_host_policy_plan_approvals SET status='superseded' WHERE id=? AND status='approved'`, approval.ID)
		if err := tx.Commit(); err != nil {
			return TeamHostPolicyRolloutTransition{}, false, err
		}
		transition.Approval.Status = "superseded"
		return transition, true, nil
	}
	// Preflight all revisions before any write. This is necessary because the
	// failed rollout state is committed in this transaction; discovering a
	// stale later target after an earlier write would otherwise persist a
	// partial plan together with the failure record.
	_, err = deviceTrustPolicyPlanInTx(ctx, tx, entries, expected, "", false, now)
	if errors.Is(err, ErrDeviceTrustPolicyConflict) {
		if err := finishRolloutWithoutApply(ctx, tx, &transition, "failed", "stale_revision", now); err != nil {
			return TeamHostPolicyRolloutTransition{}, false, err
		}
		_, _ = tx.ExecContext(ctx, `UPDATE team_host_policy_plan_approvals SET status='superseded' WHERE id=? AND status='approved'`, approval.ID)
		if err := tx.Commit(); err != nil {
			return TeamHostPolicyRolloutTransition{}, false, err
		}
		transition.Approval.Status = "superseded"
		return transition, true, nil
	}
	if err != nil {
		return TeamHostPolicyRolloutTransition{}, false, err
	}
	results, err := deviceTrustPolicyPlanInTx(ctx, tx, entries, expected, rollout.ScheduledBy, true, now)
	if err != nil {
		return TeamHostPolicyRolloutTransition{}, false, err
	}
	appliedResults := make([]TeamHostPolicyRolloutAppliedResult, len(results))
	for index, result := range results {
		appliedResults[index] = TeamHostPolicyRolloutAppliedResult{DeviceID: result.DeviceID,
			PreviousRevision: result.PreviousRevision, AppliedRevision: result.TeamTrustPolicy.Revision, Changed: result.Changed}
	}
	appliedResultsJSON, err := json.Marshal(appliedResults)
	if err != nil || len(appliedResultsJSON) < 2 || len(appliedResultsJSON) > 1<<20 {
		return TeamHostPolicyRolloutTransition{}, false, ErrTeamHostPolicyRollout
	}
	if _, err := tx.ExecContext(ctx, `UPDATE team_host_policy_plan_approvals SET status='applied', applied_by=?, applied_at=? WHERE id=? AND status='approved'`, rollout.ScheduledBy, now.Unix(), approval.ID); err != nil {
		return TeamHostPolicyRolloutTransition{}, false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE team_host_policy_plan_approvals SET status='superseded' WHERE id != ? AND file_sha256=? AND revisions_sha256=? AND status IN ('pending', 'approved')`, approval.ID, approval.FileSHA256, approval.RevisionsSHA256); err != nil {
		return TeamHostPolicyRolloutTransition{}, false, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE team_host_policy_rollouts SET status='applied', completed_at=?, delivery_status='pending', applied_results_json=? WHERE id=? AND status='scheduled'`, now.Unix(), string(appliedResultsJSON), rollout.ID); err != nil {
		return TeamHostPolicyRolloutTransition{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return TeamHostPolicyRolloutTransition{}, false, err
	}
	transition.Rollout.Status, transition.Rollout.CompletedAt, transition.Rollout.DeliveryStatus = "applied", &now, "pending"
	transition.Approval.Status, transition.Approval.AppliedBy, transition.Approval.AppliedAt = "applied", rollout.ScheduledBy, &now
	transition.Results = results
	return transition, true, nil
}

// GetTeamHostPolicyRolloutAgentEvidence returns a historical, exact-revision
// view for one applied rollout. A matching receipt proves point-in-time Agent
// acceptance only; this method never infers current compliance from delivery.
func (s *Store) GetTeamHostPolicyRolloutAgentEvidence(ctx context.Context, rolloutID string) (TeamHostPolicyRolloutAgentEvidence, error) {
	if !validRolloutID(rolloutID) {
		return TeamHostPolicyRolloutAgentEvidence{}, ErrTeamHostPolicyRollout
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return TeamHostPolicyRolloutAgentEvidence{}, err
	}
	defer tx.Rollback()
	var targetsJSON string
	var appliedResultsJSON sql.NullString
	row := tx.QueryRowContext(ctx, `SELECT id, approval_id, file_sha256, policies_sha256, revisions_sha256, target_count,
		status, scheduled_for, scheduled_by, created_at, completed_at, failure_code, delivery_status,
		delivery_attempts, last_delivery_at, delivered_at, targets_json, applied_results_json
		FROM team_host_policy_rollouts WHERE id=?`, rolloutID)
	rollout, err := scanTeamHostPolicyRolloutWithTargetsAndAppliedResults(row, &targetsJSON, &appliedResultsJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return TeamHostPolicyRolloutAgentEvidence{}, ErrNotFound
	}
	if err != nil {
		return TeamHostPolicyRolloutAgentEvidence{}, err
	}
	if rollout.Status != "applied" || rollout.CompletedAt == nil || !appliedResultsJSON.Valid {
		return TeamHostPolicyRolloutAgentEvidence{}, ErrTeamHostPolicyRolloutAgentEvidenceUnavailable
	}
	var targets []DeviceTrustPolicyPlanTarget
	var results []TeamHostPolicyRolloutAppliedResult
	if json.Unmarshal([]byte(targetsJSON), &targets) != nil || json.Unmarshal([]byte(appliedResultsJSON.String), &results) != nil ||
		len(targets) != rollout.TargetCount || len(results) != len(targets) || len(results) == 0 {
		return TeamHostPolicyRolloutAgentEvidence{}, ErrTeamHostPolicyRolloutAgentEvidenceUnavailable
	}
	evidence := TeamHostPolicyRolloutAgentEvidence{Rollout: rollout, Targets: make([]TeamHostPolicyRolloutAgentEvidenceTarget, len(targets))}
	seen := make(map[string]struct{}, len(targets))
	for index := range targets {
		target, result := targets[index], results[index]
		if _, duplicate := seen[target.Policy.DeviceID]; duplicate || target.Policy.DeviceID == "" || result.DeviceID != target.Policy.DeviceID ||
			result.PreviousRevision != target.ExpectedRevision || result.AppliedRevision != result.PreviousRevision+boolRevisionIncrement(result.Changed) {
			return TeamHostPolicyRolloutAgentEvidence{}, ErrTeamHostPolicyRolloutAgentEvidenceUnavailable
		}
		seen[target.Policy.DeviceID] = struct{}{}
		item := TeamHostPolicyRolloutAgentEvidenceTarget{Policy: target.Policy, PreviousRevision: result.PreviousRevision,
			AppliedRevision: result.AppliedRevision, Changed: result.Changed, EvidenceStatus: "missing"}
		receipt, timing, err := matchingRolloutAgentReceipt(ctx, tx, item, *rollout.CompletedAt)
		if err != nil {
			return TeamHostPolicyRolloutAgentEvidence{}, err
		}
		if receipt != nil {
			item.EvidenceStatus, item.EvidenceTiming, item.Receipt = "matched", timing, receipt
		}
		evidence.Targets[index] = item
	}
	if err := tx.Commit(); err != nil {
		return TeamHostPolicyRolloutAgentEvidence{}, err
	}
	return evidence, nil
}

func boolRevisionIncrement(changed bool) int64 {
	if changed {
		return 1
	}
	return 0
}

func matchingRolloutAgentReceipt(ctx context.Context, tx *sql.Tx, target TeamHostPolicyRolloutAgentEvidenceTarget, completedAt time.Time) (*DeviceTrustPolicyReceipt, string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT device_id, policy_key_id, revision, policy_expires_at,
		state, effective_max_trust_lease, policy_version, effective_max_session_duration, effective_capabilities_json,
		accepted_at, recorded_at, agent_public_key, agent_signature
		FROM device_trust_policy_receipts
		WHERE device_id=? AND revision=? AND agent_public_key IS NOT NULL AND agent_signature IS NOT NULL
		ORDER BY recorded_at DESC, accepted_at DESC, policy_key_id`, target.Policy.DeviceID, target.AppliedRevision)
	if err != nil {
		return nil, "", fmt.Errorf("list rollout Agent evidence: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		receipt, err := scanDeviceTrustPolicyReceipt(rows)
		if err != nil {
			return nil, "", fmt.Errorf("read rollout Agent evidence: %w", err)
		}
		if !rolloutReceiptExecutionMatches(target.Policy, receipt) {
			continue
		}
		timing := "post_rollout_acceptance"
		if receipt.RecordedAt.Before(completedAt) {
			if target.Changed {
				continue
			}
			timing = "preexisting_acceptance"
		}
		return &receipt, timing, nil
	}
	if err := rows.Err(); err != nil {
		return nil, "", fmt.Errorf("list rollout Agent evidence: %w", err)
	}
	return nil, "", nil
}

func rolloutReceiptExecutionMatches(policy DeviceTrustPolicyPlanEntry, receipt DeviceTrustPolicyReceipt) bool {
	if receipt.PolicyVersion != 2 {
		return false
	}
	if !policy.Enforced {
		return receipt.State == "removed"
	}
	if receipt.State != "enforced" || trustLeaseRank(receipt.EffectiveMaxTrustLease) > trustLeaseRank(policy.MaxTrustLease) ||
		sessionDurationRank(receipt.EffectiveMaxSessionDuration) > sessionDurationRank(policy.MaxSessionDuration) {
		return false
	}
	for _, capability := range receipt.EffectiveCapabilities {
		found := false
		for _, allowed := range policy.AllowedCapabilities {
			if capability == allowed {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func trustLeaseRank(value string) int {
	switch value {
	case "8h":
		return 0
	case "7d":
		return 1
	case "30d":
		return 2
	case "manual":
		return 3
	default:
		return 100
	}
}

func sessionDurationRank(value string) int {
	switch value {
	case "30m":
		return 0
	case "1h":
		return 1
	case "4h":
		return 2
	case "manual":
		return 3
	default:
		return 100
	}
}

// PendingTeamHostPolicyRolloutDeliveries reconstructs only applied pending
// targets for idempotent Agent delivery retries.
func (s *Store) PendingTeamHostPolicyRolloutDeliveries(ctx context.Context, limit int) (map[string][]string, error) {
	if limit < 1 || limit > MaxOpenTeamHostPolicyRollouts {
		return nil, ErrTeamHostPolicyRollout
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, targets_json FROM team_host_policy_rollouts WHERE status='applied' AND delivery_status='pending' ORDER BY completed_at, id LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make(map[string][]string)
	for rows.Next() {
		var id, encoded string
		if err := rows.Scan(&id, &encoded); err != nil {
			return nil, err
		}
		var targets []DeviceTrustPolicyPlanTarget
		if json.Unmarshal([]byte(encoded), &targets) != nil || len(targets) == 0 {
			return nil, ErrTeamHostPolicyRollout
		}
		deviceIDs := make([]string, len(targets))
		for index := range targets {
			deviceIDs[index] = targets[index].Policy.DeviceID
		}
		items[id] = deviceIDs
	}
	return items, rows.Err()
}

// RecordTeamHostPolicyRolloutDelivery records one delivery attempt. Offline
// devices count as safely deferred by the Hub caller; only transient failures
// keep completed=false and preserve retry state across restart.
func (s *Store) RecordTeamHostPolicyRolloutDelivery(ctx context.Context, rolloutID string, completed bool) (TeamHostPolicyRollout, error) {
	if !validRolloutID(rolloutID) {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyRollout
	}
	now := s.now().UTC().Truncate(time.Second)
	deliveredAt := any(nil)
	status := "pending"
	if completed {
		deliveredAt, status = now.Unix(), "completed"
	}
	result, err := s.db.ExecContext(ctx, `UPDATE team_host_policy_rollouts SET delivery_status=?, delivery_attempts=delivery_attempts+1,
		last_delivery_at=?, delivered_at=? WHERE id=? AND status='applied' AND delivery_status='pending'`, status, now.Unix(), deliveredAt, rolloutID)
	if err != nil {
		return TeamHostPolicyRollout{}, err
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return TeamHostPolicyRollout{}, ErrTeamHostPolicyRolloutState
	}
	return s.getTeamHostPolicyRollout(ctx, rolloutID)
}

const rolloutSelect = `SELECT id, approval_id, file_sha256, policies_sha256, revisions_sha256, target_count,
	status, scheduled_for, scheduled_by, created_at, completed_at, failure_code, delivery_status,
	delivery_attempts, last_delivery_at, delivered_at FROM team_host_policy_rollouts`

func (s *Store) getTeamHostPolicyRollout(ctx context.Context, id string) (TeamHostPolicyRollout, error) {
	item, err := scanTeamHostPolicyRollout(s.db.QueryRowContext(ctx, rolloutSelect+` WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return TeamHostPolicyRollout{}, ErrNotFound
	}
	return item, err
}

func teamHostPolicyRolloutInTx(ctx context.Context, tx *sql.Tx, id string) (TeamHostPolicyRollout, string, error) {
	var targetsJSON string
	row := tx.QueryRowContext(ctx, `SELECT id, approval_id, file_sha256, policies_sha256, revisions_sha256, target_count,
		status, scheduled_for, scheduled_by, created_at, completed_at, failure_code, delivery_status,
		delivery_attempts, last_delivery_at, delivered_at, targets_json FROM team_host_policy_rollouts WHERE id=?`, id)
	item, err := scanTeamHostPolicyRolloutWithTargets(row, &targetsJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return TeamHostPolicyRollout{}, "", ErrNotFound
	}
	return item, targetsJSON, err
}

type rolloutScanner interface{ Scan(...any) error }

func scanTeamHostPolicyRollout(scanner rolloutScanner) (TeamHostPolicyRollout, error) {
	return scanTeamHostPolicyRolloutWithTargets(scanner, nil)
}

func scanTeamHostPolicyRolloutWithTargets(scanner rolloutScanner, targetsJSON *string) (TeamHostPolicyRollout, error) {
	return scanTeamHostPolicyRolloutWithTargetsAndAppliedResults(scanner, targetsJSON, nil)
}

func scanTeamHostPolicyRolloutWithTargetsAndAppliedResults(scanner rolloutScanner, targetsJSON *string, appliedResultsJSON *sql.NullString) (TeamHostPolicyRollout, error) {
	var item TeamHostPolicyRollout
	var scheduledFor, createdAt int64
	var completedAt, lastDeliveryAt, deliveredAt sql.NullInt64
	var failureCode sql.NullString
	values := []any{&item.ID, &item.ApprovalID, &item.FileSHA256, &item.PoliciesSHA256, &item.RevisionsSHA256, &item.TargetCount,
		&item.Status, &scheduledFor, &item.ScheduledBy, &createdAt, &completedAt, &failureCode, &item.DeliveryStatus,
		&item.DeliveryAttempts, &lastDeliveryAt, &deliveredAt}
	if targetsJSON != nil {
		values = append(values, targetsJSON)
	}
	if appliedResultsJSON != nil {
		values = append(values, appliedResultsJSON)
	}
	if err := scanner.Scan(values...); err != nil {
		return TeamHostPolicyRollout{}, err
	}
	item.ScheduledFor, item.CreatedAt = time.Unix(scheduledFor, 0).UTC(), time.Unix(createdAt, 0).UTC()
	item.CompletedAt, item.LastDeliveryAt, item.DeliveredAt = nullableApprovalTime(completedAt), nullableApprovalTime(lastDeliveryAt), nullableApprovalTime(deliveredAt)
	item.FailureCode = failureCode.String
	return item, nil
}

func expectedRevisions(targets []DeviceTrustPolicyPlanTarget) map[string]int64 {
	result := make(map[string]int64, len(targets))
	for _, target := range targets {
		result[target.Policy.DeviceID] = target.ExpectedRevision
	}
	return result
}

func approvalSignatureBinding(approval TeamHostPolicyPlanApproval) TeamHostPolicyPlanSignatureBinding {
	result := TeamHostPolicyPlanSignatureBinding{SignatureSHA256: approval.SignatureSHA256, SigningKeyID: approval.SigningKeyID}
	if approval.SignatureExpiresAt != nil {
		result.ExpiresAt = *approval.SignatureExpiresAt
	}
	return result
}

func finishRolloutWithoutApply(ctx context.Context, tx *sql.Tx, transition *TeamHostPolicyRolloutTransition, status, failureCode string, now time.Time) error {
	var failure any
	if failureCode != "" {
		failure = failureCode
	}
	result, err := tx.ExecContext(ctx, `UPDATE team_host_policy_rollouts SET status=?, completed_at=?, failure_code=? WHERE id=? AND status='scheduled'`, status, now.Unix(), failure, transition.Rollout.ID)
	if err != nil {
		return err
	}
	if changed, _ := result.RowsAffected(); changed != 1 {
		return ErrTeamHostPolicyRolloutState
	}
	transition.Rollout.Status, transition.Rollout.CompletedAt, transition.Rollout.FailureCode = status, &now, failureCode
	return nil
}

func validRolloutID(value string) bool {
	return strings.HasPrefix(value, "policy-rollout-") && len(value) == len("policy-rollout-")+16 && validApprovalActor(value)
}
