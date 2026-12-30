package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

const teamHostPolicyRolloutInterval = 2 * time.Second

type teamHostPolicyRolloutRequest struct {
	Mode              string                               `json:"mode"`
	ApprovalID        string                               `json:"approvalId"`
	RolloutID         string                               `json:"rolloutId"`
	ScheduledFor      string                               `json:"scheduledFor"`
	Plan              string                               `json:"plan"`
	Signature         string                               `json:"signature"`
	FileSHA256        string                               `json:"fileSha256"`
	ExpectedRevisions []store.DeviceTrustPolicyBatchTarget `json:"expectedRevisions"`
}

func teamHostPolicyRolloutHandler(logger *slog.Logger, database *store.Store, hub *relay.Hub, manager consoleIdentity, signaturePolicy teamHostPolicyPlanSignaturePolicy) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin")
		if !allowed {
			return
		}
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		if !secureRequest(r) && !localRequest(r) {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for team Host policy rollouts"})
			return
		}
		if !hub.TeamTrustPolicyEnabled() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signed team trust policies are not configured"})
			return
		}
		if !manager.Enabled() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "scheduled rollout requires the multi-user account system", "code": "account_system_required"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			if r.URL.RawQuery != "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "team Host policy rollout listing does not accept query parameters"})
				return
			}
			items, err := database.ListTeamHostPolicyRollouts(r.Context())
			if err != nil {
				logger.Error("list team Host policy rollouts", "error", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list team Host policy rollouts"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"schemaVersion": 1, "rollouts": items, "maxOpen": store.MaxOpenTeamHostPolicyRollouts,
				"minimumDelaySeconds": int(store.MinTeamHostPolicyRolloutDelay.Seconds()),
				"maximumDelaySeconds": int(store.MaxTeamHostPolicyRolloutDelay.Seconds()),
			})
		case http.MethodPost:
			if !requireTrustMutation(manager, w, r) {
				return
			}
			processTeamHostPolicyRollout(w, r, logger, database, principal.UserID, signaturePolicy)
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}
}

func processTeamHostPolicyRollout(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store, actorID string, signaturePolicy teamHostPolicyPlanSignaturePolicy) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var input teamHostPolicyRolloutRequest
	if decodeJSONBody(r, &input) != nil || (input.Mode != "schedule" && input.Mode != "cancel") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid team Host policy rollout request"})
		return
	}
	if input.Mode == "cancel" {
		if input.RolloutID == "" || input.ApprovalID != "" || input.ScheduledFor != "" || input.Plan != "" || input.Signature != "" || input.FileSHA256 != "" || len(input.ExpectedRevisions) != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cancel accepts only a rollout ID"})
			return
		}
		rollout, err := database.CancelTeamHostPolicyRollout(r.Context(), input.RolloutID, actorID)
		if err != nil {
			recordTeamHostPolicyRolloutFailure(logger, database, r, actorID, input.Mode, input.RolloutID, "", err)
			writeTeamHostPolicyRolloutError(w, logger, input.Mode, err)
			return
		}
		recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: actorID,
			Action: "device.trust_policy.rollout.cancel", TargetType: "device_policy_rollout", TargetID: rollout.ID, Outcome: "success",
			Metadata: teamHostPolicyRolloutAuditMetadata(rollout)})
		writeJSON(w, http.StatusOK, map[string]any{"schemaVersion": 1, "mode": "cancel", "rollout": rollout})
		return
	}
	if input.ApprovalID == "" || input.RolloutID != "" || input.ScheduledFor == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "schedule requires an approval, execution time, plan and exact revisions"})
		return
	}
	scheduledFor, err := time.Parse(time.RFC3339, input.ScheduledFor)
	if err != nil || scheduledFor.Nanosecond() != 0 || scheduledFor.Format(time.RFC3339) != input.ScheduledFor {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "scheduledFor must be canonical RFC3339 seconds"})
		return
	}
	verification, authentication, entries, valid := verifiedTeamHostPolicyPlanRequest(w, r, logger, database, "schedule", input.Plan, input.Signature, input.FileSHA256, signaturePolicy)
	if !valid {
		return
	}
	if validateTeamHostPolicyPlanRevisions(verification.Policies, input.ExpectedRevisions) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expected revisions do not match the exact previewed plan order"})
		return
	}
	targets := make([]store.DeviceTrustPolicyPlanTarget, len(entries))
	for index, entry := range entries {
		targets[index] = store.DeviceTrustPolicyPlanTarget{Policy: entry, ExpectedRevision: input.ExpectedRevisions[index].ExpectedRevision}
	}
	rollout, err := database.ScheduleTeamHostPolicyRollout(r.Context(), input.ApprovalID, verification.FileSHA256, verification.PoliciesSHA256,
		targets, actorID, scheduledFor, teamHostPolicyPlanSignatureBindings(authentication)...)
	if err != nil {
		recordTeamHostPolicyRolloutFailure(logger, database, r, actorID, input.Mode, "", input.ApprovalID, err)
		writeTeamHostPolicyRolloutError(w, logger, input.Mode, err)
		return
	}
	metadata := teamHostPolicyRolloutAuditMetadata(rollout)
	metadata["signatureBound"] = authentication != nil
	recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: actorID,
		Action: "device.trust_policy.rollout.schedule", TargetType: "device_policy_rollout", TargetID: rollout.ID, Outcome: "success", Metadata: metadata})
	payload := map[string]any{"schemaVersion": 1, "mode": "schedule", "rollout": rollout}
	if authentication != nil {
		payload["authentication"] = authentication
	}
	writeJSON(w, http.StatusCreated, payload)
}

type teamHostPolicyRolloutStore interface {
	ProcessDueTeamHostPolicyRollouts(context.Context, int) ([]store.TeamHostPolicyRolloutTransition, error)
	PendingTeamHostPolicyRolloutDeliveries(context.Context, int) (map[string][]string, error)
	RecordTeamHostPolicyRolloutDelivery(context.Context, string, bool) (store.TeamHostPolicyRollout, error)
	RecordAudit(context.Context, store.AuditEvent) error
}

type teamHostPolicyRolloutPusher interface {
	PushTeamTrustPolicy(context.Context, string) error
}

type teamHostPolicyRolloutWorker struct {
	database teamHostPolicyRolloutStore
	pusher   teamHostPolicyRolloutPusher
	logger   *slog.Logger
	interval time.Duration
}

func (worker *teamHostPolicyRolloutWorker) Run(ctx context.Context) {
	interval := worker.interval
	if interval <= 0 {
		interval = teamHostPolicyRolloutInterval
	}
	worker.runOnce(ctx)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			worker.runOnce(ctx)
		}
	}
}

func (worker *teamHostPolicyRolloutWorker) runOnce(ctx context.Context) {
	transitions, err := worker.database.ProcessDueTeamHostPolicyRollouts(ctx, store.MaxOpenTeamHostPolicyRollouts)
	if err != nil {
		worker.logger.Error("process due team Host policy rollout", "error", err)
		return
	}
	for _, transition := range transitions {
		outcome := "success"
		if transition.Rollout.Status != "applied" {
			outcome = "denied"
		}
		_ = worker.database.RecordAudit(ctx, store.AuditEvent{ActorType: "system", ActorID: transition.Rollout.ScheduledBy,
			Action: "device.trust_policy.rollout.execute", TargetType: "device_policy_rollout", TargetID: transition.Rollout.ID,
			Outcome: outcome, RemoteIP: "local-scheduler", Metadata: teamHostPolicyRolloutAuditMetadata(transition.Rollout)})
		for _, result := range transition.Results {
			_ = worker.database.RecordAudit(ctx, store.AuditEvent{ActorType: "system", ActorID: transition.Rollout.ScheduledBy,
				Action: "device.trust_policy.update", TargetType: "device", TargetID: result.DeviceID, Outcome: "success", RemoteIP: "local-scheduler",
				Metadata: map[string]any{"scheduledRollout": true, "rolloutId": transition.Rollout.ID, "approvalId": transition.Approval.ID,
					"revision": result.TeamTrustPolicy.Revision, "changed": result.Changed}})
		}
	}
	pending, err := worker.database.PendingTeamHostPolicyRolloutDeliveries(ctx, store.MaxOpenTeamHostPolicyRollouts)
	if err != nil {
		worker.logger.Error("list team Host policy rollout deliveries", "error", err)
		return
	}
	for rolloutID, deviceIDs := range pending {
		completed := true
		for _, deviceID := range deviceIDs {
			if pushErr := worker.pusher.PushTeamTrustPolicy(ctx, deviceID); pushErr != nil && !errors.Is(pushErr, relay.ErrDeviceOffline) {
				completed = false
				worker.logger.Warn("push scheduled team Host policy", "rollout", rolloutID, "device", deviceID, "error", pushErr)
			}
		}
		if _, err := worker.database.RecordTeamHostPolicyRolloutDelivery(ctx, rolloutID, completed); err != nil {
			worker.logger.Error("record team Host policy rollout delivery", "rollout", rolloutID, "error", err)
		}
	}
}

func teamHostPolicyRolloutAuditMetadata(rollout store.TeamHostPolicyRollout) map[string]any {
	metadata := map[string]any{"rolloutId": rollout.ID, "approvalId": rollout.ApprovalID, "rolloutStatus": rollout.Status,
		"fileSha256": rollout.FileSHA256, "policiesSha256": rollout.PoliciesSHA256, "revisionsSha256": rollout.RevisionsSHA256,
		"targetCount": rollout.TargetCount, "scheduledFor": rollout.ScheduledFor, "scheduledBy": rollout.ScheduledBy,
		"deliveryStatus": rollout.DeliveryStatus, "deliveryAttempts": rollout.DeliveryAttempts}
	if rollout.FailureCode != "" {
		metadata["failureCode"] = rollout.FailureCode
	}
	return metadata
}

func recordTeamHostPolicyRolloutFailure(logger *slog.Logger, database *store.Store, r *http.Request, actorID, mode, rolloutID, approvalID string, err error) {
	metadata := map[string]any{"transition": mode, "reason": teamHostPolicyRolloutReason(err)}
	if approvalID != "" {
		metadata["approvalId"] = approvalID
	}
	recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: actorID,
		Action: "device.trust_policy.rollout." + mode, TargetType: "device_policy_rollout", TargetID: rolloutID, Outcome: "denied", Metadata: metadata})
}

func teamHostPolicyRolloutReason(err error) string {
	switch {
	case errors.Is(err, store.ErrTeamHostPolicyRolloutHorizon):
		return "outside_approval_window"
	case errors.Is(err, store.ErrTeamHostPolicyRolloutLimit):
		return "open_limit"
	case errors.Is(err, store.ErrTeamHostPolicyRolloutState), errors.Is(err, store.ErrTeamHostPolicyPlanApprovalState):
		return "invalid_state"
	case errors.Is(err, store.ErrTeamHostPolicyPlanApprovalExpired):
		return "expired"
	case errors.Is(err, store.ErrDeviceTrustPolicyConflict):
		return "stale_revision"
	case errors.Is(err, store.ErrNotFound):
		return "not_found"
	default:
		return "invalid_binding"
	}
}

func writeTeamHostPolicyRolloutError(w http.ResponseWriter, logger *slog.Logger, mode string, err error) {
	switch {
	case errors.Is(err, store.ErrTeamHostPolicyRolloutHorizon):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "scheduled execution must be 5 seconds to 10 minutes ahead and before approval expiry", "code": "rollout_horizon_invalid"})
	case errors.Is(err, store.ErrTeamHostPolicyRolloutLimit):
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many open team Host policy rollouts", "code": "rollout_limit_reached"})
	case errors.Is(err, store.ErrTeamHostPolicyRolloutState), errors.Is(err, store.ErrTeamHostPolicyPlanApprovalState):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the approval or rollout is no longer in the required state", "code": "rollout_state_changed"})
	case errors.Is(err, store.ErrTeamHostPolicyPlanApprovalExpired):
		writeJSON(w, http.StatusGone, map[string]string{"error": "the team Host policy plan approval expired", "code": "approval_expired"})
	case errors.Is(err, store.ErrDeviceTrustPolicyConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "one or more device policy revisions changed", "code": "policy_revision_changed"})
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "the approval or rollout was not found"})
	case errors.Is(err, store.ErrTeamHostPolicyRollout), errors.Is(err, store.ErrTeamHostPolicyPlanApproval), errors.Is(err, store.ErrDeviceTrustPolicy):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "team Host policy rollout binding is invalid"})
	default:
		logger.Error("transition team Host policy rollout", "mode", mode, "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to transition team Host policy rollout"})
	}
}
