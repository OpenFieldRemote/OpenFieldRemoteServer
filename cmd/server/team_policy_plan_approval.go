package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicyplan"
)

const teamHostPolicyPlanApprovalTTL = 15 * time.Minute

type teamHostPolicyPlanApprovalRequest struct {
	Mode              string                               `json:"mode"`
	ApprovalID        string                               `json:"approvalId"`
	Plan              string                               `json:"plan"`
	Signature         string                               `json:"signature"`
	FileSHA256        string                               `json:"fileSha256"`
	ExpectedRevisions []store.DeviceTrustPolicyBatchTarget `json:"expectedRevisions"`
}

func teamHostPolicyPlanApprovalHandler(logger *slog.Logger, database *store.Store, hub *relay.Hub, manager consoleIdentity, signaturePolicies ...teamHostPolicyPlanSignaturePolicy) http.HandlerFunc {
	signaturePolicy := teamHostPolicyPlanSignaturePolicy{}
	if len(signaturePolicies) == 1 {
		signaturePolicy = signaturePolicies[0]
	}
	return func(w http.ResponseWriter, r *http.Request) {
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin")
		if !allowed {
			return
		}
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		if !hub.TeamTrustPolicyEnabled() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signed team trust policies are not configured"})
			return
		}
		if !manager.Enabled() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error": "two-person approval requires the multi-user account system", "code": "account_system_required",
			})
			return
		}
		switch r.Method {
		case http.MethodGet:
			listTeamHostPolicyPlanApprovals(w, r, logger, database, signaturePolicy)
		case http.MethodPost:
			processTeamHostPolicyPlanApproval(w, r, logger, database, hub, manager, principal.UserID, signaturePolicy)
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}
}

func listTeamHostPolicyPlanApprovals(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store, signaturePolicy teamHostPolicyPlanSignaturePolicy) {
	if r.URL.RawQuery != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "team Host policy plan approval listing does not accept query parameters"})
		return
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for team Host policy plan approvals"})
		return
	}
	items, err := database.ListOpenTeamHostPolicyPlanApprovals(r.Context())
	if err != nil {
		logger.Error("list team Host policy plan approvals", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list team Host policy plan approvals"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"approvals": items, "maxOpen": store.MaxOpenTeamHostPolicyPlanApprovals,
		"approvalLifetimeSeconds": int(teamHostPolicyPlanApprovalTTL.Seconds()), "signatureRequired": signaturePolicy.Enabled(),
	})
}

func processTeamHostPolicyPlanApproval(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store, hub *relay.Hub, manager consoleIdentity, actorID string, signaturePolicy teamHostPolicyPlanSignaturePolicy) {
	if !requireTrustMutation(manager, w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var input teamHostPolicyPlanApprovalRequest
	if err := decodeJSONBody(r, &input); err != nil || (input.Mode != "prepare" && input.Mode != "approve" && input.Mode != "apply" && input.Mode != "cancel") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid team Host policy plan approval request"})
		return
	}
	if input.Mode == "cancel" {
		if input.ApprovalID == "" || input.Plan != "" || input.Signature != "" || input.FileSHA256 != "" || len(input.ExpectedRevisions) != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cancel accepts only an approval ID"})
			return
		}
		approval, err := database.CancelTeamHostPolicyPlanApproval(r.Context(), input.ApprovalID, actorID)
		if err != nil {
			recordTeamHostPolicyPlanApprovalFailure(logger, database, r, actorID, input.Mode, input.ApprovalID, "", err)
			writeTeamHostPolicyPlanApprovalError(w, logger, input.Mode, err)
			return
		}
		recordAudit(logger, database, r, store.AuditEvent{
			ActorType: "user", ActorID: actorID, Action: "device.trust_policy.plan_approval.cancel",
			TargetType: "device_plan_approval", TargetID: approval.ID, Outcome: "success",
			Metadata: teamHostPolicyPlanApprovalAuditMetadata(approval, nil),
		})
		writeJSON(w, http.StatusOK, map[string]any{"mode": "cancel", "approval": approval})
		return
	}
	if (input.Mode == "prepare" && input.ApprovalID != "") || (input.Mode != "prepare" && input.ApprovalID == "") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "approval ID does not match the requested transition"})
		return
	}
	verification, authentication, entries, valid := verifiedTeamHostPolicyPlanRequest(w, r, logger, database, input.Mode, input.Plan, input.Signature, input.FileSHA256, signaturePolicy)
	if !valid {
		return
	}
	if err := validateTeamHostPolicyPlanRevisions(verification.Policies, input.ExpectedRevisions); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expected revisions do not match the exact previewed plan order"})
		return
	}
	targets := make([]store.DeviceTrustPolicyPlanTarget, 0, len(entries))
	for index, entry := range entries {
		targets = append(targets, store.DeviceTrustPolicyPlanTarget{Policy: entry, ExpectedRevision: input.ExpectedRevisions[index].ExpectedRevision})
	}
	bindings := teamHostPolicyPlanSignatureBindings(authentication)
	if input.Mode == "prepare" && authentication != nil && authentication.ExpiresAt.Before(signaturePolicy.currentTime().Add(teamHostPolicyPlanApprovalTTL)) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{
			"error": "the plan signature must remain valid for the complete approval lifetime", "code": "plan_signature_lifetime_too_short",
		})
		return
	}

	switch input.Mode {
	case "prepare":
		approval, results, err := database.PrepareTeamHostPolicyPlanApproval(r.Context(), verification.FileSHA256, verification.PoliciesSHA256, targets, actorID, teamHostPolicyPlanApprovalTTL, bindings...)
		if err != nil {
			logger.Warn("prepare team Host policy plan approval", "error", err)
			recordTeamHostPolicyPlanApprovalFailure(logger, database, r, actorID, input.Mode, "", verification.FileSHA256, err)
			writeTeamHostPolicyPlanApprovalError(w, logger, input.Mode, err)
			return
		}
		recordAudit(logger, database, r, store.AuditEvent{
			ActorType: "user", ActorID: actorID, Action: "device.trust_policy.plan_approval.prepare",
			TargetType: "device_plan_approval", TargetID: approval.ID, Outcome: "success",
			Metadata: teamHostPolicyPlanApprovalAuditMetadata(approval, teamHostPolicyPlanAuditMetadata(verification, teamHostPolicyPlanWithSignatureMetadata(authentication, nil))),
		})
		writeTeamHostPolicyPlanPreparation(w, verification, authentication, approval, results)
	case "approve":
		approval, err := database.ApproveTeamHostPolicyPlanApproval(r.Context(), input.ApprovalID, verification.FileSHA256, verification.PoliciesSHA256, targets, actorID, bindings...)
		if err != nil {
			recordTeamHostPolicyPlanApprovalFailure(logger, database, r, actorID, input.Mode, input.ApprovalID, verification.FileSHA256, err)
			writeTeamHostPolicyPlanApprovalError(w, logger, input.Mode, err)
			return
		}
		recordAudit(logger, database, r, store.AuditEvent{
			ActorType: "user", ActorID: actorID, Action: "device.trust_policy.plan_approval.approve",
			TargetType: "device_plan_approval", TargetID: approval.ID, Outcome: "success",
			Metadata: teamHostPolicyPlanApprovalAuditMetadata(approval, teamHostPolicyPlanAuditMetadata(verification, teamHostPolicyPlanWithSignatureMetadata(authentication, nil))),
		})
		payload := map[string]any{"mode": "approve", "verification": verification, "approval": approval}
		if authentication != nil {
			payload["authentication"] = authentication
		}
		writeJSON(w, http.StatusOK, payload)
	case "apply":
		approval, results, err := database.ApplyApprovedTeamHostPolicyPlan(r.Context(), input.ApprovalID, verification.FileSHA256, verification.PoliciesSHA256, targets, actorID, bindings...)
		if err != nil {
			recordTeamHostPolicyPlanApprovalFailure(logger, database, r, actorID, input.Mode, input.ApprovalID, verification.FileSHA256, err)
			writeTeamHostPolicyPlanApprovalError(w, logger, input.Mode, err)
			return
		}
		items, changedCount, deliveries := deliverApprovedTeamHostPolicyPlan(r, logger, database, hub, actorID, verification, approval, results)
		recordAudit(logger, database, r, store.AuditEvent{
			ActorType: "user", ActorID: actorID, Action: "device.trust_policy.plan_approval.apply",
			TargetType: "device_plan_approval", TargetID: approval.ID, Outcome: "success",
			Metadata: teamHostPolicyPlanApprovalAuditMetadata(approval, teamHostPolicyPlanAuditMetadata(verification, teamHostPolicyPlanWithSignatureMetadata(authentication, map[string]any{
				"changedCount": changedCount, "deliveries": deliveries,
			}))),
		})
		payload := map[string]any{
			"mode": "apply", "verification": verification, "approval": approval,
			"targetCount": len(results), "changedCount": changedCount, "revisionsSha256": approval.RevisionsSHA256,
			"deliveries": deliveries, "results": items,
		}
		if authentication != nil {
			payload["authentication"] = authentication
		}
		writeJSON(w, http.StatusOK, payload)
	}
}

func writeTeamHostPolicyPlanPreparation(w http.ResponseWriter, verification teampolicyplan.Verification, authentication *teampolicyplan.SignatureAuthentication, approval store.TeamHostPolicyPlanApproval, results []store.DeviceTrustPolicyBatchResult) {
	items := make([]teamHostPolicyPlanItem, 0, len(results))
	changedCount := 0
	for _, result := range results {
		if result.Changed {
			changedCount++
		}
		items = append(items, teamHostPolicyPlanItem{
			DeviceID: result.DeviceID, PreviousRevision: result.PreviousRevision, Changed: result.Changed,
			TeamTrustPolicy: result.TeamTrustPolicy, Delivery: "not_attempted",
		})
	}
	payload := map[string]any{
		"mode": "prepare", "verification": verification, "approval": approval,
		"targetCount": len(results), "changedCount": changedCount, "revisionsSha256": approval.RevisionsSHA256,
		"deliveries": map[string]int{"not_attempted": len(results)}, "results": items,
	}
	if authentication != nil {
		payload["authentication"] = authentication
	}
	writeJSON(w, http.StatusOK, payload)
}

func deliverApprovedTeamHostPolicyPlan(r *http.Request, logger *slog.Logger, database *store.Store, hub *relay.Hub, actorID string, verification teampolicyplan.Verification, approval store.TeamHostPolicyPlanApproval, results []store.DeviceTrustPolicyBatchResult) ([]teamHostPolicyPlanItem, int, map[string]int) {
	items := make([]teamHostPolicyPlanItem, 0, len(results))
	changedCount := 0
	deliveries := map[string]int{}
	for _, result := range results {
		delivery := "unchanged"
		if result.Changed {
			changedCount++
			delivery = "pushed"
			if pushErr := hub.PushTeamTrustPolicy(r.Context(), result.DeviceID); errors.Is(pushErr, relay.ErrDeviceOffline) {
				delivery = "next_connect"
			} else if pushErr != nil {
				delivery = "retrying"
				logger.Warn("push approved planned signed team trust policy", "device", result.DeviceID, "revision", result.TeamTrustPolicy.Revision, "error", pushErr)
			}
		}
		deliveries[delivery]++
		items = append(items, teamHostPolicyPlanItem{
			DeviceID: result.DeviceID, PreviousRevision: result.PreviousRevision, Changed: result.Changed,
			TeamTrustPolicy: result.TeamTrustPolicy, Delivery: delivery,
		})
		recordAudit(logger, database, r, store.AuditEvent{
			ActorType: "user", ActorID: actorID, Action: "device.trust_policy.update",
			TargetType: "device", TargetID: result.DeviceID, Outcome: "success",
			Metadata: map[string]any{
				"plan": true, "twoPersonApproval": true, "approvalId": approval.ID, "planFileSha256": verification.FileSHA256,
				"enforced": result.TeamTrustPolicy.Enforced, "maxTrustLease": result.TeamTrustPolicy.MaxTrustLease,
				"maxSessionDuration": result.TeamTrustPolicy.MaxSessionDuration, "allowedCapabilities": result.TeamTrustPolicy.AllowedCapabilities,
				"revision": result.TeamTrustPolicy.Revision, "changed": result.Changed, "delivery": delivery,
			},
		})
	}
	return items, changedCount, deliveries
}

func teamHostPolicyPlanApprovalAuditMetadata(approval store.TeamHostPolicyPlanApproval, extra map[string]any) map[string]any {
	metadata := map[string]any{
		"approvalId": approval.ID, "approvalStatus": approval.Status, "fileSha256": approval.FileSHA256,
		"policiesSha256": approval.PoliciesSHA256, "revisionsSha256": approval.RevisionsSHA256,
		"targetCount": approval.TargetCount, "preparedBy": approval.PreparedBy,
	}
	if approval.SignatureSHA256 != "" {
		metadata["signatureSha256"] = approval.SignatureSHA256
		metadata["signingKeyId"] = approval.SigningKeyID
		metadata["signatureExpiresAt"] = approval.SignatureExpiresAt
	}
	if approval.ApprovedBy != "" {
		metadata["approvedBy"] = approval.ApprovedBy
	}
	for key, value := range extra {
		metadata[key] = value
	}
	return metadata
}

func recordTeamHostPolicyPlanApprovalFailure(logger *slog.Logger, database *store.Store, r *http.Request, actorID, mode, approvalID, fileSHA256 string, err error) {
	metadata := map[string]any{"transition": mode, "reason": teamHostPolicyPlanApprovalReason(err)}
	if fileSHA256 != "" {
		metadata["fileSha256"] = fileSHA256
	}
	recordAudit(logger, database, r, store.AuditEvent{
		ActorType: "user", ActorID: actorID, Action: "device.trust_policy.plan_approval." + mode,
		TargetType: "device_plan_approval", TargetID: approvalID, Outcome: "denied", Metadata: metadata,
	})
}

func teamHostPolicyPlanApprovalReason(err error) string {
	switch {
	case errors.Is(err, store.ErrTeamHostPolicyPlanApprovalSelf):
		return "distinct_user_required"
	case errors.Is(err, store.ErrTeamHostPolicyPlanApprovalExpired):
		return "expired"
	case errors.Is(err, store.ErrTeamHostPolicyPlanApprovalState):
		return "invalid_state"
	case errors.Is(err, store.ErrTeamHostPolicyPlanApprovalLimit):
		return "open_limit"
	case errors.Is(err, store.ErrDeviceTrustPolicyConflict):
		return "stale_revision"
	case errors.Is(err, store.ErrNotFound):
		return "not_found"
	default:
		return "invalid_binding"
	}
}

func writeTeamHostPolicyPlanApprovalError(w http.ResponseWriter, logger *slog.Logger, mode string, err error) {
	switch {
	case errors.Is(err, store.ErrTeamHostPolicyPlanApprovalSelf):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the preparing user cannot approve the same plan", "code": "distinct_approver_required"})
	case errors.Is(err, store.ErrTeamHostPolicyPlanApprovalExpired):
		writeJSON(w, http.StatusGone, map[string]string{"error": "the team Host policy plan approval expired", "code": "approval_expired"})
	case errors.Is(err, store.ErrTeamHostPolicyPlanApprovalState):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "the team Host policy plan approval is no longer in the required state", "code": "approval_state_changed"})
	case errors.Is(err, store.ErrTeamHostPolicyPlanApprovalLimit):
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many open team Host policy plan approvals", "code": "approval_limit_reached"})
	case errors.Is(err, store.ErrDeviceTrustPolicyConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "one or more device policy revisions changed; prepare the exact plan again", "code": "policy_revision_changed"})
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "the team Host policy plan approval was not found"})
	case errors.Is(err, store.ErrTeamHostPolicyPlanApproval), errors.Is(err, store.ErrDeviceTrustPolicy):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "team Host policy plan approval binding is invalid"})
	default:
		logger.Error("transition team Host policy plan approval", "mode", mode, "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("unable to %s team Host policy plan approval", mode)})
	}
}
