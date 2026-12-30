package main

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicyplan"
)

const teamHostPolicyPlanMediaType = "application/vnd.openfield.team-host-policy-plan+json; version=1; charset=utf-8"

type teamHostPolicyPlanRequest struct {
	Mode              string                               `json:"mode"`
	Plan              string                               `json:"plan"`
	Signature         string                               `json:"signature"`
	FileSHA256        string                               `json:"fileSha256"`
	ExpectedRevisions []store.DeviceTrustPolicyBatchTarget `json:"expectedRevisions"`
}

type teamHostPolicyPlanItem struct {
	DeviceID         string                  `json:"deviceId"`
	PreviousRevision int64                   `json:"previousRevision"`
	Changed          bool                    `json:"changed"`
	TeamTrustPolicy  store.DeviceTrustPolicy `json:"teamTrustPolicy"`
	Delivery         string                  `json:"delivery"`
}

// teamHostPolicyPlanHandler exports, previews and atomically applies one
// canonical heterogeneous desired-state file. File integrity does not confer
// authority: owner/admin account authorization and recent authentication
// remain mandatory for export and apply.
func teamHostPolicyPlanHandler(logger *slog.Logger, database *store.Store, hub *relay.Hub, manager consoleIdentity, signaturePolicies ...teamHostPolicyPlanSignaturePolicy) http.HandlerFunc {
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
		switch r.Method {
		case http.MethodGet:
			exportTeamHostPolicyPlan(w, r, logger, database, manager, principal.UserID)
		case http.MethodPost:
			processTeamHostPolicyPlan(w, r, logger, database, hub, manager, principal.UserID, signaturePolicy)
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}
}

func exportTeamHostPolicyPlan(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store, manager consoleIdentity, actorID string) {
	if r.URL.RawQuery != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "team Host policy plan export does not accept query parameters"})
		return
	}
	if !requireTrustMutation(manager, w, r) {
		recordAudit(logger, database, r, store.AuditEvent{
			ActorType: "user", ActorID: actorID, Action: "device.trust_policy.plan_export",
			TargetType: "device_plan", TargetID: "selected", Outcome: "denied",
		})
		return
	}
	instance, err := database.Instance(r.Context())
	if err != nil {
		logger.Error("read instance for team Host policy plan export", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to export team Host policy plan"})
		return
	}
	current, err := database.DeviceTrustPolicyPlanSnapshot(r.Context())
	if err != nil {
		logger.Error("snapshot team Host policy plan", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to export team Host policy plan"})
		return
	}
	policies := make([]teampolicyplan.Policy, 0, len(current))
	for _, policy := range current {
		policies = append(policies, teampolicyplan.Policy{
			DeviceID: policy.DeviceID, Enforced: policy.Enforced,
			MaxTrustLease: policy.MaxTrustLease, MaxSessionDuration: policy.MaxSessionDuration,
			AllowedCapabilities: policy.AllowedCapabilities,
		})
	}
	body, verification, err := teampolicyplan.Build(instance.ID, policies)
	if err != nil {
		logger.Warn("build team Host policy plan export", "target_count", len(policies), "error", err)
		writeJSON(w, http.StatusConflict, map[string]string{"error": "at least one active device is required to export a team Host policy plan"})
		return
	}
	digest := sha256.Sum256(body)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", teamHostPolicyPlanMediaType)
	w.Header().Set("Content-Disposition", `attachment; filename="openfield-team-host-policy-plan.json"`)
	w.Header().Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	recordAudit(logger, database, r, store.AuditEvent{
		ActorType: "user", ActorID: actorID, Action: "device.trust_policy.plan_export",
		TargetType: "device_plan", TargetID: "selected", Outcome: "success",
		Metadata: teamHostPolicyPlanAuditMetadata(verification, nil),
	})
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func processTeamHostPolicyPlan(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store, hub *relay.Hub, manager consoleIdentity, actorID string, signaturePolicy teamHostPolicyPlanSignaturePolicy) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var input teamHostPolicyPlanRequest
	if err := decodeJSONBody(r, &input); err != nil || (input.Mode != "preview" && input.Mode != "apply") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid team Host policy plan request"})
		return
	}
	verification, authentication, entries, valid := verifiedTeamHostPolicyPlanRequest(w, r, logger, database, input.Mode, input.Plan, input.Signature, input.FileSHA256, signaturePolicy)
	if !valid {
		return
	}

	var results []store.DeviceTrustPolicyBatchResult
	var err error
	if input.Mode == "preview" {
		if len(input.ExpectedRevisions) != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "preview must not include expected revisions"})
			return
		}
		results, err = database.PreviewDeviceTrustPolicyPlan(r.Context(), entries)
	} else {
		if err := validateTeamHostPolicyPlanRevisions(verification.Policies, input.ExpectedRevisions); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expected revisions do not match the exact previewed plan order"})
			return
		}
		if manager.Enabled() {
			recordAudit(logger, database, r, store.AuditEvent{
				ActorType: "user", ActorID: actorID, Action: "device.trust_policy.plan_apply",
				TargetType: "device_plan", TargetID: "selected", Outcome: "denied",
				Metadata: teamHostPolicyPlanAuditMetadata(verification, teamHostPolicyPlanWithSignatureMetadata(authentication, map[string]any{"reason": "two_person_approval_required"})),
			})
			writeJSON(w, http.StatusPreconditionRequired, map[string]string{
				"error": "a distinct owner or admin must approve this exact plan before apply", "code": "two_person_approval_required",
			})
			return
		}
		if !requireTrustMutation(manager, w, r) {
			recordAudit(logger, database, r, store.AuditEvent{
				ActorType: "user", ActorID: actorID, Action: "device.trust_policy.plan_apply",
				TargetType: "device_plan", TargetID: "selected", Outcome: "denied",
				Metadata: teamHostPolicyPlanAuditMetadata(verification, teamHostPolicyPlanWithSignatureMetadata(authentication, nil)),
			})
			return
		}
		targets := make([]store.DeviceTrustPolicyPlanTarget, 0, len(entries))
		for index, entry := range entries {
			targets = append(targets, store.DeviceTrustPolicyPlanTarget{Policy: entry, ExpectedRevision: input.ExpectedRevisions[index].ExpectedRevision})
		}
		results, err = database.UpdateDeviceTrustPolicyPlan(r.Context(), targets, actorID)
	}
	if err != nil {
		writeTeamHostPolicyPlanError(w, logger, input.Mode, err)
		return
	}

	items := make([]teamHostPolicyPlanItem, 0, len(results))
	changedCount := 0
	deliveries := map[string]int{}
	for _, result := range results {
		delivery := "not_attempted"
		if result.Changed {
			changedCount++
		}
		if input.Mode == "apply" {
			delivery = "unchanged"
			if result.Changed {
				delivery = "pushed"
				if pushErr := hub.PushTeamTrustPolicy(r.Context(), result.DeviceID); errors.Is(pushErr, relay.ErrDeviceOffline) {
					delivery = "next_connect"
				} else if pushErr != nil {
					delivery = "retrying"
					logger.Warn("push planned signed team trust policy", "device", result.DeviceID, "revision", result.TeamTrustPolicy.Revision, "error", pushErr)
				}
			}
			recordAudit(logger, database, r, store.AuditEvent{
				ActorType: "user", ActorID: actorID, Action: "device.trust_policy.update",
				TargetType: "device", TargetID: result.DeviceID, Outcome: "success",
				Metadata: map[string]any{
					"plan": true, "planFileSha256": verification.FileSHA256,
					"enforced": result.TeamTrustPolicy.Enforced, "maxTrustLease": result.TeamTrustPolicy.MaxTrustLease,
					"maxSessionDuration": result.TeamTrustPolicy.MaxSessionDuration, "allowedCapabilities": result.TeamTrustPolicy.AllowedCapabilities,
					"revision": result.TeamTrustPolicy.Revision, "changed": result.Changed, "delivery": delivery,
				},
			})
		}
		deliveries[delivery]++
		items = append(items, teamHostPolicyPlanItem{
			DeviceID: result.DeviceID, PreviousRevision: result.PreviousRevision,
			Changed: result.Changed, TeamTrustPolicy: result.TeamTrustPolicy, Delivery: delivery,
		})
	}
	if input.Mode == "apply" {
		recordAudit(logger, database, r, store.AuditEvent{
			ActorType: "user", ActorID: actorID, Action: "device.trust_policy.plan_apply",
			TargetType: "device_plan", TargetID: "selected", Outcome: "success",
			Metadata: teamHostPolicyPlanAuditMetadata(verification, teamHostPolicyPlanWithSignatureMetadata(authentication, map[string]any{
				"changedCount": changedCount, "deliveries": deliveries,
			})),
		})
	}
	revisionTargets := make([]store.DeviceTrustPolicyPlanTarget, 0, len(entries))
	for index, entry := range entries {
		revisionTargets = append(revisionTargets, store.DeviceTrustPolicyPlanTarget{Policy: entry, ExpectedRevision: results[index].PreviousRevision})
	}
	revisionsSHA256, digestErr := store.TeamHostPolicyPlanRevisionDigest(revisionTargets)
	if digestErr != nil {
		logger.Error("digest team Host policy plan revisions", "mode", input.Mode, "error", digestErr)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to process team Host policy plan"})
		return
	}
	payload := map[string]any{
		"mode": input.Mode, "verification": verification,
		"targetCount": len(results), "changedCount": changedCount,
		"revisionsSha256": revisionsSHA256, "deliveries": deliveries, "results": items,
	}
	if authentication != nil {
		payload["authentication"] = authentication
	}
	writeJSON(w, http.StatusOK, payload)
}

func verifiedTeamHostPolicyPlanRequest(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store, mode, encodedPlan, encodedSignature, fileSHA256 string, signaturePolicy teamHostPolicyPlanSignaturePolicy) (teampolicyplan.Verification, *teampolicyplan.SignatureAuthentication, []store.DeviceTrustPolicyPlanEntry, bool) {
	body, err := base64.RawURLEncoding.Strict().DecodeString(encodedPlan)
	if err != nil || base64.RawURLEncoding.EncodeToString(body) != encodedPlan || len(body) == 0 || len(body) > teampolicyplan.MaxBytes {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "team Host policy plan encoding is invalid"})
		return teampolicyplan.Verification{}, nil, nil, false
	}
	if err := teampolicyplan.VerifyFileDigest(body, fileSHA256); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "team Host policy plan file digest does not match"})
		return teampolicyplan.Verification{}, nil, nil, false
	}
	verification, err := teampolicyplan.Verify(body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "team Host policy plan is not canonical or valid"})
		return teampolicyplan.Verification{}, nil, nil, false
	}
	authentication, err := signaturePolicy.verify(body, encodedSignature)
	if err != nil {
		writeTeamHostPolicyPlanSignatureError(w, err)
		return teampolicyplan.Verification{}, nil, nil, false
	}
	instance, err := database.Instance(r.Context())
	if err != nil {
		logger.Error("read instance for team Host policy plan", "mode", mode, "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to process team Host policy plan"})
		return teampolicyplan.Verification{}, nil, nil, false
	}
	if verification.InstanceID != instance.ID {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "team Host policy plan belongs to a different Server instance"})
		return teampolicyplan.Verification{}, nil, nil, false
	}
	entries := make([]store.DeviceTrustPolicyPlanEntry, 0, len(verification.Policies))
	for _, policy := range verification.Policies {
		entries = append(entries, store.DeviceTrustPolicyPlanEntry{
			DeviceID: policy.DeviceID, Enforced: policy.Enforced,
			MaxTrustLease: policy.MaxTrustLease, MaxSessionDuration: policy.MaxSessionDuration,
			AllowedCapabilities: policy.AllowedCapabilities,
		})
	}
	return verification, authentication, entries, true
}

func writeTeamHostPolicyPlanSignatureError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errTeamHostPolicyPlanSignatureRequired):
		writeJSON(w, http.StatusPreconditionRequired, map[string]string{"error": "an independently signed team Host policy plan is required", "code": "plan_signature_required"})
	case errors.Is(err, errTeamHostPolicyPlanSignatureUnexpected):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "team Host policy plan signatures are not configured", "code": "plan_signature_not_configured"})
	case errors.Is(err, teampolicyplan.ErrSignatureExpired):
		writeJSON(w, http.StatusGone, map[string]string{"error": "the team Host policy plan signature expired", "code": "plan_signature_expired"})
	case errors.Is(err, teampolicyplan.ErrUntrustedSignatureKey):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "the team Host policy plan signature key is not trusted", "code": "plan_signature_untrusted"})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the team Host policy plan signature is invalid", "code": "plan_signature_invalid"})
	}
}

func validateTeamHostPolicyPlanRevisions(policies []teampolicyplan.Policy, revisions []store.DeviceTrustPolicyBatchTarget) error {
	if len(revisions) != len(policies) {
		return errors.New("revision count does not match")
	}
	for index, policy := range policies {
		if revisions[index].DeviceID != policy.DeviceID || revisions[index].ExpectedRevision < 1 {
			return errors.New("revision order does not match")
		}
	}
	return nil
}

func teamHostPolicyPlanAuditMetadata(verification teampolicyplan.Verification, extra map[string]any) map[string]any {
	metadata := map[string]any{
		"format": verification.Format, "version": verification.Version, "scope": verification.Scope,
		"instanceDigest": verification.InstanceDigest, "targetCount": verification.TargetCount,
		"enforcedCount": verification.EnforcedCount, "removedCount": verification.RemovedCount,
		"policiesSha256": verification.PoliciesSHA256, "fileSha256": verification.FileSHA256,
	}
	for key, value := range extra {
		metadata[key] = value
	}
	return metadata
}

func writeTeamHostPolicyPlanError(w http.ResponseWriter, logger *slog.Logger, mode string, err error) {
	switch {
	case errors.Is(err, store.ErrDeviceTrustPolicyConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "one or more device policy revisions changed; upload and preview the exact plan again"})
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "one or more active plan devices were not found"})
	case errors.Is(err, store.ErrDeviceTrustPolicy):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "team Host policy plan is invalid"})
	default:
		logger.Error("process team Host policy plan", "mode", mode, "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("unable to %s team Host policy plan", mode)})
	}
}
