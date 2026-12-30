package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func teamHostPolicyRolloutReceiptHandler(logger *slog.Logger, manager consoleIdentity, database *store.Store, signer *auditexport.Signer) http.HandlerFunc {
	return getOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin")
		if !allowed {
			return
		}
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		if !secureRequest(r) && !localRequest(r) {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for rollout receipts"})
			return
		}
		if !manager.Enabled() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "rollout receipts require the multi-user account system"})
			return
		}
		rolloutID, downloading, err := parseTeamHostPolicyRolloutReceiptQuery(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid rollout receipt query"})
			return
		}
		if !downloading {
			listTeamHostPolicyRolloutReceipts(w, r, logger, database, signer)
			return
		}
		if signer == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error": "signed rollout receipts require the audit signing key", "code": "rollout_receipt_signing_unavailable",
			})
			return
		}
		if !requireRecentAuthentication(manager, w, r) {
			return
		}
		rollout, err := database.GetTeamHostPolicyRollout(r.Context(), rolloutID)
		if err != nil || !terminalTeamHostPolicyRolloutStatus(rollout.Status) {
			if err != nil && !isTeamHostPolicyRolloutLookupError(err) {
				logger.Error("load team Host policy rollout receipt", "error", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to load rollout receipt"})
				return
			}
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "terminal rollout receipt not found"})
			return
		}
		approval, err := database.GetTeamHostPolicyPlanApproval(r.Context(), rollout.ApprovalID)
		if err != nil {
			if !isTeamHostPolicyPlanApprovalLookupError(err) {
				logger.Error("load approval for rollout receipt", "rollout_id", rollout.ID, "error", err)
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "rollout receipt authorization evidence is incomplete"})
			return
		}
		instance, err := database.Instance(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to load rollout receipt instance"})
			return
		}
		source, err := teamHostPolicyRolloutReceiptSource(instance.ID, rollout, approval)
		if err != nil {
			logger.Error("build team Host policy rollout receipt source", "rollout_id", rollout.ID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "rollout receipt evidence is incomplete"})
			return
		}
		body, verification, err := signer.SignRolloutReceipt(source)
		if err != nil {
			logger.Error("sign team Host policy rollout receipt", "rollout_id", rollout.ID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to sign rollout receipt"})
			return
		}
		current, authenticated := consolePrincipal(manager, r)
		if !authenticated || current.UserID != principal.UserID || current.Role != principal.Role {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication changed during rollout receipt export"})
			return
		}
		if !requireRecentAuthentication(manager, w, r) {
			return
		}
		if err := database.RecordAudit(r.Context(), store.AuditEvent{
			ActorType: "user", ActorID: principal.UserID, Action: "device.trust_policy.rollout.receipt_export",
			TargetType: "device_policy_rollout", TargetID: rollout.ID, Outcome: "success", RemoteIP: requestRemoteIP(r),
			Metadata: map[string]any{
				"approvalId": approval.ID, "rolloutStatus": rollout.Status, "failureCode": rollout.FailureCode,
				"planFileSha256": rollout.FileSHA256, "policiesSha256": rollout.PoliciesSHA256,
				"revisionsSha256": rollout.RevisionsSHA256, "targetCount": rollout.TargetCount,
				"receiptSha256": verification.FileDigestSHA256, "signatureKeyId": verification.ReceiptSigningKeyID,
				"serverTransitionOnly": true,
			},
		}); err != nil {
			logger.Warn("record required rollout receipt export event", "rollout_id", rollout.ID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to record rollout receipt export"})
			return
		}
		digest, err := hex.DecodeString(verification.FileDigestSHA256)
		if err != nil || len(digest) != sha256.Size {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "rollout receipt digest is invalid"})
			return
		}
		w.Header().Set("Content-Type", "application/vnd.openfield.team-host-policy-rollout-transition-receipt-signed+json; version=1; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"openfield-team-host-policy-rollout-%s.receipt.signed.json\"", strings.TrimPrefix(rollout.ID, "policy-rollout-")))
		w.Header().Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(digest)+":")
		w.Header().Set("X-OpenField-Rollout-Id", rollout.ID)
		w.Header().Set("X-OpenField-Rollout-Receipt-Key-Id", verification.ReceiptSigningKeyID)
		w.Header().Set("X-OpenField-Evidence-Scope", "server-transition-only")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

func parseTeamHostPolicyRolloutReceiptQuery(r *http.Request) (string, bool, error) {
	if r.URL.RawQuery == "" {
		return "", false, nil
	}
	values := r.URL.Query()
	rolloutIDs, ok := values["rolloutId"]
	if len(values) != 1 || !ok || len(rolloutIDs) != 1 || strings.TrimSpace(rolloutIDs[0]) == "" {
		return "", false, fmt.Errorf("rolloutId must be the only query parameter")
	}
	return rolloutIDs[0], true, nil
}

func listTeamHostPolicyRolloutReceipts(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store, signer *auditexport.Signer) {
	items, err := database.ListTerminalTeamHostPolicyRollouts(r.Context())
	if err != nil {
		logger.Error("list terminal team Host policy rollouts", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list rollout receipts"})
		return
	}
	keyID := ""
	if signer != nil {
		keyID = signer.KeyID()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"rollouts": items, "maxReceipts": store.MaxTerminalTeamHostPolicyRolloutReceipts,
		"signedReceipts": signer != nil, "signatureAlgorithm": auditSignatureAlgorithm(signer), "signatureKeyId": keyID,
		"evidenceScope": "server_transition_only", "agentExecutionProven": false,
	})
}

func teamHostPolicyRolloutReceiptSource(instanceID string, rollout store.TeamHostPolicyRollout, approval store.TeamHostPolicyPlanApproval) (auditexport.RolloutReceiptSource, error) {
	if !terminalTeamHostPolicyRolloutStatus(rollout.Status) || rollout.CompletedAt == nil || rollout.ApprovalID != approval.ID ||
		approval.ApprovedAt == nil || approval.PreparedBy == "" || approval.ApprovedBy == "" || rollout.ScheduledBy == "" ||
		rollout.FileSHA256 != approval.FileSHA256 || rollout.PoliciesSHA256 != approval.PoliciesSHA256 ||
		rollout.RevisionsSHA256 != approval.RevisionsSHA256 || rollout.TargetCount != approval.TargetCount {
		return auditexport.RolloutReceiptSource{}, errors.New("rollout and approval binding is incomplete")
	}
	expectedApprovalStatus := map[string]string{"applied": "applied", "failed": "superseded", "expired": "expired", "cancelled": "cancelled"}[rollout.Status]
	if approval.Status != expectedApprovalStatus {
		return auditexport.RolloutReceiptSource{}, fmt.Errorf("rollout status %q does not match approval status %q", rollout.Status, approval.Status)
	}
	if rollout.Status == "applied" && (approval.AppliedAt == nil || approval.AppliedBy != rollout.ScheduledBy || !approval.AppliedAt.Equal(*rollout.CompletedAt)) ||
		rollout.Status == "cancelled" && (approval.CancelledAt == nil || approval.CancelledBy == "" || !approval.CancelledAt.Equal(*rollout.CompletedAt)) ||
		(rollout.Status == "failed" || rollout.Status == "expired") && (approval.AppliedAt != nil || approval.AppliedBy != "" || approval.CancelledAt != nil || approval.CancelledBy != "") {
		return auditexport.RolloutReceiptSource{}, errors.New("rollout and approval terminal transition evidence differs")
	}
	source := auditexport.RolloutReceiptSource{
		InstanceID: instanceID, RolloutID: rollout.ID, ApprovalID: approval.ID, Status: rollout.Status, FailureCode: rollout.FailureCode,
		FileSHA256: rollout.FileSHA256, PoliciesSHA256: rollout.PoliciesSHA256, RevisionsSHA256: rollout.RevisionsSHA256, TargetCount: rollout.TargetCount,
		PreparedBy: approval.PreparedBy, PreparedAt: approval.PreparedAt, ApprovalExpiresAt: approval.ExpiresAt,
		ApprovedBy: approval.ApprovedBy, ApprovedAt: *approval.ApprovedAt, ScheduledBy: rollout.ScheduledBy,
		CreatedAt: rollout.CreatedAt, ScheduledFor: rollout.ScheduledFor, CompletedAt: *rollout.CompletedAt,
		PlanSignatureSHA256: approval.SignatureSHA256, PlanSigningKeyID: approval.SigningKeyID,
	}
	if rollout.Status == "cancelled" {
		source.TerminalBy = approval.CancelledBy
	}
	if approval.SignatureExpiresAt != nil {
		source.PlanSignatureExpiresAt = *approval.SignatureExpiresAt
	}
	return source, nil
}

func terminalTeamHostPolicyRolloutStatus(status string) bool {
	return status == "applied" || status == "failed" || status == "expired" || status == "cancelled"
}

func isTeamHostPolicyRolloutLookupError(err error) bool {
	return errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrTeamHostPolicyRollout)
}
