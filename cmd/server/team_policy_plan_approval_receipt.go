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

func teamHostPolicyPlanApprovalReceiptHandler(logger *slog.Logger, manager consoleIdentity, database *store.Store, signer *auditexport.Signer) http.HandlerFunc {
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
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for approval receipts"})
			return
		}
		if !manager.Enabled() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "approval receipts require the multi-user account system"})
			return
		}
		approvalID, downloading, err := parseTeamHostPolicyPlanApprovalReceiptQuery(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid approval receipt query"})
			return
		}
		if !downloading {
			listTeamHostPolicyPlanApprovalReceipts(w, r, logger, database, signer)
			return
		}
		if signer == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error": "signed approval receipts require the audit signing key", "code": "approval_receipt_signing_unavailable",
			})
			return
		}
		if !requireRecentAuthentication(manager, w, r) {
			return
		}
		approval, err := database.GetTeamHostPolicyPlanApproval(r.Context(), approvalID)
		if err != nil || approval.Status != "applied" {
			if err != nil && !isTeamHostPolicyPlanApprovalLookupError(err) {
				logger.Error("load team Host policy plan approval receipt", "error", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to load approval receipt"})
				return
			}
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "applied approval receipt not found"})
			return
		}
		instance, err := database.Instance(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to load approval receipt instance"})
			return
		}
		source, err := teamHostPolicyPlanApprovalReceiptSource(instance.ID, approval)
		if err != nil {
			logger.Error("build team Host policy plan approval receipt source", "approval_id", approval.ID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "approval receipt evidence is incomplete"})
			return
		}
		body, verification, err := signer.SignApprovalReceipt(source)
		if err != nil {
			logger.Error("sign team Host policy plan approval receipt", "approval_id", approval.ID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to sign approval receipt"})
			return
		}
		current, authenticated := consolePrincipal(manager, r)
		if !authenticated || current.UserID != principal.UserID || current.Role != principal.Role {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication changed during approval receipt export"})
			return
		}
		if !requireRecentAuthentication(manager, w, r) {
			return
		}
		if err := database.RecordAudit(r.Context(), store.AuditEvent{
			ActorType: "user", ActorID: principal.UserID, Action: "device.trust_policy.plan_approval.receipt_export",
			TargetType: "device_plan_approval", TargetID: approval.ID, Outcome: "success", RemoteIP: requestRemoteIP(r),
			Metadata: map[string]any{
				"planFileSha256": approval.FileSHA256, "policiesSha256": approval.PoliciesSHA256,
				"revisionsSha256": approval.RevisionsSHA256, "targetCount": approval.TargetCount,
				"receiptSha256": verification.FileDigestSHA256, "signatureKeyId": verification.ReceiptSigningKeyID,
				"planSignatureBound": verification.PlanSignatureBound,
			},
		}); err != nil {
			logger.Warn("record required approval receipt export event", "approval_id", approval.ID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to record approval receipt export"})
			return
		}
		digest, err := hex.DecodeString(verification.FileDigestSHA256)
		if err != nil || len(digest) != sha256.Size {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "approval receipt digest is invalid"})
			return
		}
		w.Header().Set("Content-Type", "application/vnd.openfield.team-host-policy-plan-approval-receipt-signed+json; version=1; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"openfield-team-host-policy-plan-approval-%s.receipt.signed.json\"", strings.TrimPrefix(approval.ID, "policy-approval-")))
		w.Header().Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(digest)+":")
		w.Header().Set("X-OpenField-Approval-Id", approval.ID)
		w.Header().Set("X-OpenField-Approval-Receipt-Key-Id", verification.ReceiptSigningKeyID)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

func parseTeamHostPolicyPlanApprovalReceiptQuery(r *http.Request) (string, bool, error) {
	if r.URL.RawQuery == "" {
		return "", false, nil
	}
	values := r.URL.Query()
	approvalIDs, ok := values["approvalId"]
	if len(values) != 1 || !ok || len(approvalIDs) != 1 || strings.TrimSpace(approvalIDs[0]) == "" {
		return "", false, fmt.Errorf("approvalId must be the only query parameter")
	}
	return approvalIDs[0], true, nil
}

func listTeamHostPolicyPlanApprovalReceipts(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store, signer *auditexport.Signer) {
	items, err := database.ListAppliedTeamHostPolicyPlanApprovals(r.Context())
	if err != nil {
		logger.Error("list applied team Host policy plan approvals", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list approval receipts"})
		return
	}
	keyID := ""
	if signer != nil {
		keyID = signer.KeyID()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"approvals": items, "maxReceipts": store.MaxAppliedTeamHostPolicyPlanApprovalReceipts,
		"signedReceipts": signer != nil, "signatureAlgorithm": auditSignatureAlgorithm(signer), "signatureKeyId": keyID,
	})
}

func teamHostPolicyPlanApprovalReceiptSource(instanceID string, approval store.TeamHostPolicyPlanApproval) (auditexport.ApprovalReceiptSource, error) {
	if approval.Status != "applied" || approval.ApprovedAt == nil || approval.AppliedAt == nil {
		return auditexport.ApprovalReceiptSource{}, fmt.Errorf("approval %q is not completely applied", approval.ID)
	}
	source := auditexport.ApprovalReceiptSource{
		InstanceID: instanceID, ApprovalID: approval.ID, Status: approval.Status,
		FileSHA256: approval.FileSHA256, PoliciesSHA256: approval.PoliciesSHA256,
		RevisionsSHA256: approval.RevisionsSHA256, TargetCount: approval.TargetCount,
		PreparedBy: approval.PreparedBy, PreparedAt: approval.PreparedAt, ApprovalExpiresAt: approval.ExpiresAt,
		ApprovedBy: approval.ApprovedBy, ApprovedAt: *approval.ApprovedAt,
		AppliedBy: approval.AppliedBy, AppliedAt: *approval.AppliedAt,
		PlanSignatureSHA256: approval.SignatureSHA256, PlanSigningKeyID: approval.SigningKeyID,
	}
	if approval.SignatureExpiresAt != nil {
		source.PlanSignatureExpiresAt = *approval.SignatureExpiresAt
	}
	return source, nil
}

func isTeamHostPolicyPlanApprovalLookupError(err error) bool {
	return errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrTeamHostPolicyPlanApproval)
}
