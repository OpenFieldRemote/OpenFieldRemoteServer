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

func accountSecurityResetApprovalReceiptHandler(logger *slog.Logger, manager consoleIdentity, database *store.Store, signer *auditexport.Signer) http.HandlerFunc {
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
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for security reset approval receipts"})
			return
		}
		if !manager.Enabled() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "security reset approval receipts require the multi-user account system"})
			return
		}
		approvalID, downloading, err := parseAccountSecurityResetApprovalReceiptQuery(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid security reset approval receipt query"})
			return
		}
		if !downloading {
			listAccountSecurityResetApprovalReceipts(w, r, logger, database, signer)
			return
		}
		if signer == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error": "signed security reset approval receipts require the audit signing key", "code": "security_reset_approval_receipt_signing_unavailable",
			})
			return
		}
		if !requireRecentAuthentication(manager, w, r) {
			return
		}
		approval, err := database.GetAccountSecurityResetApproval(r.Context(), approvalID)
		if err != nil || approval.Status != "issued" {
			if err != nil && !isAccountSecurityResetApprovalReceiptLookupError(err) {
				logger.Error("load account security reset approval receipt", "error", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to load security reset approval receipt"})
				return
			}
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "issued security reset approval receipt not found"})
			return
		}
		instance, err := database.Instance(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to load security reset approval receipt instance"})
			return
		}
		source, err := accountSecurityResetApprovalReceiptSource(instance.ID, approval)
		if err != nil {
			logger.Error("build account security reset approval receipt source", "approval_id", approval.ID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "security reset approval receipt evidence is incomplete"})
			return
		}
		body, verification, err := signer.SignSecurityResetApprovalReceipt(source)
		if err != nil {
			logger.Error("sign account security reset approval receipt", "approval_id", approval.ID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to sign security reset approval receipt"})
			return
		}
		current, authenticated := consolePrincipal(manager, r)
		if !authenticated || current.UserID != principal.UserID || current.Role != principal.Role {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication changed during security reset approval receipt export"})
			return
		}
		if !requireRecentAuthentication(manager, w, r) {
			return
		}
		if err := database.RecordAudit(r.Context(), store.AuditEvent{
			ActorType: "user", ActorID: principal.UserID, Action: "team.user.security_reset_approval.receipt_export",
			TargetType: "security_reset_approval", TargetID: approval.ID, Outcome: "success", RemoteIP: requestRemoteIP(r),
			Metadata: map[string]any{
				"targetAccountDigest": verification.TargetAccountDigest, "resetDigest": verification.ResetDigest,
				"preparedAuthenticationMethod": approval.PreparedAuthenticationMethod,
				"approvedAuthenticationMethod": approval.ApprovedAuthenticationMethod,
				"receiptSha256":                verification.FileDigestSHA256, "signatureKeyId": verification.ReceiptSigningKeyID,
			},
		}); err != nil {
			logger.Warn("record required security reset approval receipt export event", "approval_id", approval.ID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to record security reset approval receipt export"})
			return
		}
		digest, err := hex.DecodeString(verification.FileDigestSHA256)
		if err != nil || len(digest) != sha256.Size {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "security reset approval receipt digest is invalid"})
			return
		}
		w.Header().Set("Content-Type", "application/vnd.openfield.account-security-reset-approval-receipt-signed+json; version=1; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"openfield-account-security-reset-approval-%s.receipt.signed.json\"", strings.TrimPrefix(approval.ID, "reset-approval-")))
		w.Header().Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(digest)+":")
		w.Header().Set("X-OpenField-Security-Reset-Approval-Id", approval.ID)
		w.Header().Set("X-OpenField-Security-Reset-Approval-Receipt-Key-Id", verification.ReceiptSigningKeyID)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

func parseAccountSecurityResetApprovalReceiptQuery(r *http.Request) (string, bool, error) {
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

func listAccountSecurityResetApprovalReceipts(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store, signer *auditexport.Signer) {
	items, err := database.ListIssuedAccountSecurityResetApprovals(r.Context())
	if err != nil {
		logger.Error("list issued account security reset approvals", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list security reset approval receipts"})
		return
	}
	keyID := ""
	if signer != nil {
		keyID = signer.KeyID()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"approvals": items, "maxReceipts": store.MaxIssuedAccountSecurityResetApprovalReceipts,
		"signedReceipts": signer != nil, "signatureAlgorithm": auditSignatureAlgorithm(signer), "signatureKeyId": keyID,
	})
}

func accountSecurityResetApprovalReceiptSource(instanceID string, approval store.AccountSecurityResetApproval) (auditexport.SecurityResetApprovalReceiptSource, error) {
	if approval.Status != "issued" || approval.ApprovedAt == nil || approval.ApprovedBy == "" || approval.ResetID == "" ||
		(approval.PreparedAuthenticationMethod != "totp" && approval.PreparedAuthenticationMethod != "passkey") ||
		(approval.ApprovedAuthenticationMethod != "totp" && approval.ApprovedAuthenticationMethod != "passkey") {
		return auditexport.SecurityResetApprovalReceiptSource{}, fmt.Errorf("approval %q is not completely issued", approval.ID)
	}
	return auditexport.SecurityResetApprovalReceiptSource{
		InstanceID: instanceID, ApprovalID: approval.ID, Status: approval.Status, TargetUserID: approval.UserID,
		ResetID: approval.ResetID, ResetLifetimeSeconds: approval.ResetLifetimeSeconds,
		PreparedBy: approval.PreparedBy, PreparedAuthenticationMethod: approval.PreparedAuthenticationMethod,
		PreparedAt: approval.PreparedAt, ApprovalExpiresAt: approval.ExpiresAt,
		ApprovedBy: approval.ApprovedBy, ApprovedAuthenticationMethod: approval.ApprovedAuthenticationMethod,
		ApprovedAt: *approval.ApprovedAt,
	}, nil
}

func isAccountSecurityResetApprovalReceiptLookupError(err error) bool {
	return errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrSecurityResetApproval)
}
