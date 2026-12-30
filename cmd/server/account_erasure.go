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
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func prepareAccountErasure(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store,
	directory *identity.Directory, dependencies teamSecurityResetDependencies, principal identity.Principal, userID string) {
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	if !publicIdentityIDPattern.MatchString(userID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid account erasure target", "code": "erasure_approval_invalid"})
		return
	}
	if dependencies.auditSigner == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "account erasure requires the audit signing key", "code": "erasure_receipt_signing_unavailable"})
		return
	}
	if !dependencies.accountRetentionPolicy.RecoveryWorkflowEnabled() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "account erasure requires recovery workflow retention enforcement", "code": "erasure_retention_not_configured"})
		return
	}
	if dependencies.credentialMutationMu == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "account erasure policy lock is unavailable", "code": "erasure_approval_unavailable"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var input struct {
		StateToken      string `json:"stateToken"`
		ConfirmUsername string `json:"confirmUsername"`
	}
	if decodeJSONBody(r, &input) != nil || input.StateToken == "" || input.ConfirmUsername == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid account erasure approval request", "code": "erasure_approval_invalid"})
		return
	}
	dependencies.credentialMutationMu.Lock()
	strongAuthentication, err := directory.ConsumeStrongRecentAuthentication(consoleSessionToken(r), requestRemoteIP(r))
	if err != nil {
		dependencies.credentialMutationMu.Unlock()
		recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID,
			Action: "team.user.erasure_prepare", TargetType: "user", TargetID: userID, Outcome: "denied",
			Metadata: map[string]any{"reason": "strong_recent_authentication_required"}})
		writeJSON(w, http.StatusPreconditionRequired, map[string]string{"error": "recent TOTP or Passkey authentication required", "code": "strong_recent_authentication_required"})
		return
	}
	approval, err := database.PrepareAccountErasureApproval(r.Context(), principal.UserID, strongAuthentication.Method,
		userID, input.StateToken, input.ConfirmUsername, requestRemoteIP(r), dependencies.accountRetentionPolicy)
	dependencies.credentialMutationMu.Unlock()
	if err != nil {
		status, code := http.StatusConflict, "erasure_state_changed"
		switch {
		case errors.Is(err, store.ErrAccountErasureApprovalConflict):
			code = "erasure_approval_pending"
		case errors.Is(err, store.ErrAccountErasureApprovalLimit):
			status, code = http.StatusTooManyRequests, "approval_limit_reached"
		case errors.Is(err, store.ErrAccessDenied):
			status, code = http.StatusForbidden, "erasure_approval_denied"
		case errors.Is(err, store.ErrAccountErasureApproval):
			status, code = http.StatusBadRequest, "erasure_approval_invalid"
		case !errors.Is(err, store.ErrAccountErasureStateChanged):
			status, code = http.StatusInternalServerError, "erasure_approval_unavailable"
			logger.Error("prepare account erasure approval", "user", userID, "error", err)
		}
		writeJSON(w, status, map[string]string{"error": "account erasure approval cannot be prepared", "code": code})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"approval": approval, "accountChanged": false,
		"strongAuthenticationConsumed": true, "signedReceiptRequired": true})
}

func registerAccountErasureManagementRoutes(mux *http.ServeMux, logger *slog.Logger, database *store.Store,
	directory *identity.Directory, dependencies teamSecurityResetDependencies) {
	mux.HandleFunc("/api/v1/team/erasure-approvals", getOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		if _, allowed := requireConsoleRole(directory, w, r, "owner", "admin"); !allowed {
			return
		}
		items, err := database.ListOpenAccountErasureApprovals(r.Context())
		if err != nil {
			logger.Error("list account erasure approvals", "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list account erasure approvals"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"approvals": items, "maxApprovals": store.MaxOpenAccountErasureApprovals,
			"approvalLifetimeSeconds": int(store.AccountErasureApprovalLifetime.Seconds()),
			"retentionReady":          dependencies.accountRetentionPolicy.RecoveryWorkflowEnabled(), "signedReceipts": dependencies.auditSigner != nil})
	}))
	mux.HandleFunc("/api/v1/team/erasure-approvals/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		principal, allowed := requireTeamMutation(directory, w, r)
		if !allowed {
			return
		}
		path := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/team/erasure-approvals/"), "/")
		parts := strings.Split(path, "/")
		if len(parts) != 2 || !publicIdentityIDPattern.MatchString(parts[0]) {
			http.NotFound(w, r)
			return
		}
		switch parts[1] {
		case "apply":
			applyAccountErasure(w, r, logger, database, directory, dependencies, principal, parts[0])
		case "cancel":
			cancelAccountErasure(w, r, logger, database, dependencies, principal, parts[0])
		default:
			http.NotFound(w, r)
		}
	})
	mux.HandleFunc("/api/v1/account-erasure-receipts", accountErasureReceiptHandler(logger, directory, database, dependencies.auditSigner))
}

func applyAccountErasure(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store,
	directory *identity.Directory, dependencies teamSecurityResetDependencies, principal identity.Principal, approvalID string) {
	if dependencies.auditSigner == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "account erasure requires the audit signing key", "code": "erasure_receipt_signing_unavailable"})
		return
	}
	if !dependencies.accountRetentionPolicy.RecoveryWorkflowEnabled() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "account erasure requires recovery workflow retention enforcement", "code": "erasure_retention_not_configured"})
		return
	}
	if dependencies.credentialMutationMu == nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "account erasure policy lock is unavailable", "code": "erasure_approval_unavailable"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var input struct {
		StateToken      string `json:"stateToken"`
		ConfirmUsername string `json:"confirmUsername"`
	}
	if decodeJSONBody(r, &input) != nil || input.StateToken == "" || input.ConfirmUsername == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid account erasure application request", "code": "erasure_approval_invalid"})
		return
	}
	dependencies.credentialMutationMu.Lock()
	strongAuthentication, err := directory.ConsumeStrongRecentAuthentication(consoleSessionToken(r), requestRemoteIP(r))
	if err != nil {
		dependencies.credentialMutationMu.Unlock()
		recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID,
			Action: "team.user.erasure_apply", TargetType: "account_erasure_approval", TargetID: approvalID, Outcome: "denied",
			Metadata: map[string]any{"reason": "strong_recent_authentication_required"}})
		writeJSON(w, http.StatusPreconditionRequired, map[string]string{"error": "recent TOTP or Passkey authentication required", "code": "strong_recent_authentication_required"})
		return
	}
	approval, err := database.ApplyAccountErasureApproval(r.Context(), approvalID, principal.UserID, strongAuthentication.Method,
		input.StateToken, input.ConfirmUsername, requestRemoteIP(r), dependencies.accountRetentionPolicy)
	revokedSessions := 0
	if err == nil {
		revokedSessions = directory.DisableUser(approval.UserID)
		if dependencies.pendingAuthentications != nil {
			dependencies.pendingAuthentications.clearForUser(approval.UserID)
		}
		if dependencies.totpEnrollments != nil {
			dependencies.totpEnrollments.clearForUser(approval.UserID)
		}
	}
	dependencies.credentialMutationMu.Unlock()
	if err != nil {
		status, code := http.StatusConflict, "erasure_state_changed"
		switch {
		case errors.Is(err, store.ErrAccountErasureDistinctApprover):
			code = "distinct_approver_required"
		case errors.Is(err, store.ErrAccountErasureApprovalExpired):
			status, code = http.StatusGone, "approval_expired"
		case errors.Is(err, store.ErrAccessDenied):
			status, code = http.StatusForbidden, "erasure_approval_denied"
		case errors.Is(err, store.ErrAccountErasureApproval):
			code = "approval_state_changed"
		case !errors.Is(err, store.ErrAccountErasureStateChanged):
			status, code = http.StatusInternalServerError, "erasure_approval_unavailable"
			logger.Error("apply account erasure approval", "approval", approvalID, "error", err)
		}
		writeJSON(w, status, map[string]string{"error": "account erasure approval cannot be applied", "code": code})
		return
	}
	instance, instanceErr := database.Instance(r.Context())
	receiptAvailable := false
	receiptDigest := ""
	if instanceErr == nil {
		if source, sourceErr := accountErasureReceiptSource(instance.ID, approval); sourceErr == nil {
			if _, verification, signErr := dependencies.auditSigner.SignAccountErasureReceipt(source); signErr == nil {
				receiptAvailable, receiptDigest = true, verification.FileDigestSHA256
			} else {
				logger.Error("sign applied account erasure receipt", "approval", approval.ID, "error", signErr)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"approval": approval, "accountErased": true, "sessionsRevoked": revokedSessions,
		"strongAuthenticationConsumed": true, "receiptAvailable": receiptAvailable, "receiptSha256": receiptDigest})
}

func cancelAccountErasure(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store,
	dependencies teamSecurityResetDependencies, principal identity.Principal, approvalID string) {
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	var input struct{}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid account erasure cancellation", "code": "erasure_approval_invalid"})
		return
	}
	approval, err := database.CancelAccountErasureApproval(r.Context(), approvalID, principal.UserID, requestRemoteIP(r))
	if err != nil {
		status, code := http.StatusConflict, "approval_state_changed"
		if errors.Is(err, store.ErrAccountErasureApprovalExpired) {
			status, code = http.StatusGone, "approval_expired"
		} else if errors.Is(err, store.ErrAccessDenied) {
			status, code = http.StatusForbidden, "erasure_approval_denied"
		} else if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		} else if !errors.Is(err, store.ErrAccountErasureApproval) {
			status, code = http.StatusInternalServerError, "erasure_approval_unavailable"
			logger.Error("cancel account erasure approval", "approval", approvalID, "error", err)
		}
		writeJSON(w, status, map[string]string{"error": "account erasure approval cannot be cancelled", "code": code})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approval": approval})
}

func accountErasureReceiptHandler(logger *slog.Logger, manager consoleIdentity, database *store.Store, signer *auditexport.Signer) http.HandlerFunc {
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
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for account erasure receipts"})
			return
		}
		values := r.URL.Query()
		if len(values) == 0 {
			items, err := database.ListAppliedAccountErasureApprovals(r.Context())
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list account erasure receipts"})
				return
			}
			keyID := ""
			if signer != nil {
				keyID = signer.KeyID()
			}
			writeJSON(w, http.StatusOK, map[string]any{"approvals": items, "maxReceipts": store.MaxAppliedAccountErasureApprovalItems,
				"signedReceipts": signer != nil, "signatureAlgorithm": auditSignatureAlgorithm(signer), "signatureKeyId": keyID})
			return
		}
		approvalIDs, ok := values["approvalId"]
		if len(values) != 1 || !ok || len(approvalIDs) != 1 || strings.TrimSpace(approvalIDs[0]) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid account erasure receipt query"})
			return
		}
		if signer == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signed account erasure receipts require the audit signing key", "code": "erasure_receipt_signing_unavailable"})
			return
		}
		if !requireRecentAuthentication(manager, w, r) {
			return
		}
		approval, err := database.GetAccountErasureApproval(r.Context(), approvalIDs[0])
		if err != nil || approval.Status != "applied" {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "applied account erasure receipt not found"})
			return
		}
		instance, err := database.Instance(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to load account erasure receipt instance"})
			return
		}
		source, err := accountErasureReceiptSource(instance.ID, approval)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "account erasure receipt evidence is incomplete"})
			return
		}
		body, verification, err := signer.SignAccountErasureReceipt(source)
		if err != nil {
			logger.Error("sign account erasure receipt", "approval", approval.ID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to sign account erasure receipt"})
			return
		}
		current, authenticated := consolePrincipal(manager, r)
		if !authenticated || current.UserID != principal.UserID || current.Role != principal.Role || !requireRecentAuthentication(manager, w, r) {
			return
		}
		if err := database.RecordAudit(r.Context(), store.AuditEvent{ActorType: "user", ActorID: principal.UserID,
			Action: "team.user.erasure_receipt_export", TargetType: "account_erasure_approval", TargetID: approval.ID,
			Outcome: "success", RemoteIP: requestRemoteIP(r), Metadata: map[string]any{"receiptSha256": verification.FileDigestSHA256,
				"signatureKeyId": verification.ReceiptSigningKeyID, "targetAccountDigest": verification.TargetAccountDigest}}); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to record account erasure receipt export"})
			return
		}
		digest, err := hex.DecodeString(verification.FileDigestSHA256)
		if err != nil || len(digest) != sha256.Size {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "account erasure receipt digest is invalid"})
			return
		}
		w.Header().Set("Content-Type", "application/vnd.openfield.account-erasure-receipt-signed+json; version=1; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"openfield-account-erasure-%s.receipt.signed.json\"", strings.TrimPrefix(approval.ID, "erasure-approval-")))
		w.Header().Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(digest)+":")
		w.Header().Set("X-OpenField-Account-Erasure-Approval-Id", approval.ID)
		w.Header().Set("X-OpenField-Account-Erasure-Receipt-Key-Id", verification.ReceiptSigningKeyID)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

func accountErasureReceiptSource(instanceID string, approval store.AccountErasureApproval) (auditexport.AccountErasureReceiptSource, error) {
	if approval.Status != "applied" || approval.ApprovedAt == nil || approval.ApprovedBy == "" || approval.TombstoneUsername == "" {
		return auditexport.AccountErasureReceiptSource{}, errors.New("account erasure approval is not completely applied")
	}
	return auditexport.AccountErasureReceiptSource{
		InstanceID: instanceID, ApprovalID: approval.ID, Status: approval.Status, TargetUserID: approval.UserID,
		StateToken: approval.StateToken, SchemaVersion: approval.SchemaVersion, RetentionPolicyID: approval.RetentionPolicyID,
		RetentionDisclosureVersion: approval.RetentionVersion, RowsErased: approval.RowsToErase,
		RowsPseudonymized: approval.RowsToPseudonymize, RowsRetained: approval.RowsRetained,
		PreparedBy: approval.PreparedBy, PreparedAuthenticationMethod: approval.PreparedAuthenticationMethod,
		PreparedAt: approval.PreparedAt, ApprovalExpiresAt: approval.ExpiresAt, ApprovedBy: approval.ApprovedBy,
		ApprovedAuthenticationMethod: approval.ApprovedAuthenticationMethod, ApprovedAt: *approval.ApprovedAt,
		TombstoneUsername: approval.TombstoneUsername,
	}, nil
}
