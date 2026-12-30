package main

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strconv"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountretention"
)

func accountRetentionDisclosureHandler(manager consoleIdentity, productVersion string, policy accountretention.Policy, status func() accountretention.EnforcementStatus) http.HandlerFunc {
	return getOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		if !manager.Enabled() {
			writeAccountRetentionError(w, http.StatusConflict, "account_retention_not_applicable")
			return
		}
		if _, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor"); !allowed {
			return
		}
		if !sameOrigin(r) {
			writeAccountRetentionError(w, http.StatusForbidden, "account_retention_denied")
			return
		}
		if !secureRequest(r) && !localRequest(r) {
			writeAccountRetentionError(w, http.StatusUpgradeRequired, "account_retention_tls_required")
			return
		}
		if r.URL.RawQuery != "" {
			writeAccountRetentionError(w, http.StatusBadRequest, "account_retention_request_invalid")
			return
		}
		enforcement := accountretention.InitialEnforcementStatus(policy)
		if status != nil {
			enforcement = status()
		}
		body, verification, err := accountretention.Build(time.Now().UTC(), productVersion, policy, enforcement)
		if err != nil {
			writeAccountRetentionError(w, http.StatusInternalServerError, "account_retention_unavailable")
			return
		}
		digest := sha256.Sum256(body)
		w.Header().Set("Content-Type", "application/vnd.openfield.account-retention+json; version=3; charset=utf-8")
		w.Header().Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":")
		w.Header().Set("X-OpenField-Account-Retention-Policy-Id", verification.PolicyID)
		w.Header().Set("X-OpenField-Account-Retention-Entries", strconv.Itoa(verification.EntryCount))
		w.Header().Set("X-OpenField-Account-Retention-Recovery-Workflow-Enforced", strconv.FormatBool(verification.RecoveryWorkflowEnforced))
		w.Header().Set("X-OpenField-Account-Retention-Enforcement-State", verification.EnforcementState)
		w.Header().Set("X-OpenField-Account-Retention-Erasure-Ready", "false")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

func writeAccountRetentionError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": "account retention disclosure failed", "code": code})
}
