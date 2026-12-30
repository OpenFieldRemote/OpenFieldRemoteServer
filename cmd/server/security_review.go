package main

import (
	"errors"
	"log/slog"
	"net/http"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/securityreview"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

const accountSecurityReviewVersion = 1

func accountSecurityReviewHandler(manager consoleIdentity, database *store.Store, signer *securityreview.Signer, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !manager.Enabled() {
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": "account security review is not available when local authentication is disabled",
				"code":  "account_security_review_not_applicable",
			})
			return
		}
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor")
		if !allowed {
			return
		}
		if r.Method == http.MethodGet {
			if r.URL.RawQuery != "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{
					"error": "account security review checkpoint request is invalid",
					"code":  "invalid_account_security_review",
				})
				return
			}
			sequence, err := database.LatestAuditSequence(r.Context())
			if err != nil || signer == nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{
					"error": "unable to issue account security review checkpoint",
					"code":  "account_security_review_unavailable",
				})
				return
			}
			checkpoint, err := signer.Issue(principal.UserID, sequence)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{
					"error": "unable to issue account security review checkpoint",
					"code":  "account_security_review_unavailable",
				})
				return
			}
			writeJSON(w, http.StatusOK, checkpoint)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 256)
		var input struct {
			Checkpoint string `json:"checkpoint"`
		}
		if r.URL.RawQuery != "" || decodeJSONBody(r, &input) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "account security review request is invalid",
				"code":  "invalid_account_security_review",
			})
			return
		}
		sequence, valid := signer.Verify(input.Checkpoint, principal.UserID)
		if !valid {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "account security review checkpoint is invalid or expired",
				"code":  "invalid_account_security_review",
			})
			return
		}
		reviewedAt, err := database.MarkAccountSecurityReviewed(r.Context(), principal.UserID, sequence)
		if err != nil {
			if errors.Is(err, store.ErrAccessDenied) {
				writeJSON(w, http.StatusForbidden, map[string]string{
					"error": "account security review access denied",
					"code":  "account_security_review_denied",
				})
				return
			}
			if errors.Is(err, store.ErrSecurityReviewCheckpoint) {
				writeJSON(w, http.StatusBadRequest, map[string]string{
					"error": "account security review checkpoint is no longer valid",
					"code":  "invalid_account_security_review",
				})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "unable to mark account security events reviewed",
				"code":  "account_security_review_unavailable",
			})
			return
		}
		recordAudit(logger, database, r, store.AuditEvent{
			ActorType: "user", ActorID: principal.UserID, Action: "auth.security_activity_review",
			TargetType: "account", TargetID: principal.UserID, Outcome: "success",
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"version": accountSecurityReviewVersion, "reviewedAt": reviewedAt,
		})
	}
}
