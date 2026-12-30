package main

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountretention"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func previewAccountErasure(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store,
	directory *identity.Directory, principal identity.Principal, userID string, retentionPolicy accountretention.Policy, receiptSigningReady bool) {
	w.Header().Set("Cache-Control", "no-store, max-age=0")
	if !publicIdentityIDPattern.MatchString(userID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid account erasure preview target"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var input struct {
		ExpectedUsername              string `json:"expectedUsername"`
		ExpectedDisplayName           string `json:"expectedDisplayName"`
		ExpectedRole                  string `json:"expectedRole"`
		ExpectedDisabled              *bool  `json:"expectedDisabled"`
		ExpectedSecurityResetRequired *bool  `json:"expectedSecurityResetRequired"`
		ExpectedUpdatedAt             string `json:"expectedUpdatedAt"`
	}
	if decodeJSONBody(r, &input) != nil || input.ExpectedUsername == "" || input.ExpectedDisplayName == "" ||
		!validAccountErasureExpectedRole(input.ExpectedRole) || input.ExpectedDisabled == nil ||
		input.ExpectedSecurityResetRequired == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid account erasure preview request"})
		return
	}
	expectedUpdatedAt, err := time.Parse(time.RFC3339Nano, input.ExpectedUpdatedAt)
	if err != nil || expectedUpdatedAt.IsZero() {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid account erasure preview request"})
		return
	}
	preview, err := database.AccountErasurePreview(r.Context(), userID, retentionPolicy)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "account erasure preview target not found"})
			return
		}
		if errors.Is(err, store.ErrTeamValidation) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid account erasure preview target"})
			return
		}
		logger.Error("build account erasure preview", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "account erasure preview unavailable"})
		return
	}
	if preview.ExecutionAvailable && !receiptSigningReady {
		preview.ExecutionAvailable = false
		preview.BlockingReasons = append(preview.BlockingReasons, "signed-erasure-receipt-unavailable")
	}
	if preview.User.Username != input.ExpectedUsername || preview.User.DisplayName != input.ExpectedDisplayName ||
		preview.User.Role != input.ExpectedRole || preview.User.Disabled != *input.ExpectedDisabled ||
		preview.User.SecurityResetRequired != *input.ExpectedSecurityResetRequired || !preview.User.UpdatedAt.Equal(expectedUpdatedAt) {
		recordAudit(logger, database, r, store.AuditEvent{
			ActorType: "user", ActorID: principal.UserID, Action: "team.user.erasure_preview", TargetType: "account_erasure_preview",
			TargetID: userID, Outcome: "conflict",
		})
		writeJSON(w, http.StatusConflict, map[string]string{"error": "account changed before erasure preview", "code": "team_user_changed"})
		return
	}
	current, authenticated := consolePrincipal(directory, r)
	if !authenticated || current != principal {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication changed during account erasure preview"})
		return
	}
	if !requireTeamMutationForPrincipal(directory, principal, w, r) {
		return
	}
	if err := database.RecordAudit(r.Context(), store.AuditEvent{
		ActorType: "user", ActorID: principal.UserID, Action: "team.user.erasure_preview", TargetType: "account_erasure_preview",
		TargetID: userID, Outcome: "success", RemoteIP: requestRemoteIP(r), Metadata: map[string]any{
			"version": preview.Version, "schemaVersion": preview.SchemaVersion, "accountStateEligible": preview.AccountStateEligible,
			"retentionPolicyId": preview.RetentionPolicyID, "retentionDisclosureVersion": preview.RetentionVersion,
			"retentionEnforcementReady": preview.RetentionReady,
			"executionAvailable":        preview.ExecutionAvailable, "rowsToErase": preview.RowsToErase,
			"rowsToPseudonymize": preview.RowsToPseudonymize, "rowsRetained": preview.RowsRetained,
		},
	}); err != nil {
		logger.Warn("record required account erasure preview event", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "account erasure preview could not be audited"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"preview": preview})
}

func validAccountErasureExpectedRole(role string) bool {
	return role == "owner" || role == "admin" || role == "member" || role == "auditor"
}
