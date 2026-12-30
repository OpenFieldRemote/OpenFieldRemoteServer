package main

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountdata"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountinventory"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/nativeauthscope"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func accountDataExportHandler(logger *slog.Logger, manager consoleIdentity, database *store.Store, scopes *nativeauthscope.Store,
	productVersion string, signer *auditexport.Signer) http.HandlerFunc {
	return getOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		if !manager.Enabled() {
			writeAccountDataError(w, http.StatusConflict, "account_data_not_applicable")
			return
		}
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor")
		if !allowed {
			return
		}
		if !sameOrigin(r) {
			writeAccountDataError(w, http.StatusForbidden, "account_data_denied")
			return
		}
		if !secureRequest(r) && !localRequest(r) {
			writeAccountDataError(w, http.StatusUpgradeRequired, "account_data_tls_required")
			return
		}
		if r.URL.RawQuery != "" {
			writeAccountDataError(w, http.StatusBadRequest, "account_data_request_invalid")
			return
		}
		if signer == nil {
			writeAccountDataError(w, http.StatusConflict, "account_data_signing_unavailable")
			return
		}
		if !requireRecentAuthentication(manager, w, r) {
			return
		}

		snapshot, err := database.AccountDataSnapshot(r.Context(), principal.UserID)
		if err != nil || !inventoryUserMatchesPrincipal(snapshot.Security.User, principal) {
			writeAccountDataError(w, http.StatusConflict, "account_data_changed")
			return
		}
		sessions := accountInventorySessions(manager.Sessions(consoleSessionToken(r)), principal.UserID, scopes)
		if !accountInventoryCurrentSessionMatches(sessions, principal.SessionID) {
			writeAccountDataError(w, http.StatusInternalServerError, "account_data_unavailable")
			return
		}
		inventoryBytes, _, err := accountinventory.Build(accountInventoryInput(snapshot.Security, sessions, snapshot.GeneratedAt, productVersion))
		if err != nil {
			logger.Warn("build nested account inventory for data export", "error", err)
			writeAccountDataError(w, http.StatusInternalServerError, "account_data_unavailable")
			return
		}
		archiveBytes, _, err := accountdata.Build(accountDataInput(snapshot, inventoryBytes, productVersion))
		if err != nil {
			logger.Warn("build account data export", "error", err)
			writeAccountDataError(w, http.StatusInternalServerError, "account_data_unavailable")
			return
		}
		body, verification, err := accountdata.Sign(archiveBytes, signer)
		if err != nil {
			logger.Warn("sign account data export", "error", err)
			writeAccountDataError(w, http.StatusInternalServerError, "account_data_unavailable")
			return
		}

		current, authenticated := consolePrincipal(manager, r)
		latest, latestErr := database.User(r.Context(), principal.UserID)
		if !authenticated {
			writeAccountDataError(w, http.StatusUnauthorized, "account_data_authentication_required")
			return
		}
		if current != principal || latestErr != nil || !inventoryUserMatchesPrincipal(latest, principal) {
			writeAccountDataError(w, http.StatusConflict, "account_data_changed")
			return
		}
		latestSessions := accountInventorySessions(manager.Sessions(consoleSessionToken(r)), principal.UserID, scopes)
		if !accountInventoryCurrentSessionMatches(latestSessions, principal.SessionID) ||
			!accountInventorySessionsMatch(sessions, latestSessions) || !accountInventoryNativeScopesMatch(latestSessions, scopes) {
			writeAccountDataError(w, http.StatusConflict, "account_data_changed")
			return
		}
		if !requireRecentAuthentication(manager, w, r) {
			return
		}

		if err := database.RecordAudit(r.Context(), store.AuditEvent{
			ActorType: "user", ActorID: principal.UserID, Action: "account.data.export", TargetType: "account", TargetID: principal.UserID,
			Outcome: "success", RemoteIP: requestRemoteIP(r), Metadata: map[string]any{
				"fileSha256": verification.FileSHA256, "archiveSha256": verification.ArchiveSHA256,
				"inventorySha256": verification.InventorySHA256, "signatureKeyId": verification.SignatureKeyID,
				"schemaVersion": verification.SchemaVersion, "auditHighWaterSequence": verification.AuditHighWaterSequence,
				"sessionCount": verification.SessionCount, "authenticationCount": verification.AuthenticationCount,
				"lifecycleCount": verification.LifecycleCount, "auditActivityCount": verification.AuditActivityCount,
				"governanceCount": verification.GovernanceCount,
			},
		}); err != nil {
			logger.Warn("record required account data export event", "error", err)
			writeAccountDataError(w, http.StatusInternalServerError, "account_data_unavailable")
			return
		}

		digest := sha256.Sum256(body)
		filename := "openfield-account-data-v2-" + snapshot.GeneratedAt.Format("20060102T150405Z") + ".json"
		w.Header().Set("Content-Type", "application/vnd.openfield.account-data+json; version=2; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", filename))
		w.Header().Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":")
		w.Header().Set("X-OpenField-Account-Data-Signed", "true")
		w.Header().Set("X-OpenField-Account-Data-Signature-Key-Id", verification.SignatureKeyID)
		w.Header().Set("X-OpenField-Account-Data-Audit-Activities", strconv.Itoa(verification.AuditActivityCount))
		w.Header().Set("X-OpenField-Account-Data-Governance-Relationships", strconv.Itoa(verification.GovernanceCount))
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

func accountDataInput(snapshot store.AccountDataSnapshot, inventory []byte, productVersion string) accountdata.Input {
	input := accountdata.Input{
		GeneratedAt: snapshot.GeneratedAt, ProductVersion: productVersion, SchemaVersion: snapshot.SchemaVersion,
		AuditHighWaterSequence: snapshot.AuditHighWaterSequence, SecurityInventory: inventory,
		AuthenticationHistory:   make([]accountdata.AuthenticationRecord, 0, len(snapshot.AuthenticationHistory)),
		Lifecycle:               make([]accountdata.LifecycleRecord, 0, len(snapshot.Lifecycle)),
		AuditActivities:         make([]accountdata.AuditActivity, 0, len(snapshot.AuditActivities)),
		GovernanceRelationships: make([]accountdata.GovernanceRelationship, 0, len(snapshot.GovernanceRelationships)),
	}
	for _, item := range snapshot.AuthenticationHistory {
		input.AuthenticationHistory = append(input.AuthenticationHistory, accountdata.AuthenticationRecord{
			Kind: item.Kind, RecordDigest: item.RecordDigest, GroupDigest: item.GroupDigest, CreatedAt: item.CreatedAt, UsedAt: item.UsedAt,
		})
	}
	for _, item := range snapshot.Lifecycle {
		input.Lifecycle = append(input.Lifecycle, accountdata.LifecycleRecord{
			Kind: item.Kind, RecordDigest: item.RecordDigest, State: item.State, CreatedAt: item.CreatedAt, ExpiresAt: item.ExpiresAt,
			CompletedAt: item.CompletedAt, ActorRelationships: append([]string(nil), item.ActorRelationships...),
		})
	}
	for _, item := range snapshot.AuditActivities {
		input.AuditActivities = append(input.AuditActivities, accountdata.AuditActivity{
			Sequence: item.Sequence, RecordDigest: item.RecordDigest, OccurredAt: item.OccurredAt, Action: item.Action, Outcome: item.Outcome,
			ActorRelation: item.ActorRelation, TargetType: item.TargetType, TargetRelation: item.TargetRelation,
			TargetDigest: item.TargetDigest, RemoteIP: item.RemoteIP,
		})
	}
	for _, item := range snapshot.GovernanceRelationships {
		input.GovernanceRelationships = append(input.GovernanceRelationships, accountdata.GovernanceRelationship{
			Source: item.Source, RecordDigest: item.RecordDigest, Relation: item.Relation, OccurredAt: item.OccurredAt, State: item.State,
		})
	}
	return input
}

func writeAccountDataError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": "account data export failed", "code": code})
}
