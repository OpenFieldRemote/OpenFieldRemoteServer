package main

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountinventory"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/nativeauthscope"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func accountInventoryExportHandler(logger *slog.Logger, manager consoleIdentity, database *store.Store, scopes *nativeauthscope.Store, productVersion string, signer *auditexport.Signer) http.HandlerFunc {
	return getOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		if !manager.Enabled() {
			writeAccountInventoryError(w, http.StatusConflict, "account_inventory_not_applicable")
			return
		}
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor")
		if !allowed {
			return
		}
		if !sameOrigin(r) {
			writeAccountInventoryError(w, http.StatusForbidden, "account_inventory_denied")
			return
		}
		if !secureRequest(r) && !localRequest(r) {
			writeAccountInventoryError(w, http.StatusUpgradeRequired, "account_inventory_tls_required")
			return
		}
		if r.URL.RawQuery != "" {
			writeAccountInventoryError(w, http.StatusBadRequest, "account_inventory_request_invalid")
			return
		}
		if !requireRecentAuthentication(manager, w, r) {
			return
		}

		generatedAt := time.Now().UTC()
		snapshot, err := database.AccountInventorySnapshot(r.Context(), principal.UserID)
		if err != nil || !inventoryUserMatchesPrincipal(snapshot.User, principal) {
			writeAccountInventoryError(w, http.StatusConflict, "account_inventory_changed")
			return
		}
		sessions := accountInventorySessions(manager.Sessions(consoleSessionToken(r)), principal.UserID, scopes)
		if !accountInventoryCurrentSessionMatches(sessions, principal.SessionID) {
			writeAccountInventoryError(w, http.StatusInternalServerError, "account_inventory_unavailable")
			return
		}
		input := accountInventoryInput(snapshot, sessions, generatedAt, productVersion)
		body, verification, err := accountinventory.Build(input)
		if err != nil {
			logger.Warn("build account security inventory", "error", err)
			writeAccountInventoryError(w, http.StatusInternalServerError, "account_inventory_unavailable")
			return
		}
		contentVersion := accountinventory.Version
		if signer != nil {
			body, verification, err = accountinventory.Sign(body, signer)
			if err != nil {
				logger.Warn("sign account security inventory", "error", err)
				writeAccountInventoryError(w, http.StatusInternalServerError, "account_inventory_unavailable")
				return
			}
			contentVersion = accountinventory.SignedContentVersion
		}

		current, authenticated := consolePrincipal(manager, r)
		latest, latestErr := database.User(r.Context(), principal.UserID)
		if !authenticated {
			writeAccountInventoryError(w, http.StatusUnauthorized, "account_inventory_authentication_required")
			return
		}
		if current != principal || latestErr != nil || !inventoryUserMatchesPrincipal(latest, principal) {
			writeAccountInventoryError(w, http.StatusConflict, "account_inventory_changed")
			return
		}
		latestSessions := accountInventorySessions(manager.Sessions(consoleSessionToken(r)), principal.UserID, scopes)
		if !accountInventoryCurrentSessionMatches(latestSessions, principal.SessionID) || !accountInventorySessionsMatch(sessions, latestSessions) ||
			!accountInventoryNativeScopesMatch(latestSessions, scopes) {
			writeAccountInventoryError(w, http.StatusConflict, "account_inventory_changed")
			return
		}
		if !requireRecentAuthentication(manager, w, r) {
			return
		}

		auditMetadata := map[string]any{
			"fileSha256": verification.FileSHA256, "payloadSha256": verification.PayloadSHA256,
			"sessionCount": verification.SessionCount, "nativeSessionCount": verification.NativeSessionCount, "passkeyCount": verification.PasskeyCount,
			"viewerCount": verification.ViewerCount, "scopeMode": verification.ScopeMode, "signed": verification.Signed,
		}
		if verification.Signed {
			auditMetadata["inventorySha256"] = verification.InventorySHA256
			auditMetadata["signatureKeyId"] = verification.SignatureKeyID
		}
		audit := store.AuditEvent{
			ActorType: "user", ActorID: principal.UserID, Action: "account.inventory.export",
			TargetType: "account", TargetID: principal.UserID, Outcome: "success", RemoteIP: requestRemoteIP(r),
			Metadata: auditMetadata,
		}
		if err := database.RecordAudit(r.Context(), audit); err != nil {
			logger.Warn("record required account inventory export event", "error", err)
			writeAccountInventoryError(w, http.StatusInternalServerError, "account_inventory_unavailable")
			return
		}

		digest := sha256.Sum256(body)
		filename := "openfield-account-inventory-v" + strconv.Itoa(contentVersion) + "-" + generatedAt.Format("20060102T150405Z") + ".json"
		w.Header().Set("Content-Type", "application/vnd.openfield.account-inventory+json; version="+strconv.Itoa(contentVersion)+"; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", filename))
		w.Header().Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":")
		w.Header().Set("X-OpenField-Account-Inventory-Sessions", strconv.Itoa(verification.SessionCount))
		w.Header().Set("X-OpenField-Account-Inventory-Native-Sessions", strconv.Itoa(verification.NativeSessionCount))
		w.Header().Set("X-OpenField-Account-Inventory-Viewers", strconv.Itoa(verification.ViewerCount))
		w.Header().Set("X-OpenField-Account-Inventory-Signed", strconv.FormatBool(verification.Signed))
		if verification.Signed {
			w.Header().Set("X-OpenField-Account-Inventory-Signature-Key-Id", verification.SignatureKeyID)
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

func inventoryUserMatchesPrincipal(user store.User, principal identity.Principal) bool {
	return !user.Disabled && !user.SecurityResetRequired && user.ID == principal.UserID && user.Username == principal.Username &&
		user.DisplayName == principal.DisplayName && user.Role == principal.Role
}

func accountInventorySessions(items []identity.SessionInfo, userID string, scopes *nativeauthscope.Store) []accountinventory.LoginSession {
	capacity := len(items)
	if capacity > accountinventory.MaxSessions+1 {
		capacity = accountinventory.MaxSessions + 1
	}
	result := make([]accountinventory.LoginSession, 0, capacity)
	for _, item := range items {
		if item.UserID != userID {
			continue
		}
		session := accountinventory.LoginSession{
			ID: item.ID, Name: item.Name, RemoteIP: item.RemoteIP,
			CreatedAt: item.CreatedAt, LastSeenAt: item.LastSeenAt, ExpiresAt: item.ExpiresAt,
			Current: item.Current, RemoteConnections: item.RemoteConnections,
		}
		if summary, ok := scopes.SummaryForSession(item.ID); ok {
			session.NativeScope = &accountinventory.NativeScope{Version: summary.Version, Operation: summary.Operation}
		}
		result = append(result, session)
		if len(result) > accountinventory.MaxSessions {
			break
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

func accountInventorySessionsMatch(before, after []accountinventory.LoginSession) bool {
	if len(before) != len(after) {
		return false
	}
	for index := range before {
		left, right := before[index], after[index]
		// Authenticating the export request itself advances the current login's
		// last-seen timestamp. Keep the timestamp captured in the inventory, but
		// do not mistake ordinary activity for an identity or authority change.
		if left.ID != right.ID || left.Name != right.Name || left.RemoteIP != right.RemoteIP ||
			!left.CreatedAt.Equal(right.CreatedAt) || !left.ExpiresAt.Equal(right.ExpiresAt) ||
			left.Current != right.Current || left.RemoteConnections != right.RemoteConnections {
			return false
		}
		if (left.NativeScope == nil) != (right.NativeScope == nil) {
			return false
		}
		if left.NativeScope != nil && (left.NativeScope.Version != right.NativeScope.Version || left.NativeScope.Operation != right.NativeScope.Operation) {
			return false
		}
	}
	return true
}

func accountInventoryNativeScopesMatch(items []accountinventory.LoginSession, scopes *nativeauthscope.Store) bool {
	for _, item := range items {
		summary, exists := scopes.SummaryForSession(item.ID)
		if item.NativeScope == nil {
			if exists {
				return false
			}
			continue
		}
		if !exists || item.NativeScope.Version != summary.Version || item.NativeScope.Operation != summary.Operation {
			return false
		}
	}
	return true
}

func accountInventoryCurrentSessionMatches(items []accountinventory.LoginSession, principalSessionID string) bool {
	current := ""
	for _, item := range items {
		if !item.Current {
			continue
		}
		if current != "" {
			return false
		}
		current = item.ID
	}
	return principalSessionID != "" && current == principalSessionID
}

func accountInventoryInput(snapshot store.AccountInventorySnapshot, sessions []accountinventory.LoginSession, generatedAt time.Time, productVersion string) accountinventory.Input {
	credentials := accountinventory.Credentials{
		PasswordConfigured: true,
		RecoveryCodes: accountinventory.RecoveryCodes{
			Configured: snapshot.RecoveryCodes.Configured, Remaining: snapshot.RecoveryCodes.Remaining, GeneratedAt: snapshot.RecoveryCodes.GeneratedAt,
		},
		TOTP: accountinventory.TOTP{
			Configured: snapshot.TOTP.Configured, Algorithm: snapshot.TOTP.Algorithm, Digits: snapshot.TOTP.Digits,
			PeriodSeconds: snapshot.TOTP.PeriodSeconds, EnabledAt: snapshot.TOTP.EnabledAt, LastUsedAt: snapshot.TOTP.LastUsedAt,
		},
		Passkeys:     make([]accountinventory.Passkey, 0, len(snapshot.Passkeys)),
		OIDCSubjects: make([]accountinventory.OIDCSubject, 0, len(snapshot.OIDCSubjects)),
	}
	for _, item := range snapshot.Passkeys {
		credentials.Passkeys = append(credentials.Passkeys, accountinventory.Passkey{
			ID: item.ID, Name: item.Name, RPID: item.RPID, Algorithm: item.Algorithm, SignCount: item.SignCount,
			Transports: append([]string(nil), item.Transports...), BackupEligible: item.BackupEligible, BackupState: item.BackupState,
			CreatedAt: item.CreatedAt, LastUsedAt: item.LastUsedAt,
		})
	}
	for _, item := range snapshot.OIDCSubjects {
		credentials.OIDCSubjects = append(credentials.OIDCSubjects, accountinventory.OIDCSubject{
			ID: item.ID, SubjectFingerprint: item.SubjectFingerprint, CreatedAt: item.CreatedAt,
		})
	}
	viewers := make([]accountinventory.ViewerIdentity, 0, len(snapshot.ViewerIdentities))
	for _, item := range snapshot.ViewerIdentities {
		viewers = append(viewers, accountinventory.ViewerIdentity{
			ID: item.ID, Name: item.Name, KeyFingerprint: item.KeyFingerprint, Status: item.Status,
			CreatedAt: item.CreatedAt, LastSeenAt: item.LastSeenAt, RevokedAt: item.RevokedAt,
		})
	}
	authorization := accountinventory.Authorization{ScopeMode: "all-active-devices", DirectDevice: []accountinventory.Grant{}, DeviceGroup: []accountinventory.Grant{}}
	if snapshot.User.Role == "member" || snapshot.User.Role == "auditor" {
		authorization.ScopeMode = "explicit-grants"
		for _, item := range snapshot.DirectAccess {
			authorization.DirectDevice = append(authorization.DirectDevice, accountinventory.Grant{ResourceID: item.SourceID, Access: item.Access})
		}
		for _, item := range snapshot.GroupAccess {
			authorization.DeviceGroup = append(authorization.DeviceGroup, accountinventory.Grant{ResourceID: item.SourceID, Access: item.Access})
		}
	}
	return accountinventory.Input{
		GeneratedAt: generatedAt, ProductVersion: productVersion,
		Instance: accountinventory.Instance{ID: snapshot.Instance.ID, Name: snapshot.Instance.Name},
		Account: accountinventory.Account{
			ID: snapshot.User.ID, Username: snapshot.User.Username, DisplayName: snapshot.User.DisplayName, Role: snapshot.User.Role,
			CreatedAt: snapshot.User.CreatedAt, UpdatedAt: snapshot.User.UpdatedAt,
		},
		Credentials: credentials, LoginSessions: sessions, Viewers: viewers, Authorization: authorization,
	}
}

func writeAccountInventoryError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": "account inventory export failed", "code": code})
}
