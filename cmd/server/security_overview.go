package main

import (
	"net/http"
	"strings"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountsecurity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func accountSecurityOverviewHandler(manager consoleIdentity, database *store.Store, totpAvailable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !manager.Enabled() {
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": "account security overview is not available when local authentication is disabled",
				"code":  "account_security_not_applicable",
			})
			return
		}
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor")
		if !allowed {
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		recovery, err := database.UserRecoveryCodeStatus(r.Context(), principal.UserID)
		if err != nil {
			writeSecurityOverviewError(w)
			return
		}
		totp, err := database.UserTOTPStatus(r.Context(), principal.UserID)
		if err != nil {
			writeSecurityOverviewError(w)
			return
		}
		passkeys, err := database.ListUserPasskeys(r.Context(), principal.UserID)
		if err != nil {
			writeSecurityOverviewError(w)
			return
		}
		controlExposure, err := database.AccountControlExposure(r.Context(), principal.UserID)
		if err != nil || controlExposure.Role != principal.Role {
			writeSecurityOverviewError(w)
			return
		}

		rp, passkeyReason := passkeyRequestContext(r, false)
		currentRPCount := 0
		if passkeyReason == "" {
			for _, passkey := range passkeys {
				if strings.EqualFold(passkey.RPID, rp.RPID) {
					currentRPCount++
				}
			}
		}
		sessions := manager.Sessions(consoleSessionToken(r))
		otherSessions, remoteConnections := 0, 0
		for _, session := range sessions {
			if !session.Current {
				otherSessions++
			}
			if session.RemoteConnections > 0 {
				remoteConnections += session.RemoteConnections
			}
		}

		overview, err := accountsecurity.Derive(accountsecurity.Facts{
			Role: principal.Role, RecoveryCodesRemaining: recovery.Remaining,
			TOTPAvailable: totpAvailable, TOTPConfigured: totp.Configured,
			PasskeyAvailable: passkeyReason == "", PasskeyRPID: rp.RPID,
			PasskeysForCurrentRP: currentRPCount, PasskeysTotal: len(passkeys),
			LoginSessions: len(sessions), OtherLoginSessions: otherSessions, ActiveRemoteConnections: remoteConnections,
			ActiveControlIdentities: controlExposure.ActiveViewerIdentities, RevokedControlIdentities: controlExposure.RevokedViewerIdentities,
			DirectViewGrants: controlExposure.DirectViewGrants, DirectControlGrants: controlExposure.DirectControlGrants,
			GroupViewGrants: controlExposure.GroupViewGrants, GroupControlGrants: controlExposure.GroupControlGrants,
		})
		if err != nil {
			writeSecurityOverviewError(w)
			return
		}
		writeJSON(w, http.StatusOK, overview)
	}
}

func writeSecurityOverviewError(w http.ResponseWriter) {
	writeJSON(w, http.StatusInternalServerError, map[string]string{
		"error": "unable to derive account security overview",
		"code":  "security_overview_unavailable",
	})
}
