package main

import (
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/mailer"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func (s *emailAuthService) allowSelfErasure(role string) bool {
	return os.Getenv("OPENFIELD_OFFICIAL_SERVICE") == "1" && role == "member"
}

func (s *emailAuthService) registerWebAccount(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/account/logins", s.loginDevicesHandler)
	for _, operation := range []string{"name", "current-code", "current", "email-code", "email", "erase-code", "erase"} {
		mux.HandleFunc("/api/v1/account/"+operation, postOnly(s.accountChange))
	}
}

func (s *emailAuthService) accountChange(w http.ResponseWriter, r *http.Request) {
	p, ok := requireConsoleRole(s.directory, w, r, "owner", "admin", "member", "auditor")
	if !ok || !emailAuthPreflight(w, r) {
		return
	}
	fail := func(status int, reason string) { writeJSON(w, status, map[string]string{"error": reason}) }
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	var in struct {
		UserID                    string `json:"userId"`
		Name, Email, Code, Locale string
	}
	if decodeJSONBody(r, &in) != nil {
		fail(400, "invalid_request")
		return
	}
	op := strings.TrimPrefix(r.URL.Path, "/api/v1/account/")
	self := in.UserID == "" || in.UserID == p.UserID
	if !self && ((op != "email" && op != "email-code") || p.Role != "owner" && p.Role != "admin") {
		fail(403, "forbidden")
		return
	}
	ctx := r.Context()
	token := consoleSessionToken(r)
	locale := normalizeEmailLocale(in.Locale)
	if op == "name" {
		updated, err := s.database.SetMyDisplayName(ctx, p.UserID, in.Name)
		if errors.Is(err, store.ErrTeamValidation) {
			fail(400, "invalid_name")
			return
		}
		if err != nil || s.directory.UpdatePrincipal(updated.ID, updated.Username, updated.DisplayName, updated.Role) != nil {
			fail(409, "account_changed")
			return
		}
		s.recordAudit(r, "account.rename", p.UserID, "success", nil)
		writeJSON(w, 200, map[string]string{"displayName": updated.DisplayName})
		return
	}
	if self {
		in.UserID = p.UserID
	}
	target, err := s.database.User(ctx, in.UserID)
	if err != nil || target.Disabled || target.SecurityResetRequired || (!self && (target.Role == "owner" || target.Role == "admin" && p.Role != "owner")) {
		fail(403, "forbidden")
		return
	}
	if self && p.Username != target.Username {
		fail(409, "account_changed")
		return
	}
	address := target.Username
	purpose := strings.TrimSuffix(op, "-code")
	switch purpose {
	case "email":
		if self {
			if !s.directory.VerifyCurrentEmail(token, p.Username, false) {
				fail(428, "verify_current_email")
				return
			}
		} else if !requireRecentAuthentication(s.directory, w, r) {
			return
		}
		var valid bool
		address, valid = identity.LoginEmail(in.Email)
		if !valid {
			fail(400, "invalid_email")
			return
		}
		status, err := s.database.EmailAccountStatus(ctx, address)
		if err != nil {
			fail(500, "unavailable")
			return
		}
		if status.Exists {
			fail(409, "email_taken")
			return
		}
	case "erase":
		if !s.allowSelfErasure(p.Role) {
			fail(403, "forbidden")
			return
		}
	}
	// A code for an account operation cannot sign anyone in, or complete a
	// different operation or a change initiated by another administrator.
	scope := strings.Join([]string{purpose, p.SessionID, target.ID, target.Username, ""}, "\x00")
	if strings.HasSuffix(op, "-code") {
		s.sendScopedCode(w, r, address, locale, "account."+purpose+"_code", p.UserID, scope)
		return
	}
	if err := s.database.VerifyEmailCode(ctx, address, s.codeHash(scope+address, strings.TrimSpace(in.Code)), emailCodeLimits); err != nil {
		s.recordAudit(r, "account."+purpose, p.UserID, "denied", nil)
		writeEmailCodeFailure(w, err)
		return
	}
	switch purpose {
	case "current":
		if !s.directory.VerifyCurrentEmail(token, p.Username, true) {
			fail(409, "account_changed")
			return
		}
		writeJSON(w, 200, map[string]bool{"verified": true})
	case "email":
		var keep string
		if self {
			for _, session := range s.directory.Sessions(token) {
				if session.Current {
					keep = session.LoginDevice
				}
			}
		}
		if err = s.database.ReplaceLoginEmail(ctx, p.UserID, target, address, keep, s.ownerEmail); err != nil {
			if errors.Is(err, store.ErrAccessDenied) {
				s.recordAudit(r, "account.email_change", p.UserID, "denied", map[string]any{"userId": target.ID})
				fail(403, "account_has_devices")
				return
			}
			fail(409, "account_changed")
			return
		}
		if self {
			s.directory.RevokeOthers(token)
		} else {
			s.directory.RevokeUserSessions(target.ID)
		}
		current, err := s.database.User(ctx, target.ID)
		if err == nil && s.directory.HasAccount(target.ID) {
			err = s.directory.UpdatePrincipal(current.ID, current.Username, current.DisplayName, current.Role)
		}
		if err != nil {
			s.directory.DisableUser(target.ID)
		}
		notified := s.enqueueMail(ctx, mailer.Message{To: target.Username, EmailChanged: true, Locale: locale, Instance: s.instanceName()}) == nil
		s.recordAudit(r, "account.email_change", p.UserID, "success", map[string]any{"userId": target.ID, "notificationQueued": notified})
		writeJSON(w, 200, map[string]any{"username": address, "notificationQueued": notified})
	case "erase":
		if err := s.database.EraseVerifiedMember(ctx, p.UserID, p.Username); err != nil {
			fail(409, "account_changed")
			return
		}
		s.directory.DisableUser(p.UserID)
		clearSessionCookie(w, r)
		setBrowserResume(w, r, "")
		writeJSON(w, 200, map[string]bool{"erased": true})
	}
}
