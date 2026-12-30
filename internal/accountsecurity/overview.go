// Package accountsecurity derives a privacy-bounded account protection
// overview from authoritative control-plane facts. It deliberately produces
// no numeric score or assurance/compliance claim.
package accountsecurity

import (
	"errors"
	"strings"
)

const (
	OverviewVersion            = 2
	MaxRecoveryCodes           = 10
	MaxPasskeys                = 16
	MaxLoginSessions           = 64
	MaxActiveRemoteConnections = 4096
	MaxControlIdentities       = 4096
	MaxAuthorizationGrants     = 4096
)

const (
	StatusReady          = "ready"
	StatusImprove        = "improve"
	StatusReview         = "review"
	StatusActionRequired = "action_required"
)

const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

// Facts contains only aggregate, non-secret facts for the authenticated
// account. The HTTP layer must obtain them from the current Principal and its
// own account-scoped stores; browser-supplied values are not valid inputs.
type Facts struct {
	Role                     string
	RecoveryCodesRemaining   int
	TOTPAvailable            bool
	TOTPConfigured           bool
	PasskeyAvailable         bool
	PasskeyRPID              string
	PasskeysForCurrentRP     int
	PasskeysTotal            int
	LoginSessions            int
	OtherLoginSessions       int
	ActiveRemoteConnections  int
	ActiveControlIdentities  int
	RevokedControlIdentities int
	DirectViewGrants         int
	DirectControlGrants      int
	GroupViewGrants          int
	GroupControlGrants       int
}

type Action struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Target   string `json:"target"`
}

type RecoveryStatus struct {
	Status    string `json:"status"`
	Remaining int    `json:"remaining"`
}

type TOTPStatus struct {
	Status     string `json:"status"`
	Available  bool   `json:"available"`
	Configured bool   `json:"configured"`
	Required   bool   `json:"required"`
}

type PasskeyStatus struct {
	Status         string `json:"status"`
	Available      bool   `json:"available"`
	RPID           string `json:"rpId"`
	CurrentRPCount int    `json:"currentRpCount"`
	TotalCount     int    `json:"totalCount"`
}

type SessionStatus struct {
	Status                  string `json:"status"`
	Total                   int    `json:"total"`
	Other                   int    `json:"other"`
	ActiveRemoteConnections int    `json:"activeRemoteConnections"`
}

type ControlIdentityStatus struct {
	Status  string `json:"status"`
	Active  int    `json:"active"`
	Revoked int    `json:"revoked"`
}

type GrantCounts struct {
	View    int `json:"view"`
	Control int `json:"control"`
}

type AuthorizationStatus struct {
	ScopeMode string      `json:"scopeMode"`
	Direct    GrantCounts `json:"direct"`
	Group     GrantCounts `json:"group"`
}

// Overview is safe to show to the current account. Actions contain stable
// codes and card targets rather than server-authored prose, identifiers or
// free-form errors.
type Overview struct {
	Version           int                   `json:"version"`
	Status            string                `json:"status"`
	Recovery          RecoveryStatus        `json:"recovery"`
	TOTP              TOTPStatus            `json:"totp"`
	Passkeys          PasskeyStatus         `json:"passkeys"`
	Sessions          SessionStatus         `json:"sessions"`
	ControlIdentities ControlIdentityStatus `json:"controlIdentities"`
	Authorization     AuthorizationStatus   `json:"authorization"`
	Actions           []Action              `json:"actions"`
}

// Derive applies fixed, inspectable rules. "ready" only means that these
// limited checks yielded no recommendation; it is not an authentication
// assurance level, compliance verdict or guarantee against compromise.
func Derive(facts Facts) (Overview, error) {
	role := strings.TrimSpace(facts.Role)
	if role != "owner" && role != "admin" && role != "member" && role != "auditor" {
		return Overview{}, errors.New("invalid account role")
	}
	if facts.RecoveryCodesRemaining < 0 || facts.RecoveryCodesRemaining > MaxRecoveryCodes ||
		facts.PasskeysForCurrentRP < 0 || facts.PasskeysTotal < 0 || facts.PasskeysForCurrentRP > facts.PasskeysTotal || facts.PasskeysTotal > MaxPasskeys ||
		facts.LoginSessions < 0 || facts.OtherLoginSessions < 0 || facts.OtherLoginSessions > facts.LoginSessions || facts.LoginSessions > MaxLoginSessions ||
		facts.ActiveRemoteConnections < 0 || facts.ActiveRemoteConnections > MaxActiveRemoteConnections ||
		facts.ActiveControlIdentities < 0 || facts.RevokedControlIdentities < 0 || facts.ActiveControlIdentities+facts.RevokedControlIdentities > MaxControlIdentities ||
		facts.DirectViewGrants < 0 || facts.DirectControlGrants < 0 || facts.DirectViewGrants+facts.DirectControlGrants > MaxAuthorizationGrants ||
		facts.GroupViewGrants < 0 || facts.GroupControlGrants < 0 || facts.GroupViewGrants+facts.GroupControlGrants > MaxAuthorizationGrants {
		return Overview{}, errors.New("invalid account security facts")
	}
	if facts.PasskeyAvailable && strings.TrimSpace(facts.PasskeyRPID) == "" {
		return Overview{}, errors.New("available passkeys require an RP ID")
	}
	if role == "auditor" && (facts.DirectControlGrants != 0 || facts.GroupControlGrants != 0) {
		return Overview{}, errors.New("auditor control grants must be capped to view")
	}

	overview := Overview{
		Version: OverviewVersion,
		Status:  StatusReady,
		Recovery: RecoveryStatus{
			Remaining: facts.RecoveryCodesRemaining,
		},
		TOTP: TOTPStatus{
			Available:  facts.TOTPAvailable,
			Configured: facts.TOTPConfigured,
			Required:   role != "owner",
		},
		Passkeys: PasskeyStatus{
			Available:      facts.PasskeyAvailable,
			RPID:           strings.TrimSpace(facts.PasskeyRPID),
			CurrentRPCount: facts.PasskeysForCurrentRP,
			TotalCount:     facts.PasskeysTotal,
		},
		Sessions: SessionStatus{
			Total:                   facts.LoginSessions,
			Other:                   facts.OtherLoginSessions,
			ActiveRemoteConnections: facts.ActiveRemoteConnections,
		},
		ControlIdentities: ControlIdentityStatus{
			Active: facts.ActiveControlIdentities, Revoked: facts.RevokedControlIdentities,
		},
		Authorization: AuthorizationStatus{
			Direct: GrantCounts{View: facts.DirectViewGrants, Control: facts.DirectControlGrants},
			Group:  GrantCounts{View: facts.GroupViewGrants, Control: facts.GroupControlGrants},
		},
		Actions: make([]Action, 0, 6),
	}
	if facts.ActiveControlIdentities > 0 {
		overview.ControlIdentities.Status = "active"
	} else if facts.RevokedControlIdentities > 0 {
		overview.ControlIdentities.Status = "revoked_only"
	} else {
		overview.ControlIdentities.Status = "none"
	}
	if role == "owner" || role == "admin" {
		overview.Authorization.ScopeMode = "all_active_devices"
	} else {
		overview.Authorization.ScopeMode = "scoped"
	}

	addAction := func(code, severity, target string) {
		overview.Actions = append(overview.Actions, Action{Code: code, Severity: severity, Target: target})
		switch severity {
		case SeverityCritical:
			overview.Status = StatusActionRequired
		case SeverityWarning:
			if overview.Status != StatusActionRequired {
				overview.Status = StatusReview
			}
		case SeverityInfo:
			if overview.Status == StatusReady {
				overview.Status = StatusImprove
			}
		}
	}

	switch {
	case facts.RecoveryCodesRemaining == 0:
		overview.Recovery.Status = "missing"
		addAction("recovery_codes_missing", SeverityCritical, "recovery_codes")
	case facts.RecoveryCodesRemaining <= 2:
		overview.Recovery.Status = "low"
		addAction("recovery_codes_low", SeverityWarning, "recovery_codes")
	default:
		overview.Recovery.Status = "ready"
	}

	switch {
	case facts.TOTPConfigured && !facts.TOTPAvailable:
		overview.TOTP.Status = "unavailable"
		addAction("totp_configured_but_unavailable", SeverityCritical, "totp")
	case overview.TOTP.Required && !facts.TOTPConfigured:
		overview.TOTP.Status = "required_missing"
		addAction("totp_required_missing", SeverityCritical, "totp")
	case facts.TOTPConfigured:
		overview.TOTP.Status = "ready"
	case facts.TOTPAvailable:
		overview.TOTP.Status = "optional"
		addAction("totp_optional", SeverityInfo, "totp")
	default:
		overview.TOTP.Status = "unavailable"
		addAction("totp_unavailable", SeverityInfo, "totp")
	}

	switch {
	case !facts.PasskeyAvailable:
		overview.Passkeys.Status = "unavailable"
		addAction("passkey_origin_unavailable", SeverityInfo, "passkeys")
	case facts.PasskeysForCurrentRP == 0:
		overview.Passkeys.Status = "missing"
		addAction("passkey_current_origin_missing", SeverityInfo, "passkeys")
	default:
		overview.Passkeys.Status = "ready"
	}

	switch {
	case facts.LoginSessions == 0:
		overview.Sessions.Status = "unavailable"
		addAction("login_session_state_unavailable", SeverityWarning, "login_sessions")
	case facts.OtherLoginSessions > 0 || facts.ActiveRemoteConnections > 0:
		overview.Sessions.Status = "review"
		if facts.OtherLoginSessions > 0 {
			addAction("other_login_sessions_present", SeverityInfo, "login_sessions")
		}
		if facts.ActiveRemoteConnections > 0 {
			addAction("active_remote_connections_present", SeverityInfo, "login_sessions")
		}
	default:
		overview.Sessions.Status = "current_only"
	}

	return overview, nil
}
