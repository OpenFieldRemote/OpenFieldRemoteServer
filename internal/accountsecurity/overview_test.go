package accountsecurity

import "testing"

func TestDeriveAccountSecurityOverview(t *testing.T) {
	tests := []struct {
		name        string
		facts       Facts
		status      string
		recovery    string
		totp        string
		passkeys    string
		sessions    string
		actionCodes []string
	}{
		{
			name:   "new owner has explicit recovery and strengthening actions",
			facts:  Facts{Role: "owner", TOTPAvailable: true, PasskeyAvailable: true, PasskeyRPID: "localhost", LoginSessions: 1},
			status: StatusActionRequired, recovery: "missing", totp: "optional", passkeys: "missing", sessions: "current_only",
			actionCodes: []string{"recovery_codes_missing", "totp_optional", "passkey_current_origin_missing"},
		},
		{
			name: "fully protected account has no recommendation",
			facts: Facts{Role: "member", RecoveryCodesRemaining: 8, TOTPAvailable: true, TOTPConfigured: true,
				PasskeyAvailable: true, PasskeyRPID: "remote.example", PasskeysForCurrentRP: 1, PasskeysTotal: 2, LoginSessions: 1,
				ActiveControlIdentities: 2, RevokedControlIdentities: 1, DirectViewGrants: 3, DirectControlGrants: 2, GroupViewGrants: 1},
			status: StatusReady, recovery: "ready", totp: "ready", passkeys: "ready", sessions: "current_only",
		},
		{
			name: "low recovery supply outranks session review",
			facts: Facts{Role: "admin", RecoveryCodesRemaining: 2, TOTPAvailable: true, TOTPConfigured: true,
				PasskeyAvailable: true, PasskeyRPID: "remote.example", PasskeysForCurrentRP: 1, PasskeysTotal: 1,
				LoginSessions: 3, OtherLoginSessions: 2, ActiveRemoteConnections: 1},
			status: StatusReview, recovery: "low", totp: "ready", passkeys: "ready", sessions: "review",
			actionCodes: []string{"recovery_codes_low", "other_login_sessions_present", "active_remote_connections_present"},
		},
		{
			name: "team account missing required TOTP is critical",
			facts: Facts{Role: "auditor", RecoveryCodesRemaining: 10, TOTPAvailable: true,
				PasskeyAvailable: false, PasskeysTotal: 1, LoginSessions: 1},
			status: StatusActionRequired, recovery: "ready", totp: "required_missing", passkeys: "unavailable", sessions: "current_only",
			actionCodes: []string{"totp_required_missing", "passkey_origin_unavailable"},
		},
		{
			name: "configured TOTP without runtime key fails closed",
			facts: Facts{Role: "owner", RecoveryCodesRemaining: 10, TOTPConfigured: true,
				PasskeyAvailable: true, PasskeyRPID: "localhost", PasskeysForCurrentRP: 1, PasskeysTotal: 1, LoginSessions: 1},
			status: StatusActionRequired, recovery: "ready", totp: "unavailable", passkeys: "ready", sessions: "current_only",
			actionCodes: []string{"totp_configured_but_unavailable"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			overview, err := Derive(test.facts)
			if err != nil {
				t.Fatal(err)
			}
			if overview.Version != OverviewVersion || overview.Status != test.status || overview.Recovery.Status != test.recovery ||
				overview.TOTP.Status != test.totp || overview.Passkeys.Status != test.passkeys || overview.Sessions.Status != test.sessions {
				t.Fatalf("overview=%+v", overview)
			}
			if test.name == "fully protected account has no recommendation" {
				if overview.ControlIdentities.Status != "active" || overview.ControlIdentities.Active != 2 || overview.ControlIdentities.Revoked != 1 ||
					overview.Authorization.ScopeMode != "scoped" || overview.Authorization.Direct.View != 3 || overview.Authorization.Direct.Control != 2 ||
					overview.Authorization.Group.View != 1 || overview.Authorization.Group.Control != 0 || overview.Status != StatusReady {
					t.Fatalf("control exposure changed protection status or lost counts: %+v", overview)
				}
			}
			if len(overview.Actions) != len(test.actionCodes) {
				t.Fatalf("actions=%+v want=%v", overview.Actions, test.actionCodes)
			}
			for index, code := range test.actionCodes {
				if overview.Actions[index].Code != code {
					t.Fatalf("actions=%+v want=%v", overview.Actions, test.actionCodes)
				}
			}
		})
	}
}

func TestDeriveRejectsContradictoryOrIdentifyingInputs(t *testing.T) {
	invalid := []Facts{
		{Role: "super-admin"},
		{Role: "owner", RecoveryCodesRemaining: MaxRecoveryCodes + 1},
		{Role: "owner", PasskeyAvailable: true},
		{Role: "owner", PasskeysForCurrentRP: 2, PasskeysTotal: 1},
		{Role: "owner", PasskeysTotal: MaxPasskeys + 1},
		{Role: "owner", LoginSessions: 1, OtherLoginSessions: 2},
		{Role: "owner", LoginSessions: MaxLoginSessions + 1},
		{Role: "owner", ActiveRemoteConnections: MaxActiveRemoteConnections + 1},
		{Role: "owner", ActiveControlIdentities: MaxControlIdentities + 1},
		{Role: "owner", RevokedControlIdentities: -1},
		{Role: "owner", DirectViewGrants: MaxAuthorizationGrants, DirectControlGrants: 1},
		{Role: "owner", GroupControlGrants: -1},
		{Role: "auditor", DirectControlGrants: 1},
	}
	for _, facts := range invalid {
		if _, err := Derive(facts); err == nil {
			t.Fatalf("accepted invalid facts: %+v", facts)
		}
	}
}
