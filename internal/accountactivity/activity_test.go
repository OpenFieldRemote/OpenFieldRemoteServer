package accountactivity

import (
	"reflect"
	"testing"
	"time"
)

func TestProjectAccountSecurityActivity(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	timeline, err := Project([]RawEvent{
		{OccurredAt: now, Action: "auth.recovery_login", Outcome: "success", NewSinceReview: true},
		{OccurredAt: now.Add(-time.Minute), Action: "auth.reauthenticate_password", Outcome: "denied"},
		{OccurredAt: now.Add(-2 * time.Minute), Action: "auth.login", Outcome: "mfa_required"},
	}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if timeline.Version != Version || !timeline.HasMore || len(timeline.Events) != 2 {
		t.Fatalf("timeline=%+v", timeline)
	}
	if timeline.Events[0].Code != "recovery_login" || timeline.Events[0].Level != LevelReview || !timeline.Events[0].NeedsReview ||
		timeline.Events[1].Code != "password_reauthentication" || timeline.Events[1].Level != LevelReview {
		t.Fatalf("events=%+v", timeline.Events)
	}
}

func TestProjectOnlyMarksNewReviewLevelEvents(t *testing.T) {
	now := time.Date(2026, 7, 27, 15, 0, 0, 0, time.UTC)
	timeline, err := Project([]RawEvent{
		{OccurredAt: now, Action: "auth.login", Outcome: "success", NewSinceReview: true},
		{OccurredAt: now.Add(-time.Second), Action: "auth.password_change", Outcome: "success", NewSinceReview: false},
		{OccurredAt: now.Add(-2 * time.Second), Action: "auth.oidc_backchannel_logout", Outcome: "success", NewSinceReview: true},
	}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if timeline.Events[0].NeedsReview || timeline.Events[1].NeedsReview || !timeline.Events[2].NeedsReview {
		t.Fatalf("timeline=%+v", timeline)
	}
}

func TestProjectAcceptsOnlyTheExplicitMFAChallengeOutcome(t *testing.T) {
	now := time.Date(2026, 7, 23, 12, 0, 0, 0, time.UTC)
	timeline, err := Project([]RawEvent{
		{OccurredAt: now, Action: "auth.mfa_totp", Outcome: "success"},
		{OccurredAt: now.Add(-time.Second), Action: "auth.login", Outcome: "mfa_required"},
		{OccurredAt: now.Add(-2 * time.Second), Action: "auth.oidc_login", Outcome: "mfa_required"},
	}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(timeline.Events) != 3 || timeline.Events[1].Code != "password_login" ||
		timeline.Events[1].Outcome != "mfa_required" || timeline.Events[1].Level != LevelInfo ||
		timeline.Events[2].Code != "oidc_login" || timeline.Events[2].Outcome != "mfa_required" || timeline.Events[2].Level != LevelInfo {
		t.Fatalf("timeline=%+v", timeline)
	}
	if _, err := Project([]RawEvent{{OccurredAt: now, Action: "auth.login", Outcome: "mfa_pending"}}, 20); err == nil {
		t.Fatal("accepted an unrecognized MFA outcome")
	}
	if _, err := Project([]RawEvent{{OccurredAt: now, Action: "auth.password_change", Outcome: "mfa_required"}}, 20); err == nil {
		t.Fatal("accepted the MFA challenge outcome for a non-login action")
	}
}

func TestProjectMarksPrivateAccountInventoryExportForReview(t *testing.T) {
	now := time.Date(2026, 7, 25, 14, 0, 0, 0, time.UTC)
	timeline, err := Project([]RawEvent{{OccurredAt: now, Action: "account.inventory.export", Outcome: "success"}}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(timeline.Events) != 1 || timeline.Events[0].Code != "account_inventory_exported" ||
		timeline.Events[0].Category != "export" || timeline.Events[0].Level != LevelReview {
		t.Fatalf("timeline=%+v", timeline)
	}
}

func TestProjectMarksProviderInitiatedGlobalLogoutForReview(t *testing.T) {
	now := time.Date(2026, 7, 27, 14, 0, 0, 0, time.UTC)
	timeline, err := Project([]RawEvent{{OccurredAt: now, Action: "auth.oidc_backchannel_logout", Outcome: "success"}}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(timeline.Events) != 1 || timeline.Events[0].Code != "oidc_backchannel_logout" ||
		timeline.Events[0].Category != "session" || timeline.Events[0].Level != LevelReview {
		t.Fatalf("timeline=%+v", timeline)
	}
}

func TestProjectSeparatesSecurityResetApprovalEvents(t *testing.T) {
	now := time.Date(2026, 7, 26, 14, 0, 0, 0, time.UTC)
	timeline, err := Project([]RawEvent{
		{OccurredAt: now, Action: "team.user.security_reset_approve", Outcome: "success"},
		{OccurredAt: now.Add(-time.Minute), Action: "team.user.security_reset_prepare", Outcome: "success"},
		{OccurredAt: now.Add(-2 * time.Minute), Action: "team.user.security_reset_cancel", Outcome: "success"},
	}, 20)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"security_reset_approved", "security_reset_prepared", "security_reset_cancelled"}
	if len(timeline.Events) != len(want) {
		t.Fatalf("timeline=%+v", timeline)
	}
	for index, code := range want {
		if timeline.Events[index].Code != code || timeline.Events[index].Category != "administration" || timeline.Events[index].Level != LevelReview {
			t.Fatalf("event[%d]=%+v", index, timeline.Events[index])
		}
	}
}

func TestProjectMarksAccountErasureForLifecycleReview(t *testing.T) {
	now := time.Date(2026, 7, 30, 18, 0, 0, 0, time.UTC)
	timeline, err := Project([]RawEvent{{OccurredAt: now, Action: "team.user.erasure_apply", Outcome: "success", NewSinceReview: true}}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(timeline.Events) != 1 || timeline.Events[0].Code != "account_erasure_applied" ||
		timeline.Events[0].Category != "lifecycle" || timeline.Events[0].Level != LevelReview || !timeline.Events[0].NeedsReview {
		t.Fatalf("timeline=%+v", timeline)
	}
}

func TestAuditActionsAreUniqueAndMapped(t *testing.T) {
	seen := map[string]bool{}
	codes := map[string]bool{}
	for _, action := range AuditActions() {
		if seen[action] {
			t.Fatalf("duplicate action %q", action)
		}
		seen[action] = true
		rule, ok := actionRules[action]
		if !ok {
			t.Fatalf("unmapped action %q", action)
		}
		if codes[rule.Code] {
			t.Fatalf("duplicate event code %q", rule.Code)
		}
		codes[rule.Code] = true
	}
	want := append(append([]string(nil), orderedActorAuditActions...), orderedTargetAuditActions...)
	if !reflect.DeepEqual(AuditActions(), want) {
		t.Fatal("AuditActions did not return the stable ordered allowlist")
	}
	actorCopy := ActorAuditActions()
	actorCopy[0] = "changed"
	if ActorAuditActions()[0] == "changed" {
		t.Fatal("ActorAuditActions exposed mutable package state")
	}
}

func TestProjectRejectsUnknownCorruptOrOutOfOrderEvents(t *testing.T) {
	now := time.Now().UTC()
	cases := [][]RawEvent{
		{{OccurredAt: now, Action: "device.connect", Outcome: "success"}},
		{{OccurredAt: now, Action: "auth.login", Outcome: "maybe"}},
		{{Action: "auth.login", Outcome: "success"}},
		{{OccurredAt: now.Add(-time.Minute), Action: "auth.login", Outcome: "success"}, {OccurredAt: now, Action: "auth.logout", Outcome: "success"}},
	}
	for _, events := range cases {
		if _, err := Project(events, 20); err == nil {
			t.Fatalf("accepted invalid events: %+v", events)
		}
	}
	if _, err := Project(nil, 0); err == nil {
		t.Fatal("accepted invalid limit")
	}
	if _, err := Project(make([]RawEvent, 22), 20); err == nil {
		t.Fatal("accepted oversized source window")
	}
}
