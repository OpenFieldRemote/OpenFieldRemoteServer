// Package accountactivity projects authoritative audit records into a
// privacy-bounded security timeline for exactly one authenticated account.
// It deliberately carries no audit, actor, target, network or credential IDs.
package accountactivity

import (
	"errors"
	"time"
)

const (
	Version   = 2
	MaxEvents = 50
)

const (
	LevelInfo   = "info"
	LevelReview = "review"
)

type actionRule struct {
	Code     string
	Category string
}

var actionRules = map[string]actionRule{
	"auth.login":                        {Code: "password_login", Category: "login"},
	"auth.recovery_login":               {Code: "recovery_login", Category: "login"},
	"auth.passkey_login":                {Code: "passkey_login", Category: "login"},
	"auth.oidc_login":                   {Code: "oidc_login", Category: "login"},
	"auth.oidc_backchannel_logout":      {Code: "oidc_backchannel_logout", Category: "session"},
	"auth.mfa_totp":                     {Code: "totp_login", Category: "login"},
	"auth.logout":                       {Code: "logout", Category: "session"},
	"auth.reauthenticate_password":      {Code: "password_reauthentication", Category: "verification"},
	"auth.reauthenticate_passkey":       {Code: "passkey_reauthentication", Category: "verification"},
	"auth.reauthenticate_totp":          {Code: "totp_reauthentication", Category: "verification"},
	"auth.oidc_reauthenticate":          {Code: "oidc_reauthentication", Category: "verification"},
	"auth.password_change":              {Code: "password_changed", Category: "credential"},
	"auth.recovery_codes_rotate":        {Code: "recovery_codes_rotated", Category: "credential"},
	"auth.recovery_codes_revoke":        {Code: "recovery_codes_revoked", Category: "credential"},
	"auth.passkey_register":             {Code: "passkey_registered", Category: "credential"},
	"auth.passkey_revoke":               {Code: "passkey_revoked", Category: "credential"},
	"auth.totp_enrollment_begin":        {Code: "totp_enrollment_started", Category: "credential"},
	"auth.totp_enrollment_finish":       {Code: "totp_enrollment_finished", Category: "credential"},
	"auth.totp_disable":                 {Code: "totp_disabled", Category: "credential"},
	"auth.session_revoke":               {Code: "login_session_revoked", Category: "session"},
	"auth.sessions_revoke_others":       {Code: "other_login_sessions_revoked", Category: "session"},
	"auth.security_activity_review":     {Code: "security_activity_reviewed", Category: "session"},
	"account.inventory.export":          {Code: "account_inventory_exported", Category: "export"},
	"team.user.security_reset_prepare":  {Code: "security_reset_prepared", Category: "administration"},
	"team.user.security_reset_approve":  {Code: "security_reset_approved", Category: "administration"},
	"team.user.security_reset_cancel":   {Code: "security_reset_cancelled", Category: "administration"},
	"team.user.security_reset_create":   {Code: "security_reset_created", Category: "administration"},
	"team.user.security_reset_complete": {Code: "security_reset_completed", Category: "administration"},
	"team.user.update":                  {Code: "account_administration_changed", Category: "administration"},
	"team.user.erasure_apply":           {Code: "account_erasure_applied", Category: "lifecycle"},
}

var orderedActorAuditActions = []string{
	"auth.login",
	"auth.recovery_login",
	"auth.passkey_login",
	"auth.oidc_login",
	"auth.oidc_backchannel_logout",
	"auth.mfa_totp",
	"auth.logout",
	"auth.reauthenticate_password",
	"auth.reauthenticate_passkey",
	"auth.reauthenticate_totp",
	"auth.oidc_reauthenticate",
	"auth.password_change",
	"auth.recovery_codes_rotate",
	"auth.recovery_codes_revoke",
	"auth.passkey_register",
	"auth.passkey_revoke",
	"auth.totp_enrollment_begin",
	"auth.totp_enrollment_finish",
	"auth.totp_disable",
	"auth.session_revoke",
	"auth.sessions_revoke_others",
	"auth.security_activity_review",
	"account.inventory.export",
}

var orderedTargetAuditActions = []string{
	"team.user.security_reset_prepare",
	"team.user.security_reset_approve",
	"team.user.security_reset_cancel",
	"team.user.security_reset_create",
	"team.user.security_reset_complete",
	"team.user.update",
	"team.user.erasure_apply",
}

// ActorAuditActions returns events that must have the current account as the
// actor. TargetAuditActions returns administrative events that must have the
// current account as the target; keeping these lists separate prevents an
// administrator's actions on another user being attributed to themselves.
func ActorAuditActions() []string {
	return append([]string(nil), orderedActorAuditActions...)
}

func TargetAuditActions() []string {
	return append([]string(nil), orderedTargetAuditActions...)
}

func AuditActions() []string {
	result := make([]string, 0, len(orderedActorAuditActions)+len(orderedTargetAuditActions))
	result = append(result, orderedActorAuditActions...)
	return append(result, orderedTargetAuditActions...)
}

// RawEvent contains the only three audit fields allowed across the storage
// boundary. The handler must query these for exactly the current Principal.
type RawEvent struct {
	OccurredAt     time.Time
	Action         string
	Outcome        string
	NewSinceReview bool
}

type Event struct {
	OccurredAt  time.Time `json:"occurredAt"`
	Code        string    `json:"code"`
	Category    string    `json:"category"`
	Outcome     string    `json:"outcome"`
	Level       string    `json:"level"`
	NeedsReview bool      `json:"needsReview"`
}

type Timeline struct {
	Version int     `json:"version"`
	Events  []Event `json:"events"`
	HasMore bool    `json:"hasMore"`
}

// Project validates and converts newest-first raw events. Any unexpected
// action, outcome or timestamp fails the whole projection closed.
func Project(raw []RawEvent, limit int) (Timeline, error) {
	if limit < 1 || limit > MaxEvents || len(raw) > limit+1 {
		return Timeline{}, errors.New("invalid account activity bounds")
	}
	timeline := Timeline{Version: Version, Events: make([]Event, 0, min(len(raw), limit)), HasMore: len(raw) > limit}
	previous := time.Time{}
	for index, item := range raw {
		if index == limit {
			break
		}
		rule, ok := actionRules[item.Action]
		if !ok || item.OccurredAt.IsZero() || (!previous.IsZero() && item.OccurredAt.After(previous)) {
			return Timeline{}, errors.New("invalid account activity event")
		}
		mfaChallenge := item.Outcome == "mfa_required" && (item.Action == "auth.login" || item.Action == "auth.oidc_login")
		if item.Outcome != "success" && !mfaChallenge && item.Outcome != "denied" && item.Outcome != "rate_limited" && item.Outcome != "error" {
			return Timeline{}, errors.New("invalid account activity outcome")
		}
		level := LevelInfo
		if (item.Outcome != "success" && !mfaChallenge) || item.Action == "auth.recovery_login" || item.Action == "auth.totp_disable" ||
			item.Action == "auth.recovery_codes_revoke" || item.Action == "auth.passkey_revoke" ||
			item.Action == "auth.oidc_backchannel_logout" || item.Action == "account.inventory.export" ||
			item.Action == "team.user.security_reset_prepare" || item.Action == "team.user.security_reset_approve" ||
			item.Action == "team.user.security_reset_cancel" || item.Action == "team.user.security_reset_create" ||
			item.Action == "team.user.security_reset_complete" || item.Action == "team.user.update" ||
			item.Action == "team.user.erasure_apply" {
			level = LevelReview
		}
		timeline.Events = append(timeline.Events, Event{
			OccurredAt: item.OccurredAt.UTC(), Code: rule.Code, Category: rule.Category,
			Outcome: item.Outcome, Level: level, NeedsReview: item.NewSinceReview && level == LevelReview,
		})
		previous = item.OccurredAt
	}
	return timeline, nil
}
