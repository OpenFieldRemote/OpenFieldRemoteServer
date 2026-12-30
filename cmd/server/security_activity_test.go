package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountactivity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestAccountSecurityActivityIsCurrentUserAllowlistedAndMinimized(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	credential, err := identity.DeriveOwnerCredential("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateOwner(context.Background(), credential); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	record := func(event store.AuditEvent) {
		event.RemoteIP = "203.0.113.45"
		event.Metadata = map[string]any{"sessionId": "private-session", "credentialId": "private-credential"}
		if err := database.RecordAudit(context.Background(), event); err != nil {
			t.Fatal(err)
		}
	}
	record(store.AuditEvent{ID: "audit-private-totp", OccurredAt: now, ActorType: "user", ActorID: credential.UserID, Action: "auth.mfa_totp", TargetType: "account", TargetID: credential.UserID, Outcome: "success"})
	record(store.AuditEvent{ID: "audit-private-login", OccurredAt: now.Add(-time.Second), ActorType: "user", ActorID: credential.UserID, Action: "auth.login", TargetType: "instance", TargetID: "default", Outcome: "mfa_required"})
	record(store.AuditEvent{ID: "audit-private-denied", OccurredAt: now.Add(-time.Minute), ActorType: "user", ActorID: credential.UserID, Action: "auth.reauthenticate_password", TargetType: "account", TargetID: credential.UserID, Outcome: "denied"})
	record(store.AuditEvent{ID: "audit-private-reset", OccurredAt: now.Add(-2 * time.Minute), ActorType: "user", ActorID: "other-admin", Action: "team.user.security_reset_create", TargetType: "user", TargetID: credential.UserID, Outcome: "success"})
	record(store.AuditEvent{ID: "audit-hidden-action", OccurredAt: now.Add(-3 * time.Minute), ActorType: "user", ActorID: credential.UserID, Action: "device.connect", TargetType: "device", TargetID: "private-device", Outcome: "success"})
	record(store.AuditEvent{ID: "audit-other-user", OccurredAt: now.Add(-4 * time.Minute), ActorType: "user", ActorID: "other-user", Action: "auth.login", TargetType: "instance", TargetID: "default", Outcome: "success"})
	record(store.AuditEvent{ID: "audit-other-target", OccurredAt: now.Add(-5 * time.Minute), ActorType: "user", ActorID: credential.UserID, Action: "team.user.security_reset_create", TargetType: "user", TargetID: "other-user", Outcome: "success"})

	manager := &fakeIdentity{enabled: true, token: "security-activity-token"}
	handler := accountSecurityActivityHandler(manager, database)
	request := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/security-activity?limit=2", nil)
	request.RemoteAddr = "127.0.0.1:42000"
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var timeline accountactivity.Timeline
	if err := json.Unmarshal(recorder.Body.Bytes(), &timeline); err != nil {
		t.Fatal(err)
	}
	if timeline.Version != accountactivity.Version || !timeline.HasMore || len(timeline.Events) != 2 ||
		timeline.Events[0].Code != "totp_login" || timeline.Events[0].Level != accountactivity.LevelInfo ||
		timeline.Events[1].Code != "password_login" || timeline.Events[1].Outcome != "mfa_required" || timeline.Events[1].Level != accountactivity.LevelInfo {
		t.Fatalf("timeline=%+v", timeline)
	}
	body := recorder.Body.String()
	for _, privateValue := range []string{"audit-private-totp", "audit-private-login", "audit-private-denied", "audit-private-reset", "audit-hidden-action", "audit-other-user", "audit-other-target", "other-admin", "other-user", "203.0.113.45", "private-session", "private-credential", "private-device", "auth.login"} {
		if strings.Contains(body, privateValue) {
			t.Fatalf("security activity leaked %q: %s", privateValue, body)
		}
	}
}

func TestAccountSecurityActivityRejectsInvalidAccessAndFailsClosed(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	credential, err := identity.DeriveOwnerCredential("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateOwner(context.Background(), credential); err != nil {
		t.Fatal(err)
	}
	manager := &fakeIdentity{enabled: true, token: "security-activity-token"}
	handler := accountSecurityActivityHandler(manager, database)

	unauthenticated := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/security-activity", nil)
	unauthenticatedRecorder := httptest.NewRecorder()
	handler.ServeHTTP(unauthenticatedRecorder, unauthenticated)
	if unauthenticatedRecorder.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d body=%s", unauthenticatedRecorder.Code, unauthenticatedRecorder.Body.String())
	}

	wrongMethod := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/v1/auth/security-activity", nil)
	wrongMethod.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	wrongMethodRecorder := httptest.NewRecorder()
	handler.ServeHTTP(wrongMethodRecorder, wrongMethod)
	if wrongMethodRecorder.Code != http.StatusMethodNotAllowed || wrongMethodRecorder.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("wrong method status=%d allow=%q body=%s", wrongMethodRecorder.Code, wrongMethodRecorder.Header().Get("Allow"), wrongMethodRecorder.Body.String())
	}

	invalidLimit := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/security-activity?limit=51", nil)
	invalidLimit.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	invalidLimitRecorder := httptest.NewRecorder()
	handler.ServeHTTP(invalidLimitRecorder, invalidLimit)
	if invalidLimitRecorder.Code != http.StatusBadRequest || !strings.Contains(invalidLimitRecorder.Body.String(), `"code":"invalid_security_activity_limit"`) {
		t.Fatalf("invalid limit status=%d body=%s", invalidLimitRecorder.Code, invalidLimitRecorder.Body.String())
	}

	disabledHandler := accountSecurityActivityHandler(&fakeIdentity{}, database)
	notApplicable := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/security-activity", nil)
	notApplicableRecorder := httptest.NewRecorder()
	disabledHandler.ServeHTTP(notApplicableRecorder, notApplicable)
	if notApplicableRecorder.Code != http.StatusConflict || !strings.Contains(notApplicableRecorder.Body.String(), `"code":"account_security_activity_not_applicable"`) {
		t.Fatalf("not applicable status=%d body=%s", notApplicableRecorder.Code, notApplicableRecorder.Body.String())
	}

	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	failed := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/security-activity", nil)
	failed.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	failedRecorder := httptest.NewRecorder()
	handler.ServeHTTP(failedRecorder, failed)
	if failedRecorder.Code != http.StatusInternalServerError || !strings.Contains(failedRecorder.Body.String(), `"code":"security_activity_unavailable"`) || strings.Contains(failedRecorder.Body.String(), `"events"`) {
		t.Fatalf("failed status=%d body=%s", failedRecorder.Code, failedRecorder.Body.String())
	}
}
