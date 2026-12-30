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

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/remoteactivity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestRemoteActivityIsResourceScopedPairedAndMinimized(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	credential, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	if err := database.CreateOwner(ctx, credential); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeDevice(ctx, store.Device{ID: "remote-activity-host", Name: "工作室电脑", Platform: "darwin", Version: "test", PublicKey: make([]byte, 32)}, "", true); err != nil {
		t.Fatal(err)
	}
	viewerKey := make([]byte, 32)
	for index := range viewerKey {
		viewerKey[index] = 7
	}
	if _, _, err := database.RegisterViewerIdentityForUser(ctx, credential.UserID, store.ViewerIdentity{ID: "private-owner-viewer", Name: "私人控制端名称", PublicKey: viewerKey}); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 22, 17, 0, 0, 0, time.UTC)
	metadata := func(sessionID, authorization, mode string, capabilities []string) map[string]any {
		return map[string]any{
			"sessionId": sessionID, "authorization": authorization, "mode": mode, "capabilities": capabilities,
			"viewerId": "private-owner-viewer", "viewerName": "私人控制端名称", "private": "never-return",
		}
	}
	record := func(event store.AuditEvent) {
		event.RemoteIP = "203.0.113.92"
		if err := database.RecordAudit(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	record(store.AuditEvent{ID: "private-denied-audit", OccurredAt: now, ActorType: "viewer", ActorID: "unknown-controller", Action: "session.authorize", TargetType: "device", TargetID: "remote-activity-host", Outcome: "denied", Metadata: metadata("", protocol.AuthorizationAssistance, "control", nil)})
	record(store.AuditEvent{ID: "private-end-audit", OccurredAt: now.Add(-time.Minute), ActorType: "viewer", ActorID: "private-owner-viewer", Action: "session.end", TargetType: "device", TargetID: "remote-activity-host", Outcome: "success", Metadata: metadata("private-session-id", protocol.AuthorizationDeviceTrust, "watch", protocol.AssistanceCapabilities(false))})
	record(store.AuditEvent{ID: "private-start-audit", OccurredAt: now.Add(-2 * time.Minute), ActorType: "viewer", ActorID: "private-owner-viewer", Action: "session.start", TargetType: "device", TargetID: "remote-activity-host", Outcome: "success", Metadata: metadata("private-session-id", protocol.AuthorizationDeviceTrust, "watch", protocol.AssistanceCapabilities(false))})
	record(store.AuditEvent{ID: "private-unclosed-audit", OccurredAt: now.Add(-3 * time.Minute), ActorType: "viewer", ActorID: "unknown-controller", Action: "session.start", TargetType: "device", TargetID: "remote-activity-host", Outcome: "success", Metadata: metadata("private-unclosed-session", protocol.AuthorizationAssistance, "control", protocol.AssistanceCapabilities(true))})

	manager := &fakeIdentity{enabled: true, token: "remote-activity-token"}
	handler := remoteActivityHandler(manager, database)
	request := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/remote-activity?limit=2", nil)
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var timeline remoteactivity.Timeline
	if err := json.Unmarshal(recorder.Body.Bytes(), &timeline); err != nil {
		t.Fatal(err)
	}
	if timeline.Version != remoteactivity.Version || !timeline.HasMore || len(timeline.Events) != 2 ||
		timeline.Events[0].Kind != remoteactivity.KindAttempt || timeline.Events[0].Status != remoteactivity.StatusDenied || !timeline.Events[0].NeedsReview ||
		timeline.Events[1].Kind != remoteactivity.KindSession || timeline.Events[1].Status != remoteactivity.StatusCompleted ||
		timeline.Events[1].NeedsReview || timeline.Events[1].ControllerRelation != "self" || timeline.Events[1].DurationSeconds == nil || *timeline.Events[1].DurationSeconds != 60 {
		t.Fatalf("timeline=%+v", timeline)
	}
	body := recorder.Body.String()
	for _, privateValue := range []string{
		"private-denied-audit", "private-end-audit", "private-start-audit", "private-unclosed-audit",
		"private-owner-viewer", "私人控制端名称", "private-session-id", "private-unclosed-session",
		"203.0.113.92", "never-return", "session.start", "session.end", "session.authorize", "unknown-controller",
	} {
		if strings.Contains(body, privateValue) {
			t.Fatalf("remote activity leaked %q: %s", privateValue, body)
		}
	}
	checkpoint, err := database.LatestAuditSequence(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.MarkAccountSecurityReviewed(ctx, credential.UserID, checkpoint); err != nil {
		t.Fatal(err)
	}
	reviewedRecorder := httptest.NewRecorder()
	handler.ServeHTTP(reviewedRecorder, request.Clone(ctx))
	if reviewedRecorder.Code != http.StatusOK {
		t.Fatalf("reviewed status=%d body=%s", reviewedRecorder.Code, reviewedRecorder.Body.String())
	}
	var reviewed remoteactivity.Timeline
	if err := json.Unmarshal(reviewedRecorder.Body.Bytes(), &reviewed); err != nil {
		t.Fatal(err)
	}
	if len(reviewed.Events) != 2 || reviewed.Events[0].NeedsReview || reviewed.Events[1].NeedsReview {
		t.Fatalf("reviewed timeline=%+v", reviewed)
	}
}

func TestRemoteActivityRejectsInvalidAccessAndFailsClosed(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	credential, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	if err := database.CreateOwner(context.Background(), credential); err != nil {
		t.Fatal(err)
	}
	manager := &fakeIdentity{enabled: true, token: "remote-activity-token"}
	handler := remoteActivityHandler(manager, database)

	unauthenticated := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/remote-activity", nil)
	unauthenticatedRecorder := httptest.NewRecorder()
	handler.ServeHTTP(unauthenticatedRecorder, unauthenticated)
	if unauthenticatedRecorder.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d body=%s", unauthenticatedRecorder.Code, unauthenticatedRecorder.Body.String())
	}

	wrongMethod := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/v1/auth/remote-activity", nil)
	wrongMethod.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	wrongMethodRecorder := httptest.NewRecorder()
	handler.ServeHTTP(wrongMethodRecorder, wrongMethod)
	if wrongMethodRecorder.Code != http.StatusMethodNotAllowed || wrongMethodRecorder.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("wrong method status=%d allow=%q", wrongMethodRecorder.Code, wrongMethodRecorder.Header().Get("Allow"))
	}

	invalidLimit := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/remote-activity?limit=51", nil)
	invalidLimit.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	invalidLimitRecorder := httptest.NewRecorder()
	handler.ServeHTTP(invalidLimitRecorder, invalidLimit)
	if invalidLimitRecorder.Code != http.StatusBadRequest || !strings.Contains(invalidLimitRecorder.Body.String(), `"code":"invalid_remote_activity_limit"`) {
		t.Fatalf("invalid limit status=%d body=%s", invalidLimitRecorder.Code, invalidLimitRecorder.Body.String())
	}

	notApplicable := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/remote-activity", nil)
	notApplicableRecorder := httptest.NewRecorder()
	remoteActivityHandler(&fakeIdentity{}, database).ServeHTTP(notApplicableRecorder, notApplicable)
	if notApplicableRecorder.Code != http.StatusConflict || !strings.Contains(notApplicableRecorder.Body.String(), `"code":"remote_activity_not_applicable"`) {
		t.Fatalf("not applicable status=%d body=%s", notApplicableRecorder.Code, notApplicableRecorder.Body.String())
	}

	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	failed := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/remote-activity", nil)
	failed.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	failedRecorder := httptest.NewRecorder()
	handler.ServeHTTP(failedRecorder, failed)
	if failedRecorder.Code != http.StatusInternalServerError || !strings.Contains(failedRecorder.Body.String(), `"code":"remote_activity_unavailable"`) || strings.Contains(failedRecorder.Body.String(), `"events"`) {
		t.Fatalf("failed status=%d body=%s", failedRecorder.Code, failedRecorder.Body.String())
	}
}
