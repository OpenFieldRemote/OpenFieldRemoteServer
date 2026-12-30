package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountactivity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/securityreview"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestAccountSecurityReviewEndpointAdvancesServerCursorWithoutDeletingAudit(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	credential, err := identity.DeriveOwnerCredential("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateOwner(ctx, credential); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	if err := database.RecordAudit(ctx, store.AuditEvent{
		ID: "private-review-event", OccurredAt: now, ActorType: "user", ActorID: credential.UserID,
		Action: "auth.recovery_login", TargetType: "account", TargetID: credential.UserID,
		Outcome: "success", RemoteIP: "203.0.113.80", Metadata: map[string]any{"secret": "never-return"},
	}); err != nil {
		t.Fatal(err)
	}
	manager := &fakeIdentity{enabled: true, token: "security-review-token"}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	signer, err := securityreview.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	reviewHandler := accountSecurityReviewHandler(manager, database, signer, logger)
	activityHandler := accountSecurityActivityHandler(manager, database)

	read := func() accountactivity.Timeline {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/security-activity", nil)
		request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
		recorder := httptest.NewRecorder()
		activityHandler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK {
			t.Fatalf("read status=%d body=%s", recorder.Code, recorder.Body.String())
		}
		var timeline accountactivity.Timeline
		if err := json.Unmarshal(recorder.Body.Bytes(), &timeline); err != nil {
			t.Fatal(err)
		}
		return timeline
	}
	before := read()
	if len(before.Events) != 1 || !before.Events[0].NeedsReview {
		t.Fatalf("before=%+v", before)
	}
	checkpointRequest := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/security-review", nil)
	checkpointRequest.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	checkpointRecorder := httptest.NewRecorder()
	reviewHandler.ServeHTTP(checkpointRecorder, checkpointRequest)
	if checkpointRecorder.Code != http.StatusOK {
		t.Fatalf("checkpoint status=%d body=%s", checkpointRecorder.Code, checkpointRecorder.Body.String())
	}
	var checkpoint securityreview.Checkpoint
	if err := json.Unmarshal(checkpointRecorder.Body.Bytes(), &checkpoint); err != nil || checkpoint.Token == "" {
		t.Fatalf("checkpoint=%+v err=%v", checkpoint, err)
	}
	if err := database.RecordAudit(ctx, store.AuditEvent{
		ID: "racing-review-event", OccurredAt: time.Now().UTC().Add(time.Second), ActorType: "user", ActorID: credential.UserID,
		Action: "auth.recovery_login", TargetType: "account", TargetID: credential.UserID, Outcome: "success",
	}); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/v1/auth/security-review", strings.NewReader(`{"checkpoint":"`+checkpoint.Token+`"}`))
	request.Header.Set("Content-Type", "application/json")
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	recorder := httptest.NewRecorder()
	reviewHandler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("review status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Version    int       `json:"version"`
		ReviewedAt time.Time `json:"reviewedAt"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil || response.Version != accountSecurityReviewVersion || response.ReviewedAt.IsZero() {
		t.Fatalf("response=%+v err=%v", response, err)
	}
	after := read()
	if len(after.Events) < 3 || after.Events[0].Code != "recovery_login" || !after.Events[0].NeedsReview ||
		after.Events[1].Code != "security_activity_reviewed" || after.Events[1].NeedsReview ||
		after.Events[2].Code != "recovery_login" || after.Events[2].NeedsReview {
		t.Fatalf("after=%+v", after)
	}
	if events, err := database.ListAudit(ctx, 10); err != nil || len(events) != 3 {
		t.Fatalf("audit rows=%d err=%v", len(events), err)
	}
	body := recorder.Body.String()
	for _, private := range []string{"private-review-event", "203.0.113.80", "never-return", "audit_sequence", "user_id"} {
		if strings.Contains(body, private) {
			t.Fatalf("response leaked %q: %s", private, body)
		}
	}

	if err := database.RecordAudit(ctx, store.AuditEvent{
		ID: "new-review-event", OccurredAt: time.Now().UTC().Add(time.Second), ActorType: "user", ActorID: credential.UserID,
		Action: "auth.recovery_login", TargetType: "account", TargetID: credential.UserID, Outcome: "success",
	}); err != nil {
		t.Fatal(err)
	}
	latest := read()
	if len(latest.Events) < 1 || latest.Events[0].Code != "recovery_login" || !latest.Events[0].NeedsReview {
		t.Fatalf("latest=%+v", latest)
	}
}

func TestAccountSecurityReviewEndpointRejectsInvalidRequests(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	credential, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	if err := database.CreateOwner(context.Background(), credential); err != nil {
		t.Fatal(err)
	}
	manager := &fakeIdentity{enabled: true, token: "security-review-token"}
	signer, err := securityreview.NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	handler := accountSecurityReviewHandler(manager, database, signer, slog.New(slog.NewTextHandler(io.Discard, nil)))

	unauthenticated := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/v1/auth/security-review", strings.NewReader("{}"))
	unauthenticatedRecorder := httptest.NewRecorder()
	handler.ServeHTTP(unauthenticatedRecorder, unauthenticated)
	if unauthenticatedRecorder.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated=%d", unauthenticatedRecorder.Code)
	}
	wrongMethod := httptest.NewRequest(http.MethodPut, "http://localhost:8787/api/v1/auth/security-review", nil)
	wrongMethod.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	wrongMethodRecorder := httptest.NewRecorder()
	handler.ServeHTTP(wrongMethodRecorder, wrongMethod)
	if wrongMethodRecorder.Code != http.StatusMethodNotAllowed || wrongMethodRecorder.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("wrong method=%d allow=%q", wrongMethodRecorder.Code, wrongMethodRecorder.Header().Get("Allow"))
	}
	for _, target := range []string{
		"http://localhost:8787/api/v1/auth/security-review?sequence=999",
		"http://localhost:8787/api/v1/auth/security-review",
	} {
		body := `{"checkpoint":"invalid"}`
		if !strings.Contains(target, "?") {
			body = `{"sequence":999}`
		}
		request := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
		request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusBadRequest || !strings.Contains(recorder.Body.String(), `"code":"invalid_account_security_review"`) {
			t.Fatalf("invalid status=%d body=%s", recorder.Code, recorder.Body.String())
		}
	}
}
