package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountsecurity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestAccountSecurityOverviewUsesAccountScopedAggregatesOnly(t *testing.T) {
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
	codes, _, err := database.ReplaceUserRecoveryCodes(context.Background(), credential.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ConfigureUserTOTP(context.Background(), credential.UserID, make([]byte, 49), 1); err != nil {
		t.Fatal(err)
	}
	if _, err := database.PasskeyUserHandle(context.Background(), credential.UserID); err != nil {
		t.Fatal(err)
	}
	const passkeyName = "Private Touch ID Label"
	if _, err := database.CreateUserPasskey(context.Background(), credential.UserID, store.PasskeyCredential{
		Name: passkeyName, RPID: "localhost", CredentialID: []byte("private-credential-id"),
		PublicKeyDER: []byte("private-public-key"), Algorithm: -7,
	}); err != nil {
		t.Fatal(err)
	}
	privateViewer := store.ViewerIdentity{ID: "viewer-private-control-id", Name: "Private Viewer Name", PublicKey: make([]byte, 32)}
	privateViewer.PublicKey[0] = 7
	_, storedViewer, err := database.RegisterViewerIdentityForUser(context.Background(), credential.UserID, privateViewer)
	if err != nil {
		t.Fatal(err)
	}

	manager := &fakeIdentity{enabled: true, token: "security-overview-token", sessions: []identity.SessionInfo{
		{ID: "login-current-secret", Name: "Current Private Browser", RemoteIP: "127.0.0.1", Current: true, RemoteConnections: 1},
		{ID: "login-other-secret", Name: "Other Private Browser", RemoteIP: "203.0.113.50"},
	}}
	handler := accountSecurityOverviewHandler(manager, database, true)
	request := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/security-overview", nil)
	request.RemoteAddr = "127.0.0.1:42000"
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var overview accountsecurity.Overview
	if err := json.Unmarshal(recorder.Body.Bytes(), &overview); err != nil {
		t.Fatal(err)
	}
	if overview.Version != accountsecurity.OverviewVersion || overview.Status != accountsecurity.StatusImprove ||
		overview.Recovery.Remaining != 10 || overview.TOTP.Status != "ready" || overview.Passkeys.Status != "ready" ||
		overview.Passkeys.RPID != "localhost" || overview.Passkeys.CurrentRPCount != 1 || overview.Passkeys.TotalCount != 1 ||
		overview.Sessions.Status != "review" || overview.Sessions.Total != 2 || overview.Sessions.Other != 1 ||
		overview.Sessions.ActiveRemoteConnections != 1 || overview.ControlIdentities.Status != "active" ||
		overview.ControlIdentities.Active != 1 || overview.ControlIdentities.Revoked != 0 ||
		overview.Authorization.ScopeMode != "all_active_devices" || overview.Authorization.Direct.View != 0 ||
		overview.Authorization.Direct.Control != 0 || overview.Authorization.Group.View != 0 || overview.Authorization.Group.Control != 0 || len(overview.Actions) != 2 {
		t.Fatalf("overview=%+v", overview)
	}
	body := recorder.Body.String()
	for _, privateValue := range []string{passkeyName, "private-credential-id", "private-public-key", "login-current-secret", "login-other-secret", "Current Private Browser", "Other Private Browser", "203.0.113.50", codes[0], privateViewer.ID, privateViewer.Name, storedViewer.KeyFingerprint} {
		if strings.Contains(body, privateValue) {
			t.Fatalf("overview leaked %q: %s", privateValue, body)
		}
	}
}

func TestAccountSecurityOverviewRequiresAuthenticationAndFailsUnknownDataClosed(t *testing.T) {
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
	manager := &fakeIdentity{enabled: true, token: "security-overview-token", sessions: []identity.SessionInfo{{ID: "login-current", Current: true}}}
	handler := accountSecurityOverviewHandler(manager, database, true)

	unauthenticated := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/security-overview", nil)
	unauthenticated.RemoteAddr = "127.0.0.1:42000"
	unauthenticatedRecorder := httptest.NewRecorder()
	handler.ServeHTTP(unauthenticatedRecorder, unauthenticated)
	if unauthenticatedRecorder.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d body=%s", unauthenticatedRecorder.Code, unauthenticatedRecorder.Body.String())
	}

	wrongMethod := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/v1/auth/security-overview", nil)
	wrongMethod.RemoteAddr = "127.0.0.1:42000"
	wrongMethod.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	wrongMethodRecorder := httptest.NewRecorder()
	handler.ServeHTTP(wrongMethodRecorder, wrongMethod)
	if wrongMethodRecorder.Code != http.StatusMethodNotAllowed || wrongMethodRecorder.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("wrong method status=%d allow=%q body=%s", wrongMethodRecorder.Code, wrongMethodRecorder.Header().Get("Allow"), wrongMethodRecorder.Body.String())
	}

	mismatchManager := &principalFakeIdentity{
		fakeIdentity: manager,
		principal: identity.Principal{UserID: credential.UserID, Username: credential.Username, DisplayName: credential.DisplayName,
			Role: "member", SessionID: "login-current"},
	}
	mismatchHandler := accountSecurityOverviewHandler(mismatchManager, database, true)
	mismatch := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/security-overview", nil)
	mismatch.RemoteAddr = "127.0.0.1:42000"
	mismatch.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	mismatchRecorder := httptest.NewRecorder()
	mismatchHandler.ServeHTTP(mismatchRecorder, mismatch)
	if mismatchRecorder.Code != http.StatusInternalServerError || !strings.Contains(mismatchRecorder.Body.String(), `"code":"security_overview_unavailable"`) {
		t.Fatalf("role mismatch status=%d body=%s", mismatchRecorder.Code, mismatchRecorder.Body.String())
	}

	disabledHandler := accountSecurityOverviewHandler(&fakeIdentity{}, database, true)
	notApplicable := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/security-overview", nil)
	notApplicableRecorder := httptest.NewRecorder()
	disabledHandler.ServeHTTP(notApplicableRecorder, notApplicable)
	if notApplicableRecorder.Code != http.StatusConflict || !strings.Contains(notApplicableRecorder.Body.String(), `"code":"account_security_not_applicable"`) {
		t.Fatalf("not applicable status=%d body=%s", notApplicableRecorder.Code, notApplicableRecorder.Body.String())
	}

	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	failed := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/security-overview", nil)
	failed.RemoteAddr = "127.0.0.1:42000"
	failed.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	failedRecorder := httptest.NewRecorder()
	handler.ServeHTTP(failedRecorder, failed)
	if failedRecorder.Code != http.StatusInternalServerError || !strings.Contains(failedRecorder.Body.String(), `"code":"security_overview_unavailable"`) ||
		strings.Contains(failedRecorder.Body.String(), `"status":"action_required"`) {
		t.Fatalf("failed status=%d body=%s", failedRecorder.Code, failedRecorder.Body.String())
	}
}
