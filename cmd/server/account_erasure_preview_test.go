package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountretention"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestAccountErasurePreviewRouteRequiresRoleRecentAndExactAccountState(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("owner erasure route password")
	memberCredential, _ := identity.DeriveCredential("user-erasure-route", "erasure.route", "Erasure Route", "member", "member erasure route password")
	auditor, _ := identity.DeriveCredential("user-erasure-route-auditor", "erasure.route.auditor", "Erasure Route Auditor", "auditor", "auditor erasure route password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	member, err := database.CreateUser(ctx, memberCredential, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, auditor, false); err != nil {
		t.Fatal(err)
	}
	member, err = database.UpdateUserCAS(ctx, member.ID, member.DisplayName, member.Role, true,
		member.DisplayName, member.Role, false, false)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, auditor})
	if err != nil {
		t.Fatal(err)
	}
	ownerToken, _, err := directory.Authenticate("owner erasure route password", "127.0.0.1", "Owner")
	if err != nil {
		t.Fatal(err)
	}
	auditorToken, _, err := directory.AuthenticateUser(auditor.Username, "auditor erasure route password", "127.0.0.2", "Auditor")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerTeamRoutes(mux, slog.Default(), database, directory)
	request := func(token, method, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1/api/v1/team/users/"+member.ID+"/erasure-preview", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:3000"
		r.Header.Set("Origin", "http://127.0.0.1")
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	bodyBytes, err := json.Marshal(map[string]any{
		"expectedUsername": member.Username, "expectedDisplayName": member.DisplayName, "expectedRole": member.Role,
		"expectedDisabled": member.Disabled, "expectedSecurityResetRequired": member.SecurityResetRequired,
		"expectedUpdatedAt": member.UpdatedAt.Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatal(err)
	}
	body := string(bodyBytes)
	if response := request(ownerToken, http.MethodPost, body); response.Code != http.StatusPreconditionRequired {
		t.Fatalf("non-recent status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, "127.0.0.1", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	if response := request(auditorToken, http.MethodPost, body); response.Code != http.StatusForbidden {
		t.Fatalf("auditor status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(ownerToken, http.MethodGet, body); response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET status=%d body=%s", response.Code, response.Body.String())
	}
	for _, invalidBody := range []string{
		`{}`,
		strings.Replace(body, `"expectedUsername":"erasure.route"`, `"expectedUsername":""`, 1),
		strings.Replace(body, `"expectedDisplayName":"Erasure Route"`, `"expectedDisplayName":""`, 1),
		strings.Replace(body, `"expectedRole":"member"`, `"expectedRole":"superuser"`, 1),
		strings.Replace(body, `"expectedUpdatedAt":"`+member.UpdatedAt.Format(time.RFC3339Nano)+`"`, `"expectedUpdatedAt":"0001-01-01T00:00:00Z"`, 1),
	} {
		if response := request(ownerToken, http.MethodPost, invalidBody); response.Code != http.StatusBadRequest {
			t.Fatalf("invalid body status=%d body=%s request=%s", response.Code, response.Body.String(), invalidBody)
		}
	}
	staleBody := strings.Replace(body, `"expectedRole":"member"`, `"expectedRole":"admin"`, 1)
	if response := request(ownerToken, http.MethodPost, staleBody); response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), `"code":"team_user_changed"`) {
		t.Fatalf("stale status=%d body=%s", response.Code, response.Body.String())
	}
	response := request(ownerToken, http.MethodPost, body)
	var payload struct {
		Preview store.AccountErasurePreview `json:"preview"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &payload) != nil {
		t.Fatalf("preview status=%d body=%s", response.Code, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store, max-age=0" || payload.Preview.User.ID != member.ID ||
		!payload.Preview.AccountStateEligible || payload.Preview.ExecutionAvailable || payload.Preview.StateToken == "" ||
		payload.Preview.RetentionPolicyID != accountretention.PolicyID(accountretention.Policy{}) || payload.Preview.RetentionVersion != accountretention.Version || payload.Preview.RetentionReady ||
		len(payload.Preview.Categories) != 6 || !reflect.DeepEqual(payload.Preview.BlockingReasons, []string{"recovery-workflow-retention-not-configured"}) {
		t.Fatalf("preview headers=%v payload=%+v", response.Header(), payload.Preview)
	}
	if strings.Contains(response.Body.String(), "password") || strings.Contains(response.Body.String(), "secret") || strings.Contains(response.Body.String(), "remoteIp") {
		t.Fatalf("preview leaked forbidden material: %s", response.Body.String())
	}
	events, err := database.ListAudit(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	success, conflict := false, false
	for _, event := range events {
		if event.Action != "team.user.erasure_preview" {
			continue
		}
		success = success || event.Outcome == "success"
		conflict = conflict || event.Outcome == "conflict"
	}
	if !success || !conflict {
		t.Fatalf("preview audits success=%v conflict=%v events=%+v", success, conflict, events)
	}
}
