package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestTeamPolicyTemplateRoutesAreRecentRoleGatedAndNeverApplyPolicies(t *testing.T) {
	database, directory, _, token := newTrustMutationTest(t)
	if _, err := database.AuthorizeDevice(context.Background(), store.Device{ID: "template-boundary-host", Name: "Template Boundary", Platform: "linux", Version: "test", PublicKey: []byte("template-boundary-key")}, "", true); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerTeamRoutes(mux, slog.Default(), database, directory)
	request := func(method, path, body, requestToken, origin string) *httptest.ResponseRecorder {
		r := trustRequest(method, path, body, requestToken, "127.0.0.1")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	createBody := `{"name":"受限支持","enforced":true,"maxTrustLease":"8h","maxSessionDuration":"30m","allowedCapabilities":["screen","control"]}`
	if denied := request(http.MethodPost, "/api/v1/team/policy-templates", createBody, token, "http://127.0.0.1"); denied.Code != http.StatusPreconditionRequired {
		t.Fatalf("non-recent status=%d body=%s", denied.Code, denied.Body.String())
	}
	if crossOrigin := request(http.MethodPost, "/api/v1/team/policy-templates", createBody, token, "https://attacker.invalid"); crossOrigin.Code != http.StatusForbidden {
		t.Fatalf("cross-origin status=%d body=%s", crossOrigin.Code, crossOrigin.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(token, "127.0.0.1", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	createdResponse := request(http.MethodPost, "/api/v1/team/policy-templates", createBody, token, "http://127.0.0.1")
	var created struct {
		SchemaVersion int                      `json:"schemaVersion"`
		Template      store.TeamPolicyTemplate `json:"template"`
	}
	if createdResponse.Code != http.StatusCreated || json.Unmarshal(createdResponse.Body.Bytes(), &created) != nil || created.SchemaVersion != 1 || created.Template.Revision != 1 {
		t.Fatalf("create status=%d body=%s", createdResponse.Code, createdResponse.Body.String())
	}
	listed := request(http.MethodGet, "/api/v1/team/policy-templates", "", token, "http://127.0.0.1")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"maxTemplates":32`) || !strings.Contains(listed.Body.String(), created.Template.ID) {
		t.Fatalf("list status=%d body=%s", listed.Code, listed.Body.String())
	}
	unknown := request(http.MethodPost, "/api/v1/team/policy-templates", strings.TrimSuffix(createBody, "}")+`,"targets":[]}`, token, "http://127.0.0.1")
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status=%d body=%s", unknown.Code, unknown.Body.String())
	}
	updateBody := `{"action":"update","expectedRevision":1,"name":"观察模式","enforced":true,"maxTrustLease":"7d","maxSessionDuration":"1h","allowedCapabilities":["screen"]}`
	updated := request(http.MethodPost, "/api/v1/team/policy-templates/"+created.Template.ID, updateBody, token, "http://127.0.0.1")
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"revision":2`) {
		t.Fatalf("update status=%d body=%s", updated.Code, updated.Body.String())
	}
	stale := request(http.MethodPost, "/api/v1/team/policy-templates/"+created.Template.ID, updateBody, token, "http://127.0.0.1")
	if stale.Code != http.StatusConflict || !strings.Contains(stale.Body.String(), "policy_template_changed") {
		t.Fatalf("stale status=%d body=%s", stale.Code, stale.Body.String())
	}
	deleted := request(http.MethodPost, "/api/v1/team/policy-templates/"+created.Template.ID,
		`{"action":"delete","expectedRevision":2,"name":"","enforced":false,"maxTrustLease":"","maxSessionDuration":"","allowedCapabilities":null}`, token, "http://127.0.0.1")
	if deleted.Code != http.StatusOK || !strings.Contains(deleted.Body.String(), `"deleted":true`) {
		t.Fatalf("delete status=%d body=%s", deleted.Code, deleted.Body.String())
	}
	policy, err := database.DeviceTrustPolicy(context.Background(), "template-boundary-host")
	if err != nil || policy.Configured || policy.Revision != 1 {
		t.Fatalf("template mutation changed device policy=%+v err=%v", policy, err)
	}
}
