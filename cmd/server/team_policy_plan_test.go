package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicy"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicyplan"
)

func teamHostPolicyPlanBody(t *testing.T, mode string, plan []byte, digest string, expected []store.DeviceTrustPolicyBatchTarget) string {
	t.Helper()
	body, err := json.Marshal(teamHostPolicyPlanRequest{
		Mode: mode, Plan: base64.RawURLEncoding.EncodeToString(plan), FileSHA256: digest, ExpectedRevisions: expected,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestTeamHostPolicyPlanExportsPreviewsAndRequiresManagedTwoPersonApply(t *testing.T) {
	database, directory, owner, token := newTrustMutationTest(t)
	instance, _, err := database.EnsureInstance(context.Background(), "Plan Test")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"plan-host-a", "plan-host-b"} {
		device := store.Device{ID: id, Name: id, Platform: "darwin", Version: "test", PublicKey: []byte("key-" + id)}
		if _, err := database.AuthorizeDevice(context.Background(), device, "", true); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Unix(1785000000, 0).UTC()
	privatePath := filepath.Join(t.TempDir(), "plan-policy-private.json")
	bundlePath := filepath.Join(t.TempDir(), "plan-policy-trust.json")
	if _, err := teampolicy.GenerateKeyPair(privatePath, bundlePath, now); err != nil {
		t.Fatal(err)
	}
	signer, err := teampolicy.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	authorizer := &storeAgentAuthorizer{database: database, logger: slog.Default(), teamPolicySigner: signer, teamPolicyTTL: teampolicy.DefaultPolicyTTL}
	hub := relay.NewWithAuthorizer("", authorizer)
	hub.SetTeamTrustPolicyProvider(authorizer)
	handler := teamHostPolicyPlanHandler(slog.Default(), database, hub, directory)
	path := "/api/v1/team-host-policy-plan"

	deniedExport := httptest.NewRecorder()
	handler(deniedExport, trustRequest(http.MethodGet, path, "", token, "127.0.0.7"))
	if deniedExport.Code != http.StatusPreconditionRequired || deniedExport.Header().Get("Content-Disposition") != "" {
		t.Fatalf("non-recent export status=%d headers=%v body=%s", deniedExport.Code, deniedExport.Header(), deniedExport.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(token, "127.0.0.7", identity.AuthenticationMethodPasskey); err != nil {
		t.Fatal(err)
	}
	queryExport := httptest.NewRecorder()
	handler(queryExport, trustRequest(http.MethodGet, path+"?unexpected=1", "", token, "127.0.0.7"))
	if queryExport.Code != http.StatusBadRequest || queryExport.Header().Get("Content-Disposition") != "" {
		t.Fatalf("query export status=%d headers=%v body=%s", queryExport.Code, queryExport.Header(), queryExport.Body.String())
	}
	exported := httptest.NewRecorder()
	handler(exported, trustRequest(http.MethodGet, path, "", token, "127.0.0.7"))
	if exported.Code != http.StatusOK || !strings.HasPrefix(exported.Header().Get("Content-Type"), teamHostPolicyPlanMediaType) ||
		!strings.Contains(exported.Header().Get("Content-Disposition"), "openfield-team-host-policy-plan.json") {
		t.Fatalf("export status=%d headers=%v body=%s", exported.Code, exported.Header(), exported.Body.String())
	}
	verification, err := teampolicyplan.Verify(exported.Body.Bytes())
	if err != nil || verification.TargetCount != 2 || verification.EnforcedCount != 0 || verification.InstanceID != instance.ID {
		t.Fatalf("export verification=%+v err=%v", verification, err)
	}
	digest := sha256.Sum256(exported.Body.Bytes())
	if got, want := exported.Header().Get("Content-Digest"), "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":"; got != want {
		t.Fatalf("content digest=%q", got)
	}

	plan, built, err := teampolicyplan.Build(instance.ID, []teampolicyplan.Policy{
		{DeviceID: "plan-host-b", Enforced: false, AllowedCapabilities: []string{}},
		{DeviceID: "plan-host-a", Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen", "control", "files"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	previewRecorder := httptest.NewRecorder()
	handler(previewRecorder, trustRequest(http.MethodPost, path, teamHostPolicyPlanBody(t, "preview", plan, built.FileSHA256, nil), token, "127.0.0.8"))
	if previewRecorder.Code != http.StatusOK || strings.Contains(previewRecorder.Body.String(), "signature") {
		t.Fatalf("preview status=%d body=%s", previewRecorder.Code, previewRecorder.Body.String())
	}
	var preview struct {
		Mode         string                   `json:"mode"`
		TargetCount  int                      `json:"targetCount"`
		ChangedCount int                      `json:"changedCount"`
		Results      []teamHostPolicyPlanItem `json:"results"`
	}
	if err := json.Unmarshal(previewRecorder.Body.Bytes(), &preview); err != nil || preview.Mode != "preview" ||
		preview.TargetCount != 2 || preview.ChangedCount != 1 || len(preview.Results) != 2 ||
		preview.Results[0].DeviceID != "plan-host-a" || preview.Results[0].PreviousRevision != 1 ||
		preview.Results[1].DeviceID != "plan-host-b" || preview.Results[1].PreviousRevision != 1 {
		t.Fatalf("preview=%+v err=%v body=%s", preview, err, previewRecorder.Body.String())
	}
	if policy, err := database.DeviceTrustPolicy(context.Background(), "plan-host-a"); err != nil || policy.Configured || policy.Revision != 1 {
		t.Fatalf("preview persisted policy=%+v err=%v", policy, err)
	}
	expected := make([]store.DeviceTrustPolicyBatchTarget, 0, len(preview.Results))
	for _, result := range preview.Results {
		expected = append(expected, store.DeviceTrustPolicyBatchTarget{DeviceID: result.DeviceID, ExpectedRevision: result.PreviousRevision})
	}
	reversed := append([]store.DeviceTrustPolicyBatchTarget(nil), expected...)
	reversed[0], reversed[1] = reversed[1], reversed[0]
	reversedApply := httptest.NewRecorder()
	handler(reversedApply, trustRequest(http.MethodPost, path, teamHostPolicyPlanBody(t, "apply", plan, built.FileSHA256, reversed), token, "127.0.0.8"))
	if reversedApply.Code != http.StatusBadRequest {
		t.Fatalf("reversed apply status=%d body=%s", reversedApply.Code, reversedApply.Body.String())
	}
	twoPersonRequired := httptest.NewRecorder()
	handler(twoPersonRequired, trustRequest(http.MethodPost, path, teamHostPolicyPlanBody(t, "apply", plan, built.FileSHA256, expected), token, "127.0.0.8"))
	if twoPersonRequired.Code != http.StatusPreconditionRequired || !strings.Contains(twoPersonRequired.Body.String(), "two_person_approval_required") {
		t.Fatalf("managed direct apply status=%d body=%s", twoPersonRequired.Code, twoPersonRequired.Body.String())
	}
	first, err := database.DeviceTrustPolicy(context.Background(), "plan-host-a")
	if err != nil || first.Configured || first.Revision != 1 {
		t.Fatalf("managed direct apply changed policy=%+v err=%v", first, err)
	}

	wrongInstancePlan, wrongInstanceVerification, err := teampolicyplan.Build("different-instance", []teampolicyplan.Policy{{DeviceID: "plan-host-a", AllowedCapabilities: []string{}}})
	if err != nil {
		t.Fatal(err)
	}
	wrongInstance := httptest.NewRecorder()
	handler(wrongInstance, trustRequest(http.MethodPost, path, teamHostPolicyPlanBody(t, "preview", wrongInstancePlan, wrongInstanceVerification.FileSHA256, nil), token, "127.0.0.8"))
	if wrongInstance.Code != http.StatusConflict {
		t.Fatalf("wrong instance status=%d body=%s", wrongInstance.Code, wrongInstance.Body.String())
	}
	wrongDigest := httptest.NewRecorder()
	handler(wrongDigest, trustRequest(http.MethodPost, path, teamHostPolicyPlanBody(t, "preview", plan, strings.Repeat("0", 64), nil), token, "127.0.0.8"))
	if wrongDigest.Code != http.StatusBadRequest {
		t.Fatalf("wrong digest status=%d body=%s", wrongDigest.Code, wrongDigest.Body.String())
	}

	events, err := database.ListAudit(context.Background(), 30)
	if err != nil {
		t.Fatal(err)
	}
	assertAuditOutcome(t, events, owner.UserID, "device.trust_policy.plan_export", "denied")
	assertAuditOutcome(t, events, owner.UserID, "device.trust_policy.plan_export", "success")
	assertAuditOutcome(t, events, owner.UserID, "device.trust_policy.plan_apply", "denied")
}
