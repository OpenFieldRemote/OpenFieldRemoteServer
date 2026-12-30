package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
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

func TestTeamHostPolicyRolloutAPIRequiresApprovedExactPlanAndOnlySchedules(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "rollout-api.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	instance, _, err := database.EnsureInstance(ctx, "Rollout API")
	if err != nil {
		t.Fatal(err)
	}
	ownerPassword, adminPassword := "rollout api owner password", "rollout api admin password"
	owner, _ := identity.DeriveOwnerCredential(ownerPassword)
	admin, _ := identity.DeriveCredential("user-rollout-api-admin", "rollout.api.admin", "Rollout Admin", "admin", adminPassword)
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, admin, false); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, admin})
	if err != nil {
		t.Fatal(err)
	}
	ownerIP, adminIP := "127.0.0.40", "127.0.0.41"
	ownerToken, _, _ := directory.AuthenticateUser(owner.Username, ownerPassword, ownerIP, "Owner")
	adminToken, _, _ := directory.AuthenticateUser(admin.Username, adminPassword, adminIP, "Admin")
	if _, err := directory.MarkRecentAuthentication(ownerToken, ownerIP, identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := directory.MarkRecentAuthentication(adminToken, adminIP, identity.AuthenticationMethodPasskey); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeDevice(ctx, store.Device{ID: "rollout-api-host", Name: "Rollout Host", Platform: "darwin", Version: "test", PublicKey: []byte("rollout-api-key")}, "", true); err != nil {
		t.Fatal(err)
	}
	privatePath, bundlePath := filepath.Join(t.TempDir(), "private.json"), filepath.Join(t.TempDir(), "trust.json")
	if _, err := teampolicy.GenerateKeyPair(privatePath, bundlePath, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	signer, err := teampolicy.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	authorizer := &storeAgentAuthorizer{database: database, logger: slog.Default(), teamPolicySigner: signer, teamPolicyTTL: teampolicy.DefaultPolicyTTL}
	hub := relay.NewWithAuthorizer("", authorizer)
	hub.SetTeamTrustPolicyProvider(authorizer)
	planHandler := teamHostPolicyPlanHandler(slog.Default(), database, hub, directory)
	approvalHandler := teamHostPolicyPlanApprovalHandler(slog.Default(), database, hub, directory)
	rolloutHandler := teamHostPolicyRolloutHandler(slog.Default(), database, hub, directory, teamHostPolicyPlanSignaturePolicy{})
	plan, verification, err := teampolicyplan.Build(instance.ID, []teampolicyplan.Policy{{DeviceID: "rollout-api-host", Enforced: true, MaxTrustLease: "8h", MaxSessionDuration: "30m", AllowedCapabilities: []string{"screen"}}})
	if err != nil {
		t.Fatal(err)
	}
	previewRecorder := httptest.NewRecorder()
	planHandler(previewRecorder, trustRequest(http.MethodPost, "/api/v1/team-host-policy-plan", teamHostPolicyPlanBody(t, "preview", plan, verification.FileSHA256, nil), ownerToken, ownerIP))
	var preview struct {
		Results []teamHostPolicyPlanItem `json:"results"`
	}
	if previewRecorder.Code != http.StatusOK || json.Unmarshal(previewRecorder.Body.Bytes(), &preview) != nil || len(preview.Results) != 1 {
		t.Fatalf("preview status=%d body=%s", previewRecorder.Code, previewRecorder.Body.String())
	}
	expected := []store.DeviceTrustPolicyBatchTarget{{DeviceID: "rollout-api-host", ExpectedRevision: preview.Results[0].PreviousRevision}}
	prepareRecorder := httptest.NewRecorder()
	approvalHandler(prepareRecorder, trustRequest(http.MethodPost, "/api/v1/team-host-policy-plan-approvals", teamHostPolicyPlanApprovalBody(t, "prepare", "", plan, verification.FileSHA256, expected), ownerToken, ownerIP))
	var prepared struct {
		Approval store.TeamHostPolicyPlanApproval `json:"approval"`
	}
	if prepareRecorder.Code != http.StatusOK || json.Unmarshal(prepareRecorder.Body.Bytes(), &prepared) != nil {
		t.Fatalf("prepare status=%d body=%s", prepareRecorder.Code, prepareRecorder.Body.String())
	}
	scheduledFor := time.Now().UTC().Truncate(time.Second).Add(time.Minute)
	pendingBody := rolloutRequestBody(t, "schedule", prepared.Approval.ID, "", scheduledFor, plan, verification.FileSHA256, expected)
	pendingRecorder := httptest.NewRecorder()
	rolloutHandler(pendingRecorder, trustRequest(http.MethodPost, "/api/v1/team-host-policy-rollouts", pendingBody, adminToken, adminIP))
	if pendingRecorder.Code != http.StatusConflict || !strings.Contains(pendingRecorder.Body.String(), "rollout_state_changed") {
		t.Fatalf("pending schedule status=%d body=%s", pendingRecorder.Code, pendingRecorder.Body.String())
	}
	approveRecorder := httptest.NewRecorder()
	approvalHandler(approveRecorder, trustRequest(http.MethodPost, "/api/v1/team-host-policy-plan-approvals", teamHostPolicyPlanApprovalBody(t, "approve", prepared.Approval.ID, plan, verification.FileSHA256, expected), adminToken, adminIP))
	if approveRecorder.Code != http.StatusOK {
		t.Fatalf("approve status=%d body=%s", approveRecorder.Code, approveRecorder.Body.String())
	}
	scheduleRecorder := httptest.NewRecorder()
	rolloutHandler(scheduleRecorder, trustRequest(http.MethodPost, "/api/v1/team-host-policy-rollouts", pendingBody, adminToken, adminIP))
	var scheduled struct {
		SchemaVersion int                         `json:"schemaVersion"`
		Mode          string                      `json:"mode"`
		Rollout       store.TeamHostPolicyRollout `json:"rollout"`
	}
	if scheduleRecorder.Code != http.StatusCreated || json.Unmarshal(scheduleRecorder.Body.Bytes(), &scheduled) != nil || scheduled.SchemaVersion != 1 || scheduled.Mode != "schedule" || scheduled.Rollout.Status != "scheduled" {
		t.Fatalf("schedule status=%d parsed=%+v body=%s", scheduleRecorder.Code, scheduled, scheduleRecorder.Body.String())
	}
	policy, err := database.DeviceTrustPolicy(ctx, "rollout-api-host")
	if err != nil || policy.Configured || policy.Revision != 1 {
		t.Fatalf("schedule mutated policy=%+v err=%v", policy, err)
	}
	listRecorder := httptest.NewRecorder()
	rolloutHandler(listRecorder, trustRequest(http.MethodGet, "/api/v1/team-host-policy-rollouts", "", ownerToken, ownerIP))
	if listRecorder.Code != http.StatusOK || !strings.Contains(listRecorder.Body.String(), scheduled.Rollout.ID) || strings.Contains(listRecorder.Body.String(), "rollout-api-host") {
		t.Fatalf("list status=%d body=%s", listRecorder.Code, listRecorder.Body.String())
	}
	cancelRecorder := httptest.NewRecorder()
	rolloutHandler(cancelRecorder, trustRequest(http.MethodPost, "/api/v1/team-host-policy-rollouts", rolloutRequestBody(t, "cancel", "", scheduled.Rollout.ID, time.Time{}, nil, "", nil), ownerToken, ownerIP))
	if cancelRecorder.Code != http.StatusOK || !strings.Contains(cancelRecorder.Body.String(), `"status":"cancelled"`) {
		t.Fatalf("cancel status=%d body=%s", cancelRecorder.Code, cancelRecorder.Body.String())
	}
	unknown := httptest.NewRecorder()
	rolloutHandler(unknown, trustRequest(http.MethodPost, "/api/v1/team-host-policy-rollouts", `{"mode":"cancel","rolloutId":"`+scheduled.Rollout.ID+`","extra":true}`, ownerToken, ownerIP))
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown status=%d body=%s", unknown.Code, unknown.Body.String())
	}
}

func rolloutRequestBody(t *testing.T, mode, approvalID, rolloutID string, scheduledFor time.Time, plan []byte, digest string, expected []store.DeviceTrustPolicyBatchTarget) string {
	t.Helper()
	request := teamHostPolicyRolloutRequest{Mode: mode, ApprovalID: approvalID, RolloutID: rolloutID, FileSHA256: digest, ExpectedRevisions: expected}
	if !scheduledFor.IsZero() {
		request.ScheduledFor = scheduledFor.Format(time.RFC3339)
	}
	if len(plan) != 0 {
		request.Plan = base64.RawURLEncoding.EncodeToString(plan)
	}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

type rolloutWorkerStore struct {
	transitions []store.TeamHostPolicyRolloutTransition
	pending     map[string][]string
	attempts    []bool
	audits      []store.AuditEvent
}

func (fixture *rolloutWorkerStore) ProcessDueTeamHostPolicyRollouts(context.Context, int) ([]store.TeamHostPolicyRolloutTransition, error) {
	result := fixture.transitions
	fixture.transitions = nil
	return result, nil
}
func (fixture *rolloutWorkerStore) PendingTeamHostPolicyRolloutDeliveries(context.Context, int) (map[string][]string, error) {
	return fixture.pending, nil
}
func (fixture *rolloutWorkerStore) RecordTeamHostPolicyRolloutDelivery(_ context.Context, id string, completed bool) (store.TeamHostPolicyRollout, error) {
	fixture.attempts = append(fixture.attempts, completed)
	if completed {
		delete(fixture.pending, id)
	}
	return store.TeamHostPolicyRollout{ID: id}, nil
}
func (fixture *rolloutWorkerStore) RecordAudit(_ context.Context, event store.AuditEvent) error {
	fixture.audits = append(fixture.audits, event)
	return nil
}

type rolloutWorkerPusher struct{ failures map[string]error }

func (fixture *rolloutWorkerPusher) PushTeamTrustPolicy(_ context.Context, id string) error {
	return fixture.failures[id]
}

func TestTeamHostPolicyRolloutWorkerRetriesTransientDeliveryAndAcceptsOffline(t *testing.T) {
	rollout := store.TeamHostPolicyRollout{ID: "policy-rollout-abcdefghijklmnop", ApprovalID: "policy-approval-abcdefghijklmnop", Status: "applied", ScheduledBy: "owner", DeliveryStatus: "pending"}
	database := &rolloutWorkerStore{transitions: []store.TeamHostPolicyRolloutTransition{{Rollout: rollout, Approval: store.TeamHostPolicyPlanApproval{ID: rollout.ApprovalID}, Results: []store.DeviceTrustPolicyBatchResult{{DeviceID: "online"}}}}, pending: map[string][]string{rollout.ID: {"offline", "transient"}}}
	pusher := &rolloutWorkerPusher{failures: map[string]error{"offline": relay.ErrDeviceOffline, "transient": errors.New("signer unavailable")}}
	worker := &teamHostPolicyRolloutWorker{database: database, pusher: pusher, logger: slog.Default()}
	worker.runOnce(context.Background())
	if len(database.attempts) != 1 || database.attempts[0] || len(database.audits) != 2 {
		t.Fatalf("attempts=%v audits=%+v", database.attempts, database.audits)
	}
	delete(pusher.failures, "transient")
	worker.runOnce(context.Background())
	if len(database.attempts) != 2 || !database.attempts[1] || len(database.pending) != 0 {
		t.Fatalf("attempts=%v pending=%+v", database.attempts, database.pending)
	}
}
