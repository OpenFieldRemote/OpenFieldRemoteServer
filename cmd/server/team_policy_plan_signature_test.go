package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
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

func signedTeamHostPolicyPlanBody(t *testing.T, mode, approvalID string, plan, signature []byte, digest string, expected []store.DeviceTrustPolicyBatchTarget) string {
	t.Helper()
	if mode == "preview" {
		body, err := json.Marshal(teamHostPolicyPlanRequest{
			Mode: mode, Plan: base64.RawURLEncoding.EncodeToString(plan), Signature: base64.RawURLEncoding.EncodeToString(signature), FileSHA256: digest,
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	request := teamHostPolicyPlanApprovalRequest{
		Mode: mode, ApprovalID: approvalID, Plan: base64.RawURLEncoding.EncodeToString(plan),
		Signature: base64.RawURLEncoding.EncodeToString(signature), FileSHA256: digest, ExpectedRevisions: expected,
	}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestTeamHostPolicyPlanSignaturePolicyFailsClosedAndBindsApproval(t *testing.T) {
	ctx := context.Background()
	database, _, owner, _ := newTrustMutationTest(t)
	admin, err := identity.DeriveCredential("user-signed-plan-admin", "signed.plan.admin", "Signed Plan Admin", "admin", "signed plan admin password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, admin, false); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, admin})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := directory.AuthenticateUser(owner.Username, "trust mutation owner password", "127.0.0.1", "Owner")
	if err != nil {
		t.Fatal(err)
	}
	adminToken, _, err := directory.AuthenticateUser(admin.Username, "signed plan admin password", "127.0.0.2", "Admin")
	if err != nil {
		t.Fatal(err)
	}
	instance, _, err := database.EnsureInstance(ctx, "Signed Plan")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeDevice(ctx, store.Device{ID: "signed-plan-host", Name: "Signed", Platform: "linux", Version: "test", PublicKey: []byte("signed-plan-key")}, "", true); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	runtimePrivate := filepath.Join(t.TempDir(), "runtime-private.json")
	runtimePublic := filepath.Join(t.TempDir(), "runtime-public.json")
	if _, err := teampolicy.GenerateKeyPair(runtimePrivate, runtimePublic, now); err != nil {
		t.Fatal(err)
	}
	runtimeSigner, _ := teampolicy.LoadSigner(runtimePrivate)
	authorizer := &storeAgentAuthorizer{database: database, logger: slog.Default(), teamPolicySigner: runtimeSigner, teamPolicyTTL: time.Hour}
	hub := relay.NewWithAuthorizer("", authorizer)
	hub.SetTeamTrustPolicyProvider(authorizer)

	planPrivate := filepath.Join(t.TempDir(), "plan-private.json")
	planPublic := filepath.Join(t.TempDir(), "plan-public.json")
	if _, err := teampolicyplan.GenerateSignatureKeyPair(planPrivate, planPublic, now); err != nil {
		t.Fatal(err)
	}
	planSigner, _ := teampolicyplan.LoadSignatureSigner(planPrivate)
	trusted, _ := teampolicyplan.ReadSignatureTrustKey(planPublic)
	policy := teamHostPolicyPlanSignaturePolicy{trusted: []teampolicyplan.SignatureTrustKey{trusted}, now: func() time.Time { return now }}
	plan, verification, err := teampolicyplan.Build(instance.ID, []teampolicyplan.Policy{{
		DeviceID: "signed-plan-host", Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen", "control"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	signature, authentication, err := planSigner.Sign(plan, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	planHandler := teamHostPolicyPlanHandler(slog.Default(), database, hub, directory, policy)
	approvalHandler := teamHostPolicyPlanApprovalHandler(slog.Default(), database, hub, directory, policy)

	missingRequest := teamHostPolicyPlanBody(t, "preview", plan, verification.FileSHA256, nil)
	missing := httptest.NewRecorder()
	planHandler(missing, trustRequest(http.MethodPost, "/api/v1/team-host-policy-plan", missingRequest, token, "127.0.0.1"))
	if missing.Code != http.StatusPreconditionRequired || !strings.Contains(missing.Body.String(), "plan_signature_required") {
		t.Fatalf("missing signature status=%d body=%s", missing.Code, missing.Body.String())
	}

	previewBody := signedTeamHostPolicyPlanBody(t, "preview", "", plan, signature, verification.FileSHA256, nil)
	preview := httptest.NewRecorder()
	planHandler(preview, trustRequest(http.MethodPost, "/api/v1/team-host-policy-plan", previewBody, token, "127.0.0.1"))
	var previewPayload struct {
		Authentication teampolicyplan.SignatureAuthentication `json:"authentication"`
		Results        []teamHostPolicyPlanItem               `json:"results"`
	}
	if preview.Code != http.StatusOK || json.Unmarshal(preview.Body.Bytes(), &previewPayload) != nil || len(previewPayload.Results) != 1 ||
		previewPayload.Authentication != authentication {
		t.Fatalf("signed preview status=%d parsed=%+v body=%s", preview.Code, previewPayload, preview.Body.String())
	}
	expected := []store.DeviceTrustPolicyBatchTarget{{DeviceID: "signed-plan-host", ExpectedRevision: previewPayload.Results[0].PreviousRevision}}
	if _, err := directory.MarkRecentAuthentication(token, "127.0.0.1", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	prepare := httptest.NewRecorder()
	approvalHandler(prepare, trustRequest(http.MethodPost, "/api/v1/team-host-policy-plan-approvals",
		signedTeamHostPolicyPlanBody(t, "prepare", "", plan, signature, verification.FileSHA256, expected), token, "127.0.0.1"))
	var prepared struct {
		Approval store.TeamHostPolicyPlanApproval `json:"approval"`
	}
	if prepare.Code != http.StatusOK || json.Unmarshal(prepare.Body.Bytes(), &prepared) != nil ||
		prepared.Approval.SignatureSHA256 != authentication.SignatureSHA256 || prepared.Approval.SigningKeyID != authentication.SigningKeyID ||
		prepared.Approval.SignatureExpiresAt == nil || !prepared.Approval.SignatureExpiresAt.Equal(authentication.ExpiresAt) {
		t.Fatalf("signed prepare status=%d parsed=%+v body=%s", prepare.Code, prepared, prepare.Body.String())
	}

	secondSignature, _, err := planSigner.Sign(plan, now.Add(time.Second), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := directory.MarkRecentAuthentication(adminToken, "127.0.0.2", identity.AuthenticationMethodPasskey); err != nil {
		t.Fatal(err)
	}
	swapped := httptest.NewRecorder()
	approvalHandler(swapped, trustRequest(http.MethodPost, "/api/v1/team-host-policy-plan-approvals",
		signedTeamHostPolicyPlanBody(t, "approve", prepared.Approval.ID, plan, secondSignature, verification.FileSHA256, expected), adminToken, "127.0.0.2"))
	if swapped.Code != http.StatusBadRequest || !strings.Contains(swapped.Body.String(), "binding is invalid") {
		t.Fatalf("swapped signature status=%d body=%s", swapped.Code, swapped.Body.String())
	}

	shortSignature, _, err := planSigner.Sign(plan, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	shortPrepare := httptest.NewRecorder()
	approvalHandler(shortPrepare, trustRequest(http.MethodPost, "/api/v1/team-host-policy-plan-approvals",
		signedTeamHostPolicyPlanBody(t, "prepare", "", plan, shortSignature, verification.FileSHA256, expected), token, "127.0.0.1"))
	if shortPrepare.Code != http.StatusUnprocessableEntity || !strings.Contains(shortPrepare.Body.String(), "plan_signature_lifetime_too_short") {
		t.Fatalf("short signature status=%d body=%s", shortPrepare.Code, shortPrepare.Body.String())
	}
}

func TestTeamHostPolicyPlanSignaturePolicyRejectsWrongKeyExpiryAndUnexpectedEvidence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	plan, verification, err := teampolicyplan.Build("signature-errors", []teampolicyplan.Policy{{DeviceID: "host", AllowedCapabilities: []string{}}})
	if err != nil {
		t.Fatal(err)
	}
	privateOne := filepath.Join(t.TempDir(), "one-private.json")
	publicOne := filepath.Join(t.TempDir(), "one-public.json")
	if _, err := teampolicyplan.GenerateSignatureKeyPair(privateOne, publicOne, now); err != nil {
		t.Fatal(err)
	}
	signer, _ := teampolicyplan.LoadSignatureSigner(privateOne)
	signature, _, _ := signer.Sign(plan, now, time.Hour)
	privateTwo := filepath.Join(t.TempDir(), "two-private.json")
	publicTwo := filepath.Join(t.TempDir(), "two-public.json")
	if _, err := teampolicyplan.GenerateSignatureKeyPair(privateTwo, publicTwo, now); err != nil {
		t.Fatal(err)
	}
	wrongKey, _ := teampolicyplan.ReadSignatureTrustKey(publicTwo)
	encoded := base64.RawURLEncoding.EncodeToString(signature)
	if _, err := (teamHostPolicyPlanSignaturePolicy{trusted: []teampolicyplan.SignatureTrustKey{wrongKey}, now: func() time.Time { return now }}).verify(plan, encoded); err != teampolicyplan.ErrUntrustedSignatureKey {
		t.Fatalf("wrong key err=%v", err)
	}
	trusted, _ := teampolicyplan.ReadSignatureTrustKey(publicOne)
	if _, err := (teamHostPolicyPlanSignaturePolicy{trusted: []teampolicyplan.SignatureTrustKey{trusted}, now: func() time.Time { return now.Add(time.Hour) }}).verify(plan, encoded); err != teampolicyplan.ErrSignatureExpired {
		t.Fatalf("expired err=%v", err)
	}
	if _, err := (teamHostPolicyPlanSignaturePolicy{}).verify(plan, encoded); err != errTeamHostPolicyPlanSignatureUnexpected {
		t.Fatalf("unexpected signature err=%v", err)
	}
	if _, err := (teamHostPolicyPlanSignaturePolicy{trusted: []teampolicyplan.SignatureTrustKey{trusted}}).verify(plan, "not+base64"); err != teampolicyplan.ErrInvalidSignature {
		t.Fatalf("invalid encoding err=%v", err)
	}
	if verification.FileSHA256 == "" {
		t.Fatal("plan fixture was not verified")
	}

	pathList := publicOne + string(os.PathListSeparator) + publicTwo
	loaded, err := loadTeamHostPolicyPlanSignaturePolicy(pathList)
	if err != nil || !loaded.Enabled() || len(loaded.trusted) != 2 || loaded.publicConfig().Required != true || len(loaded.publicConfig().TrustedKeyIDs) != 2 {
		t.Fatalf("loaded=%+v config=%+v err=%v", loaded, loaded.publicConfig(), err)
	}
	if _, err := loadTeamHostPolicyPlanSignaturePolicy(publicOne + string(os.PathListSeparator) + publicOne); err == nil {
		t.Fatal("duplicate startup trust key was accepted")
	}
}
