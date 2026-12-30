package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicyplan"
)

func TestTeamHostPolicyRolloutAgentEvidenceHandlerExportsMatchedAndMissingTargets(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "rollout-agent-evidence.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	instance, _, err := database.EnsureInstance(ctx, "Rollout Agent Evidence Test")
	if err != nil {
		t.Fatal(err)
	}
	ownerPassword, adminPassword := "rollout evidence owner password", "rollout evidence admin password"
	owner, _ := identity.DeriveOwnerCredential(ownerPassword)
	admin, _ := identity.DeriveCredential("user-rollout-evidence-admin", "rollout.evidence.admin", "Rollout Evidence Admin", "admin", adminPassword)
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, admin, false); err != nil {
		t.Fatal(err)
	}
	agentPublicKey, agentPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	deviceIDs := []string{"rollout-evidence-handler-a", "rollout-evidence-handler-b"}
	for _, deviceID := range deviceIDs {
		if _, err := database.AuthorizeDevice(ctx, store.Device{ID: deviceID, Name: deviceID, Platform: "linux", Version: "test", PublicKey: agentPublicKey}, "", true); err != nil {
			t.Fatal(err)
		}
	}
	policies := []teampolicyplan.Policy{
		{DeviceID: deviceIDs[0], Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen"}},
		{DeviceID: deviceIDs[1], Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen"}},
	}
	_, plan, err := teampolicyplan.Build(instance.ID, policies)
	if err != nil {
		t.Fatal(err)
	}
	targets := make([]store.DeviceTrustPolicyPlanTarget, len(policies))
	for index, policy := range policies {
		targets[index] = store.DeviceTrustPolicyPlanTarget{Policy: store.DeviceTrustPolicyPlanEntry{DeviceID: policy.DeviceID,
			Enforced: policy.Enforced, MaxTrustLease: policy.MaxTrustLease, MaxSessionDuration: policy.MaxSessionDuration,
			AllowedCapabilities: policy.AllowedCapabilities}, ExpectedRevision: 1}
	}
	approval, _, err := database.PrepareTeamHostPolicyPlanApproval(ctx, plan.FileSHA256, plan.PoliciesSHA256, targets, owner.UserID, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ApproveTeamHostPolicyPlanApproval(ctx, approval.ID, plan.FileSHA256, plan.PoliciesSHA256, targets, admin.UserID); err != nil {
		t.Fatal(err)
	}
	rollout, err := database.ScheduleTeamHostPolicyRollout(ctx, approval.ID, plan.FileSHA256, plan.PoliciesSHA256, targets, admin.UserID, time.Now().UTC().Truncate(time.Second).Add(store.MinTeamHostPolicyRolloutDelay+time.Second))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(7 * time.Second)
	for {
		transitions, err := database.ProcessDueTeamHostPolicyRollouts(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(transitions) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("rollout did not become due")
		}
		time.Sleep(100 * time.Millisecond)
	}
	now := time.Now().UTC().Truncate(time.Second)
	policyDigest := sha256.Sum256([]byte("handler-rollout-agent-evidence-policy-key"))
	keyID := "ed25519-" + base64.RawURLEncoding.EncodeToString(policyDigest[:])
	ack := protocol.TeamTrustPolicyAck{Version: 2, DeviceID: deviceIDs[0], Revision: 2, PolicyKeyID: keyID,
		PolicyExpiresAt: now.Add(time.Hour).Unix(), EffectiveMaxTrustLease: "7d", EffectiveMaxSessionDuration: "1h",
		EffectiveCapabilities: []string{"screen"}, State: "enforced", AcceptedAt: now.Unix()}
	if changed, err := database.RecordDeviceTrustPolicyReceipt(ctx, store.DeviceTrustPolicyReceipt{DeviceID: ack.DeviceID,
		PolicyKeyID: ack.PolicyKeyID, Revision: ack.Revision, PolicyExpiresAt: time.Unix(ack.PolicyExpiresAt, 0).UTC(),
		State: ack.State, EffectiveMaxTrustLease: ack.EffectiveMaxTrustLease, PolicyVersion: ack.Version,
		EffectiveMaxSessionDuration: ack.EffectiveMaxSessionDuration, EffectiveCapabilities: ack.EffectiveCapabilities,
		AcceptedAt: now, AgentPublicKey: agentPublicKey, AgentSignature: ed25519.Sign(agentPrivateKey, protocol.TeamTrustPolicyAckPayload(ack))}); err != nil || !changed {
		t.Fatalf("receipt changed=%v err=%v", changed, err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, admin})
	if err != nil {
		t.Fatal(err)
	}
	remoteIP := "127.0.0.43"
	token, _, err := directory.AuthenticateUser(owner.Username, ownerPassword, remoteIP, "Rollout Evidence Owner")
	if err != nil {
		t.Fatal(err)
	}
	keyDirectory := t.TempDir()
	privatePath, publicPath := filepath.Join(keyDirectory, "audit-signing.json"), filepath.Join(keyDirectory, "audit-trust.json")
	if _, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, now); err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := auditexport.ReadTrustKey(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	handler := teamHostPolicyRolloutAgentEvidenceHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), directory, database, signer)
	request := func(path string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler(response, trustRequest(http.MethodGet, path, "", token, remoteIP))
		return response
	}
	listed := request("/api/v1/team-host-policy-rollout-agent-evidence-bundles")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), rollout.ID) || !strings.Contains(listed.Body.String(), `"matchedCount":1`) ||
		!strings.Contains(listed.Body.String(), `"missingCount":1`) || strings.Contains(listed.Body.String(), deviceIDs[0]) {
		t.Fatalf("list status=%d body=%s", listed.Code, listed.Body.String())
	}
	if response := request("/api/v1/team-host-policy-rollout-agent-evidence-bundles?rolloutId=" + rollout.ID); response.Code != http.StatusPreconditionRequired {
		t.Fatalf("non-recent status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(token, remoteIP, identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	exported := request("/api/v1/team-host-policy-rollout-agent-evidence-bundles?rolloutId=" + rollout.ID)
	if exported.Code != http.StatusOK || exported.Header().Get("X-OpenField-Agent-Evidence-Matched") != "1" ||
		exported.Header().Get("X-OpenField-Agent-Evidence-Missing") != "1" ||
		exported.Header().Get("X-OpenField-Evidence-Scope") != "point-in-time-rollout-agent-acceptance" {
		t.Fatalf("export status=%d headers=%v body=%s", exported.Code, exported.Header(), exported.Body.String())
	}
	agentFingerprintDigest := sha256.Sum256(agentPublicKey)
	agentFingerprint := "SHA256:" + base64.RawURLEncoding.EncodeToString(agentFingerprintDigest[:])
	verified, err := auditexport.VerifyRolloutAgentEvidence(exported.Body.Bytes(), exported.Header().Get("Content-Digest"),
		[]auditexport.TrustKey{trust}, map[string]string{deviceIDs[0]: agentFingerprint})
	if err != nil || verified.RolloutID != rollout.ID || verified.MatchedCount != 1 || verified.MissingCount != 1 ||
		verified.AgentKeysIndependentlyPinned != 1 || verified.AllTargetsMatched || verified.CurrentComplianceProven || verified.DeliveryEvidenceIncluded {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	events, err := database.ListAudit(ctx, 1)
	if err != nil || len(events) != 1 || events[0].Action != "device.trust_policy.rollout.agent_evidence_export" || events[0].TargetID != rollout.ID {
		t.Fatalf("events=%+v err=%v", events, err)
	}
}
