package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

func TestTeamHostPolicyRolloutSurvivesRestartAndAppliesAtomically(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rollout.db")
	database, ownerID, adminID, targets, fileSHA256, policiesSHA256, now := rolloutFixture(t, path)
	approval, _, err := database.PrepareTeamHostPolicyPlanApproval(ctx, fileSHA256, policiesSHA256, targets, ownerID, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ApproveTeamHostPolicyPlanApproval(ctx, approval.ID, fileSHA256, policiesSHA256, targets, adminID); err != nil {
		t.Fatal(err)
	}
	scheduledFor := now.Add(time.Minute)
	rollout, err := database.ScheduleTeamHostPolicyRollout(ctx, approval.ID, fileSHA256, policiesSHA256, targets, adminID, scheduledFor)
	if err != nil || rollout.Status != "scheduled" || rollout.DeliveryStatus != "not_ready" || rollout.TargetCount != 2 {
		t.Fatalf("rollout=%+v err=%v", rollout, err)
	}
	if transitions, err := database.ProcessDueTeamHostPolicyRollouts(ctx, 8); err != nil || len(transitions) != 0 {
		t.Fatalf("early transitions=%+v err=%v", transitions, err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	database, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now = scheduledFor
	database.now = func() time.Time { return now }
	transitions, err := database.ProcessDueTeamHostPolicyRollouts(ctx, 8)
	if err != nil || len(transitions) != 1 || transitions[0].Rollout.Status != "applied" || transitions[0].Approval.Status != "applied" || len(transitions[0].Results) != 2 {
		t.Fatalf("transitions=%+v err=%v", transitions, err)
	}
	for _, target := range targets {
		policy, err := database.DeviceTrustPolicy(ctx, target.Policy.DeviceID)
		if err != nil || policy.Revision != 2 || policy.UpdatedBy != adminID {
			t.Fatalf("device=%s policy=%+v err=%v", target.Policy.DeviceID, policy, err)
		}
	}
	pending, err := database.PendingTeamHostPolicyRolloutDeliveries(ctx, 8)
	if err != nil || len(pending[rollout.ID]) != 2 {
		t.Fatalf("pending=%+v err=%v", pending, err)
	}
	retrying, err := database.RecordTeamHostPolicyRolloutDelivery(ctx, rollout.ID, false)
	if err != nil || retrying.DeliveryAttempts != 1 || retrying.DeliveryStatus != "pending" || retrying.LastDeliveryAt == nil {
		t.Fatalf("retrying=%+v err=%v", retrying, err)
	}
	delivered, err := database.RecordTeamHostPolicyRolloutDelivery(ctx, rollout.ID, true)
	if err != nil || delivered.DeliveryAttempts != 2 || delivered.DeliveryStatus != "completed" || delivered.DeliveredAt == nil {
		t.Fatalf("delivered=%+v err=%v", delivered, err)
	}
	if pending, err := database.PendingTeamHostPolicyRolloutDeliveries(ctx, 8); err != nil || len(pending) != 0 {
		t.Fatalf("pending after completion=%+v err=%v", pending, err)
	}
}

func TestTeamHostPolicyRolloutAgentEvidenceUsesPersistedResultsAndHistoricalRevision(t *testing.T) {
	ctx := context.Background()
	database, ownerID, adminID, targets, fileSHA256, policiesSHA256, now := rolloutFixture(t, filepath.Join(t.TempDir(), "agent-evidence.db"))
	defer database.Close()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range targets {
		if _, err := database.db.ExecContext(ctx, `UPDATE devices SET public_key=? WHERE id=?`, publicKey, target.Policy.DeviceID); err != nil {
			t.Fatal(err)
		}
	}
	approval, _, err := database.PrepareTeamHostPolicyPlanApproval(ctx, fileSHA256, policiesSHA256, targets, ownerID, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ApproveTeamHostPolicyPlanApproval(ctx, approval.ID, fileSHA256, policiesSHA256, targets, adminID); err != nil {
		t.Fatal(err)
	}
	rollout, err := database.ScheduleTeamHostPolicyRollout(ctx, approval.ID, fileSHA256, policiesSHA256, targets, adminID, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	database.now = func() time.Time { return now }
	if transitions, err := database.ProcessDueTeamHostPolicyRollouts(ctx, 1); err != nil || len(transitions) != 1 {
		t.Fatalf("transitions=%+v err=%v", transitions, err)
	}
	digest := sha256.Sum256([]byte("rollout-agent-evidence-policy-key"))
	policyKeyID := "ed25519-" + base64.RawURLEncoding.EncodeToString(digest[:])
	record := func(revision int64, acceptedAt time.Time) {
		ack := protocol.TeamTrustPolicyAck{Version: 2, DeviceID: targets[0].Policy.DeviceID, Revision: revision,
			PolicyKeyID: policyKeyID, PolicyExpiresAt: acceptedAt.Add(time.Hour).Unix(), EffectiveMaxTrustLease: "8h",
			EffectiveMaxSessionDuration: "30m", EffectiveCapabilities: []string{"screen"}, State: "enforced", AcceptedAt: acceptedAt.Unix()}
		receipt := DeviceTrustPolicyReceipt{DeviceID: ack.DeviceID, PolicyKeyID: ack.PolicyKeyID, Revision: ack.Revision,
			PolicyExpiresAt: time.Unix(ack.PolicyExpiresAt, 0).UTC(), State: ack.State, EffectiveMaxTrustLease: ack.EffectiveMaxTrustLease,
			PolicyVersion: ack.Version, EffectiveMaxSessionDuration: ack.EffectiveMaxSessionDuration,
			EffectiveCapabilities: append([]string(nil), ack.EffectiveCapabilities...), AcceptedAt: acceptedAt,
			AgentPublicKey: publicKey, AgentSignature: ed25519.Sign(privateKey, protocol.TeamTrustPolicyAckPayload(ack))}
		if changed, err := database.RecordDeviceTrustPolicyReceipt(ctx, receipt); err != nil || !changed {
			t.Fatalf("record revision %d changed=%v err=%v", revision, changed, err)
		}
	}
	now = now.Add(2 * time.Second)
	database.now = func() time.Time { return now }
	record(2, now.Add(-time.Second))
	record(3, now)
	receipts, err := database.ListDeviceTrustPolicyReceipts(ctx, targets[0].Policy.DeviceID, 32)
	if err != nil || len(receipts) != 2 || receipts[0].Revision != 3 || receipts[1].Revision != 2 {
		t.Fatalf("historical receipts=%+v err=%v", receipts, err)
	}
	evidence, err := database.GetTeamHostPolicyRolloutAgentEvidence(ctx, rollout.ID)
	if err != nil || len(evidence.Targets) != 2 || evidence.Targets[0].EvidenceStatus != "matched" ||
		evidence.Targets[0].EvidenceTiming != "post_rollout_acceptance" || evidence.Targets[0].Receipt == nil ||
		evidence.Targets[0].Receipt.Revision != 2 || evidence.Targets[1].EvidenceStatus != "missing" {
		t.Fatalf("evidence=%+v err=%v", evidence, err)
	}
}

func TestTeamHostPolicyRolloutStaleRevisionFailsWithoutPartialWrite(t *testing.T) {
	ctx := context.Background()
	database, ownerID, adminID, targets, fileSHA256, policiesSHA256, now := rolloutFixture(t, filepath.Join(t.TempDir(), "stale.db"))
	defer database.Close()
	approval, _, err := database.PrepareTeamHostPolicyPlanApproval(ctx, fileSHA256, policiesSHA256, targets, ownerID, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ApproveTeamHostPolicyPlanApproval(ctx, approval.ID, fileSHA256, policiesSHA256, targets, adminID); err != nil {
		t.Fatal(err)
	}
	rollout, err := database.ScheduleTeamHostPolicyRollout(ctx, approval.ID, fileSHA256, policiesSHA256, targets, adminID, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.ApplyApprovedTeamHostPolicyPlan(ctx, approval.ID, fileSHA256, policiesSHA256, targets, adminID); !errors.Is(err, ErrTeamHostPolicyPlanApprovalState) {
		t.Fatalf("immediate apply while scheduled err=%v", err)
	}
	if _, changed, err := database.UpdateDeviceTrustPolicy(ctx, targets[1].Policy.DeviceID, ownerID, true, "7d", DevicePolicyCeilings{MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen"}}); err != nil || !changed {
		t.Fatalf("concurrent change=%v err=%v", changed, err)
	}
	now = now.Add(time.Minute)
	database.now = func() time.Time { return now }
	transitions, err := database.ProcessDueTeamHostPolicyRollouts(ctx, 8)
	if err != nil || len(transitions) != 1 || transitions[0].Rollout.ID != rollout.ID || transitions[0].Rollout.Status != "failed" || transitions[0].Rollout.FailureCode != "stale_revision" || transitions[0].Approval.Status != "superseded" {
		t.Fatalf("transitions=%+v err=%v", transitions, err)
	}
	first, err := database.DeviceTrustPolicy(ctx, targets[0].Policy.DeviceID)
	if err != nil || first.Configured || first.Revision != 1 {
		t.Fatalf("first policy partially changed=%+v err=%v", first, err)
	}
	if _, err := database.RecordTeamHostPolicyRolloutDelivery(ctx, rollout.ID, true); !errors.Is(err, ErrTeamHostPolicyRolloutState) {
		t.Fatalf("failed rollout delivery err=%v", err)
	}
}

func TestTeamHostPolicyRolloutBindingWindowAndCancellation(t *testing.T) {
	ctx := context.Background()
	database, ownerID, adminID, targets, fileSHA256, policiesSHA256, now := rolloutFixture(t, filepath.Join(t.TempDir(), "cancel.db"))
	defer database.Close()
	approval, _, _ := database.PrepareTeamHostPolicyPlanApproval(ctx, fileSHA256, policiesSHA256, targets, ownerID, 15*time.Minute)
	if _, err := database.ScheduleTeamHostPolicyRollout(ctx, approval.ID, fileSHA256, policiesSHA256, targets, adminID, now.Add(time.Minute)); !errors.Is(err, ErrTeamHostPolicyPlanApprovalState) {
		t.Fatalf("pending schedule err=%v", err)
	}
	if _, err := database.ApproveTeamHostPolicyPlanApproval(ctx, approval.ID, fileSHA256, policiesSHA256, targets, adminID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ScheduleTeamHostPolicyRollout(ctx, approval.ID, fileSHA256, policiesSHA256, targets, adminID, now.Add(4*time.Second)); !errors.Is(err, ErrTeamHostPolicyRolloutHorizon) {
		t.Fatalf("short horizon err=%v", err)
	}
	if _, err := database.ScheduleTeamHostPolicyRollout(ctx, approval.ID, strings.Repeat("0", 64), policiesSHA256, targets, adminID, now.Add(time.Minute)); !errors.Is(err, ErrTeamHostPolicyRollout) {
		t.Fatalf("wrong binding err=%v", err)
	}
	rollout, err := database.ScheduleTeamHostPolicyRollout(ctx, approval.ID, fileSHA256, policiesSHA256, targets, adminID, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ScheduleTeamHostPolicyRollout(ctx, approval.ID, fileSHA256, policiesSHA256, targets, adminID, now.Add(2*time.Minute)); !errors.Is(err, ErrTeamHostPolicyRolloutState) {
		t.Fatalf("duplicate schedule err=%v", err)
	}
	cancelled, err := database.CancelTeamHostPolicyRollout(ctx, rollout.ID, ownerID)
	if err != nil || cancelled.Status != "cancelled" || cancelled.CompletedAt == nil {
		t.Fatalf("cancelled=%+v err=%v", cancelled, err)
	}
	loaded, err := database.GetTeamHostPolicyPlanApproval(ctx, approval.ID)
	if err != nil || loaded.Status != "cancelled" || loaded.CancelledBy != ownerID {
		t.Fatalf("approval=%+v err=%v", loaded, err)
	}
	now = now.Add(2 * time.Minute)
	database.now = func() time.Time { return now }
	if transitions, err := database.ProcessDueTeamHostPolicyRollouts(ctx, 8); err != nil || len(transitions) != 0 {
		t.Fatalf("cancelled transitions=%+v err=%v", transitions, err)
	}
}

func rolloutFixture(t *testing.T, path string) (*Store, string, string, []DeviceTrustPolicyPlanTarget, string, string, time.Time) {
	t.Helper()
	ctx := context.Background()
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := identity.DeriveOwnerCredential("rollout owner password")
	admin, _ := identity.DeriveCredential("user-rollout-admin", "rollout.admin", "Rollout Admin", "admin", "rollout admin password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, admin, false); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"rollout-a", "rollout-b"} {
		if _, err := database.AuthorizeDevice(ctx, Device{ID: id, Name: id, Platform: "darwin", Version: "test", PublicKey: []byte("key-" + id)}, "", true); err != nil {
			t.Fatal(err)
		}
	}
	targets := []DeviceTrustPolicyPlanTarget{
		{Policy: DeviceTrustPolicyPlanEntry{DeviceID: "rollout-a", Enforced: true, MaxTrustLease: "8h", MaxSessionDuration: "30m", AllowedCapabilities: []string{"screen"}}, ExpectedRevision: 1},
		{Policy: DeviceTrustPolicyPlanEntry{DeviceID: "rollout-b", Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen", "control"}}, ExpectedRevision: 1},
	}
	policiesSHA256, err := teamHostPolicyPlanPoliciesDigest([]DeviceTrustPolicyPlanEntry{targets[0].Policy, targets[1].Policy})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("rollout-plan"))
	fileSHA256 := hex.EncodeToString(digest[:])
	now := time.Date(2026, 7, 30, 8, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	return database, owner.UserID, admin.UserID, targets, fileSHA256, policiesSHA256, now
}
