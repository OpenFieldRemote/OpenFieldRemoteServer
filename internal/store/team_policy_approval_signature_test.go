package store

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestTeamHostPolicyPlanApprovalBindsExactSignatureEvidence(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("signature binding owner password")
	admin, _ := identity.DeriveCredential("user-signature-admin", "signature.admin", "Signature Admin", "admin", "signature binding admin password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, admin, false); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeDevice(ctx, Device{ID: "signature-host", Name: "Signature", Platform: "linux", Version: "test", PublicKey: []byte("signature-host-key")}, "", true); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 25, 9, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	entry := DeviceTrustPolicyPlanEntry{
		DeviceID: "signature-host", Enforced: true, MaxTrustLease: "7d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen", "control"},
	}
	targets := []DeviceTrustPolicyPlanTarget{{Policy: entry, ExpectedRevision: 1}}
	policiesSHA256, _ := teamHostPolicyPlanPoliciesDigest([]DeviceTrustPolicyPlanEntry{entry})
	fileDigest := sha256.Sum256([]byte("signed-plan"))
	fileSHA256 := hex.EncodeToString(fileDigest[:])
	signatureDigest := sha256.Sum256([]byte("signature-file"))
	keyDigest := sha256.Sum256([]byte("independent-plan-key"))
	binding := TeamHostPolicyPlanSignatureBinding{
		SignatureSHA256: hex.EncodeToString(signatureDigest[:]),
		SigningKeyID:    "ed25519-" + base64.RawURLEncoding.EncodeToString(keyDigest[:]),
		ExpiresAt:       now.Add(time.Hour),
	}
	if _, _, err := database.PrepareTeamHostPolicyPlanApproval(ctx, fileSHA256, policiesSHA256, targets, owner.UserID, 15*time.Minute,
		TeamHostPolicyPlanSignatureBinding{SignatureSHA256: binding.SignatureSHA256, SigningKeyID: binding.SigningKeyID, ExpiresAt: now.Add(10 * time.Minute)}); !errors.Is(err, ErrTeamHostPolicyPlanApproval) {
		t.Fatalf("short signature binding err=%v", err)
	}
	approval, _, err := database.PrepareTeamHostPolicyPlanApproval(ctx, fileSHA256, policiesSHA256, targets, owner.UserID, 15*time.Minute, binding)
	if err != nil || approval.SignatureSHA256 != binding.SignatureSHA256 || approval.SigningKeyID != binding.SigningKeyID ||
		approval.SignatureExpiresAt == nil || !approval.SignatureExpiresAt.Equal(binding.ExpiresAt) {
		t.Fatalf("prepared=%+v err=%v", approval, err)
	}
	open, err := database.ListOpenTeamHostPolicyPlanApprovals(ctx)
	if err != nil || len(open) != 1 || open[0].SignatureSHA256 != binding.SignatureSHA256 || open[0].SigningKeyID != binding.SigningKeyID {
		t.Fatalf("open=%+v err=%v", open, err)
	}
	wrong := binding
	wrong.SignatureSHA256 = strings.Repeat("0", 64)
	if _, err := database.ApproveTeamHostPolicyPlanApproval(ctx, approval.ID, fileSHA256, policiesSHA256, targets, admin.UserID, wrong); !errors.Is(err, ErrTeamHostPolicyPlanApproval) {
		t.Fatalf("wrong signature approve err=%v", err)
	}
	if _, err := database.ApproveTeamHostPolicyPlanApproval(ctx, approval.ID, fileSHA256, policiesSHA256, targets, admin.UserID); !errors.Is(err, ErrTeamHostPolicyPlanApproval) {
		t.Fatalf("missing signature approve err=%v", err)
	}
	approved, err := database.ApproveTeamHostPolicyPlanApproval(ctx, approval.ID, fileSHA256, policiesSHA256, targets, admin.UserID, binding)
	if err != nil || approved.Status != "approved" {
		t.Fatalf("approved=%+v err=%v", approved, err)
	}
	if _, _, err := database.ApplyApprovedTeamHostPolicyPlan(ctx, approval.ID, fileSHA256, policiesSHA256, targets, admin.UserID); !errors.Is(err, ErrTeamHostPolicyPlanApproval) {
		t.Fatalf("missing signature apply err=%v", err)
	}
	applied, results, err := database.ApplyApprovedTeamHostPolicyPlan(ctx, approval.ID, fileSHA256, policiesSHA256, targets, admin.UserID, binding)
	if err != nil || applied.Status != "applied" || len(results) != 1 || !results[0].Changed {
		t.Fatalf("applied=%+v results=%+v err=%v", applied, results, err)
	}
}
