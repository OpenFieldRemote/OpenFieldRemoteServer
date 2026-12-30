package teampolicy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

func TestGenerateSignVerifyAndRejectTampering(t *testing.T) {
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "policy-private.json")
	bundlePath := filepath.Join(directory, "policy-trust.json")
	now := time.Unix(1784649600, 0).UTC()
	generated, err := GenerateKeyPair(privatePath, bundlePath, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(generated.Keys) != 1 || generated.Keys[0].KeyID == "" {
		t.Fatalf("bundle=%+v", generated)
	}
	if info, err := os.Stat(privatePath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode info=%v err=%v", info, err)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := ReadTrustBundle(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := signer.Sign("studio-mac", 7, true, "7d", now, DefaultPolicyTTL)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(policy, bundle, "studio-mac", now.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	tampered := policy
	tampered.MaxTrustLease = "30d"
	if !errors.Is(Verify(tampered, bundle, "studio-mac", now), ErrInvalidPolicy) {
		t.Fatal("tampered maximum was accepted")
	}
	if !errors.Is(Verify(policy, bundle, "other-mac", now), ErrInvalidPolicy) {
		t.Fatal("cross-device policy was accepted")
	}
	if !errors.Is(Verify(policy, bundle, "studio-mac", now.Add(DefaultPolicyTTL)), ErrPolicyExpired) {
		t.Fatal("expired policy was accepted")
	}
	if policy.Version != 2 || policy.MaxSessionDuration != "manual" || len(policy.AllowedCapabilities) != 9 {
		t.Fatalf("v2 defaults=%+v", policy)
	}
	tampered = policy
	tampered.MaxSessionDuration = "1h"
	if !errors.Is(Verify(tampered, bundle, "studio-mac", now), ErrInvalidPolicy) {
		t.Fatal("tampered session ceiling was accepted")
	}
	tampered = policy
	tampered.AllowedCapabilities = []string{protocol.CapabilityScreen}
	if !errors.Is(Verify(tampered, bundle, "studio-mac", now), ErrInvalidPolicy) {
		t.Fatal("tampered capability ceiling was accepted")
	}
}

func TestVerifyRejectsOtherPolicyVersions(t *testing.T) {
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "private.json")
	bundlePath := filepath.Join(directory, "bundle.json")
	now := time.Unix(1784649600, 0).UTC()
	if _, err := GenerateKeyPair(privatePath, bundlePath, now); err != nil {
		t.Fatal(err)
	}
	signer, _ := LoadSigner(privatePath)
	bundle, _ := ReadTrustBundle(bundlePath)
	for _, version := range []int{1, PolicyVersion + 1} {
		policy := protocol.TeamTrustPolicy{
			Version: version, DeviceID: "studio-mac", Revision: 7, Enforced: true,
			MaxTrustLease: "7d", IssuedAt: now.Unix(), ExpiresAt: now.Add(DefaultPolicyTTL).Unix(), KeyID: signer.KeyID(),
		}
		policy.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer.privateKey, signaturePayload(policy)))
		if !errors.Is(Verify(policy, bundle, "studio-mac", now), ErrInvalidPolicy) {
			t.Fatalf("team policy version %d was accepted", version)
		}
	}
}

func TestSignedRemovalAndPolicyBounds(t *testing.T) {
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "private.json")
	bundlePath := filepath.Join(directory, "bundle.json")
	now := time.Unix(1784649600, 0).UTC()
	if _, err := GenerateKeyPair(privatePath, bundlePath, now); err != nil {
		t.Fatal(err)
	}
	signer, _ := LoadSigner(privatePath)
	bundle, _ := ReadTrustBundle(bundlePath)
	removed, err := signer.Sign("studio-mac", 8, false, "", now, DefaultPolicyTTL)
	if err != nil || Verify(removed, bundle, "studio-mac", now) != nil {
		t.Fatalf("removed=%+v err=%v", removed, err)
	}
	for _, test := range []struct {
		name     string
		enforced bool
		lease    string
		ttl      time.Duration
	}{
		{name: "missing enforced lease", enforced: true, ttl: DefaultPolicyTTL},
		{name: "lease on removal", lease: "7d", ttl: DefaultPolicyTTL},
		{name: "short ttl", enforced: true, lease: "7d", ttl: MinPolicyTTL - time.Second},
		{name: "long ttl", enforced: true, lease: "7d", ttl: MaxPolicyTTL + time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := signer.Sign("studio-mac", 1, test.enforced, test.lease, now, test.ttl); !errors.Is(err, ErrInvalidPolicy) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestOfflineAccessLeaseBindsDeviceViewerCapabilitiesAndExpiry(t *testing.T) {
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "private.json")
	bundlePath := filepath.Join(directory, "bundle.json")
	now := time.Unix(1784649600, 0).UTC()
	if _, err := GenerateKeyPair(privatePath, bundlePath, now); err != nil {
		t.Fatal(err)
	}
	signer, _ := LoadSigner(privatePath)
	bundle, _ := ReadTrustBundle(bundlePath)
	viewerPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	viewerKey := base64.RawURLEncoding.EncodeToString(viewerPublic)
	capabilities := protocol.SessionCapabilities(true, true, true, true, true, true, true, true)
	lease, err := signer.SignOfflineAccess("studio-mac", "viewer-studio", viewerKey, capabilities, now, DefaultOfflineAccessTTL)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyOfflineAccess(lease, bundle, "studio-mac", "viewer-studio", viewerKey, now.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*protocol.OfflineAccessLease){
		"device": func(value *protocol.OfflineAccessLease) { value.DeviceID = "other-mac" },
		"viewer": func(value *protocol.OfflineAccessLease) { value.ViewerID = "viewer-other" },
		"viewer key": func(value *protocol.OfflineAccessLease) {
			value.ViewerKey = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
		},
		"capabilities": func(value *protocol.OfflineAccessLease) {
			value.Capabilities = protocol.SessionCapabilities(false, false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			tampered := lease
			tampered.Capabilities = append([]string(nil), lease.Capabilities...)
			mutate(&tampered)
			if !errors.Is(VerifyOfflineAccess(tampered, bundle, tampered.DeviceID, tampered.ViewerID, tampered.ViewerKey, now), ErrInvalidOfflineAccess) {
				t.Fatal("tampered offline access lease was accepted")
			}
		})
	}
	if !errors.Is(VerifyOfflineAccess(lease, bundle, "studio-mac", "viewer-studio", viewerKey, now.Add(DefaultOfflineAccessTTL)), ErrOfflineAccessExpired) {
		t.Fatal("expired offline access lease was accepted")
	}
	if _, err := signer.SignOfflineAccess("studio-mac", "viewer-studio", viewerKey, capabilities, now, MaxOfflineAccessTTL+time.Second); !errors.Is(err, ErrInvalidOfflineAccess) {
		t.Fatalf("oversized ttl err=%v", err)
	}
}

func TestTrustBundleStrictnessAndIndependentKeys(t *testing.T) {
	directory := t.TempDir()
	privateOne := filepath.Join(directory, "one-private.json")
	bundleOne := filepath.Join(directory, "one-bundle.json")
	privateTwo := filepath.Join(directory, "two-private.json")
	bundleTwo := filepath.Join(directory, "two-bundle.json")
	now := time.Unix(1784649600, 0).UTC()
	if _, err := GenerateKeyPair(privateOne, bundleOne, now); err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateKeyPair(privateTwo, bundleTwo, now); err != nil {
		t.Fatal(err)
	}
	signer, _ := LoadSigner(privateOne)
	untrusted, _ := ReadTrustBundle(bundleTwo)
	policy, _ := signer.Sign("studio-mac", 1, true, "8h", now, DefaultPolicyTTL)
	if !errors.Is(Verify(policy, untrusted, "studio-mac", now), ErrUntrustedKey) {
		t.Fatal("policy signed by an unpinned key was accepted")
	}

	payload, err := os.ReadFile(bundleOne)
	if err != nil {
		t.Fatal(err)
	}
	duplicate := strings.Replace(string(payload), `"format":`, `"format":"shadow","format":`, 1)
	duplicatePath := filepath.Join(directory, "duplicate.json")
	if err := os.WriteFile(duplicatePath, []byte(duplicate), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTrustBundle(duplicatePath); err == nil {
		t.Fatal("duplicate JSON field was accepted")
	}
	if err := os.Symlink(bundleOne, filepath.Join(directory, "bundle-link.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTrustBundle(filepath.Join(directory, "bundle-link.json")); err == nil {
		t.Fatal("symlinked trust bundle was accepted")
	}
}

func TestStageRotationPreservesActiveFilesAndTrustsBothSigners(t *testing.T) {
	directory := t.TempDir()
	activePrivate := filepath.Join(directory, "active-private.json")
	activeBundle := filepath.Join(directory, "active-bundle.json")
	nextPrivate := filepath.Join(directory, "next-private.json")
	stagedBundle := filepath.Join(directory, "staged-bundle.json")
	now := time.Unix(1784649600, 0).UTC()
	if _, err := GenerateKeyPair(activePrivate, activeBundle, now); err != nil {
		t.Fatal(err)
	}
	activePrivateBefore, _ := os.ReadFile(activePrivate)
	activeBundleBefore, _ := os.ReadFile(activeBundle)
	staged, nextKeyID, err := StageRotation(activePrivate, activeBundle, nextPrivate, stagedBundle, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if nextKeyID == "" || len(staged.Keys) != 2 || !staged.HasKeyID(nextKeyID) {
		t.Fatalf("next=%q staged=%+v", nextKeyID, staged)
	}
	if after, _ := os.ReadFile(activePrivate); string(after) != string(activePrivateBefore) {
		t.Fatal("active private key changed while staging")
	}
	if after, _ := os.ReadFile(activeBundle); string(after) != string(activeBundleBefore) {
		t.Fatal("active trust bundle changed while staging")
	}
	if info, err := os.Stat(nextPrivate); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("next private mode info=%v err=%v", info, err)
	}
	loaded, err := ReadTrustBundle(stagedBundle)
	if err != nil || len(loaded.Keys) != 2 {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
	for _, privatePath := range []string{activePrivate, nextPrivate} {
		signer, err := LoadSigner(privatePath)
		if err != nil {
			t.Fatal(err)
		}
		policy, err := signer.Sign("studio-mac", 9, true, "7d", now.Add(2*time.Hour), DefaultPolicyTTL)
		if err != nil || Verify(policy, loaded, "studio-mac", now.Add(2*time.Hour)) != nil {
			t.Fatalf("signer=%s err=%v", signer.KeyID(), err)
		}
	}
}

func TestStageRotationPairFailureLeavesNoCandidatePrivateKey(t *testing.T) {
	directory := t.TempDir()
	activePrivate := filepath.Join(directory, "active-private.json")
	activeBundle := filepath.Join(directory, "active-bundle.json")
	nextPrivate := filepath.Join(directory, "next-private.json")
	stagedBundle := filepath.Join(directory, "staged-bundle.json")
	now := time.Unix(1784649600, 0).UTC()
	if _, err := GenerateKeyPair(activePrivate, activeBundle, now); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagedBundle, []byte("occupied"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := StageRotation(activePrivate, activeBundle, nextPrivate, stagedBundle, now.Add(time.Hour)); err == nil {
		t.Fatal("staging unexpectedly overwrote an existing output")
	}
	if _, err := os.Stat(nextPrivate); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("candidate private key survived failed pair creation: %v", err)
	}
	if data, _ := os.ReadFile(stagedBundle); string(data) != "occupied" {
		t.Fatalf("existing staged output changed: %q", data)
	}
}

func TestRetireTrustKeyRequiresASeparateActiveSigner(t *testing.T) {
	directory := t.TempDir()
	activePrivate := filepath.Join(directory, "active-private.json")
	activeBundle := filepath.Join(directory, "active-bundle.json")
	nextPrivate := filepath.Join(directory, "next-private.json")
	stagedBundle := filepath.Join(directory, "staged-bundle.json")
	retiredBundle := filepath.Join(directory, "retired-bundle.json")
	now := time.Unix(1784649600, 0).UTC()
	if _, err := GenerateKeyPair(activePrivate, activeBundle, now); err != nil {
		t.Fatal(err)
	}
	activeSigner, _ := LoadSigner(activePrivate)
	_, nextKeyID, err := StageRotation(activePrivate, activeBundle, nextPrivate, stagedBundle, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RetireTrustKey(activePrivate, stagedBundle, activeSigner.KeyID(), retiredBundle); err == nil {
		t.Fatal("active signing key was retired")
	}
	if _, err := os.Stat(retiredBundle); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed retirement left output: %v", err)
	}
	retired, err := RetireTrustKey(nextPrivate, stagedBundle, activeSigner.KeyID(), retiredBundle)
	if err != nil {
		t.Fatal(err)
	}
	if len(retired.Keys) != 1 || !retired.HasKeyID(nextKeyID) || retired.HasKeyID(activeSigner.KeyID()) {
		t.Fatalf("retired=%+v", retired)
	}
	loaded, err := ReadTrustBundle(retiredBundle)
	if err != nil || len(loaded.Keys) != 1 || !loaded.HasKeyID(nextKeyID) {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
}
