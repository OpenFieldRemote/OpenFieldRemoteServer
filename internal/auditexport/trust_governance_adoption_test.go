package auditexport

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTrustGovernanceAdoptionTargetIsDeterministicStrictAndExact(t *testing.T) {
	base := testTrustGovernanceAdoptionDomain(1)
	target, err := NewTrustGovernanceAdoptionTarget(TrustGovernanceAdoptionScopeSingle, base, nil)
	if err != nil {
		t.Fatal(err)
	}
	repeated, err := NewTrustGovernanceAdoptionTarget(TrustGovernanceAdoptionScopeSingle, base, nil)
	if err != nil {
		t.Fatal(err)
	}
	first, err := target.PublicJSON()
	if err != nil {
		t.Fatal(err)
	}
	second, err := repeated.PublicJSON()
	if err != nil || !bytes.Equal(first, second) || target.TargetID != repeated.TargetID {
		t.Fatalf("target=%+v repeated=%+v err=%v", target, repeated, err)
	}
	parsed, err := ParseTrustGovernanceAdoptionTarget(first)
	if err != nil || parsed.TargetID != target.TargetID || parsed.Scope != TrustGovernanceAdoptionScopeSingle {
		t.Fatalf("parsed=%+v err=%v", parsed, err)
	}
	path := filepath.Join(t.TempDir(), "target.json")
	if err := SaveTrustGovernanceAdoptionTarget(path, target); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustGovernanceAdoptionTarget(path, target); err == nil {
		t.Fatal("governance adoption target was overwritten")
	}
	read, err := ReadTrustGovernanceAdoptionTarget(path)
	if err != nil || read.TargetID != target.TargetID {
		t.Fatalf("read=%+v err=%v", read, err)
	}
	if _, err := ParseTrustGovernanceAdoptionTarget(bytes.TrimSuffix(first, []byte{'\n'})); err == nil {
		t.Fatal("non-canonical governance target passed")
	}
	tampered := append([]byte(nil), first...)
	tampered = bytes.Replace(tampered, []byte(target.TargetID), []byte(strings.Replace(target.TargetID, "A", "B", 1)), 1)
	if bytes.Equal(tampered, first) {
		tampered[len(tampered)-3] ^= 1
	}
	if _, err := ParseTrustGovernanceAdoptionTarget(tampered); err == nil {
		t.Fatal("tampered governance target passed")
	}
	wrong := base
	wrong.FinalTrustKeySetID = testTrustGovernanceAdoptionID("sha256-", 90)
	if err := MatchTrustGovernanceAdoptionTarget(target, wrong, nil); err == nil {
		t.Fatal("wrong governance state matched target")
	}
	correction := testTrustGovernanceAdoptionDomain(20)
	pair, err := NewTrustGovernanceAdoptionTarget(TrustGovernanceAdoptionScopeEffectivePair, base, &correction)
	if err != nil {
		t.Fatal(err)
	}
	if err := MatchTrustGovernanceAdoptionTarget(pair, base, &correction); err != nil {
		t.Fatal(err)
	}
	if _, err := NewTrustGovernanceAdoptionTarget(TrustGovernanceAdoptionScopeSingle, base, &correction); err == nil {
		t.Fatal("single target accepted correction state")
	}
	if _, err := NewTrustGovernanceAdoptionTarget(TrustGovernanceAdoptionScopeEffectivePair, base, nil); err == nil {
		t.Fatal("effective target accepted missing correction state")
	}
}

func TestTrustGovernanceAdoptionReceiptRequiresTargetAndIndependentVerifierTrust(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2034, 2, 3, 4, 5, 6, 0, time.UTC)
	privatePath := filepath.Join(root, "verifier-private.json")
	publicPath := filepath.Join(root, "verifier-public.json")
	trust, err := GenerateSigningKeyPair(privatePath, publicPath, now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	target, err := NewTrustGovernanceAdoptionTarget(TrustGovernanceAdoptionScopeSingle,
		testTrustGovernanceAdoptionDomain(1), nil)
	if err != nil {
		t.Fatal(err)
	}
	summary := []byte(`{"format":"openfield-account-erasure-follow-up-snapshot-verification","version":1}`)
	summaryDigest, err := TrustGovernanceAdoptionSummarySHA256(summary)
	if err != nil {
		t.Fatal(err)
	}
	receipt, created, err := CreateTrustGovernanceAdoptionReceipt(target, TrustGovernanceAdoptionModeSingle,
		"openfield-account-erasure-follow-up-snapshot-verification", 1, summaryDigest, now, signer)
	if err != nil {
		t.Fatal(err)
	}
	repeated, repeatedVerification, err := CreateTrustGovernanceAdoptionReceipt(target,
		TrustGovernanceAdoptionModeSingle, "openfield-account-erasure-follow-up-snapshot-verification", 1,
		summaryDigest, now, signer)
	if err != nil || !bytes.Equal(receipt, repeated) || created.FileSHA256 != repeatedVerification.FileSHA256 {
		t.Fatalf("created=%+v repeated=%+v err=%v", created, repeatedVerification, err)
	}
	verified, err := VerifyTrustGovernanceAdoptionReceipt(receipt, target, created.FileSHA256, []TrustKey{trust})
	if err != nil || !verified.SignatureTrusted || !verified.TargetMatched || verified.VerifierKeyID != trust.KeyID ||
		verified.SummarySHA256 != summaryDigest || verified.ArtifactMode != TrustGovernanceAdoptionModeSingle {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	if _, err := VerifyTrustGovernanceAdoptionReceipt(receipt, target, "", nil); err == nil {
		t.Fatal("receipt passed without independently trusted verifier key")
	}
	wrongTarget, err := NewTrustGovernanceAdoptionTarget(TrustGovernanceAdoptionScopeSingle,
		testTrustGovernanceAdoptionDomain(30), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyTrustGovernanceAdoptionReceipt(receipt, wrongTarget, "", []TrustKey{trust}); err == nil {
		t.Fatal("receipt passed a different adoption target")
	}
	if _, err := VerifyTrustGovernanceAdoptionReceipt(receipt, target,
		trustGovernanceAdoptionDigest(bytes.Repeat([]byte{0xff}, 32)), []TrustKey{trust}); err == nil {
		t.Fatal("receipt passed the wrong exact file digest")
	}
	tampered := append([]byte(nil), receipt...)
	tampered[len(tampered)/2] ^= 1
	if _, err := VerifyTrustGovernanceAdoptionReceipt(tampered, target, "", []TrustKey{trust}); err == nil {
		t.Fatal("tampered receipt passed")
	}
	path := filepath.Join(root, "receipt.json")
	if err := SaveTrustGovernanceAdoptionReceipt(path, receipt); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustGovernanceAdoptionReceipt(path, receipt); err == nil {
		t.Fatal("governance adoption receipt was overwritten")
	}
	read, err := ReadTrustGovernanceAdoptionReceipt(path)
	if err != nil || !bytes.Equal(read, receipt) {
		t.Fatalf("read match=%t err=%v", bytes.Equal(read, receipt), err)
	}
	pairCorrection := testTrustGovernanceAdoptionDomain(50)
	pairTarget, err := NewTrustGovernanceAdoptionTarget(TrustGovernanceAdoptionScopeEffectivePair,
		testTrustGovernanceAdoptionDomain(40), &pairCorrection)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreateTrustGovernanceAdoptionReceipt(pairTarget, TrustGovernanceAdoptionModeSingle,
		"openfield-account-erasure-follow-up-snapshot-verification", 1, summaryDigest, now, signer); err == nil {
		t.Fatal("effective-pair target accepted a single-mode receipt")
	}
	if _, err := TrustGovernanceAdoptionSummarySHA256(append(summary, '\n')); err == nil {
		t.Fatal("non-canonical summary passed")
	}
}

func TestTrustGovernanceAdoptionReceiptDirectoryRequiresEveryPinnedVerifier(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2034, 3, 4, 5, 6, 7, 0, time.UTC)
	target, err := NewTrustGovernanceAdoptionTarget(TrustGovernanceAdoptionScopeSingle,
		testTrustGovernanceAdoptionDomain(1), nil)
	if err != nil {
		t.Fatal(err)
	}
	summary := []byte(`{"format":"openfield-account-erasure-follow-up-snapshot-chain-verification","version":1}`)
	summaryDigest, err := TrustGovernanceAdoptionSummarySHA256(summary)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(root, "receipts")
	if err := os.Mkdir(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	trust := make([]TrustKey, 3)
	receipts := make([][]byte, 3)
	modes := []string{TrustGovernanceAdoptionModeSingle, TrustGovernanceAdoptionModeBaseDirectory,
		TrustGovernanceAdoptionModeCorrectionDirectory}
	for index := range trust {
		privatePath := filepath.Join(root, "verifier-private-"+string(rune('a'+index))+".json")
		publicPath := filepath.Join(root, "verifier-public-"+string(rune('a'+index))+".json")
		trust[index], err = GenerateSigningKeyPair(privatePath, publicPath, now.Add(time.Duration(index)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		signer, loadErr := LoadSigner(privatePath)
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		receipts[index], _, err = CreateTrustGovernanceAdoptionReceipt(target, modes[index],
			"openfield-account-erasure-follow-up-snapshot-chain-verification", 1, summaryDigest,
			now.Add(time.Duration(index)*time.Minute), signer)
		if err != nil {
			t.Fatal(err)
		}
		if err := SaveTrustGovernanceAdoptionReceipt(filepath.Join(directory,
			string(rune('a'+index))+".json"), receipts[index]); err != nil {
			t.Fatal(err)
		}
	}
	summaryResult, err := VerifyTrustGovernanceAdoptionReceiptDirectory(directory, target, trust)
	if err != nil || summaryResult.ReceiptCount != 3 || summaryResult.ExpectedVerifierCount != 3 ||
		summaryResult.SingleCount != 1 || summaryResult.BaseDirectoryCount != 1 ||
		summaryResult.CorrectionDirectoryCount != 1 || summaryResult.EffectivePairCount != 0 ||
		!summaryResult.AllExpectedVerifiersAdopted || summaryResult.ReceiptsSHA256 == "" {
		t.Fatalf("summary=%+v err=%v", summaryResult, err)
	}
	missing := filepath.Join(root, "missing")
	if err := os.Mkdir(missing, 0o755); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 2; index++ {
		if err := SaveTrustGovernanceAdoptionReceipt(filepath.Join(missing,
			string(rune('a'+index))+".json"), receipts[index]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := VerifyTrustGovernanceAdoptionReceiptDirectory(missing, target, trust); err == nil {
		t.Fatal("receipt directory passed with a missing expected verifier")
	}
	duplicate := filepath.Join(root, "duplicate")
	if err := os.Mkdir(duplicate, 0o755); err != nil {
		t.Fatal(err)
	}
	for index, receipt := range [][]byte{receipts[0], receipts[0], receipts[2]} {
		if err := SaveTrustGovernanceAdoptionReceipt(filepath.Join(duplicate,
			string(rune('a'+index))+".json"), receipt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := VerifyTrustGovernanceAdoptionReceiptDirectory(duplicate, target, trust); err == nil {
		t.Fatal("receipt directory passed a repeated verifier")
	}
	symlink := filepath.Join(root, "symlink")
	if err := os.Mkdir(symlink, 0o755); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 2; index++ {
		if err := SaveTrustGovernanceAdoptionReceipt(filepath.Join(symlink,
			string(rune('a'+index))+".json"), receipts[index]); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(directory, "c.json"), filepath.Join(symlink, "c.json")); err == nil {
		if _, err := VerifyTrustGovernanceAdoptionReceiptDirectory(symlink, target, trust); err == nil {
			t.Fatal("receipt directory passed a symlink")
		}
	}
}

func testTrustGovernanceAdoptionDomain(seed byte) TrustGovernanceAdoptionDomain {
	return TrustGovernanceAdoptionDomain{
		InitialTrustKeySetID:                    testTrustGovernanceAdoptionID("sha256-", seed),
		EvidenceTransitionChainSHA256:           "sha256-" + testTrustGovernanceAdoptionHex(seed+1),
		InitialRoutinePolicyID:                  testTrustGovernanceAdoptionID("approval-policy-sha256-", seed+2),
		RoutinePolicyTransitionChainSHA256:      "sha256-" + testTrustGovernanceAdoptionHex(seed+3),
		InitialEmergencyAuthorityPolicyID:       testTrustGovernanceAdoptionID("approval-policy-sha256-", seed+4),
		EmergencyAuthorityTransitionChainSHA256: "sha256-" + testTrustGovernanceAdoptionHex(seed+5),
		FinalTrustKeySetID:                      testTrustGovernanceAdoptionID("sha256-", seed+6),
		FinalRoutinePolicyID:                    testTrustGovernanceAdoptionID("approval-policy-sha256-", seed+7),
		FinalEmergencyAuthorityPolicyID:         testTrustGovernanceAdoptionID("approval-policy-sha256-", seed+8),
	}
}

func testTrustGovernanceAdoptionID(prefix string, seed byte) string {
	return prefix + base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{seed}, 32))
}

func testTrustGovernanceAdoptionHex(seed byte) string {
	return hex.EncodeToString(bytes.Repeat([]byte{seed}, 32))
}
