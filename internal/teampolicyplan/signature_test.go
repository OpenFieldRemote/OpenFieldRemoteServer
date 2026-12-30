package teampolicyplan

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicy"
)

func TestSignatureKeySignAndVerifyExactPlan(t *testing.T) {
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "plan-signing-key.json")
	publicPath := filepath.Join(directory, "plan-trust-key.json")
	now := time.Date(2026, 7, 25, 3, 4, 5, 0, time.UTC)
	generated, err := GenerateSignatureKeyPair(privatePath, publicPath, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSignatureSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	trusted, err := ReadSignatureTrustKey(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	if signer.KeyID() == "" || signer.KeyID() != generated.KeyID || signer.KeyID() != trusted.KeyID ||
		signer.CreatedAt() != now || !trusted.Valid() {
		t.Fatalf("signer=%q generated=%+v trusted=%+v", signer.KeyID(), generated, trusted)
	}
	publicJSON, err := trusted.PublicJSON()
	if err != nil || bytes.Contains(publicJSON, []byte("privateSeed")) || !bytes.HasSuffix(publicJSON, []byte("\n")) {
		t.Fatalf("public JSON err=%v payload=%s", err, publicJSON)
	}
	plan, verification, err := Build("default", testPolicies())
	if err != nil {
		t.Fatal(err)
	}
	before := append([]byte(nil), plan...)
	signature, signed, err := signer.Sign(plan, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plan, before) || !bytes.HasSuffix(signature, []byte("\n")) {
		t.Fatal("signing changed plan bytes or emitted a non-file signature")
	}
	verified, err := VerifySignature(plan, signature, []SignatureTrustKey{trusted}, now.Add(30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if verified != signed || verified.FileSHA256 != verification.FileSHA256 || verified.PoliciesSHA256 != verification.PoliciesSHA256 ||
		verified.InstanceDigest != verification.InstanceDigest || verified.TargetCount != verification.TargetCount ||
		verified.SigningKeyID != signer.KeyID() || verified.SignedAt != now || verified.ExpiresAt != now.Add(time.Hour) || verified.SignatureSHA256 == "" {
		t.Fatalf("authentication=%+v signed=%+v plan=%+v", verified, signed, verification)
	}
	signaturePath := filepath.Join(directory, "plan-signature.json")
	if err := WriteSignatureFile(signaturePath, signature); err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(signaturePath)
	if err != nil || !bytes.Equal(stored, signature) {
		t.Fatalf("stored signature err=%v", err)
	}
	if err := WriteSignatureFile(signaturePath, signature); err == nil {
		t.Fatal("signature output was overwritten")
	}
}

func TestSignatureVerificationRejectsWrongPlanKeyTimeAndEnvelope(t *testing.T) {
	now := time.Date(2026, 7, 25, 3, 4, 5, 0, time.UTC)
	privateOne := filepath.Join(t.TempDir(), "one-private.json")
	publicOne := filepath.Join(filepath.Dir(privateOne), "one-public.json")
	if _, err := GenerateSignatureKeyPair(privateOne, publicOne, now); err != nil {
		t.Fatal(err)
	}
	signer, _ := LoadSignatureSigner(privateOne)
	trusted, _ := ReadSignatureTrustKey(publicOne)
	privateTwo := filepath.Join(t.TempDir(), "two-private.json")
	publicTwo := filepath.Join(filepath.Dir(privateTwo), "two-public.json")
	if _, err := GenerateSignatureKeyPair(privateTwo, publicTwo, now); err != nil {
		t.Fatal(err)
	}
	untrusted, _ := ReadSignatureTrustKey(publicTwo)
	plan, _, _ := Build("default", testPolicies())
	signature, _, err := signer.Sign(plan, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySignature(plan, signature, []SignatureTrustKey{untrusted}, now); !errors.Is(err, ErrUntrustedSignatureKey) {
		t.Fatalf("untrusted key error=%v", err)
	}
	if _, err := VerifySignature(plan, signature, []SignatureTrustKey{trusted, trusted}, now); !errors.Is(err, ErrUntrustedSignatureKey) {
		t.Fatalf("duplicate trust key error=%v", err)
	}
	if _, err := VerifySignature(plan, signature, []SignatureTrustKey{trusted}, now.Add(time.Hour)); !errors.Is(err, ErrSignatureExpired) {
		t.Fatalf("expiry error=%v", err)
	}
	if _, err := VerifySignature(plan, signature, []SignatureTrustKey{trusted}, now.Add(-SignatureMaxFutureSkew-time.Second)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("future signature error=%v", err)
	}
	otherPlan, _, _ := Build("other", testPolicies())
	if _, err := VerifySignature(otherPlan, signature, []SignatureTrustKey{trusted}, now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("other plan error=%v", err)
	}

	var envelope map[string]any
	if err := json.Unmarshal(signature, &envelope); err != nil {
		t.Fatal(err)
	}
	pretty, _ := json.MarshalIndent(envelope, "", "  ")
	pretty = append(pretty, '\n')
	unknown := append(append([]byte(nil), signature[:len(signature)-2]...), []byte(`,"unknown":true}\n`)...)
	duplicate := bytes.Replace(signature, []byte(`"format":"`), []byte(`"format":"x","format":"`), 1)
	noNewline := bytes.TrimSuffix(signature, []byte("\n"))
	for name, candidate := range map[string][]byte{"pretty": pretty, "unknown": unknown, "duplicate": duplicate, "no newline": noNewline} {
		if _, err := VerifySignature(plan, candidate, []SignatureTrustKey{trusted}, now); !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("%s envelope error=%v", name, err)
		}
	}
	if _, _, err := signer.Sign(plan, now, MinSignatureTTL-time.Second); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("short TTL error=%v", err)
	}
	if _, _, err := signer.Sign(plan, now, MaxSignatureTTL+time.Second); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("long TTL error=%v", err)
	}
	if _, _, err := signer.Sign(plan, now, MinSignatureTTL+time.Nanosecond); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("sub-second TTL error=%v", err)
	}
}

func TestSignatureKeysAreIndependentAndStrict(t *testing.T) {
	now := time.Date(2026, 7, 25, 3, 4, 5, 0, time.UTC)
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "plan-private.json")
	publicPath := filepath.Join(directory, "plan-public.json")
	if _, err := GenerateSignatureKeyPair(privatePath, publicPath, now); err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateSignatureKeyPair(privatePath, publicPath, now); err == nil {
		t.Fatal("existing key pair was overwritten")
	}
	runtimePrivate := filepath.Join(directory, "runtime-private.json")
	runtimePublic := filepath.Join(directory, "runtime-public.json")
	if _, err := teampolicy.GenerateKeyPair(runtimePrivate, runtimePublic, now); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSignatureSigner(runtimePrivate); err == nil || !strings.Contains(err.Error(), "metadata") {
		t.Fatalf("runtime team-policy key loaded as plan key: %v", err)
	}
	if _, err := ReadSignatureTrustKey(runtimePublic); err == nil {
		t.Fatal("runtime team-policy trust bundle loaded as plan trust key")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(privatePath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSignatureSigner(privatePath); err == nil {
			t.Fatal("group-readable plan signing key was accepted")
		}
	}
}
