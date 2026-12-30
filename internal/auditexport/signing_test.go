package auditexport

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSignedEnvelopeRequiresPinnedTrustAndDetectsTampering(t *testing.T) {
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "audit-signing-key.json")
	publicPath := filepath.Join(directory, "audit-trust-key.json")
	createdAt := time.Date(2026, 7, 20, 8, 9, 10, 0, time.UTC)
	trust, err := GenerateSigningKeyPair(privatePath, publicPath, createdAt)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	readTrust, err := ReadTrustKey(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	if trust.KeyID == "" || trust.KeyID != readTrust.KeyID || signer.KeyID() != trust.KeyID || !signer.CreatedAt().Equal(createdAt) {
		t.Fatalf("signer=%q trust=%+v", signer.KeyID(), trust)
	}
	document := testDocument("global")
	payload := bytes.TrimSpace(encodeTestDocument(t, &document))
	signed, err := signer.Wrap(payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithTrust(signed, "", nil); err == nil || !strings.Contains(err.Error(), "independently trusted") {
		t.Fatalf("missing trust err=%v", err)
	}
	verified, err := VerifyWithTrust(signed, "", []TrustKey{readTrust})
	if err != nil {
		t.Fatal(err)
	}
	if !verified.Signed || !verified.SignatureVerified || !verified.SignatureTrusted ||
		verified.SignatureAlgorithm != SignatureAlgorithm || verified.SignatureKeyID != trust.KeyID || verified.PayloadSHA256 == "" ||
		verified.EventCount != 2 {
		t.Fatalf("verification=%+v", verified)
	}

	tampered := bytes.Replace(signed, []byte("auth.login"), []byte("auth.admin"), 1)
	if bytes.Equal(tampered, signed) {
		t.Fatal("test payload was not changed")
	}
	if _, err := VerifyWithTrust(tampered, "", []TrustKey{readTrust}); err == nil || !strings.Contains(err.Error(), "payload digest") {
		t.Fatalf("tamper err=%v", err)
	}

	otherPrivate := filepath.Join(directory, "other-private.json")
	otherPublic := filepath.Join(directory, "other-public.json")
	otherTrust, err := GenerateSigningKeyPair(otherPrivate, otherPublic, createdAt.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithTrust(signed, "", []TrustKey{otherTrust}); err == nil || !strings.Contains(err.Error(), "no trusted") {
		t.Fatalf("wrong trust err=%v", err)
	}
}

func TestSignedPayloadLowLevelVerifierAuthenticatesWithoutAdoptingSchema(t *testing.T) {
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "private.json")
	publicPath := filepath.Join(directory, "public.json")
	trust, err := GenerateSigningKeyPair(privatePath, publicPath, time.Date(2026, 7, 27, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"format":"domain-specific-test","version":1}`)
	envelope, err := signer.Wrap(payload)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifySignedPayload(envelope, []TrustKey{trust})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(verified.Payload, payload) || verified.SignatureKeyID != trust.KeyID ||
		verified.SignatureAlgorithm != SignatureAlgorithm || verified.FileSHA256 == "" || verified.PayloadSHA256 == "" {
		t.Fatalf("verified=%+v", verified)
	}
	if _, err := VerifySignedPayload(envelope, nil); err == nil {
		t.Fatal("signed payload passed without pinned trust")
	}
	tampered := bytes.Replace(envelope, []byte("domain-specific-test"), []byte("domain-specific-evil"), 1)
	if _, err := VerifySignedPayload(tampered, []TrustKey{trust}); err == nil {
		t.Fatal("tampered signed payload passed")
	}
}

func TestSigningKeyPairIsExclusiveStrictAndOwnerOnly(t *testing.T) {
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "private.json")
	publicPath := filepath.Join(directory, "public.json")
	createdAt := time.Date(2026, 7, 20, 8, 0, 0, 0, time.UTC)
	trust, created, err := EnsureSigningKeyPair(privatePath, publicPath, createdAt)
	if err != nil || !created {
		t.Fatalf("created=%t trust=%+v err=%v", created, trust, err)
	}
	privateInfo, err := os.Stat(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	if privateInfo.Mode().Perm() != 0o600 {
		t.Fatalf("private mode=%o", privateInfo.Mode().Perm())
	}
	publicInfo, err := os.Stat(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	if publicInfo.Mode().Perm() != 0o644 {
		t.Fatalf("public mode=%o", publicInfo.Mode().Perm())
	}
	ensured, created, err := EnsureSigningKeyPair(privatePath, publicPath, createdAt.Add(time.Hour))
	if err != nil || created || ensured.KeyID != trust.KeyID {
		t.Fatalf("second ensure created=%t trust=%+v err=%v", created, ensured, err)
	}
	if _, err := GenerateSigningKeyPair(privatePath, filepath.Join(directory, "new-public.json"), createdAt); err == nil {
		t.Fatal("existing private key was overwritten")
	}

	privateData, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(privatePath, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(privatePath); err == nil || !strings.Contains(err.Error(), "group or others") {
		t.Fatalf("permissive private mode err=%v", err)
	}
	if err := os.Chmod(privatePath, 0o600); err != nil {
		t.Fatal(err)
	}
	duplicate := bytes.Replace(privateData, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)
	if err := os.WriteFile(privatePath, duplicate, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(privatePath); err == nil || !strings.Contains(err.Error(), "duplicate JSON field") {
		t.Fatalf("duplicate field err=%v", err)
	}
}

func TestPublicTrustJSONContainsNoPrivateMaterial(t *testing.T) {
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "private.json")
	publicPath := filepath.Join(directory, "public.json")
	trust, err := GenerateSigningKeyPair(privatePath, publicPath, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	data, err := trust.PublicJSON()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("private")) || !json.Valid(data) {
		t.Fatalf("unsafe public trust JSON: %s", data)
	}
	var decoded TrustKey
	if err := json.Unmarshal(data, &decoded); err != nil || decoded.KeyID != trust.KeyID || decoded.PublicKey == "" {
		t.Fatalf("decoded=%+v err=%v", decoded, err)
	}
}

func TestSigningKeyFilesRejectAmbiguousPathsAndPartialPairs(t *testing.T) {
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "private.json")
	publicPath := filepath.Join(directory, "public.json")
	if _, err := GenerateSigningKeyPair(privatePath, publicPath, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	privateData, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	unknownPath := filepath.Join(directory, "unknown.json")
	unknown := append([]byte(nil), bytes.TrimSpace(privateData)...)
	unknown = append(unknown[:len(unknown)-1], []byte(`,"unknown":true}`)...)
	if err := os.WriteFile(unknownPath, append(unknown, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(unknownPath); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown field err=%v", err)
	}
	tailPath := filepath.Join(directory, "tail.json")
	if err := os.WriteFile(tailPath, append(append([]byte(nil), privateData...), []byte("{}")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(tailPath); err == nil || !strings.Contains(err.Error(), "exactly one JSON") {
		t.Fatalf("tail err=%v", err)
	}
	symlinkPath := filepath.Join(directory, "symlink.json")
	if err := os.Symlink(privatePath, symlinkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(symlinkPath); err == nil || !strings.Contains(err.Error(), "not a symlink") {
		t.Fatalf("symlink err=%v", err)
	}
	partialPrivate := filepath.Join(directory, "partial-private.json")
	partialPublic := filepath.Join(directory, "partial-public.json")
	if err := os.WriteFile(partialPrivate, privateData, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := EnsureSigningKeyPair(partialPrivate, partialPublic, time.Now().UTC()); err == nil {
		t.Fatal("partial key pair was silently regenerated")
	}
}
