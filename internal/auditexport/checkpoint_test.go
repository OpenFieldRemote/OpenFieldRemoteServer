package auditexport

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestArchiveCheckpointRequiresPinnedTrustAndCarriesNoEvents(t *testing.T) {
	directory := t.TempDir()
	privatePath, publicPath := directory+"/signing.json", directory+"/trust.json"
	now := time.Date(2026, 7, 24, 15, 0, 0, 0, time.UTC)
	trust, err := GenerateSigningKeyPair(privatePath, publicPath, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	head := strings.Repeat("a", 64)
	encoded, err := EncodeArchiveCheckpoint("instance-one", 42, head, signer.KeyID(), now.Add(time.Minute), signer)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(`"events"`)) || bytes.Contains(encoded, []byte(`"entries"`)) {
		t.Fatalf("checkpoint leaked audit bodies: %s", encoded)
	}
	if _, err := VerifyWithTrust(encoded, "", nil); err == nil || !strings.Contains(err.Error(), "independently trusted") {
		t.Fatalf("missing trust err=%v", err)
	}
	verified, err := VerifyWithTrust(encoded, "", []TrustKey{trust})
	if err != nil {
		t.Fatal(err)
	}
	if !verified.Checkpoint || verified.Archive || !verified.SignatureTrusted || verified.InstanceID != "instance-one" ||
		verified.LastSequence != 42 || verified.HeadFileSHA256 != head || verified.ArchiveSigningKeyID != signer.KeyID() ||
		verified.EventCount != 0 {
		t.Fatalf("verification=%+v", verified)
	}
}

func TestArchiveCheckpointRejectsInvalidAndTamperedHeads(t *testing.T) {
	directory := t.TempDir()
	privatePath, publicPath := directory+"/signing.json", directory+"/trust.json"
	now := time.Date(2026, 7, 24, 15, 0, 0, 0, time.UTC)
	trust, err := GenerateSigningKeyPair(privatePath, publicPath, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := LoadSigner(privatePath)
	for name, test := range map[string]struct {
		instance string
		sequence int64
		head     string
		keyID    string
		at       time.Time
	}{
		"instance": {sequence: 1, head: strings.Repeat("a", 64), keyID: signer.KeyID(), at: now},
		"sequence": {instance: "default", head: strings.Repeat("a", 64), keyID: signer.KeyID(), at: now},
		"head":     {instance: "default", sequence: 1, head: "ABC", keyID: signer.KeyID(), at: now},
		"key":      {instance: "default", sequence: 1, head: strings.Repeat("a", 64), keyID: "ed25519-bad", at: now},
		"time":     {instance: "default", sequence: 1, head: strings.Repeat("a", 64), keyID: signer.KeyID()},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := EncodeArchiveCheckpoint(test.instance, test.sequence, test.head, test.keyID, test.at, signer); err == nil {
				t.Fatal("invalid checkpoint passed")
			}
		})
	}
	encoded, err := EncodeArchiveCheckpoint("default", 9, strings.Repeat("b", 64), signer.KeyID(), now, signer)
	if err != nil {
		t.Fatal(err)
	}
	var envelope signedEnvelope
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		t.Fatal(err)
	}
	unsigned := bytes.Replace(envelope.Payload, []byte(strings.Repeat("b", 64)), []byte(strings.Repeat("c", 64)), 1)
	if _, err := VerifyWithTrust(unsigned, "", []TrustKey{trust}); err == nil {
		t.Fatal("unsigned checkpoint payload passed")
	}
	tampered := bytes.Replace(encoded, []byte(strings.Repeat("b", 64)), []byte(strings.Repeat("c", 64)), 1)
	if _, err := VerifyWithTrust(tampered, "", []TrustKey{trust}); err == nil || !strings.Contains(err.Error(), "payload digest") {
		t.Fatalf("tampered checkpoint err=%v", err)
	}
	otherPrivate, otherPublic := directory+"/other-signing.json", directory+"/other-trust.json"
	otherTrust, err := GenerateSigningKeyPair(otherPrivate, otherPublic, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := LoadSigner(otherPrivate)
	if err != nil {
		t.Fatal(err)
	}
	var original signedEnvelope
	if err := json.Unmarshal(encoded, &original); err != nil {
		t.Fatal(err)
	}
	wrongEnvelope, err := otherSigner.Wrap(original.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithTrust(wrongEnvelope, "", []TrustKey{otherTrust}); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched archive/envelope key err=%v", err)
	}
}
