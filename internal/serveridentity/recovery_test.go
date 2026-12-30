package serveridentity

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestRecoveryCheckpointReplacesLostIdentityWithoutOldKey(t *testing.T) {
	now := time.Date(2026, time.July, 29, 10, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	root := testRecoverySigner(t, filepath.Join(directory, "recovery-root.json"), now.Add(-time.Hour))
	oldIdentity := testRotationSigner(t, filepath.Join(directory, "old-identity.json"), now.Add(-time.Hour))
	newIdentity := testRotationSigner(t, filepath.Join(directory, "new-identity.json"), now)
	origin := "https://remote.example"
	lineage := testRotationLineage(21)
	oldCheckpoint := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint-1.json"), "", root, oldIdentity,
		origin, lineage, 1, 1, now.Add(-time.Hour), now.Add(24*time.Hour))
	challenge := testRotationChallenge(22)
	oldResponse, err := oldIdentity.SignRecoveryResponse(oldCheckpoint, origin, lineage, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	oldVerification, oldRevision, _, err := VerifyRecoveryResponse(oldResponse, origin, challenge, now, oldCheckpoint)
	if err != nil || oldRevision != 1 {
		t.Fatalf("revision=%d err=%v", oldRevision, err)
	}
	pinPath := filepath.Join(directory, "pin.json")
	pin, err := SaveRecoveryPin(pinPath, oldVerification, oldRevision, oldIdentity.Fingerprint(), oldCheckpoint, root.Fingerprint(), now)
	if err != nil || pin.Version != RecoveryPinVersion || pin.RecoverySequence != 1 {
		t.Fatalf("pin=%+v err=%v", pin, err)
	}

	newCheckpoint := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint-2.json"), filepath.Join(directory, "checkpoint-1.json"),
		root, newIdentity, origin, lineage, 2, 2, now.Add(-time.Minute), now.Add(48*time.Hour))
	newResponse, err := newIdentity.SignRecoveryResponse(newCheckpoint, origin, lineage, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	newVerification, newRevision, _, err := VerifyRecoveryResponse(newResponse, origin, challenge, now, newCheckpoint)
	if err != nil || newRevision != 2 || newVerification.Fingerprint != newIdentity.Fingerprint() {
		t.Fatalf("verification=%+v revision=%d err=%v", newVerification, newRevision, err)
	}
	advanced, changed, err := AdvanceRecoveryPin(pinPath, pin, newVerification, newRevision, newCheckpoint, now.Add(time.Second))
	if err != nil || !changed || advanced.Revision != 2 || advanced.RecoverySequence != 2 || advanced.Fingerprint != newIdentity.Fingerprint() {
		t.Fatalf("advanced=%+v changed=%t err=%v", advanced, changed, err)
	}
	if _, _, _, err := VerifyRecoveryResponse(oldResponse, origin, challenge, now, newCheckpoint); err == nil {
		t.Fatal("old Server response was accepted against the new out-of-band checkpoint")
	}
	if _, _, err := AdvanceRecoveryPin(pinPath, advanced, oldVerification, 1, oldCheckpoint, now.Add(2*time.Second)); err == nil {
		t.Fatal("old checkpoint rolled back the recovered pin")
	}
}

func TestRecoveryKeyDomainCheckpointChainAndTamperAreStrict(t *testing.T) {
	now := time.Date(2026, time.July, 29, 11, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	rootPath := filepath.Join(directory, "root.json")
	identityPath := filepath.Join(directory, "identity.json")
	root := testRecoverySigner(t, rootPath, now)
	identity := testRotationSigner(t, identityPath, now)
	if _, err := LoadSigner(rootPath); err == nil {
		t.Fatal("recovery root was accepted as an online Server identity key")
	}
	if _, err := LoadRecoverySigner(identityPath); err == nil {
		t.Fatal("online Server identity key was accepted as a recovery root")
	}
	origin := "http://127.0.0.1:8787"
	lineage := testRotationLineage(23)
	payload, err := CreateRecoveryCheckpoint(root, identity, origin, lineage, 1, 1, now.Add(-time.Minute), now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "checkpoint-1.json")
	checkpoint, err := SaveRecoveryCheckpoint(path, "", payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SaveRecoveryCheckpoint(filepath.Join(directory, "missing-previous.json"), "", mustRecoveryCheckpoint(t, root, identity,
		origin, lineage, 2, 1, now, now.Add(25*time.Hour))); err == nil {
		t.Fatal("sequence 2 checkpoint without its previous checkpoint was accepted")
	}
	if _, err := SaveRecoveryCheckpoint(filepath.Join(directory, "reused-sequence.json"), path, payload); err == nil {
		t.Fatal("reused checkpoint sequence was accepted")
	}
	var envelope map[string]any
	if err := json.Unmarshal(payload, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope["signature"] = encode(bytes.Repeat([]byte{9}, ed25519SignatureSizeForTest))
	tampered, _ := json.Marshal(envelope)
	if _, err := ParseRecoveryCheckpoint(tampered); err == nil {
		t.Fatal("tampered recovery signature was accepted")
	}
	if checkpoint.Current(now.Add(25*time.Hour)) == nil {
		t.Fatal("expired recovery checkpoint was accepted")
	}
	tooLong := mustRecoveryCheckpointError(root, identity, origin, lineage, 2, 1, now, now.Add(33*24*time.Hour))
	if tooLong == nil {
		t.Fatal("checkpoint longer than 32 days was accepted")
	}
	duplicate := bytes.Replace(payload, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)
	if _, err := ParseRecoveryCheckpoint(duplicate); err == nil {
		t.Fatal("ambiguous recovery checkpoint was accepted")
	}
	nonCanonical := append([]byte{' '}, payload...)
	if _, err := SaveRecoveryCheckpoint(filepath.Join(directory, "non-canonical.json"), "", nonCanonical); err == nil {
		t.Fatal("non-canonical recovery checkpoint was persisted")
	}
}

func TestRecoveryPinCannotSwitchOriginOrDatabaseLineage(t *testing.T) {
	now := time.Date(2026, time.July, 29, 11, 30, 0, 0, time.UTC)
	directory := t.TempDir()
	root := testRecoverySigner(t, filepath.Join(directory, "root.json"), now)
	oldIdentity := testRotationSigner(t, filepath.Join(directory, "old-identity.json"), now)
	newIdentity := testRotationSigner(t, filepath.Join(directory, "new-identity.json"), now)
	origin := "https://remote.example"
	lineage := testRotationLineage(26)
	checkpoint := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint.json"), "", root, newIdentity,
		origin, lineage, 1, 2, now.Add(-time.Minute), now.Add(time.Hour))
	challenge := testRotationChallenge(27)
	response, err := newIdentity.SignRecoveryResponse(checkpoint, origin, lineage, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	verification, revision, _, err := VerifyRecoveryResponse(response, origin, challenge, now, checkpoint)
	if err != nil {
		t.Fatal(err)
	}

	foreignCases := []struct {
		name    string
		origin  string
		lineage string
	}{
		{name: "origin", origin: "https://foreign.example", lineage: lineage},
		{name: "lineage", origin: origin, lineage: testRotationLineage(28)},
	}
	for _, testCase := range foreignCases {
		t.Run(testCase.name, func(t *testing.T) {
			attestation, signErr := oldIdentity.Sign(testCase.origin, testCase.lineage, challenge, now)
			if signErr != nil {
				t.Fatal(signErr)
			}
			foreignVerification, verifyErr := Verify(attestation, testCase.origin, challenge, now)
			if verifyErr != nil {
				t.Fatal(verifyErr)
			}
			pinPath := filepath.Join(directory, testCase.name+"-pin.json")
			pin, saveErr := SavePinAtRevision(pinPath, foreignVerification, 1, oldIdentity.Fingerprint(), now)
			if saveErr != nil {
				t.Fatal(saveErr)
			}
			if _, _, advanceErr := AdvanceRecoveryPin(pinPath, pin, verification, revision, checkpoint, now.Add(time.Second)); advanceErr == nil {
				t.Fatal("recovery checkpoint switched an existing pin to another origin or database lineage")
			}
		})
	}
}

func TestConcurrentRecoveryPinAdvancePublishesHighestExactCheckpointOnce(t *testing.T) {
	now := time.Date(2026, time.July, 29, 12, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	root := testRecoverySigner(t, filepath.Join(directory, "root.json"), now)
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now)
	origin := "https://remote.example"
	lineage := testRotationLineage(24)
	first := testRecoveryCheckpoint(t, filepath.Join(directory, "first.json"), "", root, identity, origin, lineage, 1, 1,
		now.Add(-time.Hour), now.Add(time.Hour))
	challenge := testRotationChallenge(25)
	response, _ := identity.SignRecoveryResponse(first, origin, lineage, challenge, now)
	verification, revision, _, _ := VerifyRecoveryResponse(response, origin, challenge, now, first)
	pinPath := filepath.Join(directory, "pin.json")
	pin, err := SaveRecoveryPin(pinPath, verification, revision, identity.Fingerprint(), first, root.Fingerprint(), now)
	if err != nil {
		t.Fatal(err)
	}
	second := testRecoveryCheckpoint(t, filepath.Join(directory, "second.json"), filepath.Join(directory, "first.json"), root, identity,
		origin, lineage, 2, 1, now.Add(-time.Minute), now.Add(24*time.Hour))
	const workers = 16
	results := make(chan struct {
		changed bool
		err     error
	}, workers)
	var group sync.WaitGroup
	for index := 0; index < workers; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			_, changed, err := AdvanceRecoveryPin(pinPath, pin, verification, revision, second, now.Add(time.Second))
			results <- struct {
				changed bool
				err     error
			}{changed: changed, err: err}
		}()
	}
	group.Wait()
	close(results)
	changed := 0
	for result := range results {
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.changed {
			changed++
		}
	}
	if changed != 1 {
		t.Fatalf("changed=%d, want one atomic checkpoint adopter", changed)
	}
	loaded, err := LoadPin(pinPath)
	if err != nil || loaded.RecoverySequence != 2 || loaded.Version != RecoveryPinVersion {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
	entries, _ := os.ReadDir(directory)
	for _, entry := range entries {
		if bytes.Contains([]byte(entry.Name()), []byte(".replace-")) {
			t.Fatalf("replacement staging file remained: %s", entry.Name())
		}
	}
}

const ed25519SignatureSizeForTest = 64

func testRecoverySigner(t *testing.T, path string, createdAt time.Time) *RecoverySigner {
	t.Helper()
	if _, err := GenerateRecoveryKey(path, createdAt); err != nil {
		t.Fatal(err)
	}
	signer, err := LoadRecoverySigner(path)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func testRecoveryCheckpoint(t *testing.T, path, previous string, root *RecoverySigner, identity *Signer, origin, lineage string,
	sequence, revision uint64, notBefore, expires time.Time) RecoveryCheckpoint {
	t.Helper()
	payload := mustRecoveryCheckpoint(t, root, identity, origin, lineage, sequence, revision, notBefore, expires)
	checkpoint, err := SaveRecoveryCheckpoint(path, previous, payload)
	if err != nil {
		t.Fatal(err)
	}
	return checkpoint
}

func mustRecoveryCheckpoint(t *testing.T, root *RecoverySigner, identity *Signer, origin, lineage string,
	sequence, revision uint64, notBefore, expires time.Time) []byte {
	t.Helper()
	payload, err := CreateRecoveryCheckpoint(root, identity, origin, lineage, sequence, revision, notBefore, expires)
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func mustRecoveryCheckpointError(root *RecoverySigner, identity *Signer, origin, lineage string,
	sequence, revision uint64, notBefore, expires time.Time) error {
	_, err := CreateRecoveryCheckpoint(root, identity, origin, lineage, sequence, revision, notBefore, expires)
	return err
}
