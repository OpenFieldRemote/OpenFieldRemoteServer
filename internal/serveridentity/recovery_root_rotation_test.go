package serveridentity

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestRecoveryRootRotationAdvancesPinnedRootWithoutOnlineIdentityChange(t *testing.T) {
	now := time.Date(2026, time.July, 30, 10, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	rootOne := testRecoverySigner(t, filepath.Join(directory, "root-1.json"), now.Add(-time.Hour))
	rootTwo := testRecoverySigner(t, filepath.Join(directory, "root-2.json"), now.Add(-time.Hour))
	rootThree := testRecoverySigner(t, filepath.Join(directory, "root-3.json"), now.Add(-time.Hour))
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now.Add(-time.Hour))
	origin := "https://remote.example"
	lineage := testRotationLineage(31)
	challenge := testRotationChallenge(32)

	checkpointOne := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint-1.json"), "", rootOne, identity,
		origin, lineage, 1, 1, now.Add(-time.Hour), now.Add(24*time.Hour))
	responseOne, err := identity.SignRecoveryResponse(checkpointOne, origin, lineage, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	verificationOne, revisionOne, _, err := VerifyRecoveryResponse(responseOne, origin, challenge, now, checkpointOne)
	if err != nil {
		t.Fatal(err)
	}
	pinPath := filepath.Join(directory, "pin.json")
	pin, err := SaveRecoveryPin(pinPath, verificationOne, revisionOne, identity.Fingerprint(), checkpointOne, rootOne.Fingerprint(), now)
	if err != nil || RecoveryRootRevision(pin) != 1 {
		t.Fatalf("pin=%+v err=%v", pin, err)
	}

	chainTwoPath := filepath.Join(directory, "root-chain-2.json")
	chainTwo := testRecoveryRootRotationChain(t, chainTwoPath, "", rootOne, rootTwo, origin, lineage, 2,
		now.Add(-time.Minute), now.Add(24*time.Hour))
	preStaged, changed, err := AdvanceRecoveryPinWithRootRotation(pinPath, pin, verificationOne, revisionOne, checkpointOne, chainTwo, now)
	if err != nil || changed || preStaged != pin {
		t.Fatalf("preStaged=%+v changed=%t err=%v", preStaged, changed, err)
	}
	checkpointTwoBytes := mustRecoveryCheckpoint(t, rootTwo, identity, origin, lineage, 2, 1, now.Add(-time.Minute), now.Add(24*time.Hour))
	checkpointTwo, err := SaveRecoveryCheckpointWithRootRotation(filepath.Join(directory, "checkpoint-2.json"),
		filepath.Join(directory, "checkpoint-1.json"), checkpointTwoBytes, chainTwo)
	if err != nil {
		t.Fatal(err)
	}
	responseTwo, err := identity.SignRecoveryResponse(checkpointTwo, origin, lineage, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	verificationTwo, revisionTwo, _, err := VerifyRecoveryResponse(responseTwo, origin, challenge, now, checkpointTwo)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := AdvanceRecoveryPin(pinPath, pin, verificationTwo, revisionTwo, checkpointTwo, now); err == nil {
		t.Fatal("changed recovery root was accepted without its out-of-band rotation chain")
	}
	advanced, changed, err := AdvanceRecoveryPinWithRootRotation(pinPath, pin, verificationTwo, revisionTwo, checkpointTwo, chainTwo, now)
	if err != nil || !changed || advanced.Version != RecoveryRootRotationPinVersion || RecoveryRootRevision(advanced) != 2 ||
		advanced.RecoveryRootFingerprint != rootTwo.Fingerprint() || advanced.RecoverySequence != 2 {
		t.Fatalf("advanced=%+v changed=%t err=%v", advanced, changed, err)
	}
	stable, changed, err := AdvanceRecoveryPinWithRootRotation(pinPath, advanced, verificationTwo, revisionTwo, checkpointTwo, chainTwo, now.Add(time.Second))
	if err != nil || changed || stable != advanced {
		t.Fatalf("stable=%+v changed=%t err=%v", stable, changed, err)
	}

	chainThreePath := filepath.Join(directory, "root-chain-3.json")
	chainThree := testRecoveryRootRotationChain(t, chainThreePath, chainTwoPath, rootTwo, rootThree, origin, lineage, 3,
		now.Add(-time.Minute), now.Add(48*time.Hour))
	checkpointThreeBytes := mustRecoveryCheckpoint(t, rootThree, identity, origin, lineage, 3, 1, now.Add(-time.Minute), now.Add(24*time.Hour))
	checkpointThree, err := SaveRecoveryCheckpointWithRootRotation(filepath.Join(directory, "checkpoint-3.json"),
		filepath.Join(directory, "checkpoint-2.json"), checkpointThreeBytes, chainThree)
	if err != nil {
		t.Fatal(err)
	}
	responseThree, _ := identity.SignRecoveryResponse(checkpointThree, origin, lineage, challenge, now)
	verificationThree, revisionThree, _, _ := VerifyRecoveryResponse(responseThree, origin, challenge, now, checkpointThree)
	advancedAgain, changed, err := AdvanceRecoveryPinWithRootRotation(pinPath, advanced, verificationThree, revisionThree, checkpointThree, chainThree, now.Add(2*time.Second))
	if err != nil || !changed || RecoveryRootRevision(advancedAgain) != 3 || advancedAgain.RecoveryRootFingerprint != rootThree.Fingerprint() {
		t.Fatalf("advancedAgain=%+v changed=%t err=%v", advancedAgain, changed, err)
	}
	if _, _, err := AdvanceRecoveryPinWithRootRotation(pinPath, advancedAgain, verificationTwo, revisionTwo, checkpointTwo, chainTwo, now.Add(3*time.Second)); err == nil {
		t.Fatal("older recovery root revision rolled back the pin")
	}
}

func TestConcurrentRecoveryRootRotationPublishesOnePinRevision(t *testing.T) {
	now := time.Date(2026, time.July, 30, 12, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	rootOne := testRecoverySigner(t, filepath.Join(directory, "root-1.json"), now)
	rootTwo := testRecoverySigner(t, filepath.Join(directory, "root-2.json"), now)
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now)
	origin := "https://remote.example"
	lineage := testRotationLineage(35)
	checkpointOne := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint-1.json"), "", rootOne, identity,
		origin, lineage, 1, 1, now.Add(-time.Minute), now.Add(time.Hour))
	challenge := testRotationChallenge(36)
	responseOne, _ := identity.SignRecoveryResponse(checkpointOne, origin, lineage, challenge, now)
	verificationOne, revisionOne, _, _ := VerifyRecoveryResponse(responseOne, origin, challenge, now, checkpointOne)
	pinPath := filepath.Join(directory, "pin.json")
	pin, err := SaveRecoveryPin(pinPath, verificationOne, revisionOne, identity.Fingerprint(), checkpointOne, rootOne.Fingerprint(), now)
	if err != nil {
		t.Fatal(err)
	}
	chain := testRecoveryRootRotationChain(t, filepath.Join(directory, "chain.json"), "", rootOne, rootTwo, origin, lineage, 2,
		now.Add(-time.Minute), now.Add(time.Hour))
	checkpointTwoBytes := mustRecoveryCheckpoint(t, rootTwo, identity, origin, lineage, 2, 1, now.Add(-time.Minute), now.Add(time.Hour))
	checkpointTwo, err := SaveRecoveryCheckpointWithRootRotation(filepath.Join(directory, "checkpoint-2.json"),
		filepath.Join(directory, "checkpoint-1.json"), checkpointTwoBytes, chain)
	if err != nil {
		t.Fatal(err)
	}
	foreignTransition, err := CreateRecoveryRootRotation(rootOne, rootTwo, "https://foreign.example", lineage, 2,
		now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	foreignChain, err := SaveRecoveryRootRotationChain(filepath.Join(directory, "foreign-chain.json"), "", foreignTransition, rootOne, rootTwo)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SaveRecoveryCheckpointWithRootRotation(filepath.Join(directory, "foreign-checkpoint.json"),
		filepath.Join(directory, "checkpoint-1.json"), checkpointTwoBytes, foreignChain); err == nil {
		t.Fatal("recovery root rotation from another origin authorized a checkpoint")
	}
	responseTwo, _ := identity.SignRecoveryResponse(checkpointTwo, origin, lineage, challenge, now)
	verificationTwo, revisionTwo, _, _ := VerifyRecoveryResponse(responseTwo, origin, challenge, now, checkpointTwo)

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
			_, changed, advanceErr := AdvanceRecoveryPinWithRootRotation(pinPath, pin, verificationTwo, revisionTwo, checkpointTwo, chain, now.Add(time.Second))
			results <- struct {
				changed bool
				err     error
			}{changed: changed, err: advanceErr}
		}()
	}
	group.Wait()
	close(results)
	changedCount := 0
	for result := range results {
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.changed {
			changedCount++
		}
	}
	if changedCount != 1 {
		t.Fatalf("changed=%d, want exactly one recovery-root pin writer", changedCount)
	}
	loaded, err := LoadPin(pinPath)
	if err != nil || loaded.Version != RecoveryRootRotationPinVersion || RecoveryRootRevision(loaded) != 2 ||
		loaded.RecoveryRootFingerprint != rootTwo.Fingerprint() {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
}

func TestRecoveryRootRotationRequiresCanonicalDualSignaturesContinuityAndCurrentWindow(t *testing.T) {
	now := time.Date(2026, time.July, 30, 11, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	rootOne := testRecoverySigner(t, filepath.Join(directory, "root-1.json"), now)
	rootTwo := testRecoverySigner(t, filepath.Join(directory, "root-2.json"), now)
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now)
	origin := "https://remote.example"
	lineage := testRotationLineage(33)
	transition, err := CreateRecoveryRootRotation(rootOne, rootTwo, origin, lineage, 2, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var envelope recoveryRootRotationEnvelope
	if err := json.Unmarshal(transition, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.AcceptanceSignature = encode(bytes.Repeat([]byte{7}, ed25519SignatureSizeForTest))
	tampered, _ := json.Marshal(envelope)
	if _, err := SaveRecoveryRootRotationChain(filepath.Join(directory, "tampered.json"), "", tampered, rootOne, rootTwo); err == nil {
		t.Fatal("root rotation with a forged new-root acceptance signature was accepted")
	}
	nonCanonical := append([]byte{' '}, transition...)
	if _, err := SaveRecoveryRootRotationChain(filepath.Join(directory, "non-canonical.json"), "", nonCanonical, rootOne, rootTwo); err == nil {
		t.Fatal("non-canonical recovery root transition was accepted")
	}
	if _, err := CreateRecoveryRootRotation(rootOne, rootOne, origin, lineage, 2, now, now.Add(time.Hour)); err == nil {
		t.Fatal("recovery root rotation reused the same key")
	}
	if _, err := CreateRecoveryRootRotation(rootOne, rootTwo, origin, lineage, 2, now, now.Add(367*24*time.Hour)); err == nil {
		t.Fatal("recovery root rotation exceeded its bounded adoption window")
	}

	chainPath := filepath.Join(directory, "chain.json")
	chain := testRecoveryRootRotationChain(t, chainPath, "", rootOne, rootTwo, origin, lineage, 2,
		now.Add(-2*time.Hour), now.Add(-time.Hour))
	checkpointOne := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint-1.json"), "", rootOne, identity,
		origin, lineage, 1, 1, now.Add(-time.Hour), now.Add(time.Hour))
	checkpointTwoBytes := mustRecoveryCheckpoint(t, rootTwo, identity, origin, lineage, 2, 1, now.Add(-time.Minute), now.Add(time.Hour))
	checkpointTwo, err := SaveRecoveryCheckpointWithRootRotation(filepath.Join(directory, "checkpoint-2.json"),
		filepath.Join(directory, "checkpoint-1.json"), checkpointTwoBytes, chain)
	if err != nil {
		t.Fatal(err)
	}
	challenge := testRotationChallenge(34)
	responseOne, _ := identity.SignRecoveryResponse(checkpointOne, origin, lineage, challenge, now)
	verificationOne, revisionOne, _, _ := VerifyRecoveryResponse(responseOne, origin, challenge, now, checkpointOne)
	pinPath := filepath.Join(directory, "pin.json")
	pin, err := SaveRecoveryPin(pinPath, verificationOne, revisionOne, identity.Fingerprint(), checkpointOne, rootOne.Fingerprint(), now)
	if err != nil {
		t.Fatal(err)
	}
	responseTwo, _ := identity.SignRecoveryResponse(checkpointTwo, origin, lineage, challenge, now)
	verificationTwo, revisionTwo, _, _ := VerifyRecoveryResponse(responseTwo, origin, challenge, now, checkpointTwo)
	if _, _, err := AdvanceRecoveryPinWithRootRotation(pinPath, pin, verificationTwo, revisionTwo, checkpointTwo, chain, now); err == nil {
		t.Fatal("expired recovery root transition authorized a pin update")
	}

	reusedTransition, err := CreateRecoveryRootRotation(rootTwo, rootOne, origin, lineage, 3, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SaveRecoveryRootRotationChain(filepath.Join(directory, "reused-root-chain.json"), chainPath, reusedTransition, rootTwo, rootOne); err == nil {
		t.Fatal("recovery root rotation chain reused a retired root")
	}
}

func testRecoveryRootRotationChain(t *testing.T, path, previousPath string, previous, active *RecoverySigner, origin, lineage string,
	revision uint64, notBefore, expiresAt time.Time) *RecoveryRootRotationChain {
	t.Helper()
	transition, err := CreateRecoveryRootRotation(previous, active, origin, lineage, revision, notBefore, expiresAt)
	if err != nil {
		t.Fatal(err)
	}
	chain, err := SaveRecoveryRootRotationChain(path, previousPath, transition, previous, active)
	if err != nil {
		t.Fatal(err)
	}
	return chain
}
