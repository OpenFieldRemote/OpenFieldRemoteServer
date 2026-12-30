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

func TestRecoveryCheckpointApprovalQuorumPinsEveryCheckpointAndRootRotation(t *testing.T) {
	now := time.Date(2026, time.July, 31, 10, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	signers, keys := testRecoveryApprovalSigners(t, directory, 3, now)
	bundlePath := filepath.Join(directory, "approval-bundle.json")
	bundle, err := SaveRecoveryApprovalBundle(bundlePath, 2, []RecoveryApprovalPublicKey{keys[2], keys[0], keys[1]})
	if err != nil {
		t.Fatal(err)
	}
	loadedBundle, err := LoadRecoveryApprovalBundle(bundlePath)
	if err != nil || loadedBundle.BundleID() != bundle.BundleID() || loadedBundle.Threshold() != 2 || len(loadedBundle.Keys()) != 3 {
		t.Fatalf("loaded bundle=%+v err=%v", loadedBundle, err)
	}

	rootOne := testRecoverySigner(t, filepath.Join(directory, "root-1.json"), now.Add(-time.Hour))
	rootTwo := testRecoverySigner(t, filepath.Join(directory, "root-2.json"), now.Add(-time.Hour))
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now.Add(-time.Hour))
	origin := "https://remote.example"
	lineage := testRotationLineage(41)
	challenge := testRotationChallenge(42)
	checkpointOnePath := filepath.Join(directory, "checkpoint-1.json")
	checkpointOne := testRecoveryCheckpoint(t, checkpointOnePath, "", rootOne, identity, origin, lineage, 1, 1,
		now.Add(-time.Minute), now.Add(time.Hour))
	approvalOne := filepath.Join(directory, "checkpoint-1-approval-1.json")
	approvalTwo := filepath.Join(directory, "checkpoint-1-approval-2.json")
	if err := SaveRecoveryCheckpointApproval(approvalOne, checkpointOne, bundle, signers[0]); err != nil {
		t.Fatal(err)
	}
	if err := SaveRecoveryCheckpointApproval(approvalTwo, checkpointOne, bundle, signers[1]); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRecoveryCheckpointApprovals(bundle, checkpointOne, []string{approvalOne}); err == nil {
		t.Fatal("one recovery approval satisfied a 2-of-3 quorum")
	}
	if _, err := VerifyRecoveryCheckpointApprovals(bundle, checkpointOne, []string{approvalOne, approvalOne}); err == nil {
		t.Fatal("one recovery approver was counted twice")
	}
	evidenceOne, err := VerifyRecoveryCheckpointApprovals(bundle, checkpointOne, []string{approvalTwo, approvalOne})
	if err != nil || evidenceOne.BundleID() != bundle.BundleID() || evidenceOne.Threshold() != 2 || evidenceOne.Verified() != 2 {
		t.Fatalf("evidence=%+v err=%v", evidenceOne, err)
	}

	responseOne, _ := identity.SignRecoveryResponse(checkpointOne, origin, lineage, challenge, now)
	verificationOne, revisionOne, _, _ := VerifyRecoveryResponse(responseOne, origin, challenge, now, checkpointOne)
	pinPath := filepath.Join(directory, "pin.json")
	pin, err := SaveRecoveryPinWithApprovals(pinPath, verificationOne, revisionOne, identity.Fingerprint(), checkpointOne,
		rootOne.Fingerprint(), evidenceOne, now)
	if err != nil || pin.Version != RecoveryApprovalPinVersion || RecoveryRootRevision(pin) != 1 ||
		pin.RecoveryApprovalBundleID != bundle.BundleID() || pin.RecoveryApprovalThreshold != 2 {
		t.Fatalf("pin=%+v err=%v", pin, err)
	}

	checkpointTwo := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint-2.json"), checkpointOnePath,
		rootOne, identity, origin, lineage, 2, 1, now.Add(-time.Minute), now.Add(2*time.Hour))
	approvalThree := filepath.Join(directory, "checkpoint-2-approval-1.json")
	approvalFour := filepath.Join(directory, "checkpoint-2-approval-3.json")
	if err := SaveRecoveryCheckpointApproval(approvalThree, checkpointTwo, bundle, signers[0]); err != nil {
		t.Fatal(err)
	}
	if err := SaveRecoveryCheckpointApproval(approvalFour, checkpointTwo, bundle, signers[2]); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRecoveryCheckpointApprovals(bundle, checkpointOne, []string{approvalThree, approvalFour}); err == nil {
		t.Fatal("approvals for another checkpoint were accepted")
	}
	evidenceTwo, err := VerifyRecoveryCheckpointApprovals(bundle, checkpointTwo, []string{approvalThree, approvalFour})
	if err != nil {
		t.Fatal(err)
	}
	responseTwo, _ := identity.SignRecoveryResponse(checkpointTwo, origin, lineage, challenge, now)
	verificationTwo, revisionTwo, _, _ := VerifyRecoveryResponse(responseTwo, origin, challenge, now, checkpointTwo)
	if _, _, err := AdvanceRecoveryPinWithRootRotation(pinPath, pin, verificationTwo, revisionTwo, checkpointTwo, nil, now); err == nil {
		t.Fatal("a quorum-pinned Viewer accepted a checkpoint without approval evidence")
	}
	advanced, changed, err := AdvanceRecoveryPinWithRootRotationAndApprovals(pinPath, pin, verificationTwo, revisionTwo,
		checkpointTwo, nil, evidenceTwo, now)
	if err != nil || !changed || advanced.Version != RecoveryApprovalPinVersion || advanced.RecoverySequence != 2 {
		t.Fatalf("advanced=%+v changed=%t err=%v", advanced, changed, err)
	}

	chain := testRecoveryRootRotationChain(t, filepath.Join(directory, "root-chain.json"), "", rootOne, rootTwo, origin, lineage, 2,
		now.Add(-time.Minute), now.Add(24*time.Hour))
	checkpointThreeBytes := mustRecoveryCheckpoint(t, rootTwo, identity, origin, lineage, 3, 1, now.Add(-time.Minute), now.Add(3*time.Hour))
	checkpointThree, err := SaveRecoveryCheckpointWithRootRotation(filepath.Join(directory, "checkpoint-3.json"),
		filepath.Join(directory, "checkpoint-2.json"), checkpointThreeBytes, chain)
	if err != nil {
		t.Fatal(err)
	}
	approvalFive := filepath.Join(directory, "checkpoint-3-approval-2.json")
	approvalSix := filepath.Join(directory, "checkpoint-3-approval-3.json")
	_ = SaveRecoveryCheckpointApproval(approvalFive, checkpointThree, bundle, signers[1])
	_ = SaveRecoveryCheckpointApproval(approvalSix, checkpointThree, bundle, signers[2])
	evidenceThree, err := VerifyRecoveryCheckpointApprovals(bundle, checkpointThree, []string{approvalFive, approvalSix})
	if err != nil {
		t.Fatal(err)
	}
	responseThree, _ := identity.SignRecoveryResponse(checkpointThree, origin, lineage, challenge, now)
	verificationThree, revisionThree, _, _ := VerifyRecoveryResponse(responseThree, origin, challenge, now, checkpointThree)
	advancedAgain, changed, err := AdvanceRecoveryPinWithRootRotationAndApprovals(pinPath, advanced, verificationThree, revisionThree,
		checkpointThree, chain, evidenceThree, now)
	if err != nil || !changed || RecoveryRootRevision(advancedAgain) != 2 || advancedAgain.RecoveryRootFingerprint != rootTwo.Fingerprint() {
		t.Fatalf("advancedAgain=%+v changed=%t err=%v", advancedAgain, changed, err)
	}
}

func TestRecoveryApprovalFilesRejectTamperingForeignKeysAndNonCanonicalBundles(t *testing.T) {
	now := time.Date(2026, time.July, 31, 11, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	signers, keys := testRecoveryApprovalSigners(t, directory, 4, now)
	bundlePath := filepath.Join(directory, "bundle.json")
	bundle, err := SaveRecoveryApprovalBundle(bundlePath, 3, keys[:3])
	if err != nil {
		t.Fatal(err)
	}
	root := testRecoverySigner(t, filepath.Join(directory, "root.json"), now)
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now)
	checkpoint := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint.json"), "", root, identity,
		"https://remote.example", testRotationLineage(43), 1, 1, now.Add(-time.Minute), now.Add(time.Hour))
	if err := SaveRecoveryCheckpointApproval(filepath.Join(directory, "foreign.json"), checkpoint, bundle, signers[3]); err == nil {
		t.Fatal("a signer outside the approval bundle created an approval")
	}
	paths := make([]string, 3)
	for index := range paths {
		paths[index] = filepath.Join(directory, "approval-"+string(rune('1'+index))+".json")
		if err := SaveRecoveryCheckpointApproval(paths[index], checkpoint, bundle, signers[index]); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	var envelope recoveryCheckpointApprovalEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Signature = encode(bytes.Repeat([]byte{9}, ed25519SignatureSizeForTest))
	tampered, _ := json.Marshal(envelope)
	tamperedPath := filepath.Join(directory, "tampered.json")
	if err := os.WriteFile(tamperedPath, append(tampered, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRecoveryCheckpointApprovals(bundle, checkpoint, []string{tamperedPath, paths[1], paths[2]}); err == nil {
		t.Fatal("a tampered approval signature satisfied quorum")
	}

	bundleData, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	nonCanonicalPath := filepath.Join(directory, "non-canonical-bundle.json")
	if err := os.WriteFile(nonCanonicalPath, append([]byte{' '}, bundleData...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRecoveryApprovalBundle(nonCanonicalPath); err == nil {
		t.Fatal("a non-canonical approval bundle was accepted")
	}
	if _, err := SaveRecoveryApprovalBundle(filepath.Join(directory, "duplicate-bundle.json"), 2,
		[]RecoveryApprovalPublicKey{keys[0], keys[1], keys[0]}); err == nil {
		t.Fatal("a duplicate approval key was accepted")
	}
	if _, err := SaveRecoveryApprovalBundle(filepath.Join(directory, "one-of-two.json"), 1, keys[:2]); err == nil {
		t.Fatal("a non-quorum approval policy was accepted")
	}
}

func TestRecoveryApprovalKeysAreDomainSeparatedAndJSONIsStrict(t *testing.T) {
	now := time.Date(2026, time.July, 31, 11, 30, 0, 0, time.UTC)
	directory := t.TempDir()
	approvalPrivatePath := filepath.Join(directory, "approval-private.json")
	approvalPublicPath := filepath.Join(directory, "approval-public.json")
	if _, err := GenerateRecoveryApprovalKey(approvalPrivatePath, approvalPublicPath, now); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRecoverySigner(approvalPrivatePath); err == nil {
		t.Fatal("a recovery approval key was accepted as a recovery root")
	}
	if _, err := LoadSigner(approvalPrivatePath); err == nil {
		t.Fatal("a recovery approval key was accepted as an online Server identity")
	}
	rootPath := filepath.Join(directory, "root.json")
	if _, err := GenerateRecoveryKey(rootPath, now); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRecoveryApprovalSigner(rootPath); err == nil {
		t.Fatal("a recovery root was accepted as a recovery approver")
	}
	identityPath := filepath.Join(directory, "identity.json")
	if _, err := GenerateKey(identityPath, now); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRecoveryApprovalSigner(identityPath); err == nil {
		t.Fatal("an online Server identity was accepted as a recovery approver")
	}

	publicDocument, err := os.ReadFile(approvalPublicPath)
	if err != nil {
		t.Fatal(err)
	}
	canonical := bytes.TrimSuffix(publicDocument, []byte{'\n'})
	unknownFieldPath := filepath.Join(directory, "approval-public-unknown.json")
	unknownField := append(append([]byte(nil), canonical[:len(canonical)-1]...), []byte(`,"unknown":true}\n`)...)
	if err := os.WriteFile(unknownFieldPath, unknownField, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRecoveryApprovalPublicKey(unknownFieldPath); err == nil {
		t.Fatal("an approval public key with an unknown JSON field was accepted")
	}
	duplicateFieldPath := filepath.Join(directory, "approval-public-duplicate.json")
	duplicateField := bytes.Replace(canonical, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)
	if err := os.WriteFile(duplicateFieldPath, append(duplicateField, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRecoveryApprovalPublicKey(duplicateFieldPath); err == nil {
		t.Fatal("an approval public key with a duplicate JSON field was accepted")
	}
}

func TestRecoveryPinCanExplicitlyUpgradeToApprovalQuorumAtTheSameCheckpoint(t *testing.T) {
	now := time.Date(2026, time.July, 31, 11, 45, 0, 0, time.UTC)
	directory := t.TempDir()
	signers, keys := testRecoveryApprovalSigners(t, directory, 3, now)
	bundle, err := SaveRecoveryApprovalBundle(filepath.Join(directory, "bundle.json"), 2, keys)
	if err != nil {
		t.Fatal(err)
	}
	root := testRecoverySigner(t, filepath.Join(directory, "root.json"), now.Add(-time.Hour))
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now.Add(-time.Hour))
	origin := "https://remote.example"
	lineage := testRotationLineage(46)
	checkpoint := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint.json"), "", root, identity, origin, lineage, 1, 1,
		now.Add(-time.Minute), now.Add(time.Hour))
	challenge := testRotationChallenge(47)
	response, err := identity.SignRecoveryResponse(checkpoint, origin, lineage, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	verification, revision, _, err := VerifyRecoveryResponse(response, origin, challenge, now, checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	pinPath := filepath.Join(directory, "pin.json")
	legacy, err := SaveRecoveryPin(pinPath, verification, revision, identity.Fingerprint(), checkpoint, root.Fingerprint(), now)
	if err != nil || legacy.Version != RecoveryPinVersion {
		t.Fatalf("legacy=%+v err=%v", legacy, err)
	}
	evidence := testRecoveryApprovalEvidence(t, directory, "upgrade", bundle, checkpoint, signers[:2])
	upgraded, changed, err := AdvanceRecoveryPinWithRootRotationAndApprovals(pinPath, legacy, verification, revision, checkpoint, nil, evidence,
		now.Add(time.Second))
	if err != nil || !changed || upgraded.Version != RecoveryApprovalPinVersion || upgraded.RecoveryApprovalBundleID != bundle.BundleID() {
		t.Fatalf("upgraded=%+v changed=%t err=%v", upgraded, changed, err)
	}
	if _, _, err := AdvanceRecoveryPinWithRootRotation(pinPath, upgraded, verification, revision, checkpoint, nil, now.Add(2*time.Second)); err == nil {
		t.Fatal("a quorum-upgraded pin accepted the checkpoint without approval evidence")
	}
}

func TestConcurrentRecoveryApprovalPinAdvancePublishesOnce(t *testing.T) {
	now := time.Date(2026, time.July, 31, 12, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	signers, keys := testRecoveryApprovalSigners(t, directory, 3, now)
	bundle, err := SaveRecoveryApprovalBundle(filepath.Join(directory, "bundle.json"), 2, keys)
	if err != nil {
		t.Fatal(err)
	}
	root := testRecoverySigner(t, filepath.Join(directory, "root.json"), now)
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now)
	origin := "https://remote.example"
	lineage := testRotationLineage(44)
	checkpointOnePath := filepath.Join(directory, "checkpoint-1.json")
	checkpointOne := testRecoveryCheckpoint(t, checkpointOnePath, "", root, identity, origin, lineage, 1, 1,
		now.Add(-time.Minute), now.Add(time.Hour))
	evidenceOne := testRecoveryApprovalEvidence(t, directory, "one", bundle, checkpointOne, signers[:2])
	challenge := testRotationChallenge(45)
	responseOne, _ := identity.SignRecoveryResponse(checkpointOne, origin, lineage, challenge, now)
	verificationOne, revisionOne, _, _ := VerifyRecoveryResponse(responseOne, origin, challenge, now, checkpointOne)
	pinPath := filepath.Join(directory, "pin.json")
	pin, err := SaveRecoveryPinWithApprovals(pinPath, verificationOne, revisionOne, identity.Fingerprint(), checkpointOne,
		root.Fingerprint(), evidenceOne, now)
	if err != nil {
		t.Fatal(err)
	}
	checkpointTwo := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint-2.json"), checkpointOnePath,
		root, identity, origin, lineage, 2, 1, now.Add(-time.Minute), now.Add(2*time.Hour))
	evidenceTwo := testRecoveryApprovalEvidence(t, directory, "two", bundle, checkpointTwo, signers[1:])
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
			_, changed, advanceErr := AdvanceRecoveryPinWithRootRotationAndApprovals(pinPath, pin, verificationTwo, revisionTwo,
				checkpointTwo, nil, evidenceTwo, now.Add(time.Second))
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
		t.Fatalf("changed=%d, want one approval-quorum pin writer", changedCount)
	}
}

func testRecoveryApprovalSigners(t *testing.T, directory string, count int, now time.Time) ([]*RecoveryApprovalSigner, []RecoveryApprovalPublicKey) {
	t.Helper()
	signers := make([]*RecoveryApprovalSigner, count)
	keys := make([]RecoveryApprovalPublicKey, count)
	for index := 0; index < count; index++ {
		privatePath := filepath.Join(directory, "approval-private-"+string(rune('1'+index))+".json")
		publicPath := filepath.Join(directory, "approval-public-"+string(rune('1'+index))+".json")
		key, err := GenerateRecoveryApprovalKey(privatePath, publicPath, now.Add(time.Duration(index)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		loadedKey, err := LoadRecoveryApprovalPublicKey(publicPath)
		if err != nil || loadedKey != key {
			t.Fatalf("loaded key=%+v key=%+v err=%v", loadedKey, key, err)
		}
		signer, err := LoadRecoveryApprovalSigner(privatePath)
		if err != nil {
			t.Fatal(err)
		}
		signers[index], keys[index] = signer, key
	}
	return signers, keys
}

func testRecoveryApprovalEvidence(t *testing.T, directory, prefix string, bundle *RecoveryApprovalBundle,
	checkpoint RecoveryCheckpoint, signers []*RecoveryApprovalSigner) RecoveryApprovalEvidence {
	t.Helper()
	paths := make([]string, len(signers))
	for index, signer := range signers {
		paths[index] = filepath.Join(directory, prefix+"-approval-"+string(rune('1'+index))+".json")
		if err := SaveRecoveryCheckpointApproval(paths[index], checkpoint, bundle, signer); err != nil {
			t.Fatal(err)
		}
	}
	evidence, err := VerifyRecoveryCheckpointApprovals(bundle, checkpoint, paths)
	if err != nil {
		t.Fatal(err)
	}
	return evidence
}
