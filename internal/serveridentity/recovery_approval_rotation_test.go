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

func TestRecoveryApprovalBundleRotationRequiresOldAndNewQuorumsAndAdvancesPin(t *testing.T) {
	now := time.Date(2026, time.August, 1, 10, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	signers, keys := testRecoveryApprovalSigners(t, directory, 6, now)
	oldBundle, err := SaveRecoveryApprovalBundle(filepath.Join(directory, "old-bundle.json"), 2, keys[:3])
	if err != nil {
		t.Fatal(err)
	}
	newBundle, err := SaveRecoveryApprovalBundle(filepath.Join(directory, "new-bundle.json"), 3,
		[]RecoveryApprovalPublicKey{keys[2], keys[3], keys[4], keys[5]})
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://remote.example"
	lineage := testRotationLineage(51)
	transition, err := CreateRecoveryApprovalRotation(oldBundle, newBundle, signers[:2], signers[2:5], origin, lineage, 2,
		now.Add(-time.Hour), now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	chainPath := filepath.Join(directory, "approval-rotation-chain.json")
	chain, err := SaveRecoveryApprovalRotationChain(chainPath, "", transition, oldBundle, newBundle)
	if err != nil || chain.Revision() != 2 || chain.BundleID() != newBundle.BundleID() || chain.Threshold() != 3 {
		t.Fatalf("chain=%+v err=%v", chain, err)
	}
	loadedChain, err := LoadRecoveryApprovalRotationChain(chainPath)
	if err != nil || loadedChain.Revision() != 2 || loadedChain.Origin() != origin || loadedChain.InstanceLineageID() != lineage {
		t.Fatalf("loadedChain=%+v err=%v", loadedChain, err)
	}

	root := testRecoverySigner(t, filepath.Join(directory, "root.json"), now.Add(-time.Hour))
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now.Add(-time.Hour))
	checkpointOnePath := filepath.Join(directory, "checkpoint-1.json")
	checkpointOne := testRecoveryCheckpoint(t, checkpointOnePath, "", root, identity, origin, lineage, 1, 1,
		now.Add(-time.Minute), now.Add(time.Hour))
	oldEvidence := testRecoveryApprovalEvidence(t, directory, "old", oldBundle, checkpointOne, signers[:2])
	challenge := testRotationChallenge(52)
	response, _ := identity.SignRecoveryResponse(checkpointOne, origin, lineage, challenge, now)
	verification, revision, _, _ := VerifyRecoveryResponse(response, origin, challenge, now, checkpointOne)
	pinPath := filepath.Join(directory, "pin.json")
	pin, err := SaveRecoveryPinWithApprovals(pinPath, verification, revision, identity.Fingerprint(), checkpointOne,
		root.Fingerprint(), oldEvidence, now)
	if err != nil || pin.Version != RecoveryApprovalPinVersion || RecoveryApprovalRevision(pin) != 1 {
		t.Fatalf("pin=%+v err=%v", pin, err)
	}
	if approvalRevision, err := ValidateRecoveryApprovalBundleRotation(pin, newBundle, loadedChain, now); err != nil || approvalRevision != 2 {
		t.Fatalf("approvalRevision=%d err=%v", approvalRevision, err)
	}
	wrongOrigin := pin
	wrongOrigin.Origin = "https://other.example"
	if _, err := ValidateRecoveryApprovalBundleRotation(wrongOrigin, newBundle, loadedChain, now); err == nil {
		t.Fatal("an approval bundle rotation chain crossed its pinned origin")
	}
	wrongLineage := pin
	wrongLineage.InstanceLineageID = testRotationLineage(59)
	if _, err := ValidateRecoveryApprovalBundleRotation(wrongLineage, newBundle, loadedChain, now); err == nil {
		t.Fatal("an approval bundle rotation chain crossed its database lineage")
	}
	if _, err := ValidateRecoveryApprovalBundleRotation(pin, newBundle, loadedChain, now.Add(-2*time.Hour)); err == nil {
		t.Fatal("an approval bundle rotation was authorized before its adoption window")
	}
	if _, err := ValidateRecoveryApprovalBundleRotation(pin, newBundle, loadedChain, now.Add(25*time.Hour)); err == nil {
		t.Fatal("an approval bundle rotation was authorized after its adoption window")
	}

	preDistributed, changed, err := AdvanceRecoveryPinWithRotationsAndApprovals(pinPath, pin, verification, revision, checkpointOne,
		nil, loadedChain, oldEvidence, now.Add(time.Second))
	if err != nil || changed || preDistributed.Version != RecoveryApprovalPinVersion || RecoveryApprovalRevision(preDistributed) != 1 {
		t.Fatalf("preDistributed=%+v changed=%t err=%v", preDistributed, changed, err)
	}

	newEvidence := testRecoveryApprovalEvidence(t, directory, "new", newBundle, checkpointOne, signers[2:5])
	if _, _, err := AdvanceRecoveryPinWithRootRotationAndApprovals(pinPath, pin, verification, revision, checkpointOne,
		nil, newEvidence, now.Add(2*time.Second)); err == nil {
		t.Fatal("a recovery approval bundle changed without its rotation chain")
	}
	rotated, changed, err := AdvanceRecoveryPinWithRotationsAndApprovals(pinPath, pin, verification, revision, checkpointOne,
		nil, loadedChain, newEvidence, now.Add(2*time.Second))
	if err != nil || !changed || rotated.Version != RecoveryApprovalRotationPinVersion || RecoveryApprovalRevision(rotated) != 2 ||
		rotated.RecoveryApprovalBundleID != newBundle.BundleID() || rotated.RecoveryApprovalThreshold != 3 {
		t.Fatalf("rotated=%+v changed=%t err=%v", rotated, changed, err)
	}
	if _, _, err := AdvanceRecoveryPinWithRotationsAndApprovals(pinPath, rotated, verification, revision, checkpointOne,
		nil, nil, oldEvidence, now.Add(3*time.Second)); err == nil {
		t.Fatal("a retired recovery approval bundle was accepted after rotation")
	}
	stable, changed, err := AdvanceRecoveryPinWithRotationsAndApprovals(pinPath, rotated, verification, revision, checkpointOne,
		nil, nil, newEvidence, now.Add(3*time.Second))
	if err != nil || changed || stable != rotated {
		t.Fatalf("stable=%+v changed=%t err=%v", stable, changed, err)
	}

	checkpointTwo := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint-2.json"), checkpointOnePath,
		root, identity, origin, lineage, 2, 1, now.Add(-time.Minute), now.Add(2*time.Hour))
	newEvidenceTwo := testRecoveryApprovalEvidence(t, directory, "new-two", newBundle, checkpointTwo, signers[3:6])
	responseTwo, _ := identity.SignRecoveryResponse(checkpointTwo, origin, lineage, challenge, now)
	verificationTwo, revisionTwo, _, _ := VerifyRecoveryResponse(responseTwo, origin, challenge, now, checkpointTwo)
	advanced, changed, err := AdvanceRecoveryPinWithRotationsAndApprovals(pinPath, rotated, verificationTwo, revisionTwo, checkpointTwo,
		nil, nil, newEvidenceTwo, now.Add(4*time.Second))
	if err != nil || !changed || RecoveryApprovalRevision(advanced) != 2 || advanced.RecoverySequence != 2 {
		t.Fatalf("advanced=%+v changed=%t err=%v", advanced, changed, err)
	}
}

func TestRecoveryApprovalBundleRotationRejectsTamperingWrongQuorumsAndNonCanonicalFiles(t *testing.T) {
	now := time.Date(2026, time.August, 1, 11, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	signers, keys := testRecoveryApprovalSigners(t, directory, 6, now)
	oldBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "old.json"), 2, keys[:3])
	newBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "new.json"), 3, keys[2:6])
	origin := "https://remote.example"
	lineage := testRotationLineage(53)
	if _, err := CreateRecoveryApprovalRotation(oldBundle, newBundle, signers[:1], signers[2:5], origin, lineage, 2,
		now.Add(-time.Hour), now.Add(time.Hour)); err == nil {
		t.Fatal("an old bundle below its threshold authorized a rotation")
	}
	if _, err := CreateRecoveryApprovalRotation(oldBundle, newBundle, signers[:2], signers[3:5], origin, lineage, 2,
		now.Add(-time.Hour), now.Add(time.Hour)); err == nil {
		t.Fatal("a new bundle below its threshold accepted a rotation")
	}
	if _, err := CreateRecoveryApprovalRotation(oldBundle, newBundle, signers[3:5], signers[2:5], origin, lineage, 2,
		now.Add(-time.Hour), now.Add(time.Hour)); err == nil {
		t.Fatal("signers outside the old bundle authorized a rotation")
	}
	transition, err := CreateRecoveryApprovalRotation(oldBundle, newBundle, signers[:2], signers[2:5], origin, lineage, 2,
		now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var envelope recoveryApprovalRotationEnvelope
	if err := json.Unmarshal(transition, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.AuthorizingSignatures[0].Signature = encode(bytes.Repeat([]byte{7}, ed25519SignatureSizeForTest))
	tampered, _ := json.Marshal(envelope)
	if _, err := SaveRecoveryApprovalRotationChain(filepath.Join(directory, "tampered-chain.json"), "", tampered, oldBundle, newBundle); err == nil {
		t.Fatal("a tampered old-quorum signature was accepted")
	}
	if err := json.Unmarshal(transition, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.AcceptanceSignatures[0].Signature = encode(bytes.Repeat([]byte{9}, ed25519SignatureSizeForTest))
	tamperedAcceptance, _ := json.Marshal(envelope)
	if _, err := SaveRecoveryApprovalRotationChain(filepath.Join(directory, "tampered-acceptance-chain.json"), "", tamperedAcceptance, oldBundle, newBundle); err == nil {
		t.Fatal("a tampered new-quorum acceptance signature was accepted")
	}
	if err := json.Unmarshal(transition, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.AcceptanceSignatures[0].Signature = envelope.AuthorizingSignatures[0].Signature
	crossDomain, _ := json.Marshal(envelope)
	if _, err := SaveRecoveryApprovalRotationChain(filepath.Join(directory, "cross-domain-chain.json"), "", crossDomain, oldBundle, newBundle); err == nil {
		t.Fatal("an authorizing-domain signature was accepted as new-bundle acceptance")
	}
	gapTransition, err := CreateRecoveryApprovalRotation(oldBundle, newBundle, signers[:2], signers[2:5], origin, lineage, 3,
		now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	suffix, err := SaveRecoveryApprovalRotationChain(filepath.Join(directory, "suffix-chain.json"), "", gapTransition, oldBundle, newBundle)
	if err != nil || suffix.BaseRevision() != 2 || suffix.Revision() != 3 {
		t.Fatalf("suffix=%+v err=%v", suffix, err)
	}
	if _, err := suffix.authorize(oldBundle.BundleID(), oldBundle.Threshold(), 1, newBundle, origin, lineage, now); err == nil {
		t.Fatal("a revision-3 suffix chain was accepted by a revision-1 pin")
	}
	suffixBytes, err := os.ReadFile(filepath.Join(directory, "suffix-chain.json"))
	if err != nil {
		t.Fatal(err)
	}
	var suffixFile recoveryApprovalRotationChainFile
	if err := json.Unmarshal(bytes.TrimSpace(suffixBytes), &suffixFile); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*recoveryApprovalRotationChainFile){
		"suffix base one": func(file *recoveryApprovalRotationChainFile) { file.BaseRevision = 1 },
		"legacy with base": func(file *recoveryApprovalRotationChainFile) {
			file.Version = RecoveryApprovalRotationVersion
			file.BaseRevision = 2
		},
	} {
		candidate := suffixFile
		mutate(&candidate)
		candidateBytes, _ := json.Marshal(candidate)
		candidatePath := filepath.Join(directory, name+".json")
		if err := os.WriteFile(candidatePath, append(candidateBytes, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRecoveryApprovalRotationChain(candidatePath); err == nil {
			t.Fatalf("non-canonical suffix metadata accepted: %s", name)
		}
	}
	chainPath := filepath.Join(directory, "chain.json")
	if _, err := SaveRecoveryApprovalRotationChain(chainPath, "", transition, oldBundle, newBundle); err != nil {
		t.Fatal(err)
	}
	chainBytes, err := os.ReadFile(chainPath)
	if err != nil {
		t.Fatal(err)
	}
	nonCanonicalPath := filepath.Join(directory, "non-canonical-chain.json")
	if err := os.WriteFile(nonCanonicalPath, append([]byte{' '}, chainBytes...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRecoveryApprovalRotationChain(nonCanonicalPath); err == nil {
		t.Fatal("a non-canonical recovery approval rotation chain was accepted")
	}
	if _, err := CreateRecoveryApprovalRotation(oldBundle, oldBundle, signers[:2], signers[:2], origin, lineage, 2,
		now.Add(-time.Hour), now.Add(time.Hour)); err == nil {
		t.Fatal("a recovery approval bundle rotated to itself")
	}
	thirdBundle, err := SaveRecoveryApprovalBundle(filepath.Join(directory, "third.json"), 2,
		[]RecoveryApprovalPublicKey{keys[0], keys[3], keys[5]})
	if err != nil {
		t.Fatal(err)
	}
	transitionThree, err := CreateRecoveryApprovalRotation(newBundle, thirdBundle, signers[2:5],
		[]*RecoveryApprovalSigner{signers[0], signers[3]}, origin, lineage, 3, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	extendedPath := filepath.Join(directory, "extended-chain.json")
	extended, err := SaveRecoveryApprovalRotationChain(extendedPath, chainPath, transitionThree, newBundle, thirdBundle)
	if err != nil || extended.Revision() != 3 || extended.BundleID() != thirdBundle.BundleID() {
		t.Fatalf("extended=%+v err=%v", extended, err)
	}
	wrongOriginTransition, err := CreateRecoveryApprovalRotation(newBundle, thirdBundle, signers[2:5],
		[]*RecoveryApprovalSigner{signers[0], signers[3]}, "https://other.example", lineage, 3,
		now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SaveRecoveryApprovalRotationChain(filepath.Join(directory, "wrong-origin-chain.json"), chainPath,
		wrongOriginTransition, newBundle, thirdBundle); err == nil {
		t.Fatal("an approval bundle rotation chain changed origin during extension")
	}
	reuseTransition, err := CreateRecoveryApprovalRotation(thirdBundle, oldBundle,
		[]*RecoveryApprovalSigner{signers[0], signers[3]}, signers[:2], origin, lineage, 4,
		now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SaveRecoveryApprovalRotationChain(filepath.Join(directory, "reused-bundle-chain.json"), extendedPath,
		reuseTransition, thirdBundle, oldBundle); err == nil {
		t.Fatal("an approval bundle rotation chain reused a retired bundle")
	}
}

func TestConcurrentRecoveryApprovalBundleRotationPublishesOnce(t *testing.T) {
	now := time.Date(2026, time.August, 1, 12, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	signers, keys := testRecoveryApprovalSigners(t, directory, 5, now)
	oldBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "old.json"), 2, keys[:3])
	newBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "new.json"), 2, keys[2:5])
	origin := "https://remote.example"
	lineage := testRotationLineage(54)
	transition, _ := CreateRecoveryApprovalRotation(oldBundle, newBundle, signers[:2], signers[2:4], origin, lineage, 2,
		now.Add(-time.Hour), now.Add(time.Hour))
	chain, err := SaveRecoveryApprovalRotationChain(filepath.Join(directory, "chain.json"), "", transition, oldBundle, newBundle)
	if err != nil {
		t.Fatal(err)
	}
	root := testRecoverySigner(t, filepath.Join(directory, "root.json"), now)
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now)
	checkpoint := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint.json"), "", root, identity, origin, lineage, 1, 1,
		now.Add(-time.Minute), now.Add(time.Hour))
	oldEvidence := testRecoveryApprovalEvidence(t, directory, "old", oldBundle, checkpoint, signers[:2])
	newEvidence := testRecoveryApprovalEvidence(t, directory, "new", newBundle, checkpoint, signers[2:4])
	challenge := testRotationChallenge(55)
	response, _ := identity.SignRecoveryResponse(checkpoint, origin, lineage, challenge, now)
	verification, revision, _, _ := VerifyRecoveryResponse(response, origin, challenge, now, checkpoint)
	pinPath := filepath.Join(directory, "pin.json")
	pin, err := SaveRecoveryPinWithApprovals(pinPath, verification, revision, identity.Fingerprint(), checkpoint,
		root.Fingerprint(), oldEvidence, now)
	if err != nil {
		t.Fatal(err)
	}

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
			_, changed, advanceErr := AdvanceRecoveryPinWithRotationsAndApprovals(pinPath, pin, verification, revision, checkpoint,
				nil, chain, newEvidence, now.Add(time.Second))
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
		t.Fatalf("changed=%d, want one recovery approval bundle rotation writer", changedCount)
	}
}
