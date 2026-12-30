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

func TestRecoveryApprovalEmergencyAuthorityReplacesLostQuorumAndKeepsPlannedRotation(t *testing.T) {
	now := time.Date(2026, time.August, 2, 10, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	signers, keys := testRecoveryApprovalSigners(t, directory, 10, now)
	oldBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "old.json"), 2, keys[:3])
	newBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "new.json"), 3, keys[3:7])
	emergencyBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "emergency.json"), 2, keys[7:10])
	authority, err := VerifyRecoveryApprovalEmergencyAuthority(oldBundle, emergencyBundle, emergencyBundle.BundleID())
	if err != nil || authority.BundleID() != emergencyBundle.BundleID() || authority.Threshold() != 2 {
		t.Fatalf("authority=%+v err=%v", authority, err)
	}

	origin := "https://remote.example"
	lineage := testRotationLineage(61)
	root := testRecoverySigner(t, filepath.Join(directory, "root.json"), now.Add(-time.Hour))
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now.Add(-time.Hour))
	checkpoint := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint.json"), "", root, identity,
		origin, lineage, 1, 1, now.Add(-time.Minute), now.Add(time.Hour))
	oldEvidence := testRecoveryApprovalEvidence(t, directory, "old", oldBundle, checkpoint, signers[:2])
	challenge := testRotationChallenge(62)
	response, _ := identity.SignRecoveryResponse(checkpoint, origin, lineage, challenge, now)
	verification, revision, _, _ := VerifyRecoveryResponse(response, origin, challenge, now, checkpoint)
	pinPath := filepath.Join(directory, "pin.json")
	pin, err := SaveRecoveryPinWithApprovalsAndEmergencyAuthority(pinPath, verification, revision, identity.Fingerprint(),
		checkpoint, root.Fingerprint(), oldEvidence, authority, now)
	if err != nil || pin.Version != RecoveryApprovalEmergencyPinVersion || RecoveryApprovalRevision(pin) != 1 ||
		pin.RecoveryApprovalEmergencyBundleID != emergencyBundle.BundleID() || pin.RecoveryApprovalEmergencySequence != 0 {
		t.Fatalf("pin=%+v err=%v", pin, err)
	}

	document, err := CreateRecoveryApprovalEmergencyRecovery(oldBundle, newBundle, emergencyBundle, signers[7:9], signers[3:6],
		checkpoint, 2, 1, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	recoveryPath := filepath.Join(directory, "emergency-recovery.json")
	recovery, err := SaveRecoveryApprovalEmergencyRecovery(recoveryPath, document)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadRecoveryApprovalEmergencyRecovery(recoveryPath)
	if err != nil || loaded.BundleID != recovery.BundleID || loaded.Revision != recovery.Revision ||
		loaded.EmergencyBundleID != recovery.EmergencyBundleID || loaded.RecoveryCheckpointDigest != recovery.RecoveryCheckpointDigest {
		t.Fatalf("loaded=%+v recovery=%+v err=%v", loaded, recovery, err)
	}
	newEvidence := testRecoveryApprovalEvidence(t, directory, "new", newBundle, checkpoint, signers[3:6])
	if _, _, err := AdvanceRecoveryPinWithRotationsAndApprovals(pinPath, pin, verification, revision, checkpoint,
		nil, nil, newEvidence, now.Add(time.Second)); err == nil {
		t.Fatal("a lost approval quorum was replaced without the pinned emergency authority")
	}
	rotated, changed, err := AdvanceRecoveryPinWithAuthorities(pinPath, pin, verification, revision, checkpoint,
		nil, nil, loaded, newEvidence, RecoveryApprovalEmergencyAuthorityEvidence{}, now.Add(time.Second))
	if err != nil || !changed || rotated.Version != RecoveryApprovalEmergencyPinVersion || RecoveryApprovalRevision(rotated) != 2 ||
		rotated.RecoveryApprovalBundleID != newBundle.BundleID() || rotated.RecoveryApprovalEmergencySequence != 1 {
		t.Fatalf("rotated=%+v changed=%t err=%v", rotated, changed, err)
	}
	if _, _, err := AdvanceRecoveryPinWithAuthorities(pinPath, rotated, verification, revision, checkpoint,
		nil, nil, loaded, newEvidence, RecoveryApprovalEmergencyAuthorityEvidence{}, now.Add(2*time.Second)); err == nil {
		t.Fatal("an emergency recovery authorization was replayed")
	}
	stable, changed, err := AdvanceRecoveryPinWithRotationsAndApprovals(pinPath, rotated, verification, revision, checkpoint,
		nil, nil, newEvidence, now.Add(2*time.Second))
	if err != nil || changed || stable != rotated {
		t.Fatalf("stable=%+v changed=%t err=%v", stable, changed, err)
	}

	thirdBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "third.json"), 2,
		[]RecoveryApprovalPublicKey{keys[0], keys[5], keys[6]})
	transition, err := CreateRecoveryApprovalRotation(newBundle, thirdBundle, signers[3:6],
		[]*RecoveryApprovalSigner{signers[0], signers[5]}, origin, lineage, 3, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	suffixPath := filepath.Join(directory, "post-emergency-suffix.json")
	suffix, err := SaveRecoveryApprovalRotationChain(suffixPath, "", transition, newBundle, thirdBundle)
	if err != nil || suffix.BaseRevision() != 2 || suffix.Revision() != 3 {
		t.Fatalf("suffix=%+v err=%v", suffix, err)
	}
	thirdEvidence := testRecoveryApprovalEvidence(t, directory, "third", thirdBundle, checkpoint,
		[]*RecoveryApprovalSigner{signers[0], signers[5]})
	thirdAuthority, err := VerifyRecoveryApprovalEmergencyAuthority(thirdBundle, emergencyBundle, emergencyBundle.BundleID())
	if err != nil {
		t.Fatal(err)
	}
	planned, changed, err := AdvanceRecoveryPinWithAuthorities(pinPath, rotated, verification, revision, checkpoint,
		nil, suffix, nil, thirdEvidence, thirdAuthority, now.Add(3*time.Second))
	if err != nil || !changed || RecoveryApprovalRevision(planned) != 3 ||
		planned.RecoveryApprovalEmergencySequence != 1 || planned.RecoveryApprovalBundleID != thirdBundle.BundleID() {
		t.Fatalf("planned=%+v changed=%t err=%v", planned, changed, err)
	}
}

func TestRecoveryApprovalEmergencyRejectsWeakAuthorityTamperingWrongStateAndWindow(t *testing.T) {
	now := time.Date(2026, time.August, 2, 11, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	signers, keys := testRecoveryApprovalSigners(t, directory, 10, now)
	oldBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "old.json"), 2, keys[:3])
	newBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "new.json"), 3, keys[3:7])
	emergencyBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "emergency.json"), 2, keys[7:10])
	overlapBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "overlap.json"), 2,
		[]RecoveryApprovalPublicKey{keys[0], keys[7], keys[8]})
	if _, err := VerifyRecoveryApprovalEmergencyAuthority(oldBundle, overlapBundle, overlapBundle.BundleID()); err == nil {
		t.Fatal("an emergency authority overlapping the routine approval policy was accepted")
	}
	if _, err := VerifyRecoveryApprovalEmergencyAuthority(oldBundle, emergencyBundle, oldBundle.BundleID()); err == nil {
		t.Fatal("an emergency authority was adopted without its independent exact bundle ID")
	}

	origin := "https://remote.example"
	lineage := testRotationLineage(63)
	root := testRecoverySigner(t, filepath.Join(directory, "root.json"), now)
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now)
	checkpoint := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint.json"), "", root, identity,
		origin, lineage, 1, 1, now.Add(-time.Minute), now.Add(time.Hour))
	if _, err := CreateRecoveryApprovalEmergencyRecovery(oldBundle, newBundle, emergencyBundle, signers[7:8], signers[3:6],
		checkpoint, 2, 1, now.Add(-time.Minute), now.Add(time.Hour)); err == nil {
		t.Fatal("an emergency authority below threshold authorized recovery")
	}
	if _, err := CreateRecoveryApprovalEmergencyRecovery(oldBundle, newBundle, emergencyBundle, signers[7:9], signers[3:5],
		checkpoint, 2, 1, now.Add(-time.Minute), now.Add(time.Hour)); err == nil {
		t.Fatal("a new approval policy below threshold accepted emergency recovery")
	}
	document, err := CreateRecoveryApprovalEmergencyRecovery(oldBundle, newBundle, emergencyBundle, signers[7:9], signers[3:6],
		checkpoint, 2, 1, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var envelope recoveryApprovalEmergencyEnvelope
	if err := json.Unmarshal(document, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.EmergencySignatures[0].Signature = encode(bytes.Repeat([]byte{5}, ed25519SignatureSizeForTest))
	tampered, _ := json.Marshal(envelope)
	if _, err := SaveRecoveryApprovalEmergencyRecovery(filepath.Join(directory, "tampered.json"), tampered); err == nil {
		t.Fatal("a tampered emergency quorum signature was accepted")
	}
	if err := json.Unmarshal(document, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.AcceptanceSignatures[0].Signature = envelope.EmergencySignatures[0].Signature
	crossDomain, _ := json.Marshal(envelope)
	if _, err := SaveRecoveryApprovalEmergencyRecovery(filepath.Join(directory, "cross-domain.json"), crossDomain); err == nil {
		t.Fatal("an emergency authorization signature was accepted as new-policy acceptance")
	}
	recoveryPath := filepath.Join(directory, "recovery.json")
	recovery, err := SaveRecoveryApprovalEmergencyRecovery(recoveryPath, document)
	if err != nil {
		t.Fatal(err)
	}
	authority, _ := VerifyRecoveryApprovalEmergencyAuthority(oldBundle, emergencyBundle, emergencyBundle.BundleID())
	oldEvidence := testRecoveryApprovalEvidence(t, directory, "old", oldBundle, checkpoint, signers[:2])
	challenge := testRotationChallenge(64)
	response, _ := identity.SignRecoveryResponse(checkpoint, origin, lineage, challenge, now)
	verification, revision, _, _ := VerifyRecoveryResponse(response, origin, challenge, now, checkpoint)
	pinPath := filepath.Join(directory, "pin.json")
	pin, _ := SaveRecoveryPinWithApprovalsAndEmergencyAuthority(pinPath, verification, revision, identity.Fingerprint(),
		checkpoint, root.Fingerprint(), oldEvidence, authority, now)
	if _, _, err := ValidateRecoveryApprovalEmergencyRecovery(pin, recovery, newBundle, checkpoint, now.Add(-2*time.Hour)); err == nil {
		t.Fatal("an emergency recovery was accepted before its window")
	}
	if _, _, err := ValidateRecoveryApprovalEmergencyRecovery(pin, recovery, newBundle, checkpoint, now.Add(2*time.Hour)); err == nil {
		t.Fatal("an emergency recovery was accepted after its window")
	}
	wrongCheckpoint := checkpoint
	wrongCheckpoint.Sequence++
	if _, _, err := ValidateRecoveryApprovalEmergencyRecovery(pin, recovery, newBundle, wrongCheckpoint, now); err == nil {
		t.Fatal("an emergency recovery crossed its exact checkpoint")
	}
	wrongPin := pin
	wrongPin.InstanceLineageID = testRotationLineage(65)
	if _, _, err := ValidateRecoveryApprovalEmergencyRecovery(wrongPin, recovery, newBundle, checkpoint, now); err == nil {
		t.Fatal("an emergency recovery crossed its pinned database lineage")
	}
	mutated := *recovery
	mutated.BundleID = oldBundle.BundleID()
	if _, _, err := ValidateRecoveryApprovalEmergencyRecovery(pin, &mutated, oldBundle, checkpoint, now); err == nil {
		t.Fatal("parsed emergency recovery metadata changed after signature verification")
	}
	mutated = *recovery
	mutated.Keys = append([]RecoveryApprovalPublicKey(nil), recovery.Keys...)
	mutated.Keys[0] = keys[0]
	if _, _, err := ValidateRecoveryApprovalEmergencyRecovery(pin, &mutated, newBundle, checkpoint, now); err == nil {
		t.Fatal("parsed emergency recovery policy changed after signature verification")
	}
	nonCanonicalPath := filepath.Join(directory, "noncanonical.json")
	if err := os.WriteFile(nonCanonicalPath, append([]byte{' '}, document...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRecoveryApprovalEmergencyRecovery(nonCanonicalPath); err == nil {
		t.Fatal("a non-canonical emergency recovery file was accepted")
	}
}

func TestConcurrentRecoveryApprovalEmergencyRecoveryPublishesOnce(t *testing.T) {
	now := time.Date(2026, time.August, 2, 12, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	signers, keys := testRecoveryApprovalSigners(t, directory, 9, now)
	oldBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "old.json"), 2, keys[:3])
	newBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "new.json"), 2, keys[3:6])
	emergencyBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "emergency.json"), 2, keys[6:9])
	origin := "https://remote.example"
	lineage := testRotationLineage(66)
	root := testRecoverySigner(t, filepath.Join(directory, "root.json"), now)
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now)
	checkpoint := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint.json"), "", root, identity,
		origin, lineage, 1, 1, now.Add(-time.Minute), now.Add(time.Hour))
	oldEvidence := testRecoveryApprovalEvidence(t, directory, "old", oldBundle, checkpoint, signers[:2])
	newEvidence := testRecoveryApprovalEvidence(t, directory, "new", newBundle, checkpoint, signers[3:5])
	authority, _ := VerifyRecoveryApprovalEmergencyAuthority(oldBundle, emergencyBundle, emergencyBundle.BundleID())
	challenge := testRotationChallenge(67)
	response, _ := identity.SignRecoveryResponse(checkpoint, origin, lineage, challenge, now)
	verification, revision, _, _ := VerifyRecoveryResponse(response, origin, challenge, now, checkpoint)
	pinPath := filepath.Join(directory, "pin.json")
	pin, _ := SaveRecoveryPinWithApprovalsAndEmergencyAuthority(pinPath, verification, revision, identity.Fingerprint(),
		checkpoint, root.Fingerprint(), oldEvidence, authority, now)
	document, _ := CreateRecoveryApprovalEmergencyRecovery(oldBundle, newBundle, emergencyBundle, signers[6:8], signers[3:5],
		checkpoint, 2, 1, now.Add(-time.Minute), now.Add(time.Hour))
	recovery, _ := SaveRecoveryApprovalEmergencyRecovery(filepath.Join(directory, "recovery.json"), document)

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
			_, changed, err := AdvanceRecoveryPinWithAuthorities(pinPath, pin, verification, revision, checkpoint,
				nil, nil, recovery, newEvidence, RecoveryApprovalEmergencyAuthorityEvidence{}, now.Add(time.Second))
			results <- struct {
				changed bool
				err     error
			}{changed: changed, err: err}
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
		t.Fatalf("changed=%d, want one emergency recovery writer", changedCount)
	}
}

func TestRecoveryApprovalEmergencyAuthorityUpgradesQuorumPinsAndRejectsCounterGaps(t *testing.T) {
	now := time.Date(2026, time.August, 2, 13, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	signers, keys := testRecoveryApprovalSigners(t, directory, 9, now)
	firstBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "first.json"), 2, keys[:3])
	secondBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "second.json"), 2, keys[3:6])
	emergencyBundle, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "emergency.json"), 2, keys[6:9])
	origin := "https://remote.example"
	lineage := testRotationLineage(68)
	root := testRecoverySigner(t, filepath.Join(directory, "root.json"), now)
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now)
	checkpoint := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint.json"), "", root, identity,
		origin, lineage, 1, 1, now.Add(-time.Minute), now.Add(time.Hour))
	firstEvidence := testRecoveryApprovalEvidence(t, directory, "first", firstBundle, checkpoint, signers[:2])
	secondEvidence := testRecoveryApprovalEvidence(t, directory, "second", secondBundle, checkpoint, signers[3:5])
	challenge := testRotationChallenge(69)
	response, _ := identity.SignRecoveryResponse(checkpoint, origin, lineage, challenge, now)
	verification, revision, _, _ := VerifyRecoveryResponse(response, origin, challenge, now, checkpoint)

	firstPinPath := filepath.Join(directory, "first-pin.json")
	firstPin, _ := SaveRecoveryPinWithApprovals(firstPinPath, verification, revision, identity.Fingerprint(), checkpoint,
		root.Fingerprint(), firstEvidence, now)
	firstAuthority, _ := VerifyRecoveryApprovalEmergencyAuthority(firstBundle, emergencyBundle, emergencyBundle.BundleID())
	upgradedFirst, changed, err := AdvanceRecoveryPinWithAuthorities(firstPinPath, firstPin, verification, revision, checkpoint,
		nil, nil, nil, firstEvidence, firstAuthority, now.Add(time.Second))
	if err != nil || !changed || upgradedFirst.Version != RecoveryApprovalEmergencyPinVersion ||
		RecoveryApprovalRevision(upgradedFirst) != 1 || upgradedFirst.RecoveryApprovalEmergencySequence != 0 {
		t.Fatalf("upgradedFirst=%+v changed=%t err=%v", upgradedFirst, changed, err)
	}

	secondPinPath := filepath.Join(directory, "second-pin.json")
	basePin, _ := SaveRecoveryPinWithApprovals(secondPinPath, verification, revision, identity.Fingerprint(), checkpoint,
		root.Fingerprint(), firstEvidence, now)
	transition, _ := CreateRecoveryApprovalRotation(firstBundle, secondBundle, signers[:2], signers[3:5], origin, lineage, 2,
		now.Add(-time.Minute), now.Add(time.Hour))
	chain, _ := SaveRecoveryApprovalRotationChain(filepath.Join(directory, "chain.json"), "", transition, firstBundle, secondBundle)
	rotated, _, err := AdvanceRecoveryPinWithRotationsAndApprovals(secondPinPath, basePin, verification, revision, checkpoint,
		nil, chain, secondEvidence, now.Add(time.Second))
	if err != nil || rotated.Version != RecoveryApprovalRotationPinVersion {
		t.Fatalf("rotated=%+v err=%v", rotated, err)
	}
	secondAuthority, _ := VerifyRecoveryApprovalEmergencyAuthority(secondBundle, emergencyBundle, emergencyBundle.BundleID())
	upgradedSecond, changed, err := AdvanceRecoveryPinWithAuthorities(secondPinPath, rotated, verification, revision, checkpoint,
		nil, nil, nil, secondEvidence, secondAuthority, now.Add(2*time.Second))
	if err != nil || !changed || upgradedSecond.Version != RecoveryApprovalEmergencyPinVersion ||
		RecoveryApprovalRevision(upgradedSecond) != 2 || upgradedSecond.RecoveryApprovalEmergencySequence != 0 {
		t.Fatalf("upgradedSecond=%+v changed=%t err=%v", upgradedSecond, changed, err)
	}

	gapDocument, err := CreateRecoveryApprovalEmergencyRecovery(secondBundle, firstBundle, emergencyBundle,
		signers[6:8], signers[:2], checkpoint, 4, 2, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	gap, err := SaveRecoveryApprovalEmergencyRecovery(filepath.Join(directory, "gap.json"), gapDocument)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ValidateRecoveryApprovalEmergencyRecovery(upgradedSecond, gap, firstBundle, checkpoint, now); err == nil {
		t.Fatal("an emergency mandate skipped the global revision and emergency sequence counters")
	}
}
