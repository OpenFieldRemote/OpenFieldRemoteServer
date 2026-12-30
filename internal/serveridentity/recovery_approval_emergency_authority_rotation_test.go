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

func TestRecoveryApprovalEmergencyAuthorityRotationUsesThreeQuorumsAndPreservesDomainSeparation(t *testing.T) {
	now := time.Date(2026, time.August, 3, 10, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	signers, keys := testRecoveryApprovalSigners(t, directory, 12, now)
	approval, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "approval.json"), 2, keys[:3])
	previous, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "previous-emergency.json"), 2, keys[3:6])
	next, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "next-emergency.json"), 3, keys[5:9])
	origin := "https://remote.example"
	lineage := testRotationLineage(71)
	root := testRecoverySigner(t, filepath.Join(directory, "root.json"), now)
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now)
	checkpoint := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint.json"), "", root, identity,
		origin, lineage, 1, 1, now.Add(-time.Minute), now.Add(2*time.Hour))
	approvalEvidence := testRecoveryApprovalEvidence(t, directory, "approval", approval, checkpoint, signers[:2])
	authority, _ := VerifyRecoveryApprovalEmergencyAuthority(approval, previous, previous.BundleID())
	challenge := testRotationChallenge(72)
	response, _ := identity.SignRecoveryResponse(checkpoint, origin, lineage, challenge, now)
	verification, revision, _, _ := VerifyRecoveryResponse(response, origin, challenge, now, checkpoint)
	pinPath := filepath.Join(directory, "pin.json")
	pin, err := SaveRecoveryPinWithApprovalsAndEmergencyAuthority(pinPath, verification, revision, identity.Fingerprint(),
		checkpoint, root.Fingerprint(), approvalEvidence, authority, now)
	if err != nil {
		t.Fatal(err)
	}

	document, err := CreateRecoveryApprovalEmergencyAuthorityRotation(approval, previous, next, signers[:2],
		signers[3:5], signers[5:8], checkpoint, 1, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	rotationPath := filepath.Join(directory, "rotation.json")
	rotation, err := SaveRecoveryApprovalEmergencyAuthorityRotation(rotationPath, document)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadRecoveryApprovalEmergencyAuthorityRotation(rotationPath)
	if err != nil || loaded.EmergencyBundleID != next.BundleID() || loaded.PreviousEmergencyBundleID != previous.BundleID() ||
		loaded.EmergencySequence != 1 || loaded.RecoveryCheckpointDigest != rotation.RecoveryCheckpointDigest {
		t.Fatalf("loaded=%+v rotation=%+v err=%v", loaded, rotation, err)
	}
	rotated, changed, err := AdvanceRecoveryPinWithAllAuthorities(pinPath, pin, verification, revision, checkpoint,
		nil, nil, nil, loaded, approvalEvidence, RecoveryApprovalEmergencyAuthorityEvidence{}, now.Add(time.Second))
	if err != nil || !changed || rotated.Version != RecoveryApprovalEmergencyPinVersion ||
		rotated.RecoveryApprovalEmergencyBundleID != next.BundleID() || rotated.RecoveryApprovalEmergencyThreshold != 3 ||
		rotated.RecoveryApprovalEmergencySequence != 1 || RecoveryApprovalRevision(rotated) != 1 {
		t.Fatalf("rotated=%+v changed=%t err=%v", rotated, changed, err)
	}

	newApproval, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "new-approval.json"), 2,
		[]RecoveryApprovalPublicKey{keys[0], keys[9], keys[10]})
	transition, _ := CreateRecoveryApprovalRotation(approval, newApproval, signers[:2],
		[]*RecoveryApprovalSigner{signers[0], signers[9]}, origin, lineage, 2, now.Add(-time.Minute), now.Add(time.Hour))
	chain, _ := SaveRecoveryApprovalRotationChain(filepath.Join(directory, "approval-rotation.json"), "", transition, approval, newApproval)
	newEvidence := testRecoveryApprovalEvidence(t, directory, "new-approval", newApproval, checkpoint,
		[]*RecoveryApprovalSigner{signers[0], signers[9]})
	if _, _, err := AdvanceRecoveryPinWithRotationsAndApprovals(pinPath, rotated, verification, revision, checkpoint,
		nil, chain, newEvidence, now.Add(2*time.Second)); err == nil {
		t.Fatal("routine policy rotated without proving separation from the pinned emergency authority")
	}
	policyEvidence, err := VerifyRecoveryApprovalEmergencyAuthority(newApproval, next, next.BundleID())
	if err != nil {
		t.Fatal(err)
	}
	planned, changed, err := AdvanceRecoveryPinWithAuthorities(pinPath, rotated, verification, revision, checkpoint,
		nil, chain, nil, newEvidence, policyEvidence, now.Add(2*time.Second))
	if err != nil || !changed || planned.RecoveryApprovalBundleID != newApproval.BundleID() ||
		planned.RecoveryApprovalEmergencyBundleID != next.BundleID() || planned.RecoveryApprovalEmergencySequence != 1 {
		t.Fatalf("planned=%+v changed=%t err=%v", planned, changed, err)
	}
	overlapApproval, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "overlap-approval.json"), 2,
		[]RecoveryApprovalPublicKey{keys[5], keys[9], keys[11]})
	if _, err := VerifyRecoveryApprovalEmergencyAuthority(overlapApproval, next, next.BundleID()); err == nil {
		t.Fatal("routine policy overlapping the rotated emergency authority was accepted")
	}
}

func TestRecoveryApprovalEmergencyAuthorityRotationRejectsWeakQuorumsTamperingAndWrongState(t *testing.T) {
	now := time.Date(2026, time.August, 3, 11, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	signers, keys := testRecoveryApprovalSigners(t, directory, 10, now)
	approval, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "approval.json"), 2, keys[:3])
	previous, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "previous.json"), 2, keys[3:6])
	next, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "next.json"), 2, keys[5:8])
	origin := "https://remote.example"
	lineage := testRotationLineage(73)
	root := testRecoverySigner(t, filepath.Join(directory, "root.json"), now)
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now)
	checkpoint := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint.json"), "", root, identity,
		origin, lineage, 1, 1, now.Add(-time.Minute), now.Add(2*time.Hour))
	for _, candidate := range []struct {
		name                                   string
		routineSigners, oldSigners, newSigners []*RecoveryApprovalSigner
	}{
		{"routine", signers[:1], signers[3:5], signers[5:7]},
		{"old emergency", signers[:2], signers[3:4], signers[5:7]},
		{"new emergency", signers[:2], signers[3:5], signers[5:6]},
	} {
		if _, err := CreateRecoveryApprovalEmergencyAuthorityRotation(approval, previous, next, candidate.routineSigners,
			candidate.oldSigners, candidate.newSigners, checkpoint, 1, now.Add(-time.Minute), now.Add(time.Hour)); err == nil {
			t.Fatalf("%s below threshold was accepted", candidate.name)
		}
	}
	document, err := CreateRecoveryApprovalEmergencyAuthorityRotation(approval, previous, next, signers[:2],
		signers[3:5], signers[5:7], checkpoint, 1, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var envelope recoveryApprovalEmergencyAuthorityRotationEnvelope
	if err := json.Unmarshal(document, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.RoutineSignatures[0].Signature = encode(bytes.Repeat([]byte{4}, ed25519SignatureSizeForTest))
	tampered, _ := json.Marshal(envelope)
	if _, err := SaveRecoveryApprovalEmergencyAuthorityRotation(filepath.Join(directory, "tampered.json"), tampered); err == nil {
		t.Fatal("a tampered routine signature was accepted")
	}
	if err := json.Unmarshal(document, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.AuthorizingSignatures[0].Signature = encode(bytes.Repeat([]byte{5}, ed25519SignatureSizeForTest))
	tamperedAuthorizing, _ := json.Marshal(envelope)
	if _, err := SaveRecoveryApprovalEmergencyAuthorityRotation(filepath.Join(directory, "tampered-authorizing.json"), tamperedAuthorizing); err == nil {
		t.Fatal("a tampered old emergency authorization signature was accepted")
	}
	if err := json.Unmarshal(document, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.AcceptanceSignatures[0].Signature = encode(bytes.Repeat([]byte{6}, ed25519SignatureSizeForTest))
	tamperedAcceptance, _ := json.Marshal(envelope)
	if _, err := SaveRecoveryApprovalEmergencyAuthorityRotation(filepath.Join(directory, "tampered-acceptance.json"), tamperedAcceptance); err == nil {
		t.Fatal("a tampered new emergency acceptance signature was accepted")
	}
	if err := json.Unmarshal(document, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.AcceptanceSignatures[0].Signature = envelope.AuthorizingSignatures[0].Signature
	crossDomain, _ := json.Marshal(envelope)
	if _, err := SaveRecoveryApprovalEmergencyAuthorityRotation(filepath.Join(directory, "cross-domain.json"), crossDomain); err == nil {
		t.Fatal("an old emergency authorization signature was accepted as new authority acceptance")
	}
	rotation, err := SaveRecoveryApprovalEmergencyAuthorityRotation(filepath.Join(directory, "rotation.json"), document)
	if err != nil {
		t.Fatal(err)
	}
	evidence := testRecoveryApprovalEvidence(t, directory, "approval", approval, checkpoint, signers[:2])
	authority, _ := VerifyRecoveryApprovalEmergencyAuthority(approval, previous, previous.BundleID())
	challenge := testRotationChallenge(74)
	response, _ := identity.SignRecoveryResponse(checkpoint, origin, lineage, challenge, now)
	verification, revision, _, _ := VerifyRecoveryResponse(response, origin, challenge, now, checkpoint)
	pinPath := filepath.Join(directory, "pin.json")
	pin, _ := SaveRecoveryPinWithApprovalsAndEmergencyAuthority(pinPath, verification, revision, identity.Fingerprint(),
		checkpoint, root.Fingerprint(), evidence, authority, now)
	if _, _, _, err := ValidateRecoveryApprovalEmergencyAuthorityRotation(pin, rotation, approval, checkpoint,
		now.Add(-2*time.Hour)); err == nil {
		t.Fatal("authority rotation was accepted before its window")
	}
	wrongCheckpoint := checkpoint
	wrongCheckpoint.Sequence++
	if _, _, _, err := ValidateRecoveryApprovalEmergencyAuthorityRotation(pin, rotation, approval, wrongCheckpoint, now); err == nil {
		t.Fatal("authority rotation crossed its exact checkpoint")
	}
	sequenceGapDocument, err := CreateRecoveryApprovalEmergencyAuthorityRotation(approval, previous, next, signers[:2],
		signers[3:5], signers[5:7], checkpoint, 2, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	sequenceGap, err := SaveRecoveryApprovalEmergencyAuthorityRotation(filepath.Join(directory, "sequence-gap.json"), sequenceGapDocument)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ValidateRecoveryApprovalEmergencyAuthorityRotation(pin, sequenceGap, approval, checkpoint, now); err == nil {
		t.Fatal("authority rotation skipped the next emergency sequence")
	}
	wrongApproval, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "wrong-approval.json"), 2,
		[]RecoveryApprovalPublicKey{keys[0], keys[1], keys[8]})
	if _, _, _, err := ValidateRecoveryApprovalEmergencyAuthorityRotation(pin, rotation, wrongApproval, checkpoint, now); err == nil {
		t.Fatal("authority rotation was accepted for a different routine policy")
	}
	wrongLineageCheckpoint := checkpoint
	wrongLineageCheckpoint.InstanceLineageID = testRotationLineage(79)
	wrongLineageDocument, err := CreateRecoveryApprovalEmergencyAuthorityRotation(approval, previous, next, signers[:2],
		signers[3:5], signers[5:7], wrongLineageCheckpoint, 1, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	wrongLineageRotation, err := SaveRecoveryApprovalEmergencyAuthorityRotation(filepath.Join(directory, "wrong-lineage.json"), wrongLineageDocument)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ValidateRecoveryApprovalEmergencyAuthorityRotation(pin, wrongLineageRotation, approval,
		wrongLineageCheckpoint, now); err == nil {
		t.Fatal("authority rotation crossed the pinned database lineage")
	}
	mutated := *rotation
	mutated.EmergencyBundleID = previous.BundleID()
	if _, _, _, err := ValidateRecoveryApprovalEmergencyAuthorityRotation(pin, &mutated, approval, checkpoint, now); err == nil {
		t.Fatal("parsed authority rotation changed after signature verification")
	}
	nonCanonicalPath := filepath.Join(directory, "noncanonical.json")
	if err := os.WriteFile(nonCanonicalPath, append([]byte{' '}, document...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRecoveryApprovalEmergencyAuthorityRotation(nonCanonicalPath); err == nil {
		t.Fatal("a non-canonical authority rotation was accepted")
	}
}

func TestConcurrentRecoveryApprovalEmergencyAuthorityRotationPublishesOnce(t *testing.T) {
	now := time.Date(2026, time.August, 3, 12, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	signers, keys := testRecoveryApprovalSigners(t, directory, 9, now)
	approval, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "approval.json"), 2, keys[:3])
	previous, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "previous.json"), 2, keys[3:6])
	next, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "next.json"), 2, keys[5:9])
	origin := "https://remote.example"
	lineage := testRotationLineage(75)
	root := testRecoverySigner(t, filepath.Join(directory, "root.json"), now)
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now)
	checkpoint := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint.json"), "", root, identity,
		origin, lineage, 1, 1, now.Add(-time.Minute), now.Add(2*time.Hour))
	evidence := testRecoveryApprovalEvidence(t, directory, "approval", approval, checkpoint, signers[:2])
	authority, _ := VerifyRecoveryApprovalEmergencyAuthority(approval, previous, previous.BundleID())
	challenge := testRotationChallenge(76)
	response, _ := identity.SignRecoveryResponse(checkpoint, origin, lineage, challenge, now)
	verification, revision, _, _ := VerifyRecoveryResponse(response, origin, challenge, now, checkpoint)
	pinPath := filepath.Join(directory, "pin.json")
	pin, _ := SaveRecoveryPinWithApprovalsAndEmergencyAuthority(pinPath, verification, revision, identity.Fingerprint(),
		checkpoint, root.Fingerprint(), evidence, authority, now)
	document, _ := CreateRecoveryApprovalEmergencyAuthorityRotation(approval, previous, next, signers[:2],
		signers[3:5], signers[5:7], checkpoint, 1, now.Add(-time.Minute), now.Add(time.Hour))
	rotation, _ := SaveRecoveryApprovalEmergencyAuthorityRotation(filepath.Join(directory, "rotation.json"), document)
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
			_, changed, err := AdvanceRecoveryPinWithAllAuthorities(pinPath, pin, verification, revision, checkpoint,
				nil, nil, nil, rotation, evidence, RecoveryApprovalEmergencyAuthorityEvidence{}, now.Add(time.Second))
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
		t.Fatalf("changed=%d, want one authority rotation writer", changedCount)
	}
}
