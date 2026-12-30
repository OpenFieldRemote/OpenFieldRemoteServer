package serveridentity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestRecoveryAdoptionFleetRequiresEveryIndependentViewerWitness(t *testing.T) {
	now := time.Date(2026, time.August, 4, 9, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	pin, checkpoint := testRecoveryAdoptionPin(t, directory, now)
	witnesses := make([]RecoveryAdoptionWitnessPublicKey, 3)
	privateKeys := make([]ed25519.PrivateKey, 3)
	for index := range witnesses {
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		viewerID := recoveryAdoptionViewerID(publicKey)
		keyPath := filepath.Join(directory, "witness-"+string(rune('a'+index))+".json")
		witnesses[index], err = SaveRecoveryAdoptionWitnessPublicKey(keyPath, viewerID, encode(publicKey))
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadRecoveryAdoptionWitnessPublicKey(keyPath)
		if err != nil || loaded != witnesses[index] {
			t.Fatalf("loaded=%+v witness=%+v err=%v", loaded, witnesses[index], err)
		}
		privateKeys[index] = privateKey
	}
	bundlePath := filepath.Join(directory, "witness-bundle.json")
	bundle, err := SaveRecoveryAdoptionWitnessBundle(bundlePath,
		[]RecoveryAdoptionWitnessPublicKey{witnesses[2], witnesses[0], witnesses[1]})
	if err != nil {
		t.Fatal(err)
	}
	loadedBundle, err := LoadRecoveryAdoptionWitnessBundle(bundlePath)
	if err != nil || loadedBundle.BundleID() != bundle.BundleID() || len(loadedBundle.Witnesses()) != 3 {
		t.Fatalf("loaded=%+v bundle=%+v err=%v", loadedBundle, bundle, err)
	}
	secondPath := filepath.Join(directory, "witness-bundle-second.json")
	second, err := SaveRecoveryAdoptionWitnessBundle(secondPath, witnesses)
	if err != nil || second.BundleID() != bundle.BundleID() {
		t.Fatalf("second=%+v err=%v", second, err)
	}

	receipts := make([]*RecoveryAdoptionReceipt, 3)
	for index := range witnesses {
		document, err := CreateRecoveryAdoptionReceipt(pin, checkpoint, witnesses[index].ViewerID,
			witnesses[index].PublicKey, privateKeys[index], now)
		if err != nil {
			t.Fatal(err)
		}
		receipts[index], err = SaveRecoveryAdoptionReceipt(filepath.Join(directory, "receipt-"+string(rune('a'+index))+".json"), document)
		if err != nil {
			t.Fatal(err)
		}
	}
	evidence, err := VerifyRecoveryAdoptionFleet(loadedBundle, []*RecoveryAdoptionReceipt{receipts[2], receipts[0], receipts[1]},
		loadedBundle.BundleID(), pin.Origin, pin.InstanceLineageID, pin.RecoveryApprovalEmergencyBundleID, pin.RecoveryApprovalEmergencySequence)
	if err != nil || evidence.BundleID() != bundle.BundleID() || evidence.Verified() != 3 ||
		evidence.EmergencyBundleID() != pin.RecoveryApprovalEmergencyBundleID ||
		evidence.EmergencySequence() != pin.RecoveryApprovalEmergencySequence {
		t.Fatalf("evidence=%+v err=%v", evidence, err)
	}
	if _, err := VerifyRecoveryAdoptionFleet(loadedBundle, receipts[:2], loadedBundle.BundleID(), pin.Origin, pin.InstanceLineageID,
		pin.RecoveryApprovalEmergencyBundleID, pin.RecoveryApprovalEmergencySequence); err == nil {
		t.Fatal("incomplete Viewer fleet was accepted")
	}
	if _, err := VerifyRecoveryAdoptionFleet(loadedBundle, []*RecoveryAdoptionReceipt{receipts[0], receipts[0], receipts[2]},
		loadedBundle.BundleID(), pin.Origin, pin.InstanceLineageID, pin.RecoveryApprovalEmergencyBundleID, pin.RecoveryApprovalEmergencySequence); err == nil {
		t.Fatal("duplicate Viewer witness was accepted")
	}
	if _, err := VerifyRecoveryAdoptionFleet(loadedBundle, receipts, loadedBundle.BundleID(), pin.Origin, pin.InstanceLineageID,
		pin.RecoveryApprovalBundleID, pin.RecoveryApprovalEmergencySequence); err == nil {
		t.Fatal("receipts for a different emergency target were accepted")
	}
	if _, err := VerifyRecoveryAdoptionFleet(loadedBundle, receipts, pin.RecoveryApprovalBundleID, pin.Origin,
		pin.InstanceLineageID, pin.RecoveryApprovalEmergencyBundleID, pin.RecoveryApprovalEmergencySequence); err == nil {
		t.Fatal("fleet verification accepted a witness bundle without its independently pinned exact ID")
	}
}

func TestRecoveryAdoptionReceiptRejectsForgeryMutationAndAmbiguousFiles(t *testing.T) {
	now := time.Date(2026, time.August, 4, 10, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	pin, checkpoint := testRecoveryAdoptionPin(t, directory, now)
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	viewerID := recoveryAdoptionViewerID(publicKey)
	witness, err := SaveRecoveryAdoptionWitnessPublicKey(filepath.Join(directory, "witness.json"), viewerID, encode(publicKey))
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := SaveRecoveryAdoptionWitnessBundle(filepath.Join(directory, "bundle.json"), []RecoveryAdoptionWitnessPublicKey{witness})
	if err != nil {
		t.Fatal(err)
	}
	document, err := CreateRecoveryAdoptionReceipt(pin, checkpoint, viewerID, encode(publicKey), privateKey, now)
	if err != nil {
		t.Fatal(err)
	}
	var envelope recoveryAdoptionReceiptEnvelope
	if err := json.Unmarshal(document, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Signature = encode(bytes.Repeat([]byte{7}, ed25519.SignatureSize))
	tampered, _ := json.Marshal(envelope)
	if _, err := SaveRecoveryAdoptionReceipt(filepath.Join(directory, "tampered.json"), tampered); err == nil {
		t.Fatal("tampered receipt signature was accepted")
	}
	if err := json.Unmarshal(document, &envelope); err != nil {
		t.Fatal(err)
	}
	payload, _ := decodeBounded(envelope.Payload, maxRecoveryAdoptionReceiptBytes, "test payload")
	envelope.Signature = encode(ed25519.Sign(privateKey, payload))
	crossDomain, _ := json.Marshal(envelope)
	if _, err := SaveRecoveryAdoptionReceipt(filepath.Join(directory, "cross-domain.json"), crossDomain); err == nil {
		t.Fatal("signature without the receipt domain was accepted")
	}
	receipt, err := SaveRecoveryAdoptionReceipt(filepath.Join(directory, "receipt.json"), document)
	if err != nil {
		t.Fatal(err)
	}
	mutated := *receipt
	mutated.EmergencySequence++
	if _, err := VerifyRecoveryAdoptionFleet(bundle, []*RecoveryAdoptionReceipt{&mutated}, bundle.BundleID(), pin.Origin,
		pin.InstanceLineageID, pin.RecoveryApprovalEmergencyBundleID, pin.RecoveryApprovalEmergencySequence); err == nil {
		t.Fatal("parsed receipt mutation was accepted")
	}
	nonCanonicalPath := filepath.Join(directory, "noncanonical.json")
	if err := os.WriteFile(nonCanonicalPath, append([]byte{' '}, document...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRecoveryAdoptionReceipt(nonCanonicalPath); err == nil {
		t.Fatal("non-canonical receipt was accepted")
	}
	wrongCheckpoint := checkpoint
	wrongCheckpoint.Sequence++
	if _, err := CreateRecoveryAdoptionReceipt(pin, wrongCheckpoint, viewerID, encode(publicKey), privateKey, now); err == nil {
		t.Fatal("receipt crossed the exact pinned checkpoint")
	}
	if _, err := CreateRecoveryAdoptionReceipt(pin, checkpoint, viewerID, encode(publicKey), privateKey,
		time.Unix(checkpoint.ExpiresAt, 0).Add(time.Second)); err == nil {
		t.Fatal("expired recovery checkpoint produced an adoption receipt")
	}
	if _, err := CreateRecoveryAdoptionReceipt(pin, checkpoint, viewerID, encode(publicKey), privateKey,
		time.Time{}); err == nil {
		t.Fatal("missing trusted current time produced an adoption receipt")
	}
	outsiderPublic, outsiderPrivate, _ := ed25519.GenerateKey(rand.Reader)
	outsiderDocument, err := CreateRecoveryAdoptionReceipt(pin, checkpoint, recoveryAdoptionViewerID(outsiderPublic),
		encode(outsiderPublic), outsiderPrivate, now)
	if err != nil {
		t.Fatal(err)
	}
	outsider, err := SaveRecoveryAdoptionReceipt(filepath.Join(directory, "outsider.json"), outsiderDocument)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRecoveryAdoptionFleet(bundle, []*RecoveryAdoptionReceipt{outsider}, bundle.BundleID(), pin.Origin,
		pin.InstanceLineageID, pin.RecoveryApprovalEmergencyBundleID, pin.RecoveryApprovalEmergencySequence); err == nil {
		t.Fatal("untrusted Viewer witness was accepted")
	}
}

func TestConcurrentRecoveryAdoptionReceiptPublicationCreatesOnce(t *testing.T) {
	now := time.Date(2026, time.August, 4, 11, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	pin, checkpoint := testRecoveryAdoptionPin(t, directory, now)
	publicKey, privateKey, _ := ed25519.GenerateKey(rand.Reader)
	document, err := CreateRecoveryAdoptionReceipt(pin, checkpoint, recoveryAdoptionViewerID(publicKey), encode(publicKey), privateKey, now)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "receipt.json")
	const workers = 16
	results := make(chan error, workers)
	var group sync.WaitGroup
	for index := 0; index < workers; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			_, err := SaveRecoveryAdoptionReceipt(path, document)
			results <- err
		}()
	}
	group.Wait()
	close(results)
	succeeded := 0
	for err := range results {
		if err == nil {
			succeeded++
		}
	}
	if succeeded != 1 {
		t.Fatalf("successful writers=%d, want one", succeeded)
	}
	if _, err := LoadRecoveryAdoptionReceipt(path); err != nil {
		t.Fatal(err)
	}
}

func testRecoveryAdoptionPin(t *testing.T, directory string, now time.Time) (Pin, RecoveryCheckpoint) {
	t.Helper()
	signers, keys := testRecoveryApprovalSigners(t, directory, 8, now)
	approval, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "approval-bundle.json"), 2, keys[:3])
	emergency, _ := SaveRecoveryApprovalBundle(filepath.Join(directory, "emergency-bundle.json"), 2, keys[3:6])
	root := testRecoverySigner(t, filepath.Join(directory, "root.json"), now)
	identity := testRotationSigner(t, filepath.Join(directory, "identity.json"), now)
	origin := "https://remote.example"
	lineage := testRotationLineage(81)
	checkpoint := testRecoveryCheckpoint(t, filepath.Join(directory, "checkpoint.json"), "", root, identity,
		origin, lineage, 1, 1, now.Add(-time.Minute), now.Add(time.Hour))
	evidence := testRecoveryApprovalEvidence(t, directory, "approval", approval, checkpoint, signers[:2])
	authority, err := VerifyRecoveryApprovalEmergencyAuthority(approval, emergency, emergency.BundleID())
	if err != nil {
		t.Fatal(err)
	}
	challenge := testRotationChallenge(82)
	response, _ := identity.SignRecoveryResponse(checkpoint, origin, lineage, challenge, now)
	verification, revision, _, _ := VerifyRecoveryResponse(response, origin, challenge, now, checkpoint)
	pin, err := SaveRecoveryPinWithApprovalsAndEmergencyAuthority(filepath.Join(directory, "pin.json"), verification,
		revision, identity.Fingerprint(), checkpoint, root.Fingerprint(), evidence, authority, now)
	if err != nil {
		t.Fatal(err)
	}
	rotationDocument, err := CreateRecoveryApprovalEmergencyAuthorityRotation(approval, emergency,
		mustSaveRecoveryAdoptionNextEmergency(t, directory, keys, 2), signers[:2], signers[3:5], signers[5:7],
		checkpoint, 1, now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := SaveRecoveryApprovalEmergencyAuthorityRotation(filepath.Join(directory, "authority-rotation.json"), rotationDocument)
	if err != nil {
		t.Fatal(err)
	}
	pin, _, err = AdvanceRecoveryPinWithAllAuthorities(filepath.Join(directory, "pin.json"), pin, verification, revision,
		checkpoint, nil, nil, nil, rotation, evidence, RecoveryApprovalEmergencyAuthorityEvidence{}, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return pin, checkpoint
}

func mustSaveRecoveryAdoptionNextEmergency(t *testing.T, directory string, keys []RecoveryApprovalPublicKey,
	threshold int) *RecoveryApprovalBundle {
	t.Helper()
	bundle, err := SaveRecoveryApprovalBundle(filepath.Join(directory, "next-emergency-bundle.json"), threshold,
		[]RecoveryApprovalPublicKey{keys[5], keys[6], keys[7]})
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func recoveryAdoptionViewerID(publicKey ed25519.PublicKey) string {
	digest := sha256.Sum256(publicKey)
	return "viewer-" + encode(digest[:18])
}
