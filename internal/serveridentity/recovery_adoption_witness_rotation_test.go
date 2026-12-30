package serveridentity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type testRecoveryAdoptionWitness struct {
	public  RecoveryAdoptionWitnessPublicKey
	private ed25519.PrivateKey
}

func TestRecoveryAdoptionWitnessBundleRotationRequiresAllOldAndNewViewers(t *testing.T) {
	now := time.Date(2026, time.August, 5, 9, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	witnesses := testRecoveryAdoptionWitnesses(t, 5)
	oldBundle := testRecoveryAdoptionWitnessBundle(t, directory, "old", witnesses[0:3])
	newBundle := testRecoveryAdoptionWitnessBundle(t, directory, "new", witnesses[1:4])
	thirdBundle := testRecoveryAdoptionWitnessBundle(t, directory, "third", witnesses[2:5])
	origin := "https://remote.example"
	lineage := testRotationLineage(91)
	draftDocument, err := CreateRecoveryAdoptionWitnessRotationDraft(oldBundle, newBundle, origin, lineage, 2,
		now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	draftPath := filepath.Join(directory, "draft-r2.json")
	draft, err := SaveRecoveryAdoptionWitnessRotationDraft(draftPath, draftDocument)
	if err != nil || draft.Revision != 2 || draft.PreviousBundleID != oldBundle.BundleID() || draft.BundleID != newBundle.BundleID() {
		t.Fatalf("draft=%+v err=%v", draft, err)
	}
	if _, err := SaveRecoveryAdoptionWitnessRotationDraft(draftPath, draftDocument); err == nil {
		t.Fatal("rotation draft was overwritten")
	}
	loadedDraft, err := LoadRecoveryAdoptionWitnessRotationDraft(draftPath)
	if err != nil || !bytes.Equal(loadedDraft.Document(), draftDocument) {
		t.Fatalf("loaded=%+v err=%v", loadedDraft, err)
	}
	signatures := testRecoveryAdoptionRotationSignatures(t, directory, "r2", draftDocument,
		witnesses[0:3], witnesses[1:4])
	if _, err := CreateRecoveryAdoptionWitnessRotation(draftDocument, signatures[:len(signatures)-1]); err == nil {
		t.Fatal("rotation without every new Viewer acceptance was accepted")
	}
	withoutOld := append([]*RecoveryAdoptionWitnessRotationSignature(nil), signatures[1:]...)
	if _, err := CreateRecoveryAdoptionWitnessRotation(draftDocument, withoutOld); err == nil {
		t.Fatal("rotation without every old Viewer authorization was accepted")
	}
	reversed := append([]*RecoveryAdoptionWitnessRotationSignature(nil), signatures...)
	for left, right := 0, len(reversed)-1; left < right; left, right = left+1, right-1 {
		reversed[left], reversed[right] = reversed[right], reversed[left]
	}
	transition, err := CreateRecoveryAdoptionWitnessRotation(draftDocument, signatures)
	if err != nil {
		t.Fatal(err)
	}
	deterministic, err := CreateRecoveryAdoptionWitnessRotation(draftDocument, reversed)
	if err != nil || !bytes.Equal(transition, deterministic) {
		t.Fatalf("rotation order changed canonical output: err=%v", err)
	}
	chainPath := filepath.Join(directory, "chain-r2.json")
	chain, err := SaveRecoveryAdoptionWitnessRotationChain(chainPath, "", transition, oldBundle, newBundle)
	if err != nil || chain.Revision() != 2 || chain.BundleID() != newBundle.BundleID() || chain.Witnesses() != 3 {
		t.Fatalf("chain=%+v err=%v", chain, err)
	}
	loadedChain, err := LoadRecoveryAdoptionWitnessRotationChain(chainPath)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := VerifyRecoveryAdoptionWitnessRotationChain(loadedChain, oldBundle, newBundle,
		oldBundle.BundleID(), 1, origin, lineage, now)
	if err != nil || evidence.TrustedBundleID() != oldBundle.BundleID() || evidence.TrustedRevision() != 1 ||
		evidence.BundleID() != newBundle.BundleID() || evidence.Revision() != 2 || evidence.Origin() != origin ||
		evidence.InstanceLineageID() != lineage {
		t.Fatalf("evidence=%+v err=%v", evidence, err)
	}
	if _, err := VerifyRecoveryAdoptionWitnessRotationChain(loadedChain, oldBundle, newBundle,
		newBundle.BundleID(), 1, origin, lineage, now); err == nil {
		t.Fatal("wrong independently pinned old bundle ID was accepted")
	}
	if _, err := VerifyRecoveryAdoptionWitnessRotationChain(loadedChain, oldBundle, newBundle,
		oldBundle.BundleID(), 1, origin, lineage, now.Add(2*time.Hour)); err == nil {
		t.Fatal("expired rotation was accepted")
	}
	if _, err := VerifyRecoveryAdoptionWitnessRotationChain(loadedChain, oldBundle, newBundle,
		oldBundle.BundleID(), 1, "https://other.example", lineage, now); err == nil {
		t.Fatal("rotation was accepted for a different origin")
	}
	if _, err := VerifyRecoveryAdoptionWitnessRotationChain(loadedChain, oldBundle, newBundle,
		oldBundle.BundleID(), 1, origin, testRotationLineage(99), now); err == nil {
		t.Fatal("rotation was accepted for a different instance lineage")
	}

	draftThree, err := CreateRecoveryAdoptionWitnessRotationDraft(newBundle, thirdBundle, origin, lineage, 3,
		now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	signaturesThree := testRecoveryAdoptionRotationSignatures(t, directory, "r3", draftThree,
		witnesses[1:4], witnesses[2:5])
	transitionThree, err := CreateRecoveryAdoptionWitnessRotation(draftThree, signaturesThree)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SaveRecoveryAdoptionWitnessRotationChain(filepath.Join(directory, "invalid-r3.json"), "",
		transitionThree, newBundle, thirdBundle); err == nil {
		t.Fatal("revision 3 chain without its history was accepted")
	}
	chainThree, err := SaveRecoveryAdoptionWitnessRotationChain(filepath.Join(directory, "chain-r3.json"), chainPath,
		transitionThree, newBundle, thirdBundle)
	if err != nil || chainThree.Revision() != 3 || chainThree.BundleID() != thirdBundle.BundleID() {
		t.Fatalf("chain=%+v err=%v", chainThree, err)
	}
	if _, err := VerifyRecoveryAdoptionWitnessRotationChain(chainThree, newBundle, thirdBundle,
		newBundle.BundleID(), 2, origin, lineage, now); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyRecoveryAdoptionWitnessRotationChain(chainThree, oldBundle, thirdBundle,
		oldBundle.BundleID(), 1, origin, lineage, now); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryAdoptionWitnessBundleRotationRejectsForgeryAndRetiredPolicyReuse(t *testing.T) {
	now := time.Date(2026, time.August, 5, 10, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	witnesses := testRecoveryAdoptionWitnesses(t, 4)
	oldBundle := testRecoveryAdoptionWitnessBundle(t, directory, "old", witnesses[0:3])
	newBundle := testRecoveryAdoptionWitnessBundle(t, directory, "new", witnesses[1:4])
	origin := "https://remote.example"
	lineage := testRotationLineage(92)
	draft, err := CreateRecoveryAdoptionWitnessRotationDraft(oldBundle, newBundle, origin, lineage, 2,
		now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	nonCanonical := append([]byte{' '}, draft...)
	if _, err := SaveRecoveryAdoptionWitnessRotationDraft(filepath.Join(directory, "noncanonical.json"), nonCanonical); err == nil {
		t.Fatal("non-canonical rotation draft was accepted")
	}
	outsider := testRecoveryAdoptionWitnesses(t, 1)[0]
	if _, err := CreateRecoveryAdoptionWitnessRotationSignature(draft, RecoveryAdoptionWitnessRotationAuthorize,
		outsider.public.ViewerID, outsider.public.PublicKey, outsider.private); err == nil {
		t.Fatal("outside Viewer signed an old-policy authorization")
	}
	if _, err := CreateRecoveryAdoptionWitnessRotationSignature(draft, RecoveryAdoptionWitnessRotationAccept,
		witnesses[0].public.ViewerID, witnesses[0].public.PublicKey, witnesses[0].private); err == nil {
		t.Fatal("removed Viewer signed a new-policy acceptance")
	}
	signatures := testRecoveryAdoptionRotationSignatures(t, directory, "forgery", draft,
		witnesses[0:3], witnesses[1:4])
	if _, err := SaveRecoveryAdoptionWitnessRotationSignature(filepath.Join(directory, "forgery-authorize-a.json"),
		signatures[0].document); err == nil {
		t.Fatal("rotation signature was overwritten")
	}
	mutated := *signatures[0]
	mutated.keyID = witnesses[1].public.KeyID
	withMutation := append([]*RecoveryAdoptionWitnessRotationSignature(nil), signatures...)
	withMutation[0] = &mutated
	if _, err := CreateRecoveryAdoptionWitnessRotation(draft, withMutation); err == nil {
		t.Fatal("parsed signature memory mutation was accepted")
	}
	var signatureEnvelope recoveryAdoptionWitnessRotationSignatureEnvelope
	if err := json.Unmarshal(signatures[1].document, &signatureEnvelope); err != nil {
		t.Fatal(err)
	}
	signatureEnvelope.Role = RecoveryAdoptionWitnessRotationAccept
	crossDomain, _ := json.Marshal(signatureEnvelope)
	if _, err := SaveRecoveryAdoptionWitnessRotationSignature(filepath.Join(directory, "cross-domain.json"), crossDomain); err == nil {
		t.Fatal("authorization signature was reused in the acceptance domain")
	}
	transition, err := CreateRecoveryAdoptionWitnessRotation(draft, signatures)
	if err != nil {
		t.Fatal(err)
	}
	var envelope recoveryAdoptionWitnessRotationEnvelope
	if err := json.Unmarshal(transition, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.AuthorizingSignatures[0].Signature = encode(bytes.Repeat([]byte{3}, ed25519.SignatureSize))
	tampered, _ := json.Marshal(envelope)
	if _, err := parseRecoveryAdoptionWitnessRotation(tampered); err == nil {
		t.Fatal("tampered transition signature was accepted")
	}
	chainPath := filepath.Join(directory, "chain.json")
	if _, err := SaveRecoveryAdoptionWitnessRotationChain(chainPath, "", transition, oldBundle, newBundle); err != nil {
		t.Fatal(err)
	}
	reuseDraft, err := CreateRecoveryAdoptionWitnessRotationDraft(newBundle, oldBundle, origin, lineage, 3,
		now.Add(-time.Minute), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	reuseSignatures := testRecoveryAdoptionRotationSignatures(t, directory, "reuse", reuseDraft,
		witnesses[1:4], witnesses[0:3])
	reuseTransition, err := CreateRecoveryAdoptionWitnessRotation(reuseDraft, reuseSignatures)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SaveRecoveryAdoptionWitnessRotationChain(filepath.Join(directory, "reuse-chain.json"), chainPath,
		reuseTransition, newBundle, oldBundle); err == nil {
		t.Fatal("retired witness policy was reused")
	}

	const workers = 16
	results := make(chan error, workers)
	var group sync.WaitGroup
	concurrentPath := filepath.Join(directory, "concurrent-chain.json")
	for index := 0; index < workers; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			_, err := SaveRecoveryAdoptionWitnessRotationChain(concurrentPath, "", transition, oldBundle, newBundle)
			results <- err
		}()
	}
	group.Wait()
	close(results)
	succeeded := 0
	for result := range results {
		if result == nil {
			succeeded++
		}
	}
	if succeeded != 1 {
		t.Fatalf("successful concurrent chain writers=%d, want one", succeeded)
	}
	if _, err := os.Stat(concurrentPath); err != nil {
		t.Fatal(err)
	}
}

func testRecoveryAdoptionWitnesses(t *testing.T, count int) []testRecoveryAdoptionWitness {
	t.Helper()
	result := make([]testRecoveryAdoptionWitness, count)
	for index := range result {
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		viewerID := recoveryAdoptionViewerID(publicKey)
		validated, _, err := validateRecoveryAdoptionWitness(viewerID, encode(publicKey))
		if err != nil {
			t.Fatal(err)
		}
		result[index] = testRecoveryAdoptionWitness{public: validated, private: privateKey}
	}
	return result
}

func testRecoveryAdoptionWitnessBundle(t *testing.T, directory, name string,
	witnesses []testRecoveryAdoptionWitness) *RecoveryAdoptionWitnessBundle {
	t.Helper()
	public := make([]RecoveryAdoptionWitnessPublicKey, len(witnesses))
	for index := range witnesses {
		public[index] = witnesses[index].public
	}
	bundle, err := SaveRecoveryAdoptionWitnessBundle(filepath.Join(directory, name+"-bundle.json"), public)
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func testRecoveryAdoptionRotationSignatures(t *testing.T, directory, prefix string, draft []byte,
	authorizing, accepting []testRecoveryAdoptionWitness) []*RecoveryAdoptionWitnessRotationSignature {
	t.Helper()
	result := make([]*RecoveryAdoptionWitnessRotationSignature, 0, len(authorizing)+len(accepting))
	create := func(role string, witnesses []testRecoveryAdoptionWitness) {
		for index, witness := range witnesses {
			document, err := CreateRecoveryAdoptionWitnessRotationSignature(draft, role, witness.public.ViewerID,
				witness.public.PublicKey, witness.private)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(directory, prefix+"-"+role+"-"+string(rune('a'+index))+".json")
			_, err = SaveRecoveryAdoptionWitnessRotationSignature(path, document)
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := LoadRecoveryAdoptionWitnessRotationSignature(path)
			if err != nil || loaded.Role() != role || loaded.ViewerID() != witness.public.ViewerID ||
				loaded.KeyID() != witness.public.KeyID || loaded.Draft().Revision == 0 {
				t.Fatalf("loaded=%+v err=%v", loaded, err)
			}
			result = append(result, loaded)
		}
	}
	create(RecoveryAdoptionWitnessRotationAuthorize, authorizing)
	create(RecoveryAdoptionWitnessRotationAccept, accepting)
	return result
}
