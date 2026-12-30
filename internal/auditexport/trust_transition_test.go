package auditexport

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestAuditTrustTransitionChainRequiresOldAuthorizationAndNewAcceptance(t *testing.T) {
	root := t.TempDir()
	oldSigner, oldTrust := transitionTestSigner(t, root, "old", time.Date(2032, 8, 3, 1, 0, 0, 0, time.UTC))
	newSigner, newTrust := transitionTestSigner(t, root, "new", time.Date(2032, 8, 3, 2, 0, 0, 0, time.UTC))
	oldSet := transitionTestSet(t, oldTrust)
	overlapSet := transitionTestSet(t, oldTrust, newTrust)
	newSet := transitionTestSet(t, newTrust)

	first, firstSummary, err := BuildTrustTransition(oldSet, overlapSet, TrustTransitionRotation, 1, "", "", oldSigner, newSigner)
	if err != nil {
		t.Fatal(err)
	}
	again, againSummary, err := BuildTrustTransition(oldSet, overlapSet, TrustTransitionRotation, 1, "", "", oldSigner, newSigner)
	if err != nil || !bytes.Equal(first, again) || !reflect.DeepEqual(firstSummary, againSummary) {
		t.Fatalf("transition is not deterministic: err=%v", err)
	}
	if firstSummary.Revision != 1 || firstSummary.CurrentKeySetID != oldSet.KeySetID ||
		firstSummary.CandidateKeySetID != overlapSet.KeySetID || firstSummary.AuthorizationSigningKeyID != oldTrust.KeyID ||
		firstSummary.AcceptanceSigningKeyID != newTrust.KeyID || !firstSummary.AuthorizationVerified ||
		!firstSummary.AcceptanceVerified || len(firstSummary.AddedKeyIDs) != 1 || len(firstSummary.RemovedKeyIDs) != 0 {
		t.Fatalf("firstSummary=%+v", firstSummary)
	}
	verifiedFirst, adoptedOverlap, err := VerifyTrustTransition(first, oldSet)
	if err != nil || !reflect.DeepEqual(verifiedFirst, firstSummary) || adoptedOverlap.KeySetID != overlapSet.KeySetID {
		t.Fatalf("verifiedFirst=%+v adopted=%+v err=%v", verifiedFirst, adoptedOverlap, err)
	}

	second, secondSummary, err := BuildTrustTransition(overlapSet, newSet, TrustTransitionRetirement, 2,
		firstSummary.LineageID, firstSummary.FileSHA256, newSigner, newSigner)
	if err != nil {
		t.Fatal(err)
	}
	if secondSummary.Revision != 2 || secondSummary.PreviousTransitionFileSHA256 != firstSummary.FileSHA256 ||
		secondSummary.AuthorizationSigningKeyID != newTrust.KeyID || secondSummary.AcceptanceSigningKeyID != newTrust.KeyID ||
		len(secondSummary.RemovedKeyIDs) != 1 || secondSummary.RemovedKeyIDs[0] != oldTrust.KeyID {
		t.Fatalf("secondSummary=%+v", secondSummary)
	}

	directory := filepath.Join(root, "chain")
	if err := os.Mkdir(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	// File names deliberately sort opposite to revisions; the verifier sorts
	// authenticated revision fields and never derives order from names.
	if err := SaveTrustTransition(filepath.Join(directory, "z-transition.json"), first); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransition(filepath.Join(directory, "a-transition.json"), second); err != nil {
		t.Fatal(err)
	}
	chain, finalSet, err := VerifyTrustTransitionDirectory(directory, oldSet)
	if err != nil {
		t.Fatal(err)
	}
	if chain.Format != TrustTransitionChainFormat || chain.Version != 1 || chain.TransitionCount != 2 ||
		chain.LastRevision != 2 || chain.LineageID != firstSummary.LineageID || chain.InitialKeySetID != oldSet.KeySetID ||
		chain.FinalKeySetID != newSet.KeySetID || chain.FinalTrustedKeyCount != 1 || chain.ChainSHA256 == "" ||
		!chain.ContinuityVerified || !chain.AuthorizationVerified || !chain.AcceptanceVerified ||
		finalSet.KeySetID != newSet.KeySetID || len(finalSet.Keys) != 1 || finalSet.Keys[0].KeyID != newTrust.KeyID {
		t.Fatalf("chain=%+v final=%+v", chain, finalSet)
	}
	chainAgain, finalAgain, err := VerifyTrustTransitionDirectory(directory, oldSet)
	if err != nil || chainAgain != chain || finalAgain.KeySetID != finalSet.KeySetID {
		t.Fatalf("chainAgain=%+v finalAgain=%+v err=%v", chainAgain, finalAgain, err)
	}
	if _, _, err := VerifyTrustTransitionDirectory(directory, newSet); err == nil {
		t.Fatal("wrong independently supplied initial trust set passed")
	}
	if _, _, err := VerifyTrustTransition(first, newSet); err == nil {
		t.Fatal("transition passed without its old trust anchor")
	}
	if err := SaveTrustTransition(filepath.Join(directory, "z-transition.json"), first); err == nil {
		t.Fatal("transition output was overwritten")
	}
}

func TestAuditTrustTransitionRejectsWrongRolesShapeAndBrokenContinuity(t *testing.T) {
	root := t.TempDir()
	oldSigner, oldTrust := transitionTestSigner(t, root, "old", time.Date(2032, 8, 3, 3, 0, 0, 0, time.UTC))
	newSigner, newTrust := transitionTestSigner(t, root, "new", time.Date(2032, 8, 3, 4, 0, 0, 0, time.UTC))
	thirdSigner, thirdTrust := transitionTestSigner(t, root, "third", time.Date(2032, 8, 3, 5, 0, 0, 0, time.UTC))
	oldSet := transitionTestSet(t, oldTrust)
	overlapSet := transitionTestSet(t, oldTrust, newTrust)
	newSet := transitionTestSet(t, newTrust)
	replacementSet := transitionTestSet(t, newTrust, thirdTrust)

	if _, _, err := BuildTrustTransition(oldSet, overlapSet, TrustTransitionRotation, 1, "", "", oldSigner, oldSigner); err == nil {
		t.Fatal("rotation was accepted by a key that was not newly added")
	}
	if _, _, err := BuildTrustTransition(oldSet, newSet, TrustTransitionRotation, 1, "", "", oldSigner, newSigner); err == nil {
		t.Fatal("direct add-and-remove replacement passed the overlap contract")
	}
	if _, _, err := BuildTrustTransition(overlapSet, newSet, TrustTransitionRetirement, 1, "", "", oldSigner, newSigner); err == nil {
		t.Fatal("removed key authorized its own retirement")
	}
	if _, _, err := BuildTrustTransition(overlapSet, replacementSet, TrustTransitionRetirement, 1, "", "", newSigner, newSigner); err == nil {
		t.Fatal("retirement added a third key")
	}
	if _, _, err := BuildTrustTransition(oldSet, overlapSet, "unknown", 1, "", "", oldSigner, newSigner); err == nil {
		t.Fatal("unknown transition reason passed")
	}
	if _, _, err := BuildTrustTransition(oldSet, overlapSet, TrustTransitionRotation, 2, "", "", oldSigner, newSigner); err == nil {
		t.Fatal("continued transition without lineage and predecessor passed")
	}

	first, firstSummary, err := BuildTrustTransition(oldSet, overlapSet, TrustTransitionRotation, 1, "", "", oldSigner, newSigner)
	if err != nil {
		t.Fatal(err)
	}
	var artifact trustTransitionArtifact
	if err := json.Unmarshal(first, &artifact); err != nil {
		t.Fatal(err)
	}
	artifact.Acceptance = append(json.RawMessage(nil), artifact.Authorization...)
	wrongRole, err := json.Marshal(artifact)
	if err != nil {
		t.Fatal(err)
	}
	wrongRole = append(wrongRole, '\n')
	if _, _, err := VerifyTrustTransition(wrongRole, oldSet); err == nil {
		t.Fatal("current-key signature was accepted as new-key acceptance")
	}
	unknownField := bytes.Replace(first, []byte(`"version":1`), []byte(`"version":1,"unknown":true`), 1)
	if _, _, err := VerifyTrustTransition(unknownField, oldSet); err == nil {
		t.Fatal("unknown artifact field passed")
	}
	if _, _, err := VerifyTrustTransition(bytes.TrimSpace(first), oldSet); err == nil {
		t.Fatal("non-canonical missing trailing LF passed")
	}

	brokenSecond, _, err := BuildTrustTransition(overlapSet, newSet, TrustTransitionEmergency, 2,
		firstSummary.LineageID, strings.Repeat("a", 64), newSigner, newSigner)
	if err != nil {
		t.Fatal(err)
	}
	brokenDirectory := filepath.Join(root, "broken-chain")
	if err := os.Mkdir(brokenDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransition(filepath.Join(brokenDirectory, "one.json"), first); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransition(filepath.Join(brokenDirectory, "two.json"), brokenSecond); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyTrustTransitionDirectory(brokenDirectory, oldSet); err == nil {
		t.Fatal("broken predecessor passed")
	}
	if err := os.WriteFile(filepath.Join(brokenDirectory, "extra.txt"), []byte("not a transition\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyTrustTransitionDirectory(brokenDirectory, oldSet); err == nil {
		t.Fatal("extra invalid file passed")
	}

	emptyDirectory := filepath.Join(root, "empty")
	if err := os.Mkdir(emptyDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyTrustTransitionDirectory(emptyDirectory, oldSet); err == nil {
		t.Fatal("empty transition directory passed")
	}
	symlink := filepath.Join(root, "chain-link")
	if err := os.Symlink(brokenDirectory, symlink); err == nil {
		if _, _, err := VerifyTrustTransitionDirectory(symlink, oldSet); err == nil {
			t.Fatal("symlink transition directory passed")
		}
	}
	_ = thirdSigner
}

func transitionTestSigner(t *testing.T, root, name string, createdAt time.Time) (*Signer, TrustKey) {
	t.Helper()
	privatePath := filepath.Join(root, name+"-private.json")
	publicPath := filepath.Join(root, name+"-public.json")
	trust, err := GenerateSigningKeyPair(privatePath, publicPath, createdAt)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	return signer, trust
}

func transitionTestSet(t *testing.T, keys ...TrustKey) TrustSet {
	t.Helper()
	bundle, err := NewTrustBundle(keys)
	if err != nil {
		t.Fatal(err)
	}
	return TrustSet{SourceFormat: TrustBundleFormat, KeySetID: bundle.KeySetID, Keys: bundle.Keys}
}
