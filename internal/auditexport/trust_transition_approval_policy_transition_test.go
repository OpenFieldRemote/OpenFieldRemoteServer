package auditexport

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestApprovalPolicyTransitionChainAppliesQuorumByEvidenceRevision(t *testing.T) {
	root := t.TempDir()
	evidenceOldSigner, evidenceOld := transitionTestSigner(t, root, "evidence-old", time.Date(2032, 8, 6, 1, 0, 0, 0, time.UTC))
	evidenceNewSigner, evidenceNew := transitionTestSigner(t, root, "evidence-new", time.Date(2032, 8, 6, 2, 0, 0, 0, time.UTC))
	oldSigners, oldKeys := policyTransitionTestSigners(t, root, "old-approver", 3, 3)
	newSigners, newKeys := policyTransitionTestSigners(t, root, "new-approver", 4, 8)
	oldPolicy, err := NewTrustTransitionApprovalPolicy(2, []TrustKey{oldKeys[2], oldKeys[0], oldKeys[1]})
	if err != nil {
		t.Fatal(err)
	}
	newPolicy, err := NewTrustTransitionApprovalPolicy(3, []TrustKey{newKeys[3], newKeys[1], newKeys[0], newKeys[2]})
	if err != nil {
		t.Fatal(err)
	}

	policyTransition, transitionVerification, err := BuildTrustTransitionApprovalPolicyTransition(
		oldPolicy, newPolicy, TrustTransitionApprovalPolicyRotation, 2, 1, "", "",
		[]*Signer{oldSigners[1], oldSigners[0]}, []*Signer{newSigners[2], newSigners[0], newSigners[1]})
	if err != nil {
		t.Fatal(err)
	}
	repeated, repeatedVerification, err := BuildTrustTransitionApprovalPolicyTransition(
		oldPolicy, newPolicy, TrustTransitionApprovalPolicyRotation, 2, 1, "", "",
		[]*Signer{oldSigners[0], oldSigners[1]}, []*Signer{newSigners[1], newSigners[2], newSigners[0]})
	if err != nil || !bytes.Equal(policyTransition, repeated) || !reflect.DeepEqual(transitionVerification, repeatedVerification) {
		t.Fatalf("policy transition is not deterministic: err=%v", err)
	}
	if !transitionVerification.AuthorizationQuorumVerified || !transitionVerification.AcceptanceQuorumVerified ||
		transitionVerification.CurrentPolicyID != oldPolicy.PolicyID || transitionVerification.CandidatePolicyID != newPolicy.PolicyID ||
		transitionVerification.EffectiveFromTransitionRevision != 2 || len(transitionVerification.AuthorizationKeyIDs) != 2 ||
		len(transitionVerification.AcceptanceKeyIDs) != 3 {
		t.Fatalf("verification=%+v", transitionVerification)
	}

	policyDirectory := filepath.Join(root, "policy-transitions")
	if err := os.Mkdir(policyDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransitionApprovalPolicyTransition(filepath.Join(policyDirectory, "z.json"), policyTransition); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransitionApprovalPolicyTransition(filepath.Join(policyDirectory, "z.json"), policyTransition); err == nil {
		t.Fatal("policy transition was overwritten")
	}
	loaded, err := ReadTrustTransitionApprovalPolicyTransitionFile(filepath.Join(policyDirectory, "z.json"))
	if err != nil || !bytes.Equal(loaded, policyTransition) {
		t.Fatalf("loaded mismatch: err=%v", err)
	}
	policyChain, finalPolicy, epochs, err := VerifyTrustTransitionApprovalPolicyTransitionDirectory(policyDirectory, oldPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if policyChain.TransitionCount != 1 || policyChain.InitialPolicyID != oldPolicy.PolicyID ||
		policyChain.FinalPolicyID != newPolicy.PolicyID || policyChain.FinalThreshold != 3 ||
		!policyChain.ContinuityVerified || !policyChain.AuthorizationQuorumsVerified || !policyChain.AcceptanceQuorumsVerified ||
		finalPolicy.PolicyID != newPolicy.PolicyID || len(epochs) != 2 || epochs[0].Policy.PolicyID != oldPolicy.PolicyID ||
		epochs[1].EffectiveFromTransitionRevision != 2 || epochs[1].Policy.PolicyID != newPolicy.PolicyID {
		t.Fatalf("chain=%+v final=%+v epochs=%+v", policyChain, finalPolicy, epochs)
	}

	oldSet := transitionTestSet(t, evidenceOld)
	overlapSet := transitionTestSet(t, evidenceOld, evidenceNew)
	newSet := transitionTestSet(t, evidenceNew)
	first, firstVerification, err := BuildTrustTransition(oldSet, overlapSet, TrustTransitionRotation, 1, "", "",
		evidenceOldSigner, evidenceNewSigner)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := BuildTrustTransition(overlapSet, newSet, TrustTransitionRetirement, 2,
		firstVerification.LineageID, firstVerification.FileSHA256, evidenceNewSigner, evidenceNewSigner)
	if err != nil {
		t.Fatal(err)
	}
	evidenceDirectory := filepath.Join(root, "evidence-transitions")
	approvalDirectory := filepath.Join(root, "approvals")
	if err := os.Mkdir(evidenceDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(approvalDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransition(filepath.Join(evidenceDirectory, "z-first.json"), first); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransition(filepath.Join(evidenceDirectory, "a-second.json"), second); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < oldPolicy.Threshold; index++ {
		approval, _, createErr := CreateTrustTransitionApproval(first, oldPolicy, oldSigners[index])
		if createErr != nil {
			t.Fatal(createErr)
		}
		if err := SaveTrustTransitionApproval(filepath.Join(approvalDirectory, "old-"+string(rune('a'+index))+".json"), approval); err != nil {
			t.Fatal(err)
		}
	}
	for index := 0; index < newPolicy.Threshold; index++ {
		approval, _, createErr := CreateTrustTransitionApproval(second, newPolicy, newSigners[index])
		if createErr != nil {
			t.Fatal(createErr)
		}
		if err := SaveTrustTransitionApproval(filepath.Join(approvalDirectory, "new-"+string(rune('a'+index))+".json"), approval); err != nil {
			t.Fatal(err)
		}
	}
	evidenceChain, finalTrust, verifiedPolicyChain, governance, err :=
		VerifyTrustTransitionDirectoryWithApprovalPolicyTransitions(evidenceDirectory, oldSet, oldPolicy,
			policyDirectory, approvalDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if evidenceChain.TransitionCount != 2 || finalTrust.KeySetID != newSet.KeySetID ||
		verifiedPolicyChain.ChainSHA256 != policyChain.ChainSHA256 || governance.InitialPolicyID != oldPolicy.PolicyID ||
		governance.FinalPolicyID != newPolicy.PolicyID || governance.PolicyTransitionCount != 1 ||
		governance.PolicyEpochCount != 2 || governance.EvidenceTransitionCount != 2 || governance.ApprovalCount != 5 ||
		governance.ApprovalEvidenceSHA256 == "" || !governance.EveryTransitionUsedActivePolicy ||
		!governance.AllTransitionApprovalsQuorate {
		t.Fatalf("evidence=%+v final=%+v policy=%+v governance=%+v", evidenceChain, finalTrust, verifiedPolicyChain, governance)
	}
	_, _, _, _, emergencySummary, err :=
		VerifyTrustTransitionDirectoryWithApprovalPolicyTransitionsAndEmergencyAuthority(
			evidenceDirectory, oldSet, oldPolicy, policyDirectory, approvalDirectory, nil, "")
	if err != nil || emergencySummary.EmergencyTransitionCount != 0 ||
		!emergencySummary.AllEmergencyTransitionsAuthorized || !emergencySummary.AuthorityDisjointFromEvidenceTrust ||
		!emergencySummary.AuthorityDisjointFromRoutinePolicy {
		t.Fatalf("scheduled policy rotation unexpectedly required emergency authority: summary=%+v err=%v", emergencySummary, err)
	}

	staleDirectory := filepath.Join(root, "stale-policy-approvals")
	if err := os.Mkdir(staleDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	for transitionIndex, evidence := range [][]byte{first, second} {
		for signerIndex := 0; signerIndex < oldPolicy.Threshold; signerIndex++ {
			approval, _, createErr := CreateTrustTransitionApproval(evidence, oldPolicy, oldSigners[signerIndex])
			if createErr != nil {
				t.Fatal(createErr)
			}
			name := string(rune('a'+transitionIndex)) + "-" + string(rune('a'+signerIndex)) + ".json"
			if err := SaveTrustTransitionApproval(filepath.Join(staleDirectory, name), approval); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, _, _, _, err := VerifyTrustTransitionDirectoryWithApprovalPolicyTransitions(
		evidenceDirectory, oldSet, oldPolicy, policyDirectory, staleDirectory); err == nil {
		t.Fatal("old policy approved evidence at or after the new policy effective revision")
	}
	futureTransition, _, err := BuildTrustTransitionApprovalPolicyTransition(oldPolicy, newPolicy,
		TrustTransitionApprovalPolicyRotation, 3, 1, "", "", oldSigners[:2], newSigners[:3])
	if err != nil {
		t.Fatal(err)
	}
	futureDirectory := filepath.Join(root, "future-policy-chain")
	if err := os.Mkdir(futureDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransitionApprovalPolicyTransition(filepath.Join(futureDirectory, "one.json"), futureTransition); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := VerifyTrustTransitionDirectoryWithApprovalPolicyTransitions(
		evidenceDirectory, oldSet, oldPolicy, futureDirectory, staleDirectory); err == nil {
		t.Fatal("policy transition not yet effective in the evidence chain passed")
	}

	overlappingPolicy, err := NewTrustTransitionApprovalPolicy(2, []TrustKey{evidenceNew, newKeys[0], newKeys[1]})
	if err != nil {
		t.Fatal(err)
	}
	overlappingTransition, _, err := BuildTrustTransitionApprovalPolicyTransition(oldPolicy, overlappingPolicy,
		TrustTransitionApprovalPolicyEmergency, 2, 1, "", "", oldSigners[:2],
		[]*Signer{evidenceNewSigner, newSigners[0]})
	if err != nil {
		t.Fatal(err)
	}
	overlappingDirectory := filepath.Join(root, "overlapping-policy-chain")
	if err := os.Mkdir(overlappingDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransitionApprovalPolicyTransition(filepath.Join(overlappingDirectory, "one.json"), overlappingTransition); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := VerifyTrustTransitionDirectoryWithApprovalPolicyTransitions(
		evidenceDirectory, oldSet, oldPolicy, overlappingDirectory, approvalDirectory); err == nil {
		t.Fatal("approval policy transition introducing an evidence signer passed")
	}

	initialOverlapPolicy, err := NewTrustTransitionApprovalPolicy(2, []TrustKey{evidenceOld, oldKeys[0], oldKeys[1]})
	if err != nil {
		t.Fatal(err)
	}
	initialOverlapTransition, _, err := BuildTrustTransitionApprovalPolicyTransition(initialOverlapPolicy, newPolicy,
		TrustTransitionApprovalPolicyEmergency, 1, 1, "", "", []*Signer{evidenceOldSigner, oldSigners[0]}, newSigners[:3])
	if err != nil {
		t.Fatal(err)
	}
	initialOverlapDirectory := filepath.Join(root, "initial-overlapping-policy-chain")
	if err := os.Mkdir(initialOverlapDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransitionApprovalPolicyTransition(
		filepath.Join(initialOverlapDirectory, "one.json"), initialOverlapTransition); err != nil {
		t.Fatal(err)
	}
	newOnlyApprovals := filepath.Join(root, "new-only-approvals")
	if err := os.Mkdir(newOnlyApprovals, 0o755); err != nil {
		t.Fatal(err)
	}
	for transitionIndex, evidence := range [][]byte{first, second} {
		for signerIndex := 0; signerIndex < newPolicy.Threshold; signerIndex++ {
			approval, _, createErr := CreateTrustTransitionApproval(evidence, newPolicy, newSigners[signerIndex])
			if createErr != nil {
				t.Fatal(createErr)
			}
			name := string(rune('a'+transitionIndex)) + "-" + string(rune('a'+signerIndex)) + ".json"
			if err := SaveTrustTransitionApproval(filepath.Join(newOnlyApprovals, name), approval); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, _, _, _, err := VerifyTrustTransitionDirectoryWithApprovalPolicyTransitions(
		evidenceDirectory, oldSet, initialOverlapPolicy, initialOverlapDirectory, newOnlyApprovals); err == nil {
		t.Fatal("initial approval policy authorizing an immediately effective candidate overlapped evidence trust")
	}
}

func TestApprovalPolicyTransitionRejectsWrongQuorumsContinuityAndStalePolicy(t *testing.T) {
	root := t.TempDir()
	oldSigners, oldKeys := policyTransitionTestSigners(t, root, "old", 3, 1)
	newSigners, newKeys := policyTransitionTestSigners(t, root, "new", 3, 5)
	oldPolicy, _ := NewTrustTransitionApprovalPolicy(2, oldKeys)
	newPolicy, _ := NewTrustTransitionApprovalPolicy(2, newKeys)
	if _, _, err := BuildTrustTransitionApprovalPolicyTransition(oldPolicy, newPolicy,
		TrustTransitionApprovalPolicyRotation, 2, 1, "", "", oldSigners[:1], newSigners[:2]); err == nil {
		t.Fatal("insufficient authorization quorum passed")
	}
	if _, _, err := BuildTrustTransitionApprovalPolicyTransition(oldPolicy, newPolicy,
		TrustTransitionApprovalPolicyRotation, 2, 1, "", "", oldSigners[:2], newSigners[:1]); err == nil {
		t.Fatal("insufficient acceptance quorum passed")
	}
	if _, _, err := BuildTrustTransitionApprovalPolicyTransition(oldPolicy, oldPolicy,
		TrustTransitionApprovalPolicyRotation, 2, 1, "", "", oldSigners[:2], oldSigners[:2]); err == nil {
		t.Fatal("unchanged policy transition passed")
	}
	transition, verification, err := BuildTrustTransitionApprovalPolicyTransition(oldPolicy, newPolicy,
		TrustTransitionApprovalPolicyEmergency, 2, 1, "", "", oldSigners[:2], newSigners[:2])
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyTrustTransitionApprovalPolicyTransition(transition, newPolicy); err == nil {
		t.Fatal("wrong independently supplied current policy passed")
	}
	var artifact trustTransitionApprovalPolicyTransitionArtifact
	if err := json.Unmarshal(transition, &artifact); err != nil {
		t.Fatal(err)
	}
	artifact.Acceptance = append([]trustTransitionApprovalPolicyTransitionSignature(nil), artifact.Authorization...)
	wrongDomain, _ := json.Marshal(artifact)
	wrongDomain = append(wrongDomain, '\n')
	if _, _, err := VerifyTrustTransitionApprovalPolicyTransition(wrongDomain, oldPolicy); err == nil {
		t.Fatal("authorization signatures passed as acceptance")
	}
	if _, _, err := VerifyTrustTransitionApprovalPolicyTransition(bytes.TrimSpace(transition), oldPolicy); err == nil {
		t.Fatal("non-canonical policy transition passed")
	}

	directory := filepath.Join(root, "chain")
	if err := os.Mkdir(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransitionApprovalPolicyTransition(filepath.Join(directory, "one.json"), transition); err != nil {
		t.Fatal(err)
	}
	thirdSigners, thirdKeys := policyTransitionTestSigners(t, root, "third", 3, 9)
	thirdPolicy, _ := NewTrustTransitionApprovalPolicy(2, thirdKeys)
	broken, _, err := BuildTrustTransitionApprovalPolicyTransition(newPolicy, thirdPolicy,
		TrustTransitionApprovalPolicyRotation, 2, 2, verification.LineageID, verification.FileSHA256,
		newSigners[:2], thirdSigners[:2])
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransitionApprovalPolicyTransition(filepath.Join(directory, "two.json"), broken); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := VerifyTrustTransitionApprovalPolicyTransitionDirectory(directory, oldPolicy); err == nil {
		t.Fatal("non-increasing effective revision passed")
	}
	reuseDirectory := filepath.Join(root, "reuse-chain")
	if err := os.Mkdir(reuseDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransitionApprovalPolicyTransition(filepath.Join(reuseDirectory, "one.json"), transition); err != nil {
		t.Fatal(err)
	}
	reuse, _, err := BuildTrustTransitionApprovalPolicyTransition(newPolicy, oldPolicy,
		TrustTransitionApprovalPolicyRotation, 3, 2, verification.LineageID, verification.FileSHA256,
		newSigners[:2], oldSigners[:2])
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransitionApprovalPolicyTransition(filepath.Join(reuseDirectory, "two.json"), reuse); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := VerifyTrustTransitionApprovalPolicyTransitionDirectory(reuseDirectory, oldPolicy); err == nil {
		t.Fatal("historical approval policy reuse passed")
	}
	if err := os.WriteFile(filepath.Join(directory, "extra.txt"), []byte("not-json\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := VerifyTrustTransitionApprovalPolicyTransitionDirectory(directory, oldPolicy); err == nil {
		t.Fatal("extra policy transition file passed")
	}
	symlink := filepath.Join(root, "chain-link")
	if err := os.Symlink(directory, symlink); err == nil {
		if _, _, _, err := VerifyTrustTransitionApprovalPolicyTransitionDirectory(symlink, oldPolicy); err == nil {
			t.Fatal("symlink policy transition directory passed")
		}
	}
}

func policyTransitionTestSigners(t *testing.T, root, prefix string, count, hour int) ([]*Signer, []TrustKey) {
	t.Helper()
	signers := make([]*Signer, count)
	keys := make([]TrustKey, count)
	for index := 0; index < count; index++ {
		signers[index], keys[index] = transitionTestSigner(t, root, prefix+string(rune('a'+index)),
			time.Date(2032, 8, 6, hour+index, 0, 0, 0, time.UTC))
	}
	return signers, keys
}
