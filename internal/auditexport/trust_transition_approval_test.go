package auditexport

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestAuditTrustTransitionApprovalQuorumCoversEveryContinuousTransition(t *testing.T) {
	root := t.TempDir()
	oldSigner, oldTrust := transitionTestSigner(t, root, "evidence-old", time.Date(2032, 8, 4, 1, 0, 0, 0, time.UTC))
	newSigner, newTrust := transitionTestSigner(t, root, "evidence-new", time.Date(2032, 8, 4, 2, 0, 0, 0, time.UTC))
	approvers := make([]*Signer, 3)
	approvalKeys := make([]TrustKey, 3)
	for index := range approvers {
		approvers[index], approvalKeys[index] = transitionTestSigner(t, root, "approver-"+string(rune('a'+index)),
			time.Date(2032, 8, 4, 3+index, 0, 0, 0, time.UTC))
	}
	policyPath := filepath.Join(root, "approval-policy.json")
	policy, err := WriteTrustTransitionApprovalPolicy(policyPath, 2,
		[]TrustKey{approvalKeys[2], approvalKeys[0], approvalKeys[1]})
	if err != nil {
		t.Fatal(err)
	}
	reordered, err := NewTrustTransitionApprovalPolicy(2, []TrustKey{approvalKeys[1], approvalKeys[2], approvalKeys[0]})
	if err != nil || reordered.PolicyID != policy.PolicyID || !reflect.DeepEqual(reordered.Keys, policy.Keys) {
		t.Fatalf("reordered=%+v err=%v", reordered, err)
	}
	loaded, err := ReadTrustTransitionApprovalPolicy(policyPath)
	if err != nil || loaded.PolicyID != policy.PolicyID || !loaded.Valid() {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
	if _, err := WriteTrustTransitionApprovalPolicy(policyPath, 2, approvalKeys); err == nil {
		t.Fatal("approval policy output was overwritten")
	}

	oldSet := transitionTestSet(t, oldTrust)
	overlapSet := transitionTestSet(t, oldTrust, newTrust)
	newSet := transitionTestSet(t, newTrust)
	first, firstSummary, err := BuildTrustTransition(oldSet, overlapSet, TrustTransitionRotation, 1, "", "", oldSigner, newSigner)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := BuildTrustTransition(overlapSet, newSet, TrustTransitionRetirement, 2,
		firstSummary.LineageID, firstSummary.FileSHA256, newSigner, newSigner)
	if err != nil {
		t.Fatal(err)
	}
	transitionDirectory := filepath.Join(root, "transitions")
	approvalDirectory := filepath.Join(root, "approvals")
	if err := os.Mkdir(transitionDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(approvalDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransition(filepath.Join(transitionDirectory, "z-first.json"), first); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransition(filepath.Join(transitionDirectory, "a-second.json"), second); err != nil {
		t.Fatal(err)
	}

	var firstApproval []byte
	for transitionIndex, transition := range [][]byte{first, second} {
		for signerIndex := 0; signerIndex < 2; signerIndex++ {
			approval, verification, createErr := CreateTrustTransitionApproval(transition, policy, approvers[signerIndex])
			if createErr != nil {
				t.Fatal(createErr)
			}
			if !verification.SignatureVerified || verification.PolicyID != policy.PolicyID ||
				verification.ApproverKeyID != approvalKeys[signerIndex].KeyID || verification.Revision != transitionIndex+1 {
				t.Fatalf("verification=%+v", verification)
			}
			if transitionIndex == 0 && signerIndex == 0 {
				firstApproval = approval
				repeated, repeatedVerification, repeatErr := CreateTrustTransitionApproval(transition, policy, approvers[signerIndex])
				if repeatErr != nil || !bytes.Equal(repeated, approval) || repeatedVerification != verification {
					t.Fatalf("approval is not deterministic: err=%v", repeatErr)
				}
			}
			name := filepath.Join(approvalDirectory,
				string(rune('z'-transitionIndex))+"-"+string(rune('b'-signerIndex))+".json")
			if err := SaveTrustTransitionApproval(name, approval); err != nil {
				t.Fatal(err)
			}
		}
	}
	chain, final, approvals, err := VerifyTrustTransitionDirectoryWithApprovals(
		transitionDirectory, oldSet, loaded, approvalDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if chain.TransitionCount != 2 || final.KeySetID != newSet.KeySetID ||
		approvals.Format != TrustTransitionApprovalChainFormat || approvals.PolicyID != policy.PolicyID ||
		approvals.Threshold != 2 || approvals.PolicyKeyCount != 3 || approvals.TransitionCount != 2 ||
		approvals.ApprovalCount != 4 || approvals.ApprovalEvidenceSHA256 == "" || !approvals.AllTransitionsApproved {
		t.Fatalf("chain=%+v final=%+v approvals=%+v", chain, final, approvals)
	}
	verified, err := VerifyTrustTransitionApproval(firstApproval, first, loaded)
	if err != nil || verified.TransitionFileSHA256 != firstSummary.FileSHA256 {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	if err := SaveTrustTransitionApproval(filepath.Join(root, "approval.json"), firstApproval); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransitionApproval(filepath.Join(root, "approval.json"), firstApproval); err == nil {
		t.Fatal("approval output was overwritten")
	}
}

func TestAuditTrustTransitionApprovalRejectsWeakPolicyOverlapAndIncompleteOrForeignEvidence(t *testing.T) {
	root := t.TempDir()
	oldSigner, oldTrust := transitionTestSigner(t, root, "old", time.Date(2032, 8, 4, 10, 0, 0, 0, time.UTC))
	newSigner, newTrust := transitionTestSigner(t, root, "new", time.Date(2032, 8, 4, 11, 0, 0, 0, time.UTC))
	approvers := make([]*Signer, 4)
	approvalKeys := make([]TrustKey, 4)
	for index := range approvers {
		approvers[index], approvalKeys[index] = transitionTestSigner(t, root, "approval-"+string(rune('a'+index)),
			time.Date(2032, 8, 4, 12+index, 0, 0, 0, time.UTC))
	}
	if _, err := NewTrustTransitionApprovalPolicy(1, approvalKeys[:3]); err == nil {
		t.Fatal("one-of-three approval policy passed")
	}
	if _, err := NewTrustTransitionApprovalPolicy(2, approvalKeys[:2]); err == nil {
		t.Fatal("two-key approval policy passed")
	}
	if _, err := NewTrustTransitionApprovalPolicy(2, []TrustKey{approvalKeys[0], approvalKeys[0], approvalKeys[1]}); err == nil {
		t.Fatal("duplicate approval key passed")
	}
	policy, err := NewTrustTransitionApprovalPolicy(2, approvalKeys[:3])
	if err != nil {
		t.Fatal(err)
	}
	wrongPolicy, err := NewTrustTransitionApprovalPolicy(2, []TrustKey{approvalKeys[0], approvalKeys[1], approvalKeys[3]})
	if err != nil {
		t.Fatal(err)
	}

	oldSet := transitionTestSet(t, oldTrust)
	overlapSet := transitionTestSet(t, oldTrust, newTrust)
	newSet := transitionTestSet(t, newTrust)
	first, firstSummary, err := BuildTrustTransition(oldSet, overlapSet, TrustTransitionRotation, 1, "", "", oldSigner, newSigner)
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := BuildTrustTransition(overlapSet, newSet, TrustTransitionRetirement, 2,
		firstSummary.LineageID, firstSummary.FileSHA256, newSigner, newSigner)
	if err != nil {
		t.Fatal(err)
	}
	firstOne, _, _ := CreateTrustTransitionApproval(first, policy, approvers[0])
	firstTwo, _, _ := CreateTrustTransitionApproval(first, policy, approvers[1])
	secondOne, _, _ := CreateTrustTransitionApproval(second, policy, approvers[0])
	secondTwo, _, _ := CreateTrustTransitionApproval(second, policy, approvers[1])
	if _, _, err := VerifyTrustTransitionApprovalQuorum(firstSummary, policy, [][]byte{firstOne}); err == nil {
		t.Fatal("one approval satisfied a two-of-three policy")
	}
	if _, _, err := VerifyTrustTransitionApprovalQuorum(firstSummary, policy, [][]byte{firstOne, firstOne}); err == nil {
		t.Fatal("duplicate approver satisfied quorum")
	}
	if _, err := VerifyTrustTransitionApproval(firstOne, first, wrongPolicy); err == nil {
		t.Fatal("approval passed under another policy")
	}
	if _, _, err := CreateTrustTransitionApproval(first, policy, approvers[3]); err == nil {
		t.Fatal("out-of-policy approver signed a transition")
	}
	overlapPolicy, err := NewTrustTransitionApprovalPolicy(2, []TrustKey{oldTrust, approvalKeys[0], approvalKeys[1]})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreateTrustTransitionApproval(first, overlapPolicy, oldSigner); err == nil {
		t.Fatal("approval policy overlapping evidence trust passed")
	}
	tampered := bytes.Replace(firstOne, []byte(`"version":1`), []byte(`"version":1,"unknown":true`), 1)
	if _, err := VerifyTrustTransitionApproval(tampered, first, policy); err == nil {
		t.Fatal("unknown approval field passed")
	}
	if _, err := VerifyTrustTransitionApproval(bytes.TrimSpace(firstOne), first, policy); err == nil {
		t.Fatal("non-canonical approval passed")
	}

	transitionDirectory := filepath.Join(root, "transitions")
	if err := os.Mkdir(transitionDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = SaveTrustTransition(filepath.Join(transitionDirectory, "one.json"), first)
	_ = SaveTrustTransition(filepath.Join(transitionDirectory, "two.json"), second)
	missingDirectory := filepath.Join(root, "missing-approvals")
	if err := os.Mkdir(missingDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = SaveTrustTransitionApproval(filepath.Join(missingDirectory, "first-one.json"), firstOne)
	_ = SaveTrustTransitionApproval(filepath.Join(missingDirectory, "first-two.json"), firstTwo)
	_ = SaveTrustTransitionApproval(filepath.Join(missingDirectory, "second-one.json"), secondOne)
	if _, _, _, err := VerifyTrustTransitionDirectoryWithApprovals(transitionDirectory, oldSet, policy, missingDirectory); err == nil {
		t.Fatal("transition without approval quorum passed")
	}
	foreignDirectory := filepath.Join(root, "foreign-approvals")
	if err := os.Mkdir(foreignDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"first-one.json": firstOne, "first-two.json": firstTwo,
		"second-one.json": secondOne, "second-two.json": secondTwo,
	} {
		_ = SaveTrustTransitionApproval(filepath.Join(foreignDirectory, name), data)
	}
	thirdSigner, thirdTrust := transitionTestSigner(t, root, "third-evidence", time.Date(2032, 8, 5, 1, 0, 0, 0, time.UTC))
	thirdSet := transitionTestSet(t, newTrust, thirdTrust)
	foreignTransition, _, err := BuildTrustTransition(newSet, thirdSet, TrustTransitionRotation, 1, "", "", newSigner, thirdSigner)
	if err != nil {
		t.Fatal(err)
	}
	foreignApproval, _, err := CreateTrustTransitionApproval(foreignTransition, policy, approvers[2])
	if err != nil {
		t.Fatal(err)
	}
	_ = SaveTrustTransitionApproval(filepath.Join(foreignDirectory, "foreign.json"), foreignApproval)
	if _, _, _, err := VerifyTrustTransitionDirectoryWithApprovals(transitionDirectory, oldSet, policy, foreignDirectory); err == nil {
		t.Fatal("approval for an unknown transition passed")
	}
	symlink := filepath.Join(root, "approvals-link")
	if err := os.Symlink(foreignDirectory, symlink); err == nil {
		if _, _, _, err := VerifyTrustTransitionDirectoryWithApprovals(transitionDirectory, oldSet, policy, symlink); err == nil {
			t.Fatal("symlink approval directory passed")
		}
	}
}
