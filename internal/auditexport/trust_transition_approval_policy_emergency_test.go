package auditexport

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestApprovalPolicyEmergencyAuthorityRequiresIndependentQuorum(t *testing.T) {
	root := t.TempDir()
	evidenceOldSigner, evidenceOld := transitionTestSigner(t, root, "emergency-evidence-old",
		time.Date(2032, 9, 1, 1, 0, 0, 0, time.UTC))
	evidenceNewSigner, evidenceNew := transitionTestSigner(t, root, "emergency-evidence-new",
		time.Date(2032, 9, 1, 2, 0, 0, 0, time.UTC))
	oldSigners, oldKeys := policyTransitionTestSigners(t, root, "emergency-old-routine", 3, 3)
	newSigners, newKeys := policyTransitionTestSigners(t, root, "emergency-new-routine", 3, 7)
	emergencySigners, emergencyKeys := policyTransitionTestSigners(t, root, "emergency-authority", 3, 11)
	rotatedEmergencySigners, rotatedEmergencyKeys := policyTransitionTestSigners(t, root, "emergency-authority-rotated", 3, 15)
	oldPolicy, err := NewTrustTransitionApprovalPolicy(2, oldKeys)
	if err != nil {
		t.Fatal(err)
	}
	newPolicy, err := NewTrustTransitionApprovalPolicy(2, newKeys)
	if err != nil {
		t.Fatal(err)
	}
	emergencyPolicy, err := NewTrustTransitionApprovalPolicy(2, emergencyKeys)
	if err != nil {
		t.Fatal(err)
	}
	rotatedEmergencyPolicy, err := NewTrustTransitionApprovalPolicy(2, rotatedEmergencyKeys)
	if err != nil {
		t.Fatal(err)
	}

	policyTransition, policyVerification, err := BuildTrustTransitionApprovalPolicyTransition(oldPolicy, newPolicy,
		TrustTransitionApprovalPolicyEmergency, 2, 1, "", "", oldSigners[:2], newSigners[:2])
	if err != nil {
		t.Fatal(err)
	}
	firstAuthorization, firstVerification, err := CreateTrustTransitionApprovalPolicyEmergencyAuthorization(
		policyTransition, emergencyPolicy, emergencySigners[1])
	if err != nil {
		t.Fatal(err)
	}
	repeated, repeatedVerification, err := CreateTrustTransitionApprovalPolicyEmergencyAuthorization(
		policyTransition, emergencyPolicy, emergencySigners[1])
	if err != nil || !bytes.Equal(firstAuthorization, repeated) || !reflect.DeepEqual(firstVerification, repeatedVerification) {
		t.Fatalf("emergency authorization is not deterministic: err=%v", err)
	}
	secondAuthorization, _, err := CreateTrustTransitionApprovalPolicyEmergencyAuthorization(
		policyTransition, emergencyPolicy, emergencySigners[0])
	if err != nil {
		t.Fatal(err)
	}
	if !firstVerification.SignatureVerified || firstVerification.PolicyTransitionFileSHA256 != policyVerification.FileSHA256 ||
		firstVerification.Revision != 1 || firstVerification.EffectiveFromRevision != 2 ||
		firstVerification.EmergencyPolicyID != emergencyPolicy.PolicyID ||
		firstVerification.AuthorizerKeyID != emergencySigners[1].KeyID() {
		t.Fatalf("verification=%+v", firstVerification)
	}
	if _, err := VerifyTrustTransitionApprovalPolicyEmergencyAuthorization(
		bytes.TrimSpace(firstAuthorization), policyTransition, emergencyPolicy); err == nil {
		t.Fatal("non-canonical emergency authorization passed")
	}
	quorum, verified, err := VerifyTrustTransitionApprovalPolicyEmergencyQuorum(policyVerification, emergencyPolicy,
		[][]byte{firstAuthorization, secondAuthorization})
	if err != nil || !quorum.QuorumVerified || quorum.AuthorizationCount != 2 || len(verified) != 2 ||
		verified[0].AuthorizerKeyID >= verified[1].AuthorizerKeyID {
		t.Fatalf("quorum=%+v verified=%+v err=%v", quorum, verified, err)
	}

	oldSet := transitionTestSet(t, evidenceOld)
	overlapSet := transitionTestSet(t, evidenceOld, evidenceNew)
	newSet := transitionTestSet(t, evidenceNew)
	firstEvidence, firstEvidenceVerification, err := BuildTrustTransition(oldSet, overlapSet,
		TrustTransitionRotation, 1, "", "", evidenceOldSigner, evidenceNewSigner)
	if err != nil {
		t.Fatal(err)
	}
	secondEvidence, _, err := BuildTrustTransition(overlapSet, newSet, TrustTransitionRetirement, 2,
		firstEvidenceVerification.LineageID, firstEvidenceVerification.FileSHA256, evidenceNewSigner, evidenceNewSigner)
	if err != nil {
		t.Fatal(err)
	}
	evidenceDirectory := filepath.Join(root, "evidence")
	policyDirectory := filepath.Join(root, "policy-transitions")
	approvalDirectory := filepath.Join(root, "approvals")
	emergencyDirectory := filepath.Join(root, "emergency-authorizations")
	for _, directory := range []string{evidenceDirectory, policyDirectory, approvalDirectory, emergencyDirectory} {
		if err := os.Mkdir(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := SaveTrustTransition(filepath.Join(evidenceDirectory, "first.json"), firstEvidence); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransition(filepath.Join(evidenceDirectory, "second.json"), secondEvidence); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransitionApprovalPolicyTransition(
		filepath.Join(policyDirectory, "one.json"), policyTransition); err != nil {
		t.Fatal(err)
	}
	for evidenceIndex, item := range []struct {
		data    []byte
		policy  TrustTransitionApprovalPolicy
		signers []*Signer
	}{{firstEvidence, oldPolicy, oldSigners}, {secondEvidence, newPolicy, newSigners}} {
		for signerIndex := 0; signerIndex < item.policy.Threshold; signerIndex++ {
			approval, _, createErr := CreateTrustTransitionApproval(item.data, item.policy, item.signers[signerIndex])
			if createErr != nil {
				t.Fatal(createErr)
			}
			name := string(rune('a'+evidenceIndex)) + "-" + string(rune('a'+signerIndex)) + ".json"
			if err := SaveTrustTransitionApproval(filepath.Join(approvalDirectory, name), approval); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := SaveTrustTransitionApprovalPolicyEmergencyAuthorization(
		filepath.Join(emergencyDirectory, "b.json"), firstAuthorization); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransitionApprovalPolicyEmergencyAuthorization(
		filepath.Join(emergencyDirectory, "a.json"), secondAuthorization); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransitionApprovalPolicyEmergencyAuthorization(
		filepath.Join(emergencyDirectory, "a.json"), secondAuthorization); err == nil {
		t.Fatal("emergency authorization was overwritten")
	}

	if _, _, _, _, _, err := VerifyTrustTransitionDirectoryWithApprovalPolicyTransitionsAndEmergencyAuthority(
		evidenceDirectory, oldSet, oldPolicy, policyDirectory, approvalDirectory, nil, ""); err == nil {
		t.Fatal("emergency transition passed without independent authority")
	}
	chain, final, policyChain, governance, emergencySummary, err :=
		VerifyTrustTransitionDirectoryWithApprovalPolicyTransitionsAndEmergencyAuthority(
			evidenceDirectory, oldSet, oldPolicy, policyDirectory, approvalDirectory,
			&emergencyPolicy, emergencyDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if chain.TransitionCount != 2 || final.KeySetID != newSet.KeySetID || policyChain.TransitionCount != 1 ||
		governance.EvidenceTransitionCount != 2 || emergencySummary.EmergencyPolicyID != emergencyPolicy.PolicyID ||
		emergencySummary.EmergencyTransitionCount != 1 || emergencySummary.AuthorizationCount != 2 ||
		emergencySummary.AuthorizationEvidenceSHA256 == "" || !emergencySummary.AllEmergencyTransitionsAuthorized ||
		!emergencySummary.AuthorityDisjointFromEvidenceTrust || !emergencySummary.AuthorityDisjointFromRoutinePolicy {
		t.Fatalf("chain=%+v final=%+v policy=%+v governance=%+v emergency=%+v",
			chain, final, policyChain, governance, emergencySummary)
	}

	authorityTransition, authorityVerification, err :=
		BuildTrustTransitionApprovalPolicyEmergencyAuthorityTransition(oldPolicy, emergencyPolicy,
			rotatedEmergencyPolicy, 1, 1, "", "", oldSigners[:2], emergencySigners[:2], rotatedEmergencySigners[:2])
	if err != nil {
		t.Fatal(err)
	}
	authorityDirectory := filepath.Join(root, "emergency-authority-transitions")
	rotatedEmergencyDirectory := filepath.Join(root, "rotated-emergency-authorizations")
	for _, directory := range []string{authorityDirectory, rotatedEmergencyDirectory} {
		if err := os.Mkdir(directory, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := SaveTrustTransitionApprovalPolicyEmergencyAuthorityTransition(
		filepath.Join(authorityDirectory, "one.json"), authorityTransition); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < rotatedEmergencyPolicy.Threshold; index++ {
		authorization, _, createErr := CreateTrustTransitionApprovalPolicyEmergencyAuthorization(
			policyTransition, rotatedEmergencyPolicy, rotatedEmergencySigners[index])
		if createErr != nil {
			t.Fatal(createErr)
		}
		if err := SaveTrustTransitionApprovalPolicyEmergencyAuthorization(
			filepath.Join(rotatedEmergencyDirectory, string(rune('a'+index))+".json"), authorization); err != nil {
			t.Fatal(err)
		}
	}
	rotatedChain, rotatedFinal, rotatedPolicyChain, rotatedGovernance, authorityChain, rotatedEmergencySummary, err :=
		VerifyTrustTransitionDirectoryWithApprovalPolicyAndEmergencyAuthorityTransitions(
			evidenceDirectory, oldSet, oldPolicy, policyDirectory, approvalDirectory, emergencyPolicy,
			authorityDirectory, rotatedEmergencyDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if rotatedChain.ChainSHA256 != chain.ChainSHA256 || rotatedFinal.KeySetID != final.KeySetID ||
		rotatedPolicyChain.ChainSHA256 != policyChain.ChainSHA256 ||
		rotatedGovernance.ApprovalEvidenceSHA256 != governance.ApprovalEvidenceSHA256 ||
		authorityChain.TransitionCount != 1 || authorityChain.ChainSHA256 == "" ||
		authorityChain.FinalAuthorityPolicyID != rotatedEmergencyPolicy.PolicyID ||
		authorityVerification.FileSHA256 == "" ||
		rotatedEmergencySummary.InitialEmergencyPolicyID != emergencyPolicy.PolicyID ||
		rotatedEmergencySummary.FinalEmergencyPolicyID != rotatedEmergencyPolicy.PolicyID ||
		rotatedEmergencySummary.EmergencyPolicyID != rotatedEmergencyPolicy.PolicyID ||
		rotatedEmergencySummary.AuthorityEpochCount != 2 ||
		rotatedEmergencySummary.AuthorityTransitionChainSHA256 != authorityChain.ChainSHA256 ||
		!rotatedEmergencySummary.AllEmergencyTransitionsAuthorized {
		t.Fatalf("rotated chain=%+v final=%+v policy=%+v governance=%+v authority=%+v emergency=%+v",
			rotatedChain, rotatedFinal, rotatedPolicyChain, rotatedGovernance, authorityChain, rotatedEmergencySummary)
	}
	if _, _, _, _, _, _, err := VerifyTrustTransitionDirectoryWithApprovalPolicyAndEmergencyAuthorityTransitions(
		evidenceDirectory, oldSet, oldPolicy, policyDirectory, approvalDirectory, emergencyPolicy,
		authorityDirectory, emergencyDirectory); err == nil {
		t.Fatal("retired emergency authority authorizations passed after authority rotation")
	}

	missingDirectory := filepath.Join(root, "missing-emergency-authorization")
	if err := os.Mkdir(missingDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransitionApprovalPolicyEmergencyAuthorization(
		filepath.Join(missingDirectory, "only.json"), firstAuthorization); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, err := VerifyTrustTransitionDirectoryWithApprovalPolicyTransitionsAndEmergencyAuthority(
		evidenceDirectory, oldSet, oldPolicy, policyDirectory, approvalDirectory,
		&emergencyPolicy, missingDirectory); err == nil {
		t.Fatal("insufficient emergency authority quorum passed")
	}
	duplicateDirectory := filepath.Join(root, "duplicate-emergency-authorization")
	if err := os.Mkdir(duplicateDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"one.json", "two.json"} {
		if err := os.WriteFile(filepath.Join(duplicateDirectory, name), firstAuthorization, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, _, _, err := VerifyTrustTransitionDirectoryWithApprovalPolicyTransitionsAndEmergencyAuthority(
		evidenceDirectory, oldSet, oldPolicy, policyDirectory, approvalDirectory,
		&emergencyPolicy, duplicateDirectory); err == nil {
		t.Fatal("duplicate emergency authority key passed")
	}

	overlapRoutine, err := NewTrustTransitionApprovalPolicy(2, []TrustKey{oldKeys[0], emergencyKeys[0], emergencyKeys[1]})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, err := VerifyTrustTransitionDirectoryWithApprovalPolicyTransitionsAndEmergencyAuthority(
		evidenceDirectory, oldSet, oldPolicy, policyDirectory, approvalDirectory,
		&overlapRoutine, emergencyDirectory); err == nil {
		t.Fatal("emergency authority overlapping routine approval policy passed")
	}
	overlapEvidence, err := NewTrustTransitionApprovalPolicy(2, []TrustKey{evidenceOld, emergencyKeys[0], emergencyKeys[1]})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, err := VerifyTrustTransitionDirectoryWithApprovalPolicyTransitionsAndEmergencyAuthority(
		evidenceDirectory, oldSet, oldPolicy, policyDirectory, approvalDirectory,
		&overlapEvidence, emergencyDirectory); err == nil {
		t.Fatal("emergency authority overlapping evidence trust passed")
	}

	scheduledTransition, _, err := BuildTrustTransitionApprovalPolicyTransition(oldPolicy, newPolicy,
		TrustTransitionApprovalPolicyRotation, 2, 1, "", "", oldSigners[:2], newSigners[:2])
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreateTrustTransitionApprovalPolicyEmergencyAuthorization(
		scheduledTransition, emergencyPolicy, emergencySigners[0]); err == nil {
		t.Fatal("scheduled policy transition accepted emergency authorization")
	}
	unknownTransition, _, err := BuildTrustTransitionApprovalPolicyTransition(oldPolicy, newPolicy,
		TrustTransitionApprovalPolicyEmergency, 1, 1, "", "", oldSigners[:2], newSigners[:2])
	if err != nil {
		t.Fatal(err)
	}
	unknownAuthorization, _, err := CreateTrustTransitionApprovalPolicyEmergencyAuthorization(
		unknownTransition, emergencyPolicy, emergencySigners[2])
	if err != nil {
		t.Fatal(err)
	}
	extraDirectory := filepath.Join(root, "extra-emergency-authorization")
	if err := os.Mkdir(extraDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	for index, data := range [][]byte{firstAuthorization, secondAuthorization, unknownAuthorization} {
		if err := os.WriteFile(filepath.Join(extraDirectory, string(rune('a'+index))+".json"), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, _, _, err := VerifyTrustTransitionDirectoryWithApprovalPolicyTransitionsAndEmergencyAuthority(
		evidenceDirectory, oldSet, oldPolicy, policyDirectory, approvalDirectory,
		&emergencyPolicy, extraDirectory); err == nil {
		t.Fatal("authorization for an unknown emergency policy transition passed")
	}
	if symlink := filepath.Join(root, "emergency-directory-link"); os.Symlink(emergencyDirectory, symlink) == nil {
		if _, _, _, _, _, err := VerifyTrustTransitionDirectoryWithApprovalPolicyTransitionsAndEmergencyAuthority(
			evidenceDirectory, oldSet, oldPolicy, policyDirectory, approvalDirectory,
			&emergencyPolicy, symlink); err == nil {
			t.Fatal("symlink emergency authorization directory passed")
		}
	}
}
