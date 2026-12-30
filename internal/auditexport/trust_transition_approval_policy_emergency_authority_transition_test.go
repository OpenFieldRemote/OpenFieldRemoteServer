package auditexport

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestEmergencyAuthorityTransitionRequiresThreeIndependentQuorumsAndContinuousAdoption(t *testing.T) {
	root := t.TempDir()
	routineASigners, routineAKeys := policyTransitionTestSigners(t, root, "authority-routine-a", 3, 1)
	routineBSigners, routineBKeys := policyTransitionTestSigners(t, root, "authority-routine-b", 3, 5)
	routineCSigners, routineCKeys := policyTransitionTestSigners(t, root, "authority-routine-c", 3, 9)
	routineDSigners, routineDKeys := policyTransitionTestSigners(t, root, "authority-routine-d", 3, 13)
	emergencyOldSigners, emergencyOldKeys := policyTransitionTestSigners(t, root, "authority-emergency-old", 3, 17)
	emergencyNewSigners, emergencyNewKeys := policyTransitionTestSigners(t, root, "authority-emergency-new", 3, 21)
	routineA, err := NewTrustTransitionApprovalPolicy(2, routineAKeys)
	if err != nil {
		t.Fatal(err)
	}
	routineB, err := NewTrustTransitionApprovalPolicy(2, routineBKeys)
	if err != nil {
		t.Fatal(err)
	}
	routineC, err := NewTrustTransitionApprovalPolicy(2, routineCKeys)
	if err != nil {
		t.Fatal(err)
	}
	routineD, err := NewTrustTransitionApprovalPolicy(2, routineDKeys)
	if err != nil {
		t.Fatal(err)
	}
	emergencyOld, err := NewTrustTransitionApprovalPolicy(2, emergencyOldKeys)
	if err != nil {
		t.Fatal(err)
	}
	emergencyNew, err := NewTrustTransitionApprovalPolicy(2, emergencyNewKeys)
	if err != nil {
		t.Fatal(err)
	}

	routineOne, routineOneVerification, err := BuildTrustTransitionApprovalPolicyTransition(
		routineA, routineB, TrustTransitionApprovalPolicyRotation, 1, 1, "", "",
		routineASigners[:2], routineBSigners[:2])
	if err != nil {
		t.Fatal(err)
	}
	routineTwo, routineTwoVerification, err := BuildTrustTransitionApprovalPolicyTransition(
		routineB, routineC, TrustTransitionApprovalPolicyEmergency, 2, 2,
		routineOneVerification.LineageID, routineOneVerification.FileSHA256,
		routineBSigners[:2], routineCSigners[:2])
	if err != nil {
		t.Fatal(err)
	}
	routineThree, _, err := BuildTrustTransitionApprovalPolicyTransition(
		routineC, routineD, TrustTransitionApprovalPolicyRotation, 3, 3,
		routineOneVerification.LineageID, routineTwoVerification.FileSHA256,
		routineCSigners[:2], routineDSigners[:2])
	if err != nil {
		t.Fatal(err)
	}
	routineDirectory := filepath.Join(root, "routine-policy-transitions")
	if err := os.Mkdir(routineDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	for index, data := range [][]byte{routineThree, routineOne, routineTwo} {
		if err := SaveTrustTransitionApprovalPolicyTransition(
			filepath.Join(routineDirectory, string(rune('a'+index))+".json"), data); err != nil {
			t.Fatal(err)
		}
	}

	authorityTransition, authorityVerification, err := BuildTrustTransitionApprovalPolicyEmergencyAuthorityTransition(
		routineB, emergencyOld, emergencyNew, 2, 1, "", "",
		routineBSigners[:2], emergencyOldSigners[:2], emergencyNewSigners[:2])
	if err != nil {
		t.Fatal(err)
	}
	repeated, repeatedVerification, err := BuildTrustTransitionApprovalPolicyEmergencyAuthorityTransition(
		routineB, emergencyOld, emergencyNew, 2, 1, "", "",
		routineBSigners[:2], emergencyOldSigners[:2], emergencyNewSigners[:2])
	if err != nil || !bytes.Equal(authorityTransition, repeated) || !reflect.DeepEqual(authorityVerification, repeatedVerification) {
		t.Fatalf("emergency authority transition is not deterministic: err=%v", err)
	}
	if !authorityVerification.RoutineQuorumVerified || !authorityVerification.AuthorityQuorumVerified ||
		!authorityVerification.CandidateQuorumVerified || authorityVerification.EffectiveFromPolicyTransitionRevision != 2 ||
		authorityVerification.RoutinePolicyID != routineB.PolicyID ||
		authorityVerification.CurrentAuthorityPolicyID != emergencyOld.PolicyID ||
		authorityVerification.CandidateAuthorityPolicyID != emergencyNew.PolicyID {
		t.Fatalf("authority verification=%+v", authorityVerification)
	}
	if _, _, err := VerifyTrustTransitionApprovalPolicyEmergencyAuthorityTransition(
		bytes.TrimSpace(authorityTransition), routineB, emergencyOld); err == nil {
		t.Fatal("non-canonical emergency authority transition passed")
	}
	if _, _, err := BuildTrustTransitionApprovalPolicyEmergencyAuthorityTransition(
		routineB, emergencyOld, emergencyNew, 2, 1, "", "",
		routineBSigners[:1], emergencyOldSigners[:2], emergencyNewSigners[:2]); err == nil {
		t.Fatal("missing routine quorum passed")
	}
	if _, _, err := BuildTrustTransitionApprovalPolicyEmergencyAuthorityTransition(
		routineB, emergencyOld, emergencyNew, 2, 1, "", "",
		routineBSigners[:2], emergencyOldSigners[:1], emergencyNewSigners[:2]); err == nil {
		t.Fatal("missing current emergency authority quorum passed")
	}
	if _, _, err := BuildTrustTransitionApprovalPolicyEmergencyAuthorityTransition(
		routineB, emergencyOld, emergencyNew, 2, 1, "", "",
		routineBSigners[:2], emergencyOldSigners[:2], emergencyNewSigners[:1]); err == nil {
		t.Fatal("missing candidate authority acceptance quorum passed")
	}

	authorityDirectory := filepath.Join(root, "emergency-authority-transitions")
	if err := os.Mkdir(authorityDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	authorityPath := filepath.Join(authorityDirectory, "one.json")
	if err := SaveTrustTransitionApprovalPolicyEmergencyAuthorityTransition(authorityPath, authorityTransition); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransitionApprovalPolicyEmergencyAuthorityTransition(authorityPath, authorityTransition); err == nil {
		t.Fatal("emergency authority transition was overwritten")
	}
	chain, final, epochs, err := VerifyTrustTransitionApprovalPolicyEmergencyAuthorityTransitionDirectory(
		authorityDirectory, emergencyOld, routineDirectory, routineA)
	if err != nil || chain.TransitionCount != 1 || chain.FinalAuthorityPolicyID != emergencyNew.PolicyID ||
		chain.ChainSHA256 == "" || !chain.ContinuityVerified || !chain.EveryTransitionUsedActiveRoutinePolicy ||
		final.PolicyID != emergencyNew.PolicyID || len(epochs) != 2 ||
		approvalPolicyForRevision(epochs, 1).PolicyID != emergencyOld.PolicyID ||
		approvalPolicyForRevision(epochs, 2).PolicyID != emergencyNew.PolicyID {
		t.Fatalf("chain=%+v final=%+v epochs=%+v err=%v", chain, final, epochs, err)
	}

	wrongRoutineTransition, _, err := BuildTrustTransitionApprovalPolicyEmergencyAuthorityTransition(
		routineA, emergencyOld, emergencyNew, 2, 1, "", "",
		routineASigners[:2], emergencyOldSigners[:2], emergencyNewSigners[:2])
	if err != nil {
		t.Fatal(err)
	}
	wrongRoutineDirectory := filepath.Join(root, "wrong-routine-authority-transitions")
	if err := os.Mkdir(wrongRoutineDirectory, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := SaveTrustTransitionApprovalPolicyEmergencyAuthorityTransition(
		filepath.Join(wrongRoutineDirectory, "one.json"), wrongRoutineTransition); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := VerifyTrustTransitionApprovalPolicyEmergencyAuthorityTransitionDirectory(
		wrongRoutineDirectory, emergencyOld, routineDirectory, routineA); err == nil {
		t.Fatal("authority transition signed by a routine policy not active at its target revision passed")
	}

	var swapped trustTransitionApprovalPolicyEmergencyAuthorityTransitionArtifact
	if err := json.Unmarshal(authorityTransition, &swapped); err != nil {
		t.Fatal(err)
	}
	swapped.RoutineAuthorization, swapped.AuthorityAuthorization = swapped.AuthorityAuthorization, swapped.RoutineAuthorization
	swappedData, err := json.Marshal(swapped)
	if err != nil {
		t.Fatal(err)
	}
	swappedData = append(swappedData, '\n')
	if _, _, err := VerifyTrustTransitionApprovalPolicyEmergencyAuthorityTransition(
		swappedData, routineB, emergencyOld); err == nil {
		t.Fatal("cross-domain quorum substitution passed")
	}

	reuse, _, err := BuildTrustTransitionApprovalPolicyEmergencyAuthorityTransition(
		routineC, emergencyNew, emergencyOld, 3, 2, authorityVerification.LineageID, authorityVerification.FileSHA256,
		routineCSigners[:2], emergencyNewSigners[:2], emergencyOldSigners[:2])
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := verifyTrustTransitionApprovalPolicyEmergencyAuthorityTransitionFiles(
		[][]byte{reuse, authorityTransition}, emergencyOld, [][]byte{routineThree, routineOne, routineTwo}, routineA); err == nil {
		t.Fatal("historical emergency authority policy reuse passed")
	}

	if symlink := filepath.Join(root, "authority-directory-link"); os.Symlink(authorityDirectory, symlink) == nil {
		if _, _, _, err := VerifyTrustTransitionApprovalPolicyEmergencyAuthorityTransitionDirectory(
			symlink, emergencyOld, routineDirectory, routineA); err == nil {
			t.Fatal("symlink emergency authority transition directory passed")
		}
	}
}

func TestEmergencyAuthorityTransitionRejectsRoutineKeyOverlap(t *testing.T) {
	root := t.TempDir()
	routineSigners, routineKeys := policyTransitionTestSigners(t, root, "authority-overlap-routine", 3, 1)
	emergencySigners, emergencyKeys := policyTransitionTestSigners(t, root, "authority-overlap-emergency", 3, 5)
	routine, err := NewTrustTransitionApprovalPolicy(2, routineKeys)
	if err != nil {
		t.Fatal(err)
	}
	emergency, err := NewTrustTransitionApprovalPolicy(2, emergencyKeys)
	if err != nil {
		t.Fatal(err)
	}
	overlapCandidate, err := NewTrustTransitionApprovalPolicy(2, []TrustKey{routineKeys[0], emergencyKeys[1], emergencyKeys[2]})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := BuildTrustTransitionApprovalPolicyEmergencyAuthorityTransition(
		routine, emergency, overlapCandidate, 1, 1, "", "", routineSigners[:2], emergencySigners[:2],
		[]*Signer{routineSigners[0], emergencySigners[1]}); err == nil {
		t.Fatal("candidate emergency authority overlapping routine policy passed")
	}
}
