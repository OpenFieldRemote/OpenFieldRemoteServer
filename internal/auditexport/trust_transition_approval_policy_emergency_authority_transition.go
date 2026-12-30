package auditexport

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	TrustTransitionApprovalPolicyEmergencyAuthorityTransitionFormat      = "openfield-audit-trust-transition-approval-policy-emergency-authority-transition"
	TrustTransitionApprovalPolicyEmergencyAuthorityTransitionStatement   = "openfield-audit-trust-transition-approval-policy-emergency-authority-transition-statement"
	TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainFormat = "openfield-audit-trust-transition-approval-policy-emergency-authority-transition-chain-verification"
	TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVersion     = 1
	MaxTrustTransitionApprovalPolicyEmergencyAuthorityTransitionBytes    = MaxTrustTransitionApprovalBytes
	MaxTrustTransitionApprovalPolicyEmergencyAuthorityTransitionItems    = MaxTrustTransitionApprovalPolicyTransitionChainItems
	emergencyAuthorityTransitionLineageDomain                            = "openfield-audit-trust-transition-approval-policy-emergency-authority-lineage-v1\x00"
	emergencyAuthorityTransitionRoutineDomain                            = "openfield-audit-trust-transition-approval-policy-emergency-authority-routine-v1\x00"
	emergencyAuthorityTransitionAuthorizationDomain                      = "openfield-audit-trust-transition-approval-policy-emergency-authority-authorize-v1\x00"
	emergencyAuthorityTransitionAcceptanceDomain                         = "openfield-audit-trust-transition-approval-policy-emergency-authority-accept-v1\x00"
	emergencyAuthorityTransitionChainDomain                              = "openfield-audit-trust-transition-approval-policy-emergency-authority-chain-v1\x00"
)

type TrustTransitionApprovalPolicyEmergencyAuthorityTransitionDocument struct {
	Format                                string                        `json:"format"`
	Version                               int                           `json:"version"`
	LineageID                             string                        `json:"lineageId"`
	Revision                              int                           `json:"revision"`
	PreviousAuthorityTransitionFileSHA256 string                        `json:"previousAuthorityTransitionFileSha256,omitempty"`
	EffectiveFromPolicyTransitionRevision int                           `json:"effectiveFromPolicyTransitionRevision"`
	RoutinePolicy                         TrustTransitionApprovalPolicy `json:"routinePolicy"`
	CurrentAuthority                      TrustTransitionApprovalPolicy `json:"currentAuthority"`
	CandidateAuthority                    TrustTransitionApprovalPolicy `json:"candidateAuthority"`
	AddedKeyIDs                           []string                      `json:"addedKeyIds"`
	RetainedKeyIDs                        []string                      `json:"retainedKeyIds"`
	RemovedKeyIDs                         []string                      `json:"removedKeyIds"`
}

type trustTransitionApprovalPolicyEmergencyAuthorityTransitionArtifact struct {
	Format                 string                                             `json:"format"`
	Version                int                                                `json:"version"`
	Statement              json.RawMessage                                    `json:"statement"`
	RoutineAuthorization   []trustTransitionApprovalPolicyTransitionSignature `json:"routineAuthorization"`
	AuthorityAuthorization []trustTransitionApprovalPolicyTransitionSignature `json:"authorityAuthorization"`
	CandidateAcceptance    []trustTransitionApprovalPolicyTransitionSignature `json:"candidateAcceptance"`
}

type TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification struct {
	Format                                string   `json:"format"`
	Version                               int      `json:"version"`
	LineageID                             string   `json:"lineageId"`
	Revision                              int      `json:"revision"`
	PreviousAuthorityTransitionSHA256     string   `json:"previousAuthorityTransitionFileSha256,omitempty"`
	EffectiveFromPolicyTransitionRevision int      `json:"effectiveFromPolicyTransitionRevision"`
	RoutinePolicyID                       string   `json:"routinePolicyId"`
	CurrentAuthorityPolicyID              string   `json:"currentAuthorityPolicyId"`
	CandidateAuthorityPolicyID            string   `json:"candidateAuthorityPolicyId"`
	RoutineThreshold                      int      `json:"routineThreshold"`
	CurrentAuthorityThreshold             int      `json:"currentAuthorityThreshold"`
	CandidateAuthorityThreshold           int      `json:"candidateAuthorityThreshold"`
	AddedKeyIDs                           []string `json:"addedKeyIds"`
	RetainedKeyIDs                        []string `json:"retainedKeyIds"`
	RemovedKeyIDs                         []string `json:"removedKeyIds"`
	RoutineAuthorizerKeyIDs               []string `json:"routineAuthorizerKeyIds"`
	AuthorityAuthorizerKeyIDs             []string `json:"authorityAuthorizerKeyIds"`
	CandidateAccepterKeyIDs               []string `json:"candidateAccepterKeyIds"`
	StatementSHA256                       string   `json:"statementSha256"`
	FileSHA256                            string   `json:"fileSha256"`
	RoutineQuorumVerified                 bool     `json:"routineQuorumVerified"`
	AuthorityQuorumVerified               bool     `json:"authorityQuorumVerified"`
	CandidateQuorumVerified               bool     `json:"candidateQuorumVerified"`
}

type TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary struct {
	Format                                 string `json:"format"`
	Version                                int    `json:"version"`
	LineageID                              string `json:"lineageId"`
	TransitionCount                        int    `json:"transitionCount"`
	LastRevision                           int    `json:"lastRevision"`
	InitialAuthorityPolicyID               string `json:"initialAuthorityPolicyId"`
	FinalAuthorityPolicyID                 string `json:"finalAuthorityPolicyId"`
	FinalThreshold                         int    `json:"finalThreshold"`
	FinalPolicyKeyCount                    int    `json:"finalPolicyKeyCount"`
	ChainSHA256                            string `json:"chainSha256"`
	ContinuityVerified                     bool   `json:"continuityVerified"`
	RoutineQuorumsVerified                 bool   `json:"routineQuorumsVerified"`
	AuthorityQuorumsVerified               bool   `json:"authorityQuorumsVerified"`
	CandidateQuorumsVerified               bool   `json:"candidateQuorumsVerified"`
	EveryTransitionUsedActiveRoutinePolicy bool   `json:"everyTransitionUsedActiveRoutinePolicy"`
}

func BuildTrustTransitionApprovalPolicyEmergencyAuthorityTransition(routine, current, candidate TrustTransitionApprovalPolicy,
	effectiveFromPolicyTransitionRevision, revision int, lineageID, previousFileSHA256 string,
	routineSigners, currentAuthoritySigners, candidateAuthoritySigners []*Signer) ([]byte,
	TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification, error) {
	routine, err := normalizedTrustTransitionApprovalPolicy(routine)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, fmt.Errorf("routine approval policy: %w", err)
	}
	current, err = normalizedTrustTransitionApprovalPolicy(current)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, fmt.Errorf("current emergency authority policy: %w", err)
	}
	candidate, err = normalizedTrustTransitionApprovalPolicy(candidate)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, fmt.Errorf("candidate emergency authority policy: %w", err)
	}
	if current.PolicyID == candidate.PolicyID || validateEmergencyAuthorityIndependence(current, routine, TrustTransitionApprovalPolicy{}) != nil ||
		validateEmergencyAuthorityIndependence(candidate, routine, TrustTransitionApprovalPolicy{}) != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{},
			errors.New("emergency authority transition policies are unchanged or not independent from routine approval")
	}
	if revision == 1 {
		expected := trustTransitionApprovalPolicyEmergencyAuthorityLineageID(current.PolicyID)
		if lineageID == "" {
			lineageID = expected
		}
		if lineageID != expected || previousFileSHA256 != "" {
			return nil, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{},
				errors.New("first emergency authority transition lineage or predecessor is invalid")
		}
	} else if revision < 2 || !validTrustTransitionApprovalPolicyEmergencyAuthorityLineageID(lineageID) ||
		!validLowerHexSHA256(previousFileSHA256) {
		return nil, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{},
			errors.New("continued emergency authority transition metadata is invalid")
	}
	diff, err := DiffTrustKeys(current.Keys, candidate.Keys)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, err
	}
	document := TrustTransitionApprovalPolicyEmergencyAuthorityTransitionDocument{
		Format:    TrustTransitionApprovalPolicyEmergencyAuthorityTransitionStatement,
		Version:   TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVersion,
		LineageID: lineageID, Revision: revision, PreviousAuthorityTransitionFileSHA256: previousFileSHA256,
		EffectiveFromPolicyTransitionRevision: effectiveFromPolicyTransitionRevision,
		RoutinePolicy:                         routine, CurrentAuthority: current, CandidateAuthority: candidate,
		AddedKeyIDs: diff.AddedKeyIDs, RetainedKeyIDs: diff.RetainedKeyIDs, RemovedKeyIDs: diff.RemovedKeyIDs,
	}
	if err := validateTrustTransitionApprovalPolicyEmergencyAuthorityTransitionDocument(document); err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, err
	}
	statement, err := json.Marshal(document)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, err
	}
	routineAuthorization, err := signTrustTransitionApprovalPolicyQuorum(statement, routine, routineSigners,
		emergencyAuthorityTransitionRoutineDomain)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, fmt.Errorf("routine authorize emergency authority transition: %w", err)
	}
	authorityAuthorization, err := signTrustTransitionApprovalPolicyQuorum(statement, current, currentAuthoritySigners,
		emergencyAuthorityTransitionAuthorizationDomain)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, fmt.Errorf("current authority authorize transition: %w", err)
	}
	candidateAcceptance, err := signTrustTransitionApprovalPolicyQuorum(statement, candidate, candidateAuthoritySigners,
		emergencyAuthorityTransitionAcceptanceDomain)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, fmt.Errorf("candidate authority accept transition: %w", err)
	}
	data, err := json.Marshal(trustTransitionApprovalPolicyEmergencyAuthorityTransitionArtifact{
		Format:  TrustTransitionApprovalPolicyEmergencyAuthorityTransitionFormat,
		Version: TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVersion, Statement: statement,
		RoutineAuthorization: routineAuthorization, AuthorityAuthorization: authorityAuthorization,
		CandidateAcceptance: candidateAcceptance,
	})
	if err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, err
	}
	data = append(data, '\n')
	if len(data) > MaxTrustTransitionApprovalPolicyEmergencyAuthorityTransitionBytes {
		return nil, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{},
			errors.New("emergency authority transition exceeds size limit")
	}
	verification, _, err := VerifyTrustTransitionApprovalPolicyEmergencyAuthorityTransition(data, routine, current)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, fmt.Errorf("self-verify emergency authority transition: %w", err)
	}
	return data, verification, nil
}

func VerifyTrustTransitionApprovalPolicyEmergencyAuthorityTransition(data []byte, routine, current TrustTransitionApprovalPolicy) (
	TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification, TrustTransitionApprovalPolicy, error) {
	routine, err := normalizedTrustTransitionApprovalPolicy(routine)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, TrustTransitionApprovalPolicy{}, err
	}
	current, err = normalizedTrustTransitionApprovalPolicy(current)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, TrustTransitionApprovalPolicy{}, err
	}
	artifact, document, candidate, err := parseTrustTransitionApprovalPolicyEmergencyAuthorityTransition(data)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, TrustTransitionApprovalPolicy{}, err
	}
	if document.RoutinePolicy.PolicyID != routine.PolicyID || document.CurrentAuthority.PolicyID != current.PolicyID {
		return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, TrustTransitionApprovalPolicy{},
			errors.New("emergency authority transition does not match independently supplied policies")
	}
	routineIDs, err := verifyTrustTransitionApprovalPolicyQuorum(artifact.Statement, artifact.RoutineAuthorization,
		routine, emergencyAuthorityTransitionRoutineDomain)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, TrustTransitionApprovalPolicy{},
			errors.New("verify emergency authority transition routine quorum")
	}
	authorityIDs, err := verifyTrustTransitionApprovalPolicyQuorum(artifact.Statement, artifact.AuthorityAuthorization,
		current, emergencyAuthorityTransitionAuthorizationDomain)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, TrustTransitionApprovalPolicy{},
			errors.New("verify emergency authority transition current authority quorum")
	}
	candidateIDs, err := verifyTrustTransitionApprovalPolicyQuorum(artifact.Statement, artifact.CandidateAcceptance,
		candidate, emergencyAuthorityTransitionAcceptanceDomain)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, TrustTransitionApprovalPolicy{},
			errors.New("verify emergency authority transition candidate quorum")
	}
	statementDigest, fileDigest := sha256.Sum256(artifact.Statement), sha256.Sum256(data)
	return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{
		Format:    TrustTransitionApprovalPolicyEmergencyAuthorityTransitionFormat,
		Version:   TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVersion,
		LineageID: document.LineageID, Revision: document.Revision,
		PreviousAuthorityTransitionSHA256:     document.PreviousAuthorityTransitionFileSHA256,
		EffectiveFromPolicyTransitionRevision: document.EffectiveFromPolicyTransitionRevision,
		RoutinePolicyID:                       routine.PolicyID, CurrentAuthorityPolicyID: current.PolicyID,
		CandidateAuthorityPolicyID: candidate.PolicyID, RoutineThreshold: routine.Threshold,
		CurrentAuthorityThreshold: current.Threshold, CandidateAuthorityThreshold: candidate.Threshold,
		AddedKeyIDs:             append([]string(nil), document.AddedKeyIDs...),
		RetainedKeyIDs:          append([]string(nil), document.RetainedKeyIDs...),
		RemovedKeyIDs:           append([]string(nil), document.RemovedKeyIDs...),
		RoutineAuthorizerKeyIDs: routineIDs, AuthorityAuthorizerKeyIDs: authorityIDs,
		CandidateAccepterKeyIDs: candidateIDs, StatementSHA256: hex.EncodeToString(statementDigest[:]),
		FileSHA256: hex.EncodeToString(fileDigest[:]), RoutineQuorumVerified: true,
		AuthorityQuorumVerified: true, CandidateQuorumVerified: true,
	}, candidate, nil
}

func InspectTrustTransitionApprovalPolicyEmergencyAuthorityTransition(data []byte) (
	TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification, TrustTransitionApprovalPolicy, error) {
	_, document, _, err := parseTrustTransitionApprovalPolicyEmergencyAuthorityTransition(data)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVerification{}, TrustTransitionApprovalPolicy{}, err
	}
	return VerifyTrustTransitionApprovalPolicyEmergencyAuthorityTransition(data, document.RoutinePolicy, document.CurrentAuthority)
}

func VerifyTrustTransitionApprovalPolicyEmergencyAuthorityTransitionDirectory(authorityDirectory string,
	initialAuthority TrustTransitionApprovalPolicy, routinePolicyTransitionDirectory string,
	initialRoutine TrustTransitionApprovalPolicy) (TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary,
	TrustTransitionApprovalPolicy, []TrustTransitionApprovalPolicyEpoch, error) {
	authorityFiles, err := readTrustTransitionApprovalPolicyEmergencyAuthorityTransitionDirectory(authorityDirectory)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil, err
	}
	routineFiles, err := readTrustTransitionApprovalPolicyTransitionDirectory(routinePolicyTransitionDirectory)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil, err
	}
	return verifyTrustTransitionApprovalPolicyEmergencyAuthorityTransitionFiles(authorityFiles, initialAuthority,
		routineFiles, initialRoutine)
}

func VerifyTrustTransitionDirectoryWithApprovalPolicyAndEmergencyAuthorityTransitions(
	evidenceTransitionDirectory string, initialTrust TrustSet, initialRoutinePolicy TrustTransitionApprovalPolicy,
	routinePolicyTransitionDirectory, approvalDirectory string, initialEmergencyAuthority TrustTransitionApprovalPolicy,
	emergencyAuthorityTransitionDirectory, emergencyAuthorizationDirectory string) (TrustTransitionChainSummary, TrustSet,
	TrustTransitionApprovalPolicyTransitionChainSummary, TrustTransitionApprovalGovernanceSummary,
	TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary,
	TrustTransitionApprovalPolicyEmergencyGovernanceSummary, error) {
	chain, finalTrust, routineChain, routineGovernance, err :=
		VerifyTrustTransitionDirectoryWithApprovalPolicyTransitions(evidenceTransitionDirectory, initialTrust,
			initialRoutinePolicy, routinePolicyTransitionDirectory, approvalDirectory)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{},
			TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{},
			TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
	}
	evidenceFiles, err := readTrustTransitionDirectory(evidenceTransitionDirectory)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{},
			TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{},
			TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
	}
	recheckedEvidence, _, _, err := verifyTrustTransitionFiles(evidenceFiles, initialTrust)
	if err != nil || recheckedEvidence.ChainSHA256 != chain.ChainSHA256 {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{},
			TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{},
			TrustTransitionApprovalPolicyEmergencyGovernanceSummary{},
			errors.New("evidence trust transition chain changed during emergency authority transition verification")
	}
	routineFiles, err := readTrustTransitionApprovalPolicyTransitionDirectory(routinePolicyTransitionDirectory)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{},
			TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{},
			TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
	}
	recheckedRoutine, _, _, err := verifyTrustTransitionApprovalPolicyTransitionFiles(routineFiles, initialRoutinePolicy)
	if err != nil || recheckedRoutine.ChainSHA256 != routineChain.ChainSHA256 {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{},
			TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{},
			TrustTransitionApprovalPolicyEmergencyGovernanceSummary{},
			errors.New("approval policy transition chain changed during emergency authority transition verification")
	}
	authorityFiles, err := readTrustTransitionApprovalPolicyEmergencyAuthorityTransitionDirectory(
		emergencyAuthorityTransitionDirectory)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{},
			TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{},
			TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
	}
	authorityChain, _, authorityEpochs, err :=
		verifyTrustTransitionApprovalPolicyEmergencyAuthorityTransitionFiles(authorityFiles,
			initialEmergencyAuthority, routineFiles, initialRoutinePolicy)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{},
			TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{},
			TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
	}
	emergencyGovernance, err := verifyTrustTransitionApprovalPolicyEmergencyGovernance(
		evidenceFiles, routineFiles, initialRoutinePolicy, initialEmergencyAuthority, routineChain, authorityEpochs,
		emergencyAuthorizationDirectory, authorityChain.ChainSHA256)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{},
			TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{},
			TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
	}
	recheckedAuthorityFiles, err := readTrustTransitionApprovalPolicyEmergencyAuthorityTransitionDirectory(
		emergencyAuthorityTransitionDirectory)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{},
			TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{},
			TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
	}
	recheckedAuthority, _, _, err := verifyTrustTransitionApprovalPolicyEmergencyAuthorityTransitionFiles(
		recheckedAuthorityFiles, initialEmergencyAuthority, routineFiles, initialRoutinePolicy)
	if err != nil || recheckedAuthority.ChainSHA256 != authorityChain.ChainSHA256 {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{},
			TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{},
			TrustTransitionApprovalPolicyEmergencyGovernanceSummary{},
			errors.New("emergency authority transition chain changed during emergency authorization verification")
	}
	return chain, finalTrust, routineChain, routineGovernance, authorityChain, emergencyGovernance, nil
}

func verifyTrustTransitionApprovalPolicyEmergencyAuthorityTransitionFiles(authorityFiles [][]byte,
	initialAuthority TrustTransitionApprovalPolicy, routineFiles [][]byte, initialRoutine TrustTransitionApprovalPolicy) (
	TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary, TrustTransitionApprovalPolicy,
	[]TrustTransitionApprovalPolicyEpoch, error) {
	initialAuthority, err := normalizedTrustTransitionApprovalPolicy(initialAuthority)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil, err
	}
	routineByRevision, err := routineApprovalPoliciesByPolicyTransitionRevision(routineFiles, initialRoutine)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil, err
	}
	type pendingTransition struct {
		data     []byte
		document TrustTransitionApprovalPolicyEmergencyAuthorityTransitionDocument
	}
	pending := make([]pendingTransition, 0, len(authorityFiles))
	for _, data := range authorityFiles {
		_, document, _, parseErr := parseTrustTransitionApprovalPolicyEmergencyAuthorityTransition(data)
		if parseErr != nil {
			return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil, parseErr
		}
		pending = append(pending, pendingTransition{data: data, document: document})
	}
	sort.Slice(pending, func(left, right int) bool { return pending[left].document.Revision < pending[right].document.Revision })
	current := initialAuthority
	lineageID := trustTransitionApprovalPolicyEmergencyAuthorityLineageID(initialAuthority.PolicyID)
	expectedRevision, expectedPrevious, previousEffective := 1, "", 0
	seenPolicyIDs := map[string]struct{}{initialAuthority.PolicyID: {}}
	fileDigests := make([]string, 0, len(pending))
	epochs := []TrustTransitionApprovalPolicyEpoch{{EffectiveFromTransitionRevision: 1, Policy: initialAuthority}}
	for _, item := range pending {
		if item.document.Revision != expectedRevision || item.document.LineageID != lineageID ||
			item.document.PreviousAuthorityTransitionFileSHA256 != expectedPrevious ||
			item.document.EffectiveFromPolicyTransitionRevision <= previousEffective {
			return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil,
				errors.New("emergency authority transition chain continuity is invalid")
		}
		routine, exists := routineByRevision[item.document.EffectiveFromPolicyTransitionRevision]
		if !exists || routine.PolicyID != item.document.RoutinePolicy.PolicyID {
			return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil,
				errors.New("emergency authority transition does not use the active routine policy for its target revision")
		}
		verification, candidate, verifyErr := VerifyTrustTransitionApprovalPolicyEmergencyAuthorityTransition(
			item.data, routine, current)
		if verifyErr != nil {
			return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil, verifyErr
		}
		if _, reused := seenPolicyIDs[candidate.PolicyID]; reused {
			return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil,
				errors.New("emergency authority transition chain reuses a historical authority policy")
		}
		seenPolicyIDs[candidate.PolicyID] = struct{}{}
		fileDigests = append(fileDigests, verification.FileSHA256)
		epochs = append(epochs, TrustTransitionApprovalPolicyEpoch{
			EffectiveFromTransitionRevision: verification.EffectiveFromPolicyTransitionRevision, Policy: candidate})
		expectedPrevious, previousEffective, expectedRevision, current = verification.FileSHA256,
			verification.EffectiveFromPolicyTransitionRevision, expectedRevision+1, candidate
	}
	_, routinePolicies, err := trustTransitionApprovalPolicyEmergencyTargets(routineFiles, initialRoutine)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil, err
	}
	for _, authority := range policiesFromEpochs(epochs) {
		for _, routine := range routinePolicies {
			if validateEmergencyAuthorityIndependence(authority, routine, TrustTransitionApprovalPolicy{}) != nil {
				return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil,
					errors.New("emergency authority transition chain overlaps a routine approval policy")
			}
		}
	}
	digestInput, err := json.Marshal(fileDigests)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil, err
	}
	digest := sha256.Sum256(append([]byte(emergencyAuthorityTransitionChainDomain), digestInput...))
	return TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainSummary{
		Format:    TrustTransitionApprovalPolicyEmergencyAuthorityTransitionChainFormat,
		Version:   TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVersion,
		LineageID: lineageID, TransitionCount: len(pending), LastRevision: len(pending),
		InitialAuthorityPolicyID: initialAuthority.PolicyID, FinalAuthorityPolicyID: current.PolicyID,
		FinalThreshold: current.Threshold, FinalPolicyKeyCount: len(current.Keys),
		ChainSHA256: "sha256-" + hex.EncodeToString(digest[:]), ContinuityVerified: true,
		RoutineQuorumsVerified: true, AuthorityQuorumsVerified: true, CandidateQuorumsVerified: true,
		EveryTransitionUsedActiveRoutinePolicy: true,
	}, current, epochs, nil
}

func routineApprovalPoliciesByPolicyTransitionRevision(files [][]byte, initial TrustTransitionApprovalPolicy) (
	map[int]TrustTransitionApprovalPolicy, error) {
	if _, _, _, err := verifyTrustTransitionApprovalPolicyTransitionFiles(files, initial); err != nil {
		return nil, err
	}
	result := make(map[int]TrustTransitionApprovalPolicy, len(files))
	for _, data := range files {
		_, document, _, err := parseTrustTransitionApprovalPolicyTransitionArtifact(data)
		if err != nil {
			return nil, err
		}
		result[document.Revision] = document.Current
	}
	return result, nil
}

func SaveTrustTransitionApprovalPolicyEmergencyAuthorityTransition(path string, data []byte) error {
	if _, _, err := InspectTrustTransitionApprovalPolicyEmergencyAuthorityTransition(data); err != nil {
		return errors.New("emergency authority transition output is invalid")
	}
	return writeTrustTransitionPublicFile(path, data, "emergency authority transition")
}

func ReadTrustTransitionApprovalPolicyEmergencyAuthorityTransitionFile(path string) ([]byte, error) {
	return readTrustTransitionApprovalPolicyEmergencyAuthorityTransitionPublicFile(path)
}

func parseTrustTransitionApprovalPolicyEmergencyAuthorityTransition(data []byte) (
	trustTransitionApprovalPolicyEmergencyAuthorityTransitionArtifact,
	TrustTransitionApprovalPolicyEmergencyAuthorityTransitionDocument, TrustTransitionApprovalPolicy, error) {
	if len(data) < 1 || len(data) > MaxTrustTransitionApprovalPolicyEmergencyAuthorityTransitionBytes || !utf8.Valid(data) {
		return trustTransitionApprovalPolicyEmergencyAuthorityTransitionArtifact{},
			TrustTransitionApprovalPolicyEmergencyAuthorityTransitionDocument{}, TrustTransitionApprovalPolicy{},
			errors.New("emergency authority transition size or UTF-8 is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return trustTransitionApprovalPolicyEmergencyAuthorityTransitionArtifact{},
			TrustTransitionApprovalPolicyEmergencyAuthorityTransitionDocument{}, TrustTransitionApprovalPolicy{}, err
	}
	var artifact trustTransitionApprovalPolicyEmergencyAuthorityTransitionArtifact
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&artifact); err != nil {
		return artifact, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionDocument{}, TrustTransitionApprovalPolicy{},
			errors.New("decode emergency authority transition")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return artifact, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionDocument{}, TrustTransitionApprovalPolicy{},
			errors.New("emergency authority transition must contain one document")
	}
	canonical, err := json.Marshal(artifact)
	if err != nil || !bytes.Equal(data, append(canonical, '\n')) ||
		artifact.Format != TrustTransitionApprovalPolicyEmergencyAuthorityTransitionFormat ||
		artifact.Version != TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVersion || len(artifact.Statement) == 0 {
		return artifact, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionDocument{}, TrustTransitionApprovalPolicy{},
			errors.New("emergency authority transition is invalid or not canonical")
	}
	if err := rejectAmbiguousJSON(artifact.Statement); err != nil {
		return artifact, TrustTransitionApprovalPolicyEmergencyAuthorityTransitionDocument{}, TrustTransitionApprovalPolicy{}, err
	}
	var document TrustTransitionApprovalPolicyEmergencyAuthorityTransitionDocument
	statementDecoder := json.NewDecoder(bytes.NewReader(artifact.Statement))
	statementDecoder.DisallowUnknownFields()
	if err := statementDecoder.Decode(&document); err != nil {
		return artifact, document, TrustTransitionApprovalPolicy{}, errors.New("decode emergency authority transition statement")
	}
	if err := statementDecoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return artifact, document, TrustTransitionApprovalPolicy{}, errors.New("emergency authority transition statement must contain one document")
	}
	routine, err := decodeEmbeddedTrustTransitionApprovalPolicy(document.RoutinePolicy)
	if err != nil {
		return artifact, document, TrustTransitionApprovalPolicy{}, errors.New("emergency authority transition routine policy is invalid")
	}
	current, err := decodeEmbeddedTrustTransitionApprovalPolicy(document.CurrentAuthority)
	if err != nil {
		return artifact, document, TrustTransitionApprovalPolicy{}, errors.New("emergency authority transition current policy is invalid")
	}
	candidate, err := decodeEmbeddedTrustTransitionApprovalPolicy(document.CandidateAuthority)
	if err != nil {
		return artifact, document, TrustTransitionApprovalPolicy{}, errors.New("emergency authority transition candidate policy is invalid")
	}
	document.RoutinePolicy, document.CurrentAuthority, document.CandidateAuthority = routine, current, candidate
	if err := validateTrustTransitionApprovalPolicyEmergencyAuthorityTransitionDocument(document); err != nil {
		return artifact, document, TrustTransitionApprovalPolicy{}, err
	}
	canonicalStatement, err := json.Marshal(document)
	if err != nil || !bytes.Equal(artifact.Statement, canonicalStatement) {
		return artifact, document, TrustTransitionApprovalPolicy{}, errors.New("emergency authority transition statement is not canonical")
	}
	return artifact, document, candidate, nil
}

func validateTrustTransitionApprovalPolicyEmergencyAuthorityTransitionDocument(
	document TrustTransitionApprovalPolicyEmergencyAuthorityTransitionDocument) error {
	if document.Format != TrustTransitionApprovalPolicyEmergencyAuthorityTransitionStatement ||
		document.Version != TrustTransitionApprovalPolicyEmergencyAuthorityTransitionVersion ||
		document.EffectiveFromPolicyTransitionRevision < 1 || document.Revision < 1 ||
		!validTrustTransitionApprovalPolicyEmergencyAuthorityLineageID(document.LineageID) ||
		(document.Revision == 1 && document.PreviousAuthorityTransitionFileSHA256 != "") ||
		(document.Revision > 1 && !validLowerHexSHA256(document.PreviousAuthorityTransitionFileSHA256)) ||
		document.CurrentAuthority.PolicyID == document.CandidateAuthority.PolicyID ||
		validateEmergencyAuthorityIndependence(document.CurrentAuthority, document.RoutinePolicy, TrustTransitionApprovalPolicy{}) != nil ||
		validateEmergencyAuthorityIndependence(document.CandidateAuthority, document.RoutinePolicy, TrustTransitionApprovalPolicy{}) != nil {
		return errors.New("emergency authority transition statement metadata or policy independence is invalid")
	}
	diff, err := DiffTrustKeys(document.CurrentAuthority.Keys, document.CandidateAuthority.Keys)
	if err != nil || !equalStrings(diff.AddedKeyIDs, document.AddedKeyIDs) ||
		!equalStrings(diff.RetainedKeyIDs, document.RetainedKeyIDs) || !equalStrings(diff.RemovedKeyIDs, document.RemovedKeyIDs) {
		return errors.New("emergency authority transition key diff is invalid")
	}
	return nil
}

func trustTransitionApprovalPolicyEmergencyAuthorityLineageID(initialPolicyID string) string {
	digest := sha256.Sum256(append([]byte(emergencyAuthorityTransitionLineageDomain), []byte(initialPolicyID)...))
	return "approval-policy-emergency-authority-lineage-sha256-" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func validTrustTransitionApprovalPolicyEmergencyAuthorityLineageID(value string) bool {
	const prefix = "approval-policy-emergency-authority-lineage-sha256-"
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, prefix))
	return err == nil && len(decoded) == sha256.Size && prefix+base64.RawURLEncoding.EncodeToString(decoded) == value
}

func readTrustTransitionApprovalPolicyEmergencyAuthorityTransitionPublicFile(path string) ([]byte, error) {
	data, err := readStrictTrustTransitionFile(path)
	if err != nil {
		return nil, errors.New("read emergency authority transition")
	}
	return data, nil
}

func readTrustTransitionApprovalPolicyEmergencyAuthorityTransitionDirectory(path string) ([][]byte, error) {
	if path == "" || path != filepath.Clean(path) || path == "." {
		return nil, errors.New("emergency authority transition directory must be non-empty and clean")
	}
	before, err := os.Lstat(path)
	if err != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("emergency authority transition path must be a directory, not a symlink")
	}
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) < 1 || len(entries) > MaxTrustTransitionApprovalPolicyEmergencyAuthorityTransitionItems {
		return nil, errors.New("emergency authority transition directory entry count is invalid")
	}
	names := make([]string, len(entries))
	files := make([][]byte, 0, len(entries))
	for index, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil, errors.New("emergency authority transition directory contains a non-regular entry")
		}
		names[index] = entry.Name()
		data, readErr := readTrustTransitionApprovalPolicyEmergencyAuthorityTransitionPublicFile(filepath.Join(path, entry.Name()))
		if readErr != nil {
			return nil, readErr
		}
		files = append(files, data)
	}
	after, err := os.Lstat(path)
	if err != nil || !after.IsDir() || !os.SameFile(before, after) {
		return nil, errors.New("emergency authority transition directory changed while it was read")
	}
	afterEntries, err := os.ReadDir(path)
	if err != nil || len(afterEntries) != len(names) {
		return nil, errors.New("emergency authority transition directory changed while it was read")
	}
	for index, entry := range afterEntries {
		if entry.Name() != names[index] {
			return nil, errors.New("emergency authority transition directory changed while it was read")
		}
	}
	return files, nil
}
