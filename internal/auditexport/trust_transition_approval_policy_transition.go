package auditexport

import (
	"bytes"
	"crypto/ed25519"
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
	TrustTransitionApprovalPolicyTransitionFormat        = "openfield-audit-trust-transition-approval-policy-transition"
	TrustTransitionApprovalPolicyTransitionStatement     = "openfield-audit-trust-transition-approval-policy-transition-statement"
	TrustTransitionApprovalPolicyTransitionChainFormat   = "openfield-audit-trust-transition-approval-policy-transition-chain-verification"
	TrustTransitionApprovalPolicyGovernanceFormat        = "openfield-audit-trust-transition-approval-governance-verification"
	TrustTransitionApprovalPolicyTransitionVersion       = 1
	TrustTransitionApprovalPolicyRotation                = "scheduled-rotation"
	TrustTransitionApprovalPolicyEmergency               = "emergency-rotation"
	MaxTrustTransitionApprovalPolicyTransitionBytes      = MaxTrustTransitionApprovalBytes
	MaxTrustTransitionApprovalPolicyTransitionChainItems = 64
	trustTransitionApprovalPolicyLineageDomain           = "openfield-audit-trust-transition-approval-policy-lineage-v1\x00"
	trustTransitionApprovalPolicyAuthorizationDomain     = "openfield-audit-trust-transition-approval-policy-authorize-v1\x00"
	trustTransitionApprovalPolicyAcceptanceDomain        = "openfield-audit-trust-transition-approval-policy-accept-v1\x00"
	trustTransitionApprovalPolicyChainDomain             = "openfield-audit-trust-transition-approval-policy-chain-v1\x00"
	trustTransitionApprovalGovernanceDomain              = "openfield-audit-trust-transition-approval-governance-v1\x00"
)

type TrustTransitionApprovalPolicyTransitionDocument struct {
	Format                          string                        `json:"format"`
	Version                         int                           `json:"version"`
	LineageID                       string                        `json:"lineageId"`
	Revision                        int                           `json:"revision"`
	PreviousPolicyTransitionSHA256  string                        `json:"previousPolicyTransitionFileSha256,omitempty"`
	EffectiveFromTransitionRevision int                           `json:"effectiveFromTransitionRevision"`
	Reason                          string                        `json:"reason"`
	Current                         TrustTransitionApprovalPolicy `json:"current"`
	Candidate                       TrustTransitionApprovalPolicy `json:"candidate"`
	AddedKeyIDs                     []string                      `json:"addedKeyIds"`
	RetainedKeyIDs                  []string                      `json:"retainedKeyIds"`
	RemovedKeyIDs                   []string                      `json:"removedKeyIds"`
}

type trustTransitionApprovalPolicyTransitionSignature struct {
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"keyId"`
	Value     string `json:"value"`
}

type trustTransitionApprovalPolicyTransitionArtifact struct {
	Format        string                                             `json:"format"`
	Version       int                                                `json:"version"`
	Statement     json.RawMessage                                    `json:"statement"`
	Authorization []trustTransitionApprovalPolicyTransitionSignature `json:"authorization"`
	Acceptance    []trustTransitionApprovalPolicyTransitionSignature `json:"acceptance"`
}

type TrustTransitionApprovalPolicyTransitionVerification struct {
	Format                          string   `json:"format"`
	Version                         int      `json:"version"`
	LineageID                       string   `json:"lineageId"`
	Revision                        int      `json:"revision"`
	PreviousPolicyTransitionSHA256  string   `json:"previousPolicyTransitionFileSha256,omitempty"`
	EffectiveFromTransitionRevision int      `json:"effectiveFromTransitionRevision"`
	Reason                          string   `json:"reason"`
	CurrentPolicyID                 string   `json:"currentPolicyId"`
	CandidatePolicyID               string   `json:"candidatePolicyId"`
	CurrentThreshold                int      `json:"currentThreshold"`
	CandidateThreshold              int      `json:"candidateThreshold"`
	AddedKeyIDs                     []string `json:"addedKeyIds"`
	RetainedKeyIDs                  []string `json:"retainedKeyIds"`
	RemovedKeyIDs                   []string `json:"removedKeyIds"`
	AuthorizationKeyIDs             []string `json:"authorizationKeyIds"`
	AcceptanceKeyIDs                []string `json:"acceptanceKeyIds"`
	StatementSHA256                 string   `json:"statementSha256"`
	FileSHA256                      string   `json:"fileSha256"`
	AuthorizationQuorumVerified     bool     `json:"authorizationQuorumVerified"`
	AcceptanceQuorumVerified        bool     `json:"acceptanceQuorumVerified"`
}

type TrustTransitionApprovalPolicyTransitionChainSummary struct {
	Format                       string `json:"format"`
	Version                      int    `json:"version"`
	LineageID                    string `json:"lineageId"`
	TransitionCount              int    `json:"transitionCount"`
	LastRevision                 int    `json:"lastRevision"`
	InitialPolicyID              string `json:"initialPolicyId"`
	FinalPolicyID                string `json:"finalPolicyId"`
	FinalThreshold               int    `json:"finalThreshold"`
	FinalPolicyKeyCount          int    `json:"finalPolicyKeyCount"`
	ChainSHA256                  string `json:"chainSha256"`
	ContinuityVerified           bool   `json:"continuityVerified"`
	AuthorizationQuorumsVerified bool   `json:"authorizationQuorumsVerified"`
	AcceptanceQuorumsVerified    bool   `json:"acceptanceQuorumsVerified"`
}

type TrustTransitionApprovalPolicyEpoch struct {
	EffectiveFromTransitionRevision int                           `json:"effectiveFromTransitionRevision"`
	Policy                          TrustTransitionApprovalPolicy `json:"policy"`
}

type TrustTransitionApprovalGovernanceSummary struct {
	Format                          string `json:"format"`
	Version                         int    `json:"version"`
	InitialPolicyID                 string `json:"initialPolicyId"`
	FinalPolicyID                   string `json:"finalPolicyId"`
	PolicyTransitionCount           int    `json:"policyTransitionCount"`
	PolicyEpochCount                int    `json:"policyEpochCount"`
	EvidenceTransitionCount         int    `json:"evidenceTransitionCount"`
	ApprovalCount                   int    `json:"approvalCount"`
	ApprovalEvidenceSHA256          string `json:"approvalEvidenceSha256"`
	EveryTransitionUsedActivePolicy bool   `json:"everyTransitionUsedActivePolicy"`
	AllTransitionApprovalsQuorate   bool   `json:"allTransitionApprovalsQuorate"`
}

func BuildTrustTransitionApprovalPolicyTransition(current, candidate TrustTransitionApprovalPolicy,
	reason string, effectiveFrom, revision int, lineageID, previousFileSHA256 string,
	authorizers, accepters []*Signer) ([]byte, TrustTransitionApprovalPolicyTransitionVerification, error) {
	current, err := normalizedTrustTransitionApprovalPolicy(current)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyTransitionVerification{}, fmt.Errorf("current approval policy: %w", err)
	}
	candidate, err = normalizedTrustTransitionApprovalPolicy(candidate)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyTransitionVerification{}, fmt.Errorf("candidate approval policy: %w", err)
	}
	if current.PolicyID == candidate.PolicyID {
		return nil, TrustTransitionApprovalPolicyTransitionVerification{}, errors.New("approval policy transition requires different policies")
	}
	if revision == 1 {
		expected := trustTransitionApprovalPolicyLineageID(current.PolicyID)
		if lineageID == "" {
			lineageID = expected
		}
		if lineageID != expected || previousFileSHA256 != "" {
			return nil, TrustTransitionApprovalPolicyTransitionVerification{}, errors.New("first approval policy transition lineage or predecessor is invalid")
		}
	} else if revision < 2 || !validTrustTransitionApprovalPolicyLineageID(lineageID) || !validLowerHexSHA256(previousFileSHA256) {
		return nil, TrustTransitionApprovalPolicyTransitionVerification{}, errors.New("continued approval policy transition metadata is invalid")
	}
	diff, err := DiffTrustKeys(current.Keys, candidate.Keys)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyTransitionVerification{}, errors.New("diff approval policies")
	}
	document := TrustTransitionApprovalPolicyTransitionDocument{
		Format: TrustTransitionApprovalPolicyTransitionStatement, Version: TrustTransitionApprovalPolicyTransitionVersion,
		LineageID: lineageID, Revision: revision, PreviousPolicyTransitionSHA256: previousFileSHA256,
		EffectiveFromTransitionRevision: effectiveFrom, Reason: reason, Current: current, Candidate: candidate,
		AddedKeyIDs: diff.AddedKeyIDs, RetainedKeyIDs: diff.RetainedKeyIDs, RemovedKeyIDs: diff.RemovedKeyIDs,
	}
	if err := validateTrustTransitionApprovalPolicyTransitionDocument(document); err != nil {
		return nil, TrustTransitionApprovalPolicyTransitionVerification{}, err
	}
	statement, err := json.Marshal(document)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyTransitionVerification{}, errors.New("encode approval policy transition statement")
	}
	authorization, err := signTrustTransitionApprovalPolicyQuorum(statement, current, authorizers,
		trustTransitionApprovalPolicyAuthorizationDomain)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyTransitionVerification{}, fmt.Errorf("authorize approval policy transition: %w", err)
	}
	acceptance, err := signTrustTransitionApprovalPolicyQuorum(statement, candidate, accepters,
		trustTransitionApprovalPolicyAcceptanceDomain)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyTransitionVerification{}, fmt.Errorf("accept approval policy transition: %w", err)
	}
	artifact := trustTransitionApprovalPolicyTransitionArtifact{
		Format: TrustTransitionApprovalPolicyTransitionFormat, Version: TrustTransitionApprovalPolicyTransitionVersion,
		Statement: statement, Authorization: authorization, Acceptance: acceptance,
	}
	data, err := json.Marshal(artifact)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyTransitionVerification{}, errors.New("encode approval policy transition")
	}
	data = append(data, '\n')
	if len(data) > MaxTrustTransitionApprovalPolicyTransitionBytes {
		return nil, TrustTransitionApprovalPolicyTransitionVerification{}, errors.New("approval policy transition exceeds size limit")
	}
	verification, _, err := VerifyTrustTransitionApprovalPolicyTransition(data, current)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyTransitionVerification{}, fmt.Errorf("self-verify approval policy transition: %w", err)
	}
	return data, verification, nil
}

func VerifyTrustTransitionApprovalPolicyTransition(data []byte, current TrustTransitionApprovalPolicy) (
	TrustTransitionApprovalPolicyTransitionVerification, TrustTransitionApprovalPolicy, error) {
	current, err := normalizedTrustTransitionApprovalPolicy(current)
	if err != nil {
		return TrustTransitionApprovalPolicyTransitionVerification{}, TrustTransitionApprovalPolicy{}, err
	}
	artifact, document, candidate, err := parseTrustTransitionApprovalPolicyTransitionArtifact(data)
	if err != nil {
		return TrustTransitionApprovalPolicyTransitionVerification{}, TrustTransitionApprovalPolicy{}, err
	}
	if document.Current.PolicyID != current.PolicyID {
		return TrustTransitionApprovalPolicyTransitionVerification{}, TrustTransitionApprovalPolicy{}, errors.New("approval policy transition current policy does not match independently supplied policy")
	}
	authorizers, err := verifyTrustTransitionApprovalPolicyQuorum(artifact.Statement, artifact.Authorization, current,
		trustTransitionApprovalPolicyAuthorizationDomain)
	if err != nil {
		return TrustTransitionApprovalPolicyTransitionVerification{}, TrustTransitionApprovalPolicy{}, errors.New("verify approval policy transition authorization quorum")
	}
	accepters, err := verifyTrustTransitionApprovalPolicyQuorum(artifact.Statement, artifact.Acceptance, candidate,
		trustTransitionApprovalPolicyAcceptanceDomain)
	if err != nil {
		return TrustTransitionApprovalPolicyTransitionVerification{}, TrustTransitionApprovalPolicy{}, errors.New("verify approval policy transition acceptance quorum")
	}
	statementDigest := sha256.Sum256(artifact.Statement)
	fileDigest := sha256.Sum256(data)
	return TrustTransitionApprovalPolicyTransitionVerification{
		Format: TrustTransitionApprovalPolicyTransitionFormat, Version: TrustTransitionApprovalPolicyTransitionVersion,
		LineageID: document.LineageID, Revision: document.Revision,
		PreviousPolicyTransitionSHA256:  document.PreviousPolicyTransitionSHA256,
		EffectiveFromTransitionRevision: document.EffectiveFromTransitionRevision, Reason: document.Reason,
		CurrentPolicyID: current.PolicyID, CandidatePolicyID: candidate.PolicyID,
		CurrentThreshold: current.Threshold, CandidateThreshold: candidate.Threshold,
		AddedKeyIDs: append([]string(nil), document.AddedKeyIDs...), RetainedKeyIDs: append([]string(nil), document.RetainedKeyIDs...),
		RemovedKeyIDs: append([]string(nil), document.RemovedKeyIDs...), AuthorizationKeyIDs: authorizers,
		AcceptanceKeyIDs: accepters, StatementSHA256: hex.EncodeToString(statementDigest[:]), FileSHA256: hex.EncodeToString(fileDigest[:]),
		AuthorizationQuorumVerified: true, AcceptanceQuorumVerified: true,
	}, candidate, nil
}

func InspectTrustTransitionApprovalPolicyTransition(data []byte) (TrustTransitionApprovalPolicyTransitionVerification,
	TrustTransitionApprovalPolicy, error) {
	_, document, _, err := parseTrustTransitionApprovalPolicyTransitionArtifact(data)
	if err != nil {
		return TrustTransitionApprovalPolicyTransitionVerification{}, TrustTransitionApprovalPolicy{}, err
	}
	return VerifyTrustTransitionApprovalPolicyTransition(data, document.Current)
}

func VerifyTrustTransitionApprovalPolicyTransitionDirectory(path string, initial TrustTransitionApprovalPolicy) (
	TrustTransitionApprovalPolicyTransitionChainSummary, TrustTransitionApprovalPolicy,
	[]TrustTransitionApprovalPolicyEpoch, error) {
	files, err := readTrustTransitionApprovalPolicyTransitionDirectory(path)
	if err != nil {
		return TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil, err
	}
	return verifyTrustTransitionApprovalPolicyTransitionFiles(files, initial)
}

func verifyTrustTransitionApprovalPolicyTransitionFiles(files [][]byte, initial TrustTransitionApprovalPolicy) (
	TrustTransitionApprovalPolicyTransitionChainSummary, TrustTransitionApprovalPolicy,
	[]TrustTransitionApprovalPolicyEpoch, error) {
	initial, err := normalizedTrustTransitionApprovalPolicy(initial)
	if err != nil {
		return TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil, err
	}
	type pendingTransition struct {
		data     []byte
		document TrustTransitionApprovalPolicyTransitionDocument
	}
	pending := make([]pendingTransition, 0, len(files))
	for _, data := range files {
		_, document, _, parseErr := parseTrustTransitionApprovalPolicyTransitionArtifact(data)
		if parseErr != nil {
			return TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil, parseErr
		}
		pending = append(pending, pendingTransition{data: data, document: document})
	}
	sort.Slice(pending, func(left, right int) bool { return pending[left].document.Revision < pending[right].document.Revision })
	current := initial
	lineageID := trustTransitionApprovalPolicyLineageID(initial.PolicyID)
	expectedRevision, expectedPrevious, previousEffective := 1, "", 0
	seenPolicyIDs := map[string]struct{}{initial.PolicyID: {}}
	fileDigests := make([]string, 0, len(pending))
	epochs := []TrustTransitionApprovalPolicyEpoch{{EffectiveFromTransitionRevision: 1, Policy: initial}}
	for _, item := range pending {
		if item.document.Revision != expectedRevision || item.document.LineageID != lineageID ||
			item.document.PreviousPolicyTransitionSHA256 != expectedPrevious ||
			item.document.EffectiveFromTransitionRevision <= previousEffective {
			return TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil,
				errors.New("approval policy transition chain continuity is invalid")
		}
		verification, candidate, verifyErr := VerifyTrustTransitionApprovalPolicyTransition(item.data, current)
		if verifyErr != nil {
			return TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil, verifyErr
		}
		if _, reused := seenPolicyIDs[candidate.PolicyID]; reused {
			return TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil,
				errors.New("approval policy transition chain reuses a historical policy")
		}
		seenPolicyIDs[candidate.PolicyID] = struct{}{}
		fileDigests = append(fileDigests, verification.FileSHA256)
		epochs = append(epochesWithoutSameEffective(epochs, verification.EffectiveFromTransitionRevision),
			TrustTransitionApprovalPolicyEpoch{EffectiveFromTransitionRevision: verification.EffectiveFromTransitionRevision, Policy: candidate})
		expectedPrevious, previousEffective, expectedRevision, current = verification.FileSHA256,
			verification.EffectiveFromTransitionRevision, expectedRevision+1, candidate
	}
	digestInput, err := json.Marshal(fileDigests)
	if err != nil {
		return TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalPolicy{}, nil,
			errors.New("encode approval policy transition chain digest")
	}
	digest := sha256.Sum256(append([]byte(trustTransitionApprovalPolicyChainDomain), digestInput...))
	return TrustTransitionApprovalPolicyTransitionChainSummary{
		Format: TrustTransitionApprovalPolicyTransitionChainFormat, Version: TrustTransitionApprovalPolicyTransitionVersion,
		LineageID: lineageID, TransitionCount: len(pending), LastRevision: len(pending), InitialPolicyID: initial.PolicyID,
		FinalPolicyID: current.PolicyID, FinalThreshold: current.Threshold, FinalPolicyKeyCount: len(current.Keys),
		ChainSHA256: "sha256-" + hex.EncodeToString(digest[:]), ContinuityVerified: true,
		AuthorizationQuorumsVerified: true, AcceptanceQuorumsVerified: true,
	}, current, epochs, nil
}

func VerifyTrustTransitionDirectoryWithApprovalPolicyTransitions(transitionDirectory string, initialTrust TrustSet,
	initialPolicy TrustTransitionApprovalPolicy, policyTransitionDirectory, approvalDirectory string) (
	TrustTransitionChainSummary, TrustSet, TrustTransitionApprovalPolicyTransitionChainSummary,
	TrustTransitionApprovalGovernanceSummary, error) {
	transitionFiles, err := readTrustTransitionDirectory(transitionDirectory)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalGovernanceSummary{}, err
	}
	chain, finalTrust, targets, err := verifyTrustTransitionFiles(transitionFiles, initialTrust)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalGovernanceSummary{}, err
	}
	initialPolicy, err = normalizedTrustTransitionApprovalPolicy(initialPolicy)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalGovernanceSummary{}, err
	}
	policyFiles, err := readTrustTransitionApprovalPolicyTransitionDirectory(policyTransitionDirectory)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalGovernanceSummary{}, err
	}
	policyChain, finalPolicy, epochs, err := verifyTrustTransitionApprovalPolicyTransitionFiles(policyFiles, initialPolicy)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalGovernanceSummary{}, err
	}
	if len(epochs) == 0 || epochs[len(epochs)-1].EffectiveFromTransitionRevision > len(targets) {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalGovernanceSummary{},
			errors.New("approval policy transition chain contains a policy not yet effective in the evidence chain")
	}
	policies := append([]TrustTransitionApprovalPolicy{initialPolicy}, policiesFromEpochs(epochs)...)
	for _, policy := range policies {
		for _, data := range transitionFiles {
			artifact, parseErr := parseTrustTransitionArtifact(data)
			if parseErr != nil {
				return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalGovernanceSummary{}, parseErr
			}
			envelope, parseErr := decodeCanonicalTransitionEnvelope(artifact.Authorization)
			if parseErr != nil {
				return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalGovernanceSummary{}, parseErr
			}
			_, current, candidate, parseErr := parseTrustTransitionDocument(envelope.Payload)
			if parseErr != nil || validateApprovalPolicyIndependence(policy, current, candidate) != nil {
				return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalGovernanceSummary{},
					errors.New("approval policy transition chain overlaps evidence trust")
			}
		}
	}
	approvalFiles, err := readTrustTransitionApprovalDirectory(approvalDirectory)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalGovernanceSummary{}, err
	}
	grouped := make(map[string][][]byte, len(targets))
	known := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		known[target.FileSHA256] = struct{}{}
	}
	for _, data := range approvalFiles {
		_, payload, _, parseErr := parseTrustTransitionApproval(data)
		if parseErr != nil {
			return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalGovernanceSummary{}, parseErr
		}
		if _, exists := known[payload.TransitionFileSHA256]; !exists {
			return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalGovernanceSummary{},
				errors.New("approval directory contains an approval for an unknown transition")
		}
		grouped[payload.TransitionFileSHA256] = append(grouped[payload.TransitionFileSHA256], data)
	}
	approvalDigests := make([]string, 0, len(approvalFiles))
	for _, target := range targets {
		policy := approvalPolicyForRevision(epochs, target.Revision)
		if policy.PolicyID == "" {
			return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalGovernanceSummary{},
				errors.New("no active approval policy for evidence transition")
		}
		_, verified, verifyErr := VerifyTrustTransitionApprovalQuorum(target, policy, grouped[target.FileSHA256])
		if verifyErr != nil {
			return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalGovernanceSummary{}, verifyErr
		}
		for _, item := range verified {
			approvalDigests = append(approvalDigests, item.ApprovalFileSHA256)
		}
	}
	digestInput, err := json.Marshal(struct {
		PolicyChainSHA256 string   `json:"policyChainSha256"`
		ApprovalDigests   []string `json:"approvalDigests"`
	}{PolicyChainSHA256: policyChain.ChainSHA256, ApprovalDigests: approvalDigests})
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{}, TrustTransitionApprovalGovernanceSummary{}, err
	}
	digest := sha256.Sum256(append([]byte(trustTransitionApprovalGovernanceDomain), digestInput...))
	return chain, finalTrust, policyChain, TrustTransitionApprovalGovernanceSummary{
		Format: TrustTransitionApprovalPolicyGovernanceFormat, Version: TrustTransitionApprovalPolicyTransitionVersion,
		InitialPolicyID: initialPolicy.PolicyID, FinalPolicyID: finalPolicy.PolicyID,
		PolicyTransitionCount: policyChain.TransitionCount, PolicyEpochCount: len(epochs),
		EvidenceTransitionCount: len(targets), ApprovalCount: len(approvalFiles),
		ApprovalEvidenceSHA256:          "sha256-" + hex.EncodeToString(digest[:]),
		EveryTransitionUsedActivePolicy: true, AllTransitionApprovalsQuorate: true,
	}, nil
}

func SaveTrustTransitionApprovalPolicyTransition(path string, data []byte) error {
	if _, _, err := InspectTrustTransitionApprovalPolicyTransition(data); err != nil {
		return errors.New("approval policy transition output is invalid")
	}
	return writeTrustTransitionPublicFile(path, data, "approval policy transition")
}

func ReadTrustTransitionApprovalPolicyTransitionFile(path string) ([]byte, error) {
	return readTrustTransitionApprovalPolicyTransitionPublicFile(path)
}

func signTrustTransitionApprovalPolicyQuorum(statement []byte, policy TrustTransitionApprovalPolicy,
	signers []*Signer, domain string) ([]trustTransitionApprovalPolicyTransitionSignature, error) {
	if len(signers) < policy.Threshold || len(signers) > len(policy.Keys) {
		return nil, errors.New("signers do not satisfy approval policy threshold")
	}
	signatures := make([]trustTransitionApprovalPolicyTransitionSignature, 0, len(signers))
	seen := make(map[string]struct{}, len(signers))
	message := append([]byte(domain), statement...)
	for _, signer := range signers {
		if signer == nil || len(signer.privateKey) != ed25519.PrivateKeySize {
			return nil, errors.New("approval policy transition signer is not initialized")
		}
		if _, exists := policy.public[signer.KeyID()]; !exists {
			return nil, errors.New("approval policy transition signer is outside the policy")
		}
		if _, duplicate := seen[signer.KeyID()]; duplicate {
			return nil, errors.New("approval policy transition reused one signer")
		}
		seen[signer.KeyID()] = struct{}{}
		signatures = append(signatures, trustTransitionApprovalPolicyTransitionSignature{
			Algorithm: SignatureAlgorithm, KeyID: signer.KeyID(),
			Value: base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer.privateKey, message)),
		})
	}
	sort.Slice(signatures, func(left, right int) bool { return signatures[left].KeyID < signatures[right].KeyID })
	return signatures, nil
}

func verifyTrustTransitionApprovalPolicyQuorum(statement []byte,
	signatures []trustTransitionApprovalPolicyTransitionSignature, policy TrustTransitionApprovalPolicy,
	domain string) ([]string, error) {
	if len(signatures) < policy.Threshold || len(signatures) > len(policy.Keys) {
		return nil, errors.New("approval policy transition signature count does not satisfy threshold")
	}
	message := append([]byte(domain), statement...)
	keyIDs := make([]string, len(signatures))
	previous := ""
	for index, signature := range signatures {
		if signature.Algorithm != SignatureAlgorithm || !validTrustKeyID(signature.KeyID) ||
			(index > 0 && signature.KeyID <= previous) {
			return nil, errors.New("approval policy transition signatures are invalid, duplicate, or unsorted")
		}
		value, err := base64.RawURLEncoding.DecodeString(signature.Value)
		public, exists := policy.public[signature.KeyID]
		if err != nil || len(value) != ed25519.SignatureSize ||
			base64.RawURLEncoding.EncodeToString(value) != signature.Value || !exists || !ed25519.Verify(public, message, value) {
			return nil, errors.New("approval policy transition signature is invalid")
		}
		keyIDs[index], previous = signature.KeyID, signature.KeyID
	}
	return keyIDs, nil
}

func parseTrustTransitionApprovalPolicyTransitionArtifact(data []byte) (trustTransitionApprovalPolicyTransitionArtifact,
	TrustTransitionApprovalPolicyTransitionDocument, TrustTransitionApprovalPolicy, error) {
	if len(data) < 1 || len(data) > MaxTrustTransitionApprovalPolicyTransitionBytes || !utf8.Valid(data) {
		return trustTransitionApprovalPolicyTransitionArtifact{}, TrustTransitionApprovalPolicyTransitionDocument{}, TrustTransitionApprovalPolicy{},
			errors.New("approval policy transition size or UTF-8 is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return trustTransitionApprovalPolicyTransitionArtifact{}, TrustTransitionApprovalPolicyTransitionDocument{}, TrustTransitionApprovalPolicy{}, err
	}
	var artifact trustTransitionApprovalPolicyTransitionArtifact
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&artifact); err != nil {
		return artifact, TrustTransitionApprovalPolicyTransitionDocument{}, TrustTransitionApprovalPolicy{}, errors.New("decode approval policy transition")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return artifact, TrustTransitionApprovalPolicyTransitionDocument{}, TrustTransitionApprovalPolicy{}, errors.New("approval policy transition must contain one document")
	}
	canonical, err := json.Marshal(artifact)
	if err != nil || !bytes.Equal(data, append(canonical, '\n')) || artifact.Format != TrustTransitionApprovalPolicyTransitionFormat ||
		artifact.Version != TrustTransitionApprovalPolicyTransitionVersion || len(artifact.Statement) == 0 {
		return artifact, TrustTransitionApprovalPolicyTransitionDocument{}, TrustTransitionApprovalPolicy{}, errors.New("approval policy transition is invalid or not canonical")
	}
	if err := rejectAmbiguousJSON(artifact.Statement); err != nil {
		return artifact, TrustTransitionApprovalPolicyTransitionDocument{}, TrustTransitionApprovalPolicy{}, err
	}
	var document TrustTransitionApprovalPolicyTransitionDocument
	statementDecoder := json.NewDecoder(bytes.NewReader(artifact.Statement))
	statementDecoder.DisallowUnknownFields()
	if err := statementDecoder.Decode(&document); err != nil {
		return artifact, document, TrustTransitionApprovalPolicy{}, errors.New("decode approval policy transition statement")
	}
	if err := statementDecoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return artifact, document, TrustTransitionApprovalPolicy{}, errors.New("approval policy transition statement must contain one document")
	}
	current, err := decodeEmbeddedTrustTransitionApprovalPolicy(document.Current)
	if err != nil {
		return artifact, document, TrustTransitionApprovalPolicy{}, errors.New("approval policy transition current policy is invalid")
	}
	candidate, err := decodeEmbeddedTrustTransitionApprovalPolicy(document.Candidate)
	if err != nil {
		return artifact, document, TrustTransitionApprovalPolicy{}, errors.New("approval policy transition candidate policy is invalid")
	}
	document.Current, document.Candidate = current, candidate
	if err := validateTrustTransitionApprovalPolicyTransitionDocument(document); err != nil {
		return artifact, document, TrustTransitionApprovalPolicy{}, err
	}
	canonicalStatement, err := json.Marshal(document)
	if err != nil || !bytes.Equal(artifact.Statement, canonicalStatement) {
		return artifact, document, TrustTransitionApprovalPolicy{}, errors.New("approval policy transition statement is not canonical")
	}
	return artifact, document, candidate, nil
}

func decodeEmbeddedTrustTransitionApprovalPolicy(policy TrustTransitionApprovalPolicy) (TrustTransitionApprovalPolicy, error) {
	for index := range policy.Keys {
		if err := decodeTrustKeyDocument(&policy.Keys[index]); err != nil {
			return TrustTransitionApprovalPolicy{}, err
		}
	}
	return normalizedTrustTransitionApprovalPolicy(policy)
}

func validateTrustTransitionApprovalPolicyTransitionDocument(document TrustTransitionApprovalPolicyTransitionDocument) error {
	if document.Format != TrustTransitionApprovalPolicyTransitionStatement ||
		document.Version != TrustTransitionApprovalPolicyTransitionVersion || document.EffectiveFromTransitionRevision < 1 ||
		(document.Reason != TrustTransitionApprovalPolicyRotation && document.Reason != TrustTransitionApprovalPolicyEmergency) ||
		document.Current.PolicyID == document.Candidate.PolicyID || !validTrustTransitionApprovalPolicyLineageID(document.LineageID) ||
		document.Revision < 1 || (document.Revision == 1 && document.PreviousPolicyTransitionSHA256 != "") ||
		(document.Revision > 1 && !validLowerHexSHA256(document.PreviousPolicyTransitionSHA256)) {
		return errors.New("approval policy transition statement metadata is invalid")
	}
	diff, err := DiffTrustKeys(document.Current.Keys, document.Candidate.Keys)
	if err != nil || !equalStrings(diff.AddedKeyIDs, document.AddedKeyIDs) ||
		!equalStrings(diff.RetainedKeyIDs, document.RetainedKeyIDs) || !equalStrings(diff.RemovedKeyIDs, document.RemovedKeyIDs) {
		return errors.New("approval policy transition key diff is invalid")
	}
	return nil
}

func trustTransitionApprovalPolicyLineageID(initialPolicyID string) string {
	digest := sha256.Sum256(append([]byte(trustTransitionApprovalPolicyLineageDomain), []byte(initialPolicyID)...))
	return "approval-policy-lineage-sha256-" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func validTrustTransitionApprovalPolicyLineageID(value string) bool {
	const prefix = "approval-policy-lineage-sha256-"
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, prefix))
	return err == nil && len(decoded) == sha256.Size &&
		prefix+base64.RawURLEncoding.EncodeToString(decoded) == value
}

func epochesWithoutSameEffective(epochs []TrustTransitionApprovalPolicyEpoch, effective int) []TrustTransitionApprovalPolicyEpoch {
	if len(epochs) == 1 && effective == 1 {
		return epochs[:0]
	}
	return epochs
}

func approvalPolicyForRevision(epochs []TrustTransitionApprovalPolicyEpoch, revision int) TrustTransitionApprovalPolicy {
	var policy TrustTransitionApprovalPolicy
	for _, epoch := range epochs {
		if epoch.EffectiveFromTransitionRevision > revision {
			break
		}
		policy = epoch.Policy
	}
	return policy
}

func policiesFromEpochs(epochs []TrustTransitionApprovalPolicyEpoch) []TrustTransitionApprovalPolicy {
	seen := make(map[string]struct{}, len(epochs))
	policies := make([]TrustTransitionApprovalPolicy, 0, len(epochs))
	for _, epoch := range epochs {
		if _, exists := seen[epoch.Policy.PolicyID]; exists {
			continue
		}
		seen[epoch.Policy.PolicyID] = struct{}{}
		policies = append(policies, epoch.Policy)
	}
	return policies
}

func readTrustTransitionApprovalPolicyTransitionPublicFile(path string) ([]byte, error) {
	data, err := readStrictTrustTransitionFile(path)
	if err != nil {
		return nil, errors.New("read approval policy transition")
	}
	return data, nil
}

func readTrustTransitionApprovalPolicyTransitionDirectory(path string) ([][]byte, error) {
	if path == "" || path != filepath.Clean(path) || path == "." {
		return nil, errors.New("approval policy transition directory must be non-empty and clean")
	}
	before, err := os.Lstat(path)
	if err != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("approval policy transition path must be a directory, not a symlink")
	}
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) < 1 || len(entries) > MaxTrustTransitionApprovalPolicyTransitionChainItems {
		return nil, errors.New("approval policy transition directory entry count is invalid")
	}
	names := make([]string, len(entries))
	files := make([][]byte, 0, len(entries))
	for index, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil, errors.New("approval policy transition directory contains a non-regular entry")
		}
		names[index] = entry.Name()
		data, readErr := readTrustTransitionApprovalPolicyTransitionPublicFile(filepath.Join(path, entry.Name()))
		if readErr != nil {
			return nil, readErr
		}
		files = append(files, data)
	}
	after, err := os.Lstat(path)
	if err != nil || !after.IsDir() || !os.SameFile(before, after) {
		return nil, errors.New("approval policy transition directory changed while it was read")
	}
	afterEntries, err := os.ReadDir(path)
	if err != nil || len(afterEntries) != len(names) {
		return nil, errors.New("approval policy transition directory changed while it was read")
	}
	for index, entry := range afterEntries {
		if entry.Name() != names[index] {
			return nil, errors.New("approval policy transition directory changed while it was read")
		}
	}
	return files, nil
}
