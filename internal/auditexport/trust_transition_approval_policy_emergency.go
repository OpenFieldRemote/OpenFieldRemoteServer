package auditexport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"unicode/utf8"
)

const (
	TrustTransitionApprovalPolicyEmergencyAuthorizationFormat   = "openfield-audit-trust-transition-approval-policy-emergency-authorization"
	TrustTransitionApprovalPolicyEmergencyPayloadFormat         = "openfield-audit-trust-transition-approval-policy-emergency-authorization-payload"
	TrustTransitionApprovalPolicyEmergencyQuorumFormat          = "openfield-audit-trust-transition-approval-policy-emergency-quorum-verification"
	TrustTransitionApprovalPolicyEmergencyGovernanceFormat      = "openfield-audit-trust-transition-approval-policy-emergency-governance-verification"
	TrustTransitionApprovalPolicyEmergencyVersion               = 1
	MaxTrustTransitionApprovalPolicyEmergencyAuthorizationBytes = MaxTrustTransitionApprovalBytes
	MaxTrustTransitionApprovalPolicyEmergencyAuthorizationFiles = MaxTrustTransitionApprovalPolicyTransitionChainItems * MaxTrustTransitionApprovalKeys
	trustTransitionApprovalPolicyEmergencySigningDomain         = "openfield-audit-trust-transition-approval-policy-emergency-authorize-v1\x00"
	trustTransitionApprovalPolicyEmergencyEvidenceDomain        = "openfield-audit-trust-transition-approval-policy-emergency-evidence-v1\x00"
	trustTransitionApprovalPolicyEmergencyRotatedEvidenceDomain = "openfield-audit-trust-transition-approval-policy-emergency-rotated-evidence-v1\x00"
)

type trustTransitionApprovalPolicyEmergencyPayload struct {
	Format                     string `json:"format"`
	Version                    int    `json:"version"`
	EmergencyPolicyID          string `json:"emergencyPolicyId"`
	PolicyTransitionFileSHA256 string `json:"policyTransitionFileSha256"`
	LineageID                  string `json:"lineageId"`
	Revision                   int    `json:"revision"`
	EffectiveFromRevision      int    `json:"effectiveFromTransitionRevision"`
	Reason                     string `json:"reason"`
	CurrentPolicyID            string `json:"currentPolicyId"`
	CandidatePolicyID          string `json:"candidatePolicyId"`
	AuthorizerKeyID            string `json:"authorizerKeyId"`
}

type trustTransitionApprovalPolicyEmergencyEnvelope struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type TrustTransitionApprovalPolicyEmergencyVerification struct {
	Format                     string `json:"format"`
	Version                    int    `json:"version"`
	EmergencyPolicyID          string `json:"emergencyPolicyId"`
	PolicyTransitionFileSHA256 string `json:"policyTransitionFileSha256"`
	LineageID                  string `json:"lineageId"`
	Revision                   int    `json:"revision"`
	EffectiveFromRevision      int    `json:"effectiveFromTransitionRevision"`
	CurrentPolicyID            string `json:"currentPolicyId"`
	CandidatePolicyID          string `json:"candidatePolicyId"`
	AuthorizerKeyID            string `json:"authorizerKeyId"`
	AuthorizationFileSHA256    string `json:"authorizationFileSha256"`
	SignatureVerified          bool   `json:"signatureVerified"`
}

type TrustTransitionApprovalPolicyEmergencyQuorumSummary struct {
	Format                     string   `json:"format"`
	Version                    int      `json:"version"`
	EmergencyPolicyID          string   `json:"emergencyPolicyId"`
	Threshold                  int      `json:"threshold"`
	PolicyKeyCount             int      `json:"policyKeyCount"`
	PolicyTransitionFileSHA256 string   `json:"policyTransitionFileSha256"`
	PolicyTransitionRevision   int      `json:"policyTransitionRevision"`
	AuthorizationCount         int      `json:"authorizationCount"`
	AuthorizerKeyIDs           []string `json:"authorizerKeyIds"`
	QuorumVerified             bool     `json:"quorumVerified"`
}

type TrustTransitionApprovalPolicyEmergencyGovernanceSummary struct {
	Format                             string `json:"format"`
	Version                            int    `json:"version"`
	EmergencyPolicyID                  string `json:"emergencyPolicyId"`
	InitialEmergencyPolicyID           string `json:"initialEmergencyPolicyId,omitempty"`
	FinalEmergencyPolicyID             string `json:"finalEmergencyPolicyId,omitempty"`
	Threshold                          int    `json:"threshold"`
	PolicyKeyCount                     int    `json:"policyKeyCount"`
	AuthorityEpochCount                int    `json:"authorityEpochCount,omitempty"`
	AuthorityTransitionChainSHA256     string `json:"authorityTransitionChainSha256,omitempty"`
	EmergencyTransitionCount           int    `json:"emergencyTransitionCount"`
	AuthorizationCount                 int    `json:"authorizationCount"`
	AuthorizationEvidenceSHA256        string `json:"authorizationEvidenceSha256"`
	AllEmergencyTransitionsAuthorized  bool   `json:"allEmergencyTransitionsAuthorized"`
	AuthorityDisjointFromEvidenceTrust bool   `json:"authorityDisjointFromEvidenceTrust"`
	AuthorityDisjointFromRoutinePolicy bool   `json:"authorityDisjointFromRoutinePolicy"`
}

func CreateTrustTransitionApprovalPolicyEmergencyAuthorization(policyTransitionData []byte,
	emergencyPolicy TrustTransitionApprovalPolicy, signer *Signer) ([]byte,
	TrustTransitionApprovalPolicyEmergencyVerification, error) {
	emergencyPolicy, err := normalizedTrustTransitionApprovalPolicy(emergencyPolicy)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyVerification{}, err
	}
	target, current, candidate, err := inspectTrustTransitionApprovalPolicyEmergencyTarget(policyTransitionData)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyVerification{}, err
	}
	if err := validateEmergencyAuthorityIndependence(emergencyPolicy, current, candidate); err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyVerification{}, err
	}
	if signer == nil || len(signer.privateKey) != ed25519.PrivateKeySize {
		return nil, TrustTransitionApprovalPolicyEmergencyVerification{}, errors.New("approval policy emergency authorizer is not initialized")
	}
	if _, exists := emergencyPolicy.public[signer.KeyID()]; !exists {
		return nil, TrustTransitionApprovalPolicyEmergencyVerification{}, errors.New("approval policy emergency authorizer is outside the emergency policy")
	}
	payload := trustTransitionApprovalPolicyEmergencyPayloadForTarget(target, emergencyPolicy.PolicyID, signer.KeyID())
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyVerification{}, errors.New("encode approval policy emergency authorization payload")
	}
	document, err := json.Marshal(trustTransitionApprovalPolicyEmergencyEnvelope{
		Format:  TrustTransitionApprovalPolicyEmergencyAuthorizationFormat,
		Version: TrustTransitionApprovalPolicyEmergencyVersion, Algorithm: SignatureAlgorithm,
		Payload: base64.RawURLEncoding.EncodeToString(payloadBytes),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer.privateKey,
			trustTransitionApprovalPolicyEmergencySigningMessage(payloadBytes))),
	})
	if err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyVerification{}, errors.New("encode approval policy emergency authorization")
	}
	document = append(document, '\n')
	if len(document) > MaxTrustTransitionApprovalPolicyEmergencyAuthorizationBytes {
		return nil, TrustTransitionApprovalPolicyEmergencyVerification{}, errors.New("approval policy emergency authorization exceeds size limit")
	}
	verification, err := VerifyTrustTransitionApprovalPolicyEmergencyAuthorization(
		document, policyTransitionData, emergencyPolicy)
	if err != nil {
		return nil, TrustTransitionApprovalPolicyEmergencyVerification{}, errors.New("self-verify approval policy emergency authorization")
	}
	return document, verification, nil
}

func VerifyTrustTransitionApprovalPolicyEmergencyAuthorization(authorizationData, policyTransitionData []byte,
	emergencyPolicy TrustTransitionApprovalPolicy) (TrustTransitionApprovalPolicyEmergencyVerification, error) {
	emergencyPolicy, err := normalizedTrustTransitionApprovalPolicy(emergencyPolicy)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyVerification{}, err
	}
	target, current, candidate, err := inspectTrustTransitionApprovalPolicyEmergencyTarget(policyTransitionData)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyVerification{}, err
	}
	if err := validateEmergencyAuthorityIndependence(emergencyPolicy, current, candidate); err != nil {
		return TrustTransitionApprovalPolicyEmergencyVerification{}, err
	}
	return verifyTrustTransitionApprovalPolicyEmergencyForTarget(authorizationData, target, emergencyPolicy)
}

func VerifyTrustTransitionApprovalPolicyEmergencyQuorum(target TrustTransitionApprovalPolicyTransitionVerification,
	emergencyPolicy TrustTransitionApprovalPolicy, authorizationFiles [][]byte) (
	TrustTransitionApprovalPolicyEmergencyQuorumSummary, []TrustTransitionApprovalPolicyEmergencyVerification, error) {
	emergencyPolicy, err := normalizedTrustTransitionApprovalPolicy(emergencyPolicy)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyQuorumSummary{}, nil, err
	}
	if target.Reason != TrustTransitionApprovalPolicyEmergency || len(authorizationFiles) < emergencyPolicy.Threshold ||
		len(authorizationFiles) > len(emergencyPolicy.Keys) {
		return TrustTransitionApprovalPolicyEmergencyQuorumSummary{}, nil,
			errors.New("approval policy emergency transition does not have the required independent authority quorum")
	}
	seen := make(map[string]struct{}, len(authorizationFiles))
	verified := make([]TrustTransitionApprovalPolicyEmergencyVerification, 0, len(authorizationFiles))
	for _, data := range authorizationFiles {
		verification, verifyErr := verifyTrustTransitionApprovalPolicyEmergencyForTarget(data, target, emergencyPolicy)
		if verifyErr != nil {
			return TrustTransitionApprovalPolicyEmergencyQuorumSummary{}, nil, verifyErr
		}
		if _, duplicate := seen[verification.AuthorizerKeyID]; duplicate {
			return TrustTransitionApprovalPolicyEmergencyQuorumSummary{}, nil,
				errors.New("approval policy emergency quorum reused one authority key")
		}
		seen[verification.AuthorizerKeyID] = struct{}{}
		verified = append(verified, verification)
	}
	sort.Slice(verified, func(left, right int) bool {
		return verified[left].AuthorizerKeyID < verified[right].AuthorizerKeyID
	})
	keyIDs := make([]string, len(verified))
	for index := range verified {
		keyIDs[index] = verified[index].AuthorizerKeyID
	}
	return TrustTransitionApprovalPolicyEmergencyQuorumSummary{
		Format:  TrustTransitionApprovalPolicyEmergencyQuorumFormat,
		Version: TrustTransitionApprovalPolicyEmergencyVersion, EmergencyPolicyID: emergencyPolicy.PolicyID,
		Threshold: emergencyPolicy.Threshold, PolicyKeyCount: len(emergencyPolicy.Keys),
		PolicyTransitionFileSHA256: target.FileSHA256, PolicyTransitionRevision: target.Revision,
		AuthorizationCount: len(verified), AuthorizerKeyIDs: keyIDs, QuorumVerified: true,
	}, verified, nil
}

func VerifyTrustTransitionDirectoryWithApprovalPolicyTransitionsAndEmergencyAuthority(
	transitionDirectory string, initialTrust TrustSet, initialPolicy TrustTransitionApprovalPolicy,
	policyTransitionDirectory, approvalDirectory string, emergencyPolicy *TrustTransitionApprovalPolicy,
	emergencyAuthorizationDirectory string) (TrustTransitionChainSummary, TrustSet,
	TrustTransitionApprovalPolicyTransitionChainSummary, TrustTransitionApprovalGovernanceSummary,
	TrustTransitionApprovalPolicyEmergencyGovernanceSummary, error) {
	chain, finalTrust, policyChain, governance, err := VerifyTrustTransitionDirectoryWithApprovalPolicyTransitions(
		transitionDirectory, initialTrust, initialPolicy, policyTransitionDirectory, approvalDirectory)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{}, TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
	}
	evidenceFiles, err := readTrustTransitionDirectory(transitionDirectory)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{}, TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
	}
	recheckedChain, _, _, err := verifyTrustTransitionFiles(evidenceFiles, initialTrust)
	if err != nil || recheckedChain.ChainSHA256 != chain.ChainSHA256 {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{}, TrustTransitionApprovalPolicyEmergencyGovernanceSummary{},
			errors.New("evidence trust transition chain changed during emergency authority verification")
	}
	policyFiles, err := readTrustTransitionApprovalPolicyTransitionDirectory(policyTransitionDirectory)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{}, TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
	}
	recheckedPolicyChain, _, _, err := verifyTrustTransitionApprovalPolicyTransitionFiles(policyFiles, initialPolicy)
	if err != nil || recheckedPolicyChain.ChainSHA256 != policyChain.ChainSHA256 {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{}, TrustTransitionApprovalPolicyEmergencyGovernanceSummary{},
			errors.New("approval policy transition chain changed during emergency authority verification")
	}
	targets, _, err := trustTransitionApprovalPolicyEmergencyTargets(policyFiles, initialPolicy)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{}, TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
	}
	emergencyCount := 0
	for _, target := range targets {
		if target.Reason == TrustTransitionApprovalPolicyEmergency {
			emergencyCount++
		}
	}
	if emergencyPolicy == nil && emergencyAuthorizationDirectory == "" {
		if emergencyCount != 0 {
			return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
				TrustTransitionApprovalGovernanceSummary{}, TrustTransitionApprovalPolicyEmergencyGovernanceSummary{},
				errors.New("emergency approval policy transition requires an independent emergency authority policy and authorization directory")
		}
		return chain, finalTrust, policyChain, governance, TrustTransitionApprovalPolicyEmergencyGovernanceSummary{
			Format:                            TrustTransitionApprovalPolicyEmergencyGovernanceFormat,
			Version:                           TrustTransitionApprovalPolicyEmergencyVersion,
			AllEmergencyTransitionsAuthorized: true, AuthorityDisjointFromEvidenceTrust: true,
			AuthorityDisjointFromRoutinePolicy: true,
		}, nil
	}
	if emergencyPolicy == nil || emergencyAuthorizationDirectory == "" {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{}, TrustTransitionApprovalPolicyEmergencyGovernanceSummary{},
			errors.New("emergency authority enforcement requires both policy and authorization directory")
	}
	normalizedEmergency, err := normalizedTrustTransitionApprovalPolicy(*emergencyPolicy)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{}, TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
	}
	emergencyGovernance, err := verifyTrustTransitionApprovalPolicyEmergencyGovernance(
		evidenceFiles, policyFiles, initialPolicy, normalizedEmergency, policyChain,
		[]TrustTransitionApprovalPolicyEpoch{{EffectiveFromTransitionRevision: 1, Policy: normalizedEmergency}},
		emergencyAuthorizationDirectory, "")
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalPolicyTransitionChainSummary{},
			TrustTransitionApprovalGovernanceSummary{}, TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
	}
	return chain, finalTrust, policyChain, governance, emergencyGovernance, nil
}

func verifyTrustTransitionApprovalPolicyEmergencyGovernance(evidenceFiles, policyFiles [][]byte,
	initialRoutine, initialAuthority TrustTransitionApprovalPolicy,
	policyChain TrustTransitionApprovalPolicyTransitionChainSummary,
	authorityEpochs []TrustTransitionApprovalPolicyEpoch, emergencyAuthorizationDirectory,
	authorityTransitionChainSHA256 string) (TrustTransitionApprovalPolicyEmergencyGovernanceSummary, error) {
	if len(authorityEpochs) == 0 {
		return TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, errors.New("emergency authority epochs are empty")
	}
	targets, routinePolicies, err := trustTransitionApprovalPolicyEmergencyTargets(policyFiles, initialRoutine)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
	}
	authorityPolicies := policiesFromEpochs(authorityEpochs)
	if len(authorityPolicies) == 0 {
		return TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, errors.New("emergency authority policy set is empty")
	}
	for _, authority := range authorityPolicies {
		for _, routine := range routinePolicies {
			if err := validateEmergencyAuthorityIndependence(authority, routine, TrustTransitionApprovalPolicy{}); err != nil {
				return TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
			}
		}
		for _, data := range evidenceFiles {
			_, current, candidate, inspectErr := inspectTrustTransitionApprovalTarget(data)
			if inspectErr != nil || validateApprovalPolicyIndependence(authority, current, candidate) != nil {
				return TrustTransitionApprovalPolicyEmergencyGovernanceSummary{},
					errors.New("emergency authority policy overlaps evidence trust")
			}
		}
	}
	emergencyTargets := make([]TrustTransitionApprovalPolicyTransitionVerification, 0, len(targets))
	for _, target := range targets {
		if target.Reason == TrustTransitionApprovalPolicyEmergency {
			emergencyTargets = append(emergencyTargets, target)
		}
	}
	authorizationFiles, err := readTrustTransitionApprovalPolicyEmergencyDirectory(emergencyAuthorizationDirectory)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
	}
	known := make(map[string]TrustTransitionApprovalPolicyTransitionVerification, len(emergencyTargets))
	grouped := make(map[string][][]byte, len(emergencyTargets))
	for _, target := range emergencyTargets {
		known[target.FileSHA256] = target
	}
	for _, data := range authorizationFiles {
		_, payload, _, parseErr := parseTrustTransitionApprovalPolicyEmergencyAuthorization(data)
		if parseErr != nil {
			return TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, parseErr
		}
		if _, exists := known[payload.PolicyTransitionFileSHA256]; !exists {
			return TrustTransitionApprovalPolicyEmergencyGovernanceSummary{},
				errors.New("emergency authorization directory contains an authorization for a non-emergency or unknown policy transition")
		}
		grouped[payload.PolicyTransitionFileSHA256] = append(grouped[payload.PolicyTransitionFileSHA256], data)
	}
	digests := make([]string, 0, len(authorizationFiles))
	for _, target := range emergencyTargets {
		authority := approvalPolicyForRevision(authorityEpochs, target.Revision)
		if authority.PolicyID == "" {
			return TrustTransitionApprovalPolicyEmergencyGovernanceSummary{},
				errors.New("no active emergency authority for approval policy transition")
		}
		_, verified, verifyErr := VerifyTrustTransitionApprovalPolicyEmergencyQuorum(
			target, authority, grouped[target.FileSHA256])
		if verifyErr != nil {
			return TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, verifyErr
		}
		for _, item := range verified {
			digests = append(digests, item.AuthorizationFileSHA256)
		}
	}
	var digestInput []byte
	if authorityTransitionChainSHA256 == "" {
		digestInput, err = json.Marshal(struct {
			PolicyChainSHA256    string   `json:"policyChainSha256"`
			AuthorizationDigests []string `json:"authorizationDigests"`
		}{PolicyChainSHA256: policyChain.ChainSHA256, AuthorizationDigests: digests})
	} else {
		digestInput, err = json.Marshal(struct {
			PolicyChainSHA256              string   `json:"policyChainSha256"`
			AuthorityTransitionChainSHA256 string   `json:"authorityTransitionChainSha256"`
			AuthorizationDigests           []string `json:"authorizationDigests"`
		}{PolicyChainSHA256: policyChain.ChainSHA256,
			AuthorityTransitionChainSHA256: authorityTransitionChainSHA256, AuthorizationDigests: digests})
	}
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyGovernanceSummary{}, err
	}
	domain := trustTransitionApprovalPolicyEmergencyEvidenceDomain
	if authorityTransitionChainSHA256 != "" {
		domain = trustTransitionApprovalPolicyEmergencyRotatedEvidenceDomain
	}
	digest := sha256.Sum256(append([]byte(domain), digestInput...))
	finalAuthority := authorityEpochs[len(authorityEpochs)-1].Policy
	return TrustTransitionApprovalPolicyEmergencyGovernanceSummary{
		Format:  TrustTransitionApprovalPolicyEmergencyGovernanceFormat,
		Version: TrustTransitionApprovalPolicyEmergencyVersion, EmergencyPolicyID: finalAuthority.PolicyID,
		InitialEmergencyPolicyID: initialAuthority.PolicyID, FinalEmergencyPolicyID: finalAuthority.PolicyID,
		Threshold: finalAuthority.Threshold, PolicyKeyCount: len(finalAuthority.Keys),
		AuthorityEpochCount: len(authorityEpochs), AuthorityTransitionChainSHA256: authorityTransitionChainSHA256,
		EmergencyTransitionCount: len(emergencyTargets), AuthorizationCount: len(authorizationFiles),
		AuthorizationEvidenceSHA256:       "sha256-" + hex.EncodeToString(digest[:]),
		AllEmergencyTransitionsAuthorized: true, AuthorityDisjointFromEvidenceTrust: true,
		AuthorityDisjointFromRoutinePolicy: true,
	}, nil
}

func SaveTrustTransitionApprovalPolicyEmergencyAuthorization(path string, data []byte) error {
	if _, _, _, err := parseTrustTransitionApprovalPolicyEmergencyAuthorization(data); err != nil {
		return errors.New("approval policy emergency authorization output is invalid")
	}
	return writeTrustTransitionPublicFile(path, data, "approval policy emergency authorization")
}

func ReadTrustTransitionApprovalPolicyEmergencyAuthorizationFile(path string) ([]byte, error) {
	return readTrustTransitionApprovalPublicFile(path, "approval policy emergency authorization")
}

func inspectTrustTransitionApprovalPolicyEmergencyTarget(data []byte) (
	TrustTransitionApprovalPolicyTransitionVerification, TrustTransitionApprovalPolicy,
	TrustTransitionApprovalPolicy, error) {
	verification, _, err := InspectTrustTransitionApprovalPolicyTransition(data)
	if err != nil || verification.Reason != TrustTransitionApprovalPolicyEmergency {
		return TrustTransitionApprovalPolicyTransitionVerification{}, TrustTransitionApprovalPolicy{},
			TrustTransitionApprovalPolicy{}, errors.New("emergency authorization target must be a valid emergency approval policy transition")
	}
	_, document, _, err := parseTrustTransitionApprovalPolicyTransitionArtifact(data)
	if err != nil {
		return TrustTransitionApprovalPolicyTransitionVerification{}, TrustTransitionApprovalPolicy{},
			TrustTransitionApprovalPolicy{}, err
	}
	return verification, document.Current, document.Candidate, nil
}

func trustTransitionApprovalPolicyEmergencyTargets(files [][]byte, initial TrustTransitionApprovalPolicy) (
	[]TrustTransitionApprovalPolicyTransitionVerification, []TrustTransitionApprovalPolicy, error) {
	_, _, _, err := verifyTrustTransitionApprovalPolicyTransitionFiles(files, initial)
	if err != nil {
		return nil, nil, err
	}
	targets := make([]TrustTransitionApprovalPolicyTransitionVerification, 0, len(files))
	policies := []TrustTransitionApprovalPolicy{initial}
	for _, data := range files {
		verification, candidate, inspectErr := InspectTrustTransitionApprovalPolicyTransition(data)
		if inspectErr != nil {
			return nil, nil, inspectErr
		}
		targets = append(targets, verification)
		policies = append(policies, candidate)
	}
	sort.Slice(targets, func(left, right int) bool { return targets[left].Revision < targets[right].Revision })
	return targets, policies, nil
}

func validateEmergencyAuthorityIndependence(emergency TrustTransitionApprovalPolicy,
	first, second TrustTransitionApprovalPolicy) error {
	emergency, err := normalizedTrustTransitionApprovalPolicy(emergency)
	if err != nil {
		return err
	}
	otherKeys := make(map[string]struct{}, len(first.Keys)+len(second.Keys))
	for _, policy := range []TrustTransitionApprovalPolicy{first, second} {
		for _, key := range policy.Keys {
			otherKeys[key.KeyID] = struct{}{}
		}
	}
	for _, key := range emergency.Keys {
		if _, overlaps := otherKeys[key.KeyID]; overlaps {
			return errors.New("emergency authority policy must be key-disjoint from every routine approval policy")
		}
	}
	return nil
}

func verifyTrustTransitionApprovalPolicyEmergencyForTarget(data []byte,
	target TrustTransitionApprovalPolicyTransitionVerification, emergencyPolicy TrustTransitionApprovalPolicy) (
	TrustTransitionApprovalPolicyEmergencyVerification, error) {
	payloadBytes, payload, signature, err := parseTrustTransitionApprovalPolicyEmergencyAuthorization(data)
	if err != nil {
		return TrustTransitionApprovalPolicyEmergencyVerification{}, err
	}
	expected := trustTransitionApprovalPolicyEmergencyPayloadForTarget(target, emergencyPolicy.PolicyID, payload.AuthorizerKeyID)
	if payload != expected {
		return TrustTransitionApprovalPolicyEmergencyVerification{},
			errors.New("approval policy emergency authorization does not match the policy transition or authority")
	}
	publicKey, exists := emergencyPolicy.public[payload.AuthorizerKeyID]
	if !exists || !ed25519.Verify(publicKey, trustTransitionApprovalPolicyEmergencySigningMessage(payloadBytes), signature) {
		return TrustTransitionApprovalPolicyEmergencyVerification{}, errors.New("approval policy emergency authorization signature is invalid")
	}
	digest := sha256.Sum256(data)
	return TrustTransitionApprovalPolicyEmergencyVerification{
		Format:  TrustTransitionApprovalPolicyEmergencyAuthorizationFormat,
		Version: TrustTransitionApprovalPolicyEmergencyVersion, EmergencyPolicyID: payload.EmergencyPolicyID,
		PolicyTransitionFileSHA256: payload.PolicyTransitionFileSHA256, LineageID: payload.LineageID,
		Revision: payload.Revision, EffectiveFromRevision: payload.EffectiveFromRevision,
		CurrentPolicyID: payload.CurrentPolicyID, CandidatePolicyID: payload.CandidatePolicyID,
		AuthorizerKeyID: payload.AuthorizerKeyID, AuthorizationFileSHA256: hex.EncodeToString(digest[:]),
		SignatureVerified: true,
	}, nil
}

func trustTransitionApprovalPolicyEmergencyPayloadForTarget(target TrustTransitionApprovalPolicyTransitionVerification,
	policyID, authorizerKeyID string) trustTransitionApprovalPolicyEmergencyPayload {
	return trustTransitionApprovalPolicyEmergencyPayload{
		Format:  TrustTransitionApprovalPolicyEmergencyPayloadFormat,
		Version: TrustTransitionApprovalPolicyEmergencyVersion, EmergencyPolicyID: policyID,
		PolicyTransitionFileSHA256: target.FileSHA256, LineageID: target.LineageID, Revision: target.Revision,
		EffectiveFromRevision: target.EffectiveFromTransitionRevision, Reason: target.Reason,
		CurrentPolicyID: target.CurrentPolicyID, CandidatePolicyID: target.CandidatePolicyID,
		AuthorizerKeyID: authorizerKeyID,
	}
}

func parseTrustTransitionApprovalPolicyEmergencyAuthorization(data []byte) ([]byte,
	trustTransitionApprovalPolicyEmergencyPayload, []byte, error) {
	if len(data) < 1 || len(data) > MaxTrustTransitionApprovalPolicyEmergencyAuthorizationBytes || !utf8.Valid(data) {
		return nil, trustTransitionApprovalPolicyEmergencyPayload{}, nil,
			errors.New("approval policy emergency authorization size or UTF-8 is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return nil, trustTransitionApprovalPolicyEmergencyPayload{}, nil, err
	}
	var envelope trustTransitionApprovalPolicyEmergencyEnvelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return nil, trustTransitionApprovalPolicyEmergencyPayload{}, nil,
			errors.New("decode approval policy emergency authorization")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, trustTransitionApprovalPolicyEmergencyPayload{}, nil,
			errors.New("approval policy emergency authorization must contain one document")
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(data, append(canonical, '\n')) ||
		envelope.Format != TrustTransitionApprovalPolicyEmergencyAuthorizationFormat ||
		envelope.Version != TrustTransitionApprovalPolicyEmergencyVersion || envelope.Algorithm != SignatureAlgorithm {
		return nil, trustTransitionApprovalPolicyEmergencyPayload{}, nil,
			errors.New("approval policy emergency authorization is invalid or not canonical")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
	if err != nil || base64.RawURLEncoding.EncodeToString(payloadBytes) != envelope.Payload ||
		len(payloadBytes) > MaxTrustTransitionApprovalPolicyEmergencyAuthorizationBytes {
		return nil, trustTransitionApprovalPolicyEmergencyPayload{}, nil,
			errors.New("approval policy emergency authorization payload encoding is invalid")
	}
	signature, err := base64.RawURLEncoding.DecodeString(envelope.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize ||
		base64.RawURLEncoding.EncodeToString(signature) != envelope.Signature {
		return nil, trustTransitionApprovalPolicyEmergencyPayload{}, nil,
			errors.New("approval policy emergency authorization signature encoding is invalid")
	}
	if err := rejectAmbiguousJSON(payloadBytes); err != nil {
		return nil, trustTransitionApprovalPolicyEmergencyPayload{}, nil, err
	}
	var payload trustTransitionApprovalPolicyEmergencyPayload
	payloadDecoder := json.NewDecoder(bytes.NewReader(payloadBytes))
	payloadDecoder.DisallowUnknownFields()
	if err := payloadDecoder.Decode(&payload); err != nil {
		return nil, trustTransitionApprovalPolicyEmergencyPayload{}, nil,
			errors.New("decode approval policy emergency authorization payload")
	}
	if err := payloadDecoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, trustTransitionApprovalPolicyEmergencyPayload{}, nil,
			errors.New("approval policy emergency authorization payload must contain one document")
	}
	canonicalPayload, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(payloadBytes, canonicalPayload) ||
		payload.Format != TrustTransitionApprovalPolicyEmergencyPayloadFormat ||
		payload.Version != TrustTransitionApprovalPolicyEmergencyVersion ||
		!validTrustTransitionApprovalPolicyID(payload.EmergencyPolicyID) ||
		!validLowerHexSHA256(payload.PolicyTransitionFileSHA256) ||
		!validTrustTransitionApprovalPolicyLineageID(payload.LineageID) || payload.Revision < 1 ||
		payload.EffectiveFromRevision < 1 || payload.Reason != TrustTransitionApprovalPolicyEmergency ||
		!validTrustTransitionApprovalPolicyID(payload.CurrentPolicyID) ||
		!validTrustTransitionApprovalPolicyID(payload.CandidatePolicyID) || !validTrustKeyID(payload.AuthorizerKeyID) {
		return nil, trustTransitionApprovalPolicyEmergencyPayload{}, nil,
			errors.New("approval policy emergency authorization payload is invalid or not canonical")
	}
	return payloadBytes, payload, signature, nil
}

func trustTransitionApprovalPolicyEmergencySigningMessage(payload []byte) []byte {
	message := make([]byte, 0, len(trustTransitionApprovalPolicyEmergencySigningDomain)+len(payload))
	message = append(message, trustTransitionApprovalPolicyEmergencySigningDomain...)
	return append(message, payload...)
}

func readTrustTransitionApprovalPolicyEmergencyDirectory(path string) ([][]byte, error) {
	if path == "" || path != filepath.Clean(path) || path == "." {
		return nil, errors.New("approval policy emergency authorization directory must be non-empty and clean")
	}
	before, err := os.Lstat(path)
	if err != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("approval policy emergency authorization path must be a directory, not a symlink")
	}
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) > MaxTrustTransitionApprovalPolicyEmergencyAuthorizationFiles {
		return nil, errors.New("approval policy emergency authorization directory entry count is invalid")
	}
	names := make([]string, len(entries))
	files := make([][]byte, 0, len(entries))
	for index, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil, errors.New("approval policy emergency authorization directory contains a non-regular entry")
		}
		names[index] = entry.Name()
		data, readErr := ReadTrustTransitionApprovalPolicyEmergencyAuthorizationFile(filepath.Join(path, entry.Name()))
		if readErr != nil {
			return nil, readErr
		}
		files = append(files, data)
	}
	after, err := os.Lstat(path)
	if err != nil || !after.IsDir() || !os.SameFile(before, after) {
		return nil, errors.New("approval policy emergency authorization directory changed while it was read")
	}
	afterEntries, err := os.ReadDir(path)
	if err != nil || len(afterEntries) != len(names) {
		return nil, errors.New("approval policy emergency authorization directory changed while it was read")
	}
	for index, entry := range afterEntries {
		if entry.Name() != names[index] {
			return nil, errors.New("approval policy emergency authorization directory changed while it was read")
		}
	}
	return files, nil
}
