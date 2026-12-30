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
	TrustTransitionApprovalPolicyFormat  = "openfield-audit-trust-transition-approval-policy"
	TrustTransitionApprovalFormat        = "openfield-audit-trust-transition-approval"
	TrustTransitionApprovalPayload       = "openfield-audit-trust-transition-approval-payload"
	TrustTransitionApprovalQuorumFormat  = "openfield-audit-trust-transition-approval-quorum-verification"
	TrustTransitionApprovalChainFormat   = "openfield-audit-trust-transition-approval-chain-verification"
	TrustTransitionApprovalVersion       = 1
	MinTrustTransitionApprovalKeys       = 3
	MaxTrustTransitionApprovalKeys       = 8
	MaxTrustTransitionApprovalBytes      = 64 * 1024
	MaxTrustTransitionApprovalFiles      = MaxTrustTransitionChainItems * MaxTrustTransitionApprovalKeys
	trustTransitionApprovalPolicyDomain  = "openfield-audit-trust-transition-approval-policy-v1\x00"
	trustTransitionApprovalSigningDomain = "openfield-audit-trust-transition-approval-v1\x00"
	trustTransitionApprovalSetDomain     = "openfield-audit-trust-transition-approval-set-v1\x00"
)

type TrustTransitionApprovalPolicy struct {
	Format    string     `json:"format"`
	Version   int        `json:"version"`
	Algorithm string     `json:"algorithm"`
	PolicyID  string     `json:"policyId"`
	Threshold int        `json:"threshold"`
	Keys      []TrustKey `json:"keys"`

	public map[string]ed25519.PublicKey
}

type trustTransitionApprovalPolicyIdentity struct {
	Format    string     `json:"format"`
	Version   int        `json:"version"`
	Algorithm string     `json:"algorithm"`
	Threshold int        `json:"threshold"`
	Keys      []TrustKey `json:"keys"`
}

type trustTransitionApprovalPayload struct {
	Format               string `json:"format"`
	Version              int    `json:"version"`
	PolicyID             string `json:"policyId"`
	TransitionFileSHA256 string `json:"transitionFileSha256"`
	LineageID            string `json:"lineageId"`
	Revision             int    `json:"revision"`
	Reason               string `json:"reason"`
	CurrentKeySetID      string `json:"currentKeySetId"`
	CandidateKeySetID    string `json:"candidateKeySetId"`
	ApproverKeyID        string `json:"approverKeyId"`
}

type trustTransitionApprovalEnvelope struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

type TrustTransitionApprovalVerification struct {
	Format               string `json:"format"`
	Version              int    `json:"version"`
	PolicyID             string `json:"policyId"`
	TransitionFileSHA256 string `json:"transitionFileSha256"`
	LineageID            string `json:"lineageId"`
	Revision             int    `json:"revision"`
	Reason               string `json:"reason"`
	CurrentKeySetID      string `json:"currentKeySetId"`
	CandidateKeySetID    string `json:"candidateKeySetId"`
	ApproverKeyID        string `json:"approverKeyId"`
	ApprovalFileSHA256   string `json:"approvalFileSha256"`
	SignatureVerified    bool   `json:"signatureVerified"`
}

type TrustTransitionApprovalQuorumSummary struct {
	Format               string   `json:"format"`
	Version              int      `json:"version"`
	PolicyID             string   `json:"policyId"`
	Threshold            int      `json:"threshold"`
	PolicyKeyCount       int      `json:"policyKeyCount"`
	TransitionFileSHA256 string   `json:"transitionFileSha256"`
	LineageID            string   `json:"lineageId"`
	Revision             int      `json:"revision"`
	ApprovalCount        int      `json:"approvalCount"`
	ApproverKeyIDs       []string `json:"approverKeyIds"`
	QuorumVerified       bool     `json:"quorumVerified"`
}

type TrustTransitionApprovalChainSummary struct {
	Format                 string `json:"format"`
	Version                int    `json:"version"`
	PolicyID               string `json:"policyId"`
	Threshold              int    `json:"threshold"`
	PolicyKeyCount         int    `json:"policyKeyCount"`
	TransitionCount        int    `json:"transitionCount"`
	ApprovalCount          int    `json:"approvalCount"`
	ApprovalEvidenceSHA256 string `json:"approvalEvidenceSha256"`
	AllTransitionsApproved bool   `json:"allTransitionsApproved"`
}

func NewTrustTransitionApprovalPolicy(threshold int, keys []TrustKey) (TrustTransitionApprovalPolicy, error) {
	if len(keys) < MinTrustTransitionApprovalKeys || len(keys) > MaxTrustTransitionApprovalKeys ||
		threshold < 2 || threshold > len(keys) {
		return TrustTransitionApprovalPolicy{}, fmt.Errorf("audit trust transition approval policy requires %d..%d keys and threshold 2..N",
			MinTrustTransitionApprovalKeys, MaxTrustTransitionApprovalKeys)
	}
	bundle, err := NewTrustBundle(keys)
	if err != nil {
		return TrustTransitionApprovalPolicy{}, err
	}
	identity := trustTransitionApprovalPolicyIdentity{
		Format: TrustTransitionApprovalPolicyFormat, Version: TrustTransitionApprovalVersion,
		Algorithm: SignatureAlgorithm, Threshold: threshold, Keys: bundle.Keys,
	}
	identityBytes, err := json.Marshal(identity)
	if err != nil {
		return TrustTransitionApprovalPolicy{}, errors.New("encode audit trust transition approval policy identity")
	}
	digest := sha256.Sum256(append([]byte(trustTransitionApprovalPolicyDomain), identityBytes...))
	policy := TrustTransitionApprovalPolicy{
		Format: identity.Format, Version: identity.Version, Algorithm: identity.Algorithm,
		PolicyID:  "approval-policy-sha256-" + base64.RawURLEncoding.EncodeToString(digest[:]),
		Threshold: threshold, Keys: append([]TrustKey(nil), bundle.Keys...),
	}
	policy.public = make(map[string]ed25519.PublicKey, len(policy.Keys))
	for _, key := range policy.Keys {
		policy.public[key.KeyID] = append(ed25519.PublicKey(nil), key.decoded...)
	}
	return policy, nil
}

func (policy TrustTransitionApprovalPolicy) Valid() bool {
	rebuilt, err := NewTrustTransitionApprovalPolicy(policy.Threshold, policy.Keys)
	return err == nil && policy.Format == rebuilt.Format && policy.Version == rebuilt.Version &&
		policy.Algorithm == rebuilt.Algorithm && policy.PolicyID == rebuilt.PolicyID
}

func WriteTrustTransitionApprovalPolicy(path string, threshold int, keys []TrustKey) (TrustTransitionApprovalPolicy, error) {
	policy, err := NewTrustTransitionApprovalPolicy(threshold, keys)
	if err != nil {
		return TrustTransitionApprovalPolicy{}, err
	}
	data, err := json.Marshal(policy)
	if err != nil {
		return TrustTransitionApprovalPolicy{}, errors.New("encode audit trust transition approval policy")
	}
	data = append(data, '\n')
	if err := writeTrustTransitionPublicFile(path, data, "audit trust transition approval policy"); err != nil {
		return TrustTransitionApprovalPolicy{}, err
	}
	return policy, nil
}

func ReadTrustTransitionApprovalPolicy(path string) (TrustTransitionApprovalPolicy, error) {
	data, err := readTrustTransitionApprovalPublicFile(path, "audit trust transition approval policy")
	if err != nil {
		return TrustTransitionApprovalPolicy{}, err
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return TrustTransitionApprovalPolicy{}, err
	}
	var document TrustTransitionApprovalPolicy
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return TrustTransitionApprovalPolicy{}, errors.New("decode audit trust transition approval policy")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return TrustTransitionApprovalPolicy{}, errors.New("audit trust transition approval policy must contain one document")
	}
	for index := range document.Keys {
		if err := decodeTrustKeyDocument(&document.Keys[index]); err != nil {
			return TrustTransitionApprovalPolicy{}, fmt.Errorf("audit trust transition approval policy key %d: %w", index+1, err)
		}
	}
	rebuilt, err := NewTrustTransitionApprovalPolicy(document.Threshold, document.Keys)
	if err != nil || document.Format != rebuilt.Format || document.Version != rebuilt.Version ||
		document.Algorithm != rebuilt.Algorithm || document.PolicyID != rebuilt.PolicyID {
		return TrustTransitionApprovalPolicy{}, errors.New("audit trust transition approval policy metadata is invalid")
	}
	canonical, err := json.Marshal(rebuilt)
	if err != nil {
		return TrustTransitionApprovalPolicy{}, errors.New("encode parsed audit trust transition approval policy")
	}
	canonical = append(canonical, '\n')
	if !bytes.Equal(data, canonical) {
		return TrustTransitionApprovalPolicy{}, errors.New("audit trust transition approval policy is not canonical")
	}
	return rebuilt, nil
}

func CreateTrustTransitionApproval(transitionData []byte, policy TrustTransitionApprovalPolicy,
	signer *Signer) ([]byte, TrustTransitionApprovalVerification, error) {
	policy, err := normalizedTrustTransitionApprovalPolicy(policy)
	if err != nil {
		return nil, TrustTransitionApprovalVerification{}, err
	}
	target, current, candidate, err := inspectTrustTransitionApprovalTarget(transitionData)
	if err != nil {
		return nil, TrustTransitionApprovalVerification{}, err
	}
	if err := validateApprovalPolicyIndependence(policy, current, candidate); err != nil {
		return nil, TrustTransitionApprovalVerification{}, err
	}
	if signer == nil || len(signer.privateKey) != ed25519.PrivateKeySize {
		return nil, TrustTransitionApprovalVerification{}, errors.New("audit trust transition approver is not initialized")
	}
	if _, exists := policy.public[signer.KeyID()]; !exists {
		return nil, TrustTransitionApprovalVerification{}, errors.New("audit trust transition approver is not in the approval policy")
	}
	payload := approvalPayloadForTarget(target, policy.PolicyID, signer.KeyID())
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, TrustTransitionApprovalVerification{}, errors.New("encode audit trust transition approval payload")
	}
	signature := ed25519.Sign(signer.privateKey, trustTransitionApprovalSigningMessage(payloadBytes))
	document, err := json.Marshal(trustTransitionApprovalEnvelope{
		Format: TrustTransitionApprovalFormat, Version: TrustTransitionApprovalVersion, Algorithm: SignatureAlgorithm,
		Payload: base64.RawURLEncoding.EncodeToString(payloadBytes), Signature: base64.RawURLEncoding.EncodeToString(signature),
	})
	if err != nil {
		return nil, TrustTransitionApprovalVerification{}, errors.New("encode audit trust transition approval")
	}
	document = append(document, '\n')
	if len(document) > MaxTrustTransitionApprovalBytes {
		return nil, TrustTransitionApprovalVerification{}, errors.New("audit trust transition approval exceeds size limit")
	}
	verification, err := VerifyTrustTransitionApprovalForTarget(document, target, policy)
	if err != nil {
		return nil, TrustTransitionApprovalVerification{}, errors.New("self-verify audit trust transition approval")
	}
	return document, verification, nil
}

func SaveTrustTransitionApproval(path string, data []byte) error {
	if _, _, _, err := parseTrustTransitionApproval(data); err != nil {
		return errors.New("audit trust transition approval output is invalid")
	}
	return writeTrustTransitionPublicFile(path, data, "audit trust transition approval")
}

func ReadTrustTransitionApprovalFile(path string) ([]byte, error) {
	return readTrustTransitionApprovalPublicFile(path, "audit trust transition approval")
}

func VerifyTrustTransitionApproval(approvalData, transitionData []byte,
	policy TrustTransitionApprovalPolicy) (TrustTransitionApprovalVerification, error) {
	target, current, candidate, err := inspectTrustTransitionApprovalTarget(transitionData)
	if err != nil {
		return TrustTransitionApprovalVerification{}, err
	}
	policy, err = normalizedTrustTransitionApprovalPolicy(policy)
	if err != nil {
		return TrustTransitionApprovalVerification{}, err
	}
	if err := validateApprovalPolicyIndependence(policy, current, candidate); err != nil {
		return TrustTransitionApprovalVerification{}, err
	}
	return VerifyTrustTransitionApprovalForTarget(approvalData, target, policy)
}

func VerifyTrustTransitionApprovalForTarget(data []byte, target TrustTransitionVerification,
	policy TrustTransitionApprovalPolicy) (TrustTransitionApprovalVerification, error) {
	policy, err := normalizedTrustTransitionApprovalPolicy(policy)
	if err != nil {
		return TrustTransitionApprovalVerification{}, err
	}
	payloadBytes, payload, signature, err := parseTrustTransitionApproval(data)
	if err != nil {
		return TrustTransitionApprovalVerification{}, err
	}
	expected := approvalPayloadForTarget(target, policy.PolicyID, payload.ApproverKeyID)
	if payload != expected {
		return TrustTransitionApprovalVerification{}, errors.New("audit trust transition approval does not match the policy or transition")
	}
	publicKey, exists := policy.public[payload.ApproverKeyID]
	if !exists || !ed25519.Verify(publicKey, trustTransitionApprovalSigningMessage(payloadBytes), signature) {
		return TrustTransitionApprovalVerification{}, errors.New("audit trust transition approval signature is invalid")
	}
	fileDigest := sha256.Sum256(data)
	return TrustTransitionApprovalVerification{
		Format: TrustTransitionApprovalFormat, Version: TrustTransitionApprovalVersion,
		PolicyID: payload.PolicyID, TransitionFileSHA256: payload.TransitionFileSHA256,
		LineageID: payload.LineageID, Revision: payload.Revision, Reason: payload.Reason,
		CurrentKeySetID: payload.CurrentKeySetID, CandidateKeySetID: payload.CandidateKeySetID,
		ApproverKeyID: payload.ApproverKeyID, ApprovalFileSHA256: hex.EncodeToString(fileDigest[:]),
		SignatureVerified: true,
	}, nil
}

func VerifyTrustTransitionApprovalQuorum(target TrustTransitionVerification, policy TrustTransitionApprovalPolicy,
	approvalFiles [][]byte) (TrustTransitionApprovalQuorumSummary, []TrustTransitionApprovalVerification, error) {
	policy, err := normalizedTrustTransitionApprovalPolicy(policy)
	if err != nil {
		return TrustTransitionApprovalQuorumSummary{}, nil, err
	}
	if len(approvalFiles) < policy.Threshold || len(approvalFiles) > len(policy.Keys) {
		return TrustTransitionApprovalQuorumSummary{}, nil, errors.New("audit trust transition does not have the required approval quorum")
	}
	seen := make(map[string]struct{}, len(approvalFiles))
	verified := make([]TrustTransitionApprovalVerification, 0, len(approvalFiles))
	for _, data := range approvalFiles {
		verification, verifyErr := VerifyTrustTransitionApprovalForTarget(data, target, policy)
		if verifyErr != nil {
			return TrustTransitionApprovalQuorumSummary{}, nil, verifyErr
		}
		if _, duplicate := seen[verification.ApproverKeyID]; duplicate {
			return TrustTransitionApprovalQuorumSummary{}, nil, errors.New("audit trust transition approval quorum reused one approver")
		}
		seen[verification.ApproverKeyID] = struct{}{}
		verified = append(verified, verification)
	}
	sort.Slice(verified, func(left, right int) bool { return verified[left].ApproverKeyID < verified[right].ApproverKeyID })
	approvers := make([]string, len(verified))
	for index := range verified {
		approvers[index] = verified[index].ApproverKeyID
	}
	return TrustTransitionApprovalQuorumSummary{
		Format: TrustTransitionApprovalQuorumFormat, Version: TrustTransitionApprovalVersion,
		PolicyID: policy.PolicyID, Threshold: policy.Threshold, PolicyKeyCount: len(policy.Keys),
		TransitionFileSHA256: target.FileSHA256, LineageID: target.LineageID, Revision: target.Revision,
		ApprovalCount: len(verified), ApproverKeyIDs: approvers, QuorumVerified: true,
	}, verified, nil
}

func VerifyTrustTransitionDirectoryWithApprovals(transitionDirectory string, initial TrustSet,
	policy TrustTransitionApprovalPolicy, approvalDirectory string) (TrustTransitionChainSummary, TrustSet,
	TrustTransitionApprovalChainSummary, error) {
	transitionFiles, err := readTrustTransitionDirectory(transitionDirectory)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalChainSummary{}, err
	}
	chain, final, targets, err := verifyTrustTransitionFiles(transitionFiles, initial)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalChainSummary{}, err
	}
	policy, err = normalizedTrustTransitionApprovalPolicy(policy)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalChainSummary{}, err
	}
	for _, data := range transitionFiles {
		artifact, parseErr := parseTrustTransitionArtifact(data)
		if parseErr != nil {
			return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalChainSummary{}, parseErr
		}
		envelope, parseErr := decodeCanonicalTransitionEnvelope(artifact.Authorization)
		if parseErr != nil {
			return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalChainSummary{}, parseErr
		}
		_, current, candidate, parseErr := parseTrustTransitionDocument(envelope.Payload)
		if parseErr != nil {
			return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalChainSummary{}, parseErr
		}
		if parseErr = validateApprovalPolicyIndependence(policy, current, candidate); parseErr != nil {
			return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalChainSummary{}, parseErr
		}
	}
	approvalFiles, err := readTrustTransitionApprovalDirectory(approvalDirectory)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalChainSummary{}, err
	}
	grouped := make(map[string][][]byte, len(targets))
	known := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		known[target.FileSHA256] = struct{}{}
	}
	for _, data := range approvalFiles {
		_, payload, _, parseErr := parseTrustTransitionApproval(data)
		if parseErr != nil {
			return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalChainSummary{}, parseErr
		}
		if _, exists := known[payload.TransitionFileSHA256]; !exists {
			return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalChainSummary{}, errors.New("audit trust transition approval directory contains an approval for an unknown transition")
		}
		grouped[payload.TransitionFileSHA256] = append(grouped[payload.TransitionFileSHA256], data)
	}
	approvalDigests := make([]string, 0, len(approvalFiles))
	for _, target := range targets {
		_, verified, verifyErr := VerifyTrustTransitionApprovalQuorum(target, policy, grouped[target.FileSHA256])
		if verifyErr != nil {
			return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalChainSummary{}, verifyErr
		}
		for _, item := range verified {
			approvalDigests = append(approvalDigests, item.ApprovalFileSHA256)
		}
	}
	digestInput, err := json.Marshal(approvalDigests)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, TrustTransitionApprovalChainSummary{}, errors.New("encode audit trust transition approval evidence digest")
	}
	digest := sha256.Sum256(append([]byte(trustTransitionApprovalSetDomain), digestInput...))
	return chain, final, TrustTransitionApprovalChainSummary{
		Format: TrustTransitionApprovalChainFormat, Version: TrustTransitionApprovalVersion,
		PolicyID: policy.PolicyID, Threshold: policy.Threshold, PolicyKeyCount: len(policy.Keys),
		TransitionCount: len(targets), ApprovalCount: len(approvalFiles),
		ApprovalEvidenceSHA256: "sha256-" + hex.EncodeToString(digest[:]), AllTransitionsApproved: true,
	}, nil
}

func normalizedTrustTransitionApprovalPolicy(policy TrustTransitionApprovalPolicy) (TrustTransitionApprovalPolicy, error) {
	rebuilt, err := NewTrustTransitionApprovalPolicy(policy.Threshold, policy.Keys)
	if err != nil || policy.Format != rebuilt.Format || policy.Version != rebuilt.Version ||
		policy.Algorithm != rebuilt.Algorithm || policy.PolicyID != rebuilt.PolicyID {
		return TrustTransitionApprovalPolicy{}, errors.New("audit trust transition approval policy is invalid")
	}
	return rebuilt, nil
}

func inspectTrustTransitionApprovalTarget(data []byte) (TrustTransitionVerification, TrustBundle, TrustBundle, error) {
	artifact, err := parseTrustTransitionArtifact(data)
	if err != nil {
		return TrustTransitionVerification{}, TrustBundle{}, TrustBundle{}, err
	}
	envelope, err := decodeCanonicalTransitionEnvelope(artifact.Authorization)
	if err != nil {
		return TrustTransitionVerification{}, TrustBundle{}, TrustBundle{}, err
	}
	_, current, candidate, err := parseTrustTransitionDocument(envelope.Payload)
	if err != nil {
		return TrustTransitionVerification{}, TrustBundle{}, TrustBundle{}, err
	}
	target, _, err := VerifyTrustTransition(data, TrustSet{
		SourceFormat: TrustBundleFormat, KeySetID: current.KeySetID, Keys: current.Keys,
	})
	return target, current, candidate, err
}

func validateApprovalPolicyIndependence(policy TrustTransitionApprovalPolicy, current, candidate TrustBundle) error {
	transitionKeys := make(map[string]struct{}, len(current.Keys)+len(candidate.Keys))
	for _, key := range current.Keys {
		transitionKeys[key.KeyID] = struct{}{}
	}
	for _, key := range candidate.Keys {
		transitionKeys[key.KeyID] = struct{}{}
	}
	for _, key := range policy.Keys {
		if _, overlaps := transitionKeys[key.KeyID]; overlaps {
			return errors.New("audit trust transition approval policy must be key-disjoint from current and candidate evidence trust")
		}
	}
	return nil
}

func approvalPayloadForTarget(target TrustTransitionVerification, policyID, approverKeyID string) trustTransitionApprovalPayload {
	return trustTransitionApprovalPayload{
		Format: TrustTransitionApprovalPayload, Version: TrustTransitionApprovalVersion,
		PolicyID: policyID, TransitionFileSHA256: target.FileSHA256, LineageID: target.LineageID,
		Revision: target.Revision, Reason: target.Reason, CurrentKeySetID: target.CurrentKeySetID,
		CandidateKeySetID: target.CandidateKeySetID, ApproverKeyID: approverKeyID,
	}
}

func parseTrustTransitionApproval(data []byte) ([]byte, trustTransitionApprovalPayload, []byte, error) {
	if len(data) < 1 || len(data) > MaxTrustTransitionApprovalBytes || !utf8.Valid(data) {
		return nil, trustTransitionApprovalPayload{}, nil, errors.New("audit trust transition approval size or UTF-8 is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return nil, trustTransitionApprovalPayload{}, nil, err
	}
	var envelope trustTransitionApprovalEnvelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return nil, trustTransitionApprovalPayload{}, nil, errors.New("decode audit trust transition approval")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, trustTransitionApprovalPayload{}, nil, errors.New("audit trust transition approval must contain one document")
	}
	canonical, err := json.Marshal(envelope)
	if err != nil {
		return nil, trustTransitionApprovalPayload{}, nil, errors.New("encode parsed audit trust transition approval")
	}
	canonical = append(canonical, '\n')
	if !bytes.Equal(data, canonical) || envelope.Format != TrustTransitionApprovalFormat ||
		envelope.Version != TrustTransitionApprovalVersion || envelope.Algorithm != SignatureAlgorithm {
		return nil, trustTransitionApprovalPayload{}, nil, errors.New("audit trust transition approval is invalid or not canonical")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
	if err != nil || base64.RawURLEncoding.EncodeToString(payloadBytes) != envelope.Payload || len(payloadBytes) > MaxTrustTransitionApprovalBytes {
		return nil, trustTransitionApprovalPayload{}, nil, errors.New("audit trust transition approval payload encoding is invalid")
	}
	signature, err := base64.RawURLEncoding.DecodeString(envelope.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(signature) != envelope.Signature {
		return nil, trustTransitionApprovalPayload{}, nil, errors.New("audit trust transition approval signature encoding is invalid")
	}
	if err := rejectAmbiguousJSON(payloadBytes); err != nil {
		return nil, trustTransitionApprovalPayload{}, nil, err
	}
	var payload trustTransitionApprovalPayload
	payloadDecoder := json.NewDecoder(bytes.NewReader(payloadBytes))
	payloadDecoder.DisallowUnknownFields()
	if err := payloadDecoder.Decode(&payload); err != nil {
		return nil, trustTransitionApprovalPayload{}, nil, errors.New("decode audit trust transition approval payload")
	}
	if err := payloadDecoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, trustTransitionApprovalPayload{}, nil, errors.New("audit trust transition approval payload must contain one document")
	}
	canonicalPayload, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(payloadBytes, canonicalPayload) || payload.Format != TrustTransitionApprovalPayload ||
		payload.Version != TrustTransitionApprovalVersion || !validTrustTransitionApprovalPolicyID(payload.PolicyID) ||
		!validLowerHexSHA256(payload.TransitionFileSHA256) || !validTrustTransitionLineageID(payload.LineageID) ||
		payload.Revision < 1 || !validTrustTransitionReason(payload.Reason) || !validTrustKeySetID(payload.CurrentKeySetID) ||
		!validTrustKeySetID(payload.CandidateKeySetID) || !validTrustKeyID(payload.ApproverKeyID) {
		return nil, trustTransitionApprovalPayload{}, nil, errors.New("audit trust transition approval payload is invalid or not canonical")
	}
	return payloadBytes, payload, signature, nil
}

func trustTransitionApprovalSigningMessage(payload []byte) []byte {
	message := make([]byte, 0, len(trustTransitionApprovalSigningDomain)+len(payload))
	message = append(message, trustTransitionApprovalSigningDomain...)
	return append(message, payload...)
}

func validTrustTransitionApprovalPolicyID(value string) bool {
	const prefix = "approval-policy-sha256-"
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, prefix))
	return err == nil && len(decoded) == sha256.Size && prefix+base64.RawURLEncoding.EncodeToString(decoded) == value
}

func validTrustTransitionReason(value string) bool {
	return value == TrustTransitionRotation || value == TrustTransitionRetirement || value == TrustTransitionEmergency
}

func validTrustKeySetID(value string) bool {
	const prefix = "sha256-"
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, prefix))
	return err == nil && len(decoded) == sha256.Size && prefix+base64.RawURLEncoding.EncodeToString(decoded) == value
}

func validTrustKeyID(value string) bool {
	const prefix = "ed25519-"
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, prefix))
	return err == nil && len(decoded) == sha256.Size && prefix+base64.RawURLEncoding.EncodeToString(decoded) == value
}

func writeTrustTransitionPublicFile(path string, data []byte, label string) error {
	if path == "" || path != filepath.Clean(path) || path == "." || len(data) < 1 || len(data) > MaxTrustTransitionApprovalBytes {
		return fmt.Errorf("%s output path or size is invalid", label)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("create %s: %w", label, err)
	}
	remove := true
	defer func() {
		_ = file.Close()
		if remove {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("write %s: %w", label, err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", label, err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close %s: %w", label, err)
	}
	if err := syncParentDirectory(path); err != nil {
		return err
	}
	remove = false
	return nil
}

func readTrustTransitionApprovalPublicFile(path, label string) ([]byte, error) {
	if path == "" || path != filepath.Clean(path) || path == "." {
		return nil, fmt.Errorf("%s path must be non-empty and clean", label)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", label, err)
	}
	if !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > MaxTrustTransitionApprovalBytes {
		return nil, fmt.Errorf("%s path must be a bounded regular file, not a symlink", label)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", label, err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("%s changed while opening", label)
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxTrustTransitionApprovalBytes+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, fmt.Errorf("%s changed or failed while it was read", label)
	}
	return data, nil
}

func readTrustTransitionApprovalDirectory(path string) ([][]byte, error) {
	if path == "" || path != filepath.Clean(path) || path == "." {
		return nil, errors.New("audit trust transition approval directory must be non-empty and clean")
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect audit trust transition approval directory: %w", err)
	}
	if !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("audit trust transition approval path must be a directory, not a symlink")
	}
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) < 1 || len(entries) > MaxTrustTransitionApprovalFiles {
		return nil, errors.New("audit trust transition approval directory entry count is invalid")
	}
	names := make([]string, len(entries))
	files := make([][]byte, 0, len(entries))
	for index, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil, errors.New("audit trust transition approval directory contains a non-regular entry")
		}
		names[index] = entry.Name()
		data, readErr := readTrustTransitionApprovalPublicFile(filepath.Join(path, entry.Name()), "audit trust transition approval")
		if readErr != nil {
			return nil, readErr
		}
		files = append(files, data)
	}
	after, err := os.Lstat(path)
	if err != nil || !after.IsDir() || !os.SameFile(before, after) {
		return nil, errors.New("audit trust transition approval directory changed while it was read")
	}
	afterEntries, err := os.ReadDir(path)
	if err != nil || len(afterEntries) != len(names) {
		return nil, errors.New("audit trust transition approval directory changed while it was read")
	}
	for index, entry := range afterEntries {
		if entry.Name() != names[index] {
			return nil, errors.New("audit trust transition approval directory changed while it was read")
		}
	}
	return files, nil
}
