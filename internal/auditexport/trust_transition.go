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
	TrustTransitionFormat        = "openfield-audit-trust-transition"
	TrustTransitionVersion       = 1
	TrustTransitionStatement     = "openfield-audit-trust-transition-statement"
	TrustTransitionChainFormat   = "openfield-audit-trust-transition-chain-verification"
	TrustTransitionChainVersion  = 1
	TrustTransitionRotation      = "rotation-overlap"
	TrustTransitionRetirement    = "planned-retirement"
	TrustTransitionEmergency     = "emergency-removal"
	MaxTrustTransitionBytes      = 256 * 1024
	MaxTrustTransitionChainItems = 128
	trustTransitionLineageDomain = "openfield-audit-trust-transition-lineage-v1\x00"
	trustTransitionChainDomain   = "openfield-audit-trust-transition-chain-v1\x00"
)

type TrustTransitionDocument struct {
	Format                       string      `json:"format"`
	Version                      int         `json:"version"`
	LineageID                    string      `json:"lineageId"`
	Revision                     int         `json:"revision"`
	PreviousTransitionFileSHA256 string      `json:"previousTransitionFileSha256,omitempty"`
	Reason                       string      `json:"reason"`
	Current                      TrustBundle `json:"current"`
	Candidate                    TrustBundle `json:"candidate"`
	AddedKeyIDs                  []string    `json:"addedKeyIds"`
	RetainedKeyIDs               []string    `json:"retainedKeyIds"`
	RemovedKeyIDs                []string    `json:"removedKeyIds"`
}

type trustTransitionArtifact struct {
	Format        string          `json:"format"`
	Version       int             `json:"version"`
	Authorization json.RawMessage `json:"authorization"`
	Acceptance    json.RawMessage `json:"acceptance"`
}

type TrustTransitionVerification struct {
	Format                       string   `json:"format"`
	Version                      int      `json:"version"`
	LineageID                    string   `json:"lineageId"`
	Revision                     int      `json:"revision"`
	PreviousTransitionFileSHA256 string   `json:"previousTransitionFileSha256,omitempty"`
	Reason                       string   `json:"reason"`
	CurrentKeySetID              string   `json:"currentKeySetId"`
	CandidateKeySetID            string   `json:"candidateKeySetId"`
	AddedKeyIDs                  []string `json:"addedKeyIds"`
	RetainedKeyIDs               []string `json:"retainedKeyIds"`
	RemovedKeyIDs                []string `json:"removedKeyIds"`
	AuthorizationSigningKeyID    string   `json:"authorizationSigningKeyId"`
	AcceptanceSigningKeyID       string   `json:"acceptanceSigningKeyId"`
	StatementSHA256              string   `json:"statementSha256"`
	FileSHA256                   string   `json:"fileSha256"`
	AuthorizationVerified        bool     `json:"authorizationVerified"`
	AcceptanceVerified           bool     `json:"acceptanceVerified"`
}

type TrustTransitionChainSummary struct {
	Format                string `json:"format"`
	Version               int    `json:"version"`
	LineageID             string `json:"lineageId"`
	TransitionCount       int    `json:"transitionCount"`
	LastRevision          int    `json:"lastRevision"`
	InitialKeySetID       string `json:"initialKeySetId"`
	FinalKeySetID         string `json:"finalKeySetId"`
	FinalTrustedKeyCount  int    `json:"finalTrustedKeyCount"`
	ChainSHA256           string `json:"chainSha256"`
	ContinuityVerified    bool   `json:"continuityVerified"`
	AuthorizationVerified bool   `json:"authorizationVerified"`
	AcceptanceVerified    bool   `json:"acceptanceVerified"`
}

// BuildTrustTransition creates a public artifact containing two independent
// signatures over one exact statement: a current-set authorization and a
// candidate-set acceptance. It does not assign trustworthy time or adoption.
func BuildTrustTransition(current, candidate TrustSet, reason string, revision int, lineageID,
	previousFileSHA256 string, authorizer, accepter *Signer) ([]byte, TrustTransitionVerification, error) {
	currentBundle, err := normalizedTrustSet(current)
	if err != nil {
		return nil, TrustTransitionVerification{}, fmt.Errorf("current audit trust set: %w", err)
	}
	candidateBundle, err := normalizedTrustSet(candidate)
	if err != nil {
		return nil, TrustTransitionVerification{}, fmt.Errorf("candidate audit trust set: %w", err)
	}
	diff, err := DiffTrustKeys(currentBundle.Keys, candidateBundle.Keys)
	if err != nil || !diff.Changed {
		return nil, TrustTransitionVerification{}, errors.New("audit trust transition requires two different valid sets")
	}
	if revision == 1 {
		expected := trustTransitionLineageID(currentBundle.KeySetID)
		if lineageID == "" {
			lineageID = expected
		}
		if lineageID != expected || previousFileSHA256 != "" {
			return nil, TrustTransitionVerification{}, errors.New("first audit trust transition lineage or predecessor is invalid")
		}
	} else if revision < 2 || !validTrustTransitionLineageID(lineageID) || !validLowerHexSHA256(previousFileSHA256) {
		return nil, TrustTransitionVerification{}, errors.New("continued audit trust transition metadata is invalid")
	}
	document := TrustTransitionDocument{
		Format: TrustTransitionStatement, Version: TrustTransitionVersion,
		LineageID: lineageID, Revision: revision, PreviousTransitionFileSHA256: previousFileSHA256,
		Reason: reason, Current: currentBundle, Candidate: candidateBundle,
		AddedKeyIDs: diff.AddedKeyIDs, RetainedKeyIDs: diff.RetainedKeyIDs, RemovedKeyIDs: diff.RemovedKeyIDs,
	}
	if err := validateTrustTransitionDocument(document); err != nil {
		return nil, TrustTransitionVerification{}, err
	}
	if authorizer == nil || !validTrustTransitionAuthorizer(document, authorizer.KeyID()) {
		return nil, TrustTransitionVerification{}, errors.New("audit trust transition authorizer does not satisfy the current role")
	}
	if accepter == nil || !validTrustTransitionAccepter(document, accepter.KeyID()) {
		return nil, TrustTransitionVerification{}, errors.New("audit trust transition accepter does not satisfy the candidate role")
	}
	payload, err := json.Marshal(document)
	if err != nil {
		return nil, TrustTransitionVerification{}, fmt.Errorf("encode audit trust transition statement: %w", err)
	}
	authorization, err := authorizer.Wrap(payload)
	if err != nil {
		return nil, TrustTransitionVerification{}, errors.New("sign audit trust transition authorization")
	}
	acceptance, err := accepter.Wrap(payload)
	if err != nil {
		return nil, TrustTransitionVerification{}, errors.New("sign audit trust transition acceptance")
	}
	authorization, err = canonicalTransitionEnvelope(authorization)
	if err != nil {
		return nil, TrustTransitionVerification{}, err
	}
	acceptance, err = canonicalTransitionEnvelope(acceptance)
	if err != nil {
		return nil, TrustTransitionVerification{}, err
	}
	artifact := trustTransitionArtifact{
		Format: TrustTransitionFormat, Version: TrustTransitionVersion,
		Authorization: authorization, Acceptance: acceptance,
	}
	data, err := json.Marshal(artifact)
	if err != nil {
		return nil, TrustTransitionVerification{}, fmt.Errorf("encode audit trust transition: %w", err)
	}
	data = append(data, '\n')
	if len(data) > MaxTrustTransitionBytes {
		return nil, TrustTransitionVerification{}, errors.New("audit trust transition exceeds size limit")
	}
	verification, _, err := VerifyTrustTransition(data, current)
	if err != nil {
		return nil, TrustTransitionVerification{}, errors.New("self-verify audit trust transition")
	}
	return data, verification, nil
}

// VerifyTrustTransition requires an independently supplied current trust set,
// authenticates both signatures, and returns the exact candidate set.
func VerifyTrustTransition(data []byte, current TrustSet) (TrustTransitionVerification, TrustSet, error) {
	currentBundle, err := normalizedTrustSet(current)
	if err != nil {
		return TrustTransitionVerification{}, TrustSet{}, fmt.Errorf("current audit trust set: %w", err)
	}
	artifact, err := parseTrustTransitionArtifact(data)
	if err != nil {
		return TrustTransitionVerification{}, TrustSet{}, err
	}
	authorization, err := VerifySignedPayload(artifact.Authorization, currentBundle.Keys)
	if err != nil {
		return TrustTransitionVerification{}, TrustSet{}, errors.New("verify audit trust transition authorization")
	}
	document, currentEmbedded, candidateBundle, err := parseTrustTransitionDocument(authorization.Payload)
	if err != nil {
		return TrustTransitionVerification{}, TrustSet{}, err
	}
	if currentEmbedded.KeySetID != currentBundle.KeySetID {
		return TrustTransitionVerification{}, TrustSet{}, errors.New("audit trust transition current set does not match independently supplied trust")
	}
	acceptance, err := VerifySignedPayload(artifact.Acceptance, candidateBundle.Keys)
	if err != nil {
		return TrustTransitionVerification{}, TrustSet{}, errors.New("verify audit trust transition acceptance")
	}
	if !bytes.Equal(authorization.Payload, acceptance.Payload) {
		return TrustTransitionVerification{}, TrustSet{}, errors.New("audit trust transition signatures cover different statements")
	}
	if !validTrustTransitionAuthorizer(document, authorization.SignatureKeyID) {
		return TrustTransitionVerification{}, TrustSet{}, errors.New("audit trust transition authorization signer has the wrong role")
	}
	if !validTrustTransitionAccepter(document, acceptance.SignatureKeyID) {
		return TrustTransitionVerification{}, TrustSet{}, errors.New("audit trust transition acceptance signer has the wrong role")
	}
	statementDigest := sha256.Sum256(authorization.Payload)
	fileDigest := sha256.Sum256(data)
	verification := TrustTransitionVerification{
		Format: TrustTransitionFormat, Version: TrustTransitionVersion,
		LineageID: document.LineageID, Revision: document.Revision,
		PreviousTransitionFileSHA256: document.PreviousTransitionFileSHA256, Reason: document.Reason,
		CurrentKeySetID: currentBundle.KeySetID, CandidateKeySetID: candidateBundle.KeySetID,
		AddedKeyIDs:               append([]string(nil), document.AddedKeyIDs...),
		RetainedKeyIDs:            append([]string(nil), document.RetainedKeyIDs...),
		RemovedKeyIDs:             append([]string(nil), document.RemovedKeyIDs...),
		AuthorizationSigningKeyID: authorization.SignatureKeyID,
		AcceptanceSigningKeyID:    acceptance.SignatureKeyID,
		StatementSHA256:           hex.EncodeToString(statementDigest[:]), FileSHA256: hex.EncodeToString(fileDigest[:]),
		AuthorizationVerified: true, AcceptanceVerified: true,
	}
	return verification, TrustSet{
		SourceFormat: TrustBundleFormat, KeySetID: candidateBundle.KeySetID,
		Keys: append([]TrustKey(nil), candidateBundle.Keys...),
	}, nil
}

// InspectTrustTransition verifies an artifact against its embedded current
// set. This is useful for linking a new artifact, but does not independently
// establish the embedded set as trusted.
func InspectTrustTransition(data []byte) (TrustTransitionVerification, TrustSet, error) {
	artifact, err := parseTrustTransitionArtifact(data)
	if err != nil {
		return TrustTransitionVerification{}, TrustSet{}, err
	}
	envelope, err := decodeCanonicalTransitionEnvelope(artifact.Authorization)
	if err != nil {
		return TrustTransitionVerification{}, TrustSet{}, err
	}
	document, current, _, err := parseTrustTransitionDocument(envelope.Payload)
	if err != nil {
		return TrustTransitionVerification{}, TrustSet{}, err
	}
	_ = document
	return VerifyTrustTransition(data, TrustSet{
		SourceFormat: TrustBundleFormat, KeySetID: current.KeySetID, Keys: current.Keys,
	})
}

func VerifyTrustTransitionDirectory(path string, initial TrustSet) (TrustTransitionChainSummary, TrustSet, error) {
	files, err := readTrustTransitionDirectory(path)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, err
	}
	summary, final, _, err := verifyTrustTransitionFiles(files, initial)
	return summary, final, err
}

func verifyTrustTransitionFiles(files [][]byte, initial TrustSet) (TrustTransitionChainSummary, TrustSet,
	[]TrustTransitionVerification, error) {
	initialBundle, err := normalizedTrustSet(initial)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, nil, fmt.Errorf("initial audit trust set: %w", err)
	}
	type pendingTransition struct {
		data     []byte
		document TrustTransitionDocument
	}
	pending := make([]pendingTransition, 0, len(files))
	for _, data := range files {
		artifact, parseErr := parseTrustTransitionArtifact(data)
		if parseErr != nil {
			return TrustTransitionChainSummary{}, TrustSet{}, nil, parseErr
		}
		envelope, parseErr := decodeCanonicalTransitionEnvelope(artifact.Authorization)
		if parseErr != nil {
			return TrustTransitionChainSummary{}, TrustSet{}, nil, parseErr
		}
		document, _, _, parseErr := parseTrustTransitionDocument(envelope.Payload)
		if parseErr != nil {
			return TrustTransitionChainSummary{}, TrustSet{}, nil, parseErr
		}
		pending = append(pending, pendingTransition{data: data, document: document})
	}
	sort.Slice(pending, func(left, right int) bool { return pending[left].document.Revision < pending[right].document.Revision })
	current := TrustSet{SourceFormat: TrustBundleFormat, KeySetID: initialBundle.KeySetID, Keys: initialBundle.Keys}
	expectedRevision := 1
	expectedPrevious := ""
	lineageID := trustTransitionLineageID(initialBundle.KeySetID)
	fileDigests := make([]string, 0, len(pending))
	verifications := make([]TrustTransitionVerification, 0, len(pending))
	for _, item := range pending {
		if item.document.Revision != expectedRevision || item.document.LineageID != lineageID ||
			item.document.PreviousTransitionFileSHA256 != expectedPrevious {
			return TrustTransitionChainSummary{}, TrustSet{}, nil, errors.New("audit trust transition chain continuity is invalid")
		}
		verification, candidate, verifyErr := VerifyTrustTransition(item.data, current)
		if verifyErr != nil {
			return TrustTransitionChainSummary{}, TrustSet{}, nil, verifyErr
		}
		fileDigests = append(fileDigests, verification.FileSHA256)
		verifications = append(verifications, verification)
		expectedPrevious = verification.FileSHA256
		expectedRevision++
		current = candidate
	}
	digestInput, err := json.Marshal(fileDigests)
	if err != nil {
		return TrustTransitionChainSummary{}, TrustSet{}, nil, errors.New("encode audit trust transition chain digest")
	}
	chainDigest := sha256.Sum256(append([]byte(trustTransitionChainDomain), digestInput...))
	return TrustTransitionChainSummary{
		Format: TrustTransitionChainFormat, Version: TrustTransitionChainVersion,
		LineageID: lineageID, TransitionCount: len(pending), LastRevision: len(pending),
		InitialKeySetID: initialBundle.KeySetID, FinalKeySetID: current.KeySetID,
		FinalTrustedKeyCount: len(current.Keys), ChainSHA256: "sha256-" + hex.EncodeToString(chainDigest[:]),
		ContinuityVerified: true, AuthorizationVerified: true, AcceptanceVerified: true,
	}, current, verifications, nil
}

func SaveTrustTransition(path string, data []byte) error {
	if path == "" || path != filepath.Clean(path) || path == "." {
		return errors.New("audit trust transition output must be a non-empty clean path")
	}
	if _, _, err := InspectTrustTransition(data); err != nil {
		return errors.New("audit trust transition output is invalid")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("create audit trust transition: %w", err)
	}
	remove := true
	defer func() {
		_ = file.Close()
		if remove {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("write audit trust transition: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync audit trust transition: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close audit trust transition: %w", err)
	}
	if err := syncParentDirectory(path); err != nil {
		return err
	}
	remove = false
	return nil
}

func ReadTrustTransitionFile(path string) ([]byte, error) {
	return readStrictTrustTransitionFile(path)
}

func parseTrustTransitionArtifact(data []byte) (trustTransitionArtifact, error) {
	if len(data) < 1 || len(data) > MaxTrustTransitionBytes || !utf8.Valid(data) {
		return trustTransitionArtifact{}, errors.New("audit trust transition size or UTF-8 is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return trustTransitionArtifact{}, err
	}
	var artifact trustTransitionArtifact
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&artifact); err != nil {
		return trustTransitionArtifact{}, fmt.Errorf("decode audit trust transition: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return trustTransitionArtifact{}, errors.New("audit trust transition must contain exactly one JSON document")
	}
	if artifact.Format != TrustTransitionFormat || artifact.Version != TrustTransitionVersion ||
		len(artifact.Authorization) == 0 || len(artifact.Acceptance) == 0 {
		return trustTransitionArtifact{}, errors.New("audit trust transition metadata is invalid")
	}
	authorization, err := canonicalTransitionEnvelope(artifact.Authorization)
	if err != nil || !bytes.Equal(artifact.Authorization, authorization) {
		return trustTransitionArtifact{}, errors.New("audit trust transition authorization is not canonical")
	}
	acceptance, err := canonicalTransitionEnvelope(artifact.Acceptance)
	if err != nil || !bytes.Equal(artifact.Acceptance, acceptance) {
		return trustTransitionArtifact{}, errors.New("audit trust transition acceptance is not canonical")
	}
	canonical, err := json.Marshal(artifact)
	if err != nil {
		return trustTransitionArtifact{}, errors.New("encode parsed audit trust transition")
	}
	canonical = append(canonical, '\n')
	if !bytes.Equal(data, canonical) {
		return trustTransitionArtifact{}, errors.New("audit trust transition is not canonical")
	}
	return artifact, nil
}

func canonicalTransitionEnvelope(data []byte) ([]byte, error) {
	envelope, err := decodeCanonicalTransitionEnvelope(data)
	if err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(envelope)
	if err != nil {
		return nil, errors.New("encode audit trust transition signed envelope")
	}
	return canonical, nil
}

func decodeCanonicalTransitionEnvelope(data []byte) (signedEnvelope, error) {
	if len(data) == 0 || len(data) > MaxBytes || !utf8.Valid(data) {
		return signedEnvelope{}, errors.New("audit trust transition signed envelope is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return signedEnvelope{}, err
	}
	var envelope signedEnvelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return signedEnvelope{}, errors.New("decode audit trust transition signed envelope")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return signedEnvelope{}, errors.New("audit trust transition signed envelope must contain one document")
	}
	if envelope.Format != SignedFormat || envelope.Version != SignedVersion || len(envelope.Payload) == 0 {
		return signedEnvelope{}, errors.New("audit trust transition signed envelope metadata is invalid")
	}
	return envelope, nil
}

func parseTrustTransitionDocument(data []byte) (TrustTransitionDocument, TrustBundle, TrustBundle, error) {
	if len(data) == 0 || !utf8.Valid(data) {
		return TrustTransitionDocument{}, TrustBundle{}, TrustBundle{}, errors.New("audit trust transition statement is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return TrustTransitionDocument{}, TrustBundle{}, TrustBundle{}, err
	}
	var document TrustTransitionDocument
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return TrustTransitionDocument{}, TrustBundle{}, TrustBundle{}, errors.New("decode audit trust transition statement")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return TrustTransitionDocument{}, TrustBundle{}, TrustBundle{}, errors.New("audit trust transition statement must contain one document")
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(data, canonical) {
		return TrustTransitionDocument{}, TrustBundle{}, TrustBundle{}, errors.New("audit trust transition statement is not canonical")
	}
	current, err := parsedEmbeddedTrustBundle(document.Current)
	if err != nil {
		return TrustTransitionDocument{}, TrustBundle{}, TrustBundle{}, errors.New("audit trust transition current bundle is invalid")
	}
	candidate, err := parsedEmbeddedTrustBundle(document.Candidate)
	if err != nil {
		return TrustTransitionDocument{}, TrustBundle{}, TrustBundle{}, errors.New("audit trust transition candidate bundle is invalid")
	}
	document.Current, document.Candidate = current, candidate
	if err := validateTrustTransitionDocument(document); err != nil {
		return TrustTransitionDocument{}, TrustBundle{}, TrustBundle{}, err
	}
	return document, current, candidate, nil
}

func validateTrustTransitionDocument(document TrustTransitionDocument) error {
	if document.Format != TrustTransitionStatement || document.Version != TrustTransitionVersion ||
		document.Revision < 1 || !validTrustTransitionLineageID(document.LineageID) {
		return errors.New("audit trust transition statement metadata is invalid")
	}
	if document.Revision == 1 {
		if document.PreviousTransitionFileSHA256 != "" || document.LineageID != trustTransitionLineageID(document.Current.KeySetID) {
			return errors.New("first audit trust transition statement is not rooted in its current set")
		}
	} else if !validLowerHexSHA256(document.PreviousTransitionFileSHA256) {
		return errors.New("audit trust transition predecessor is invalid")
	}
	diff, err := DiffTrustKeys(document.Current.Keys, document.Candidate.Keys)
	if err != nil || !diff.Changed || diff.CurrentKeySetID != document.Current.KeySetID ||
		diff.CandidateKeySetID != document.Candidate.KeySetID || !equalStrings(diff.AddedKeyIDs, document.AddedKeyIDs) ||
		!equalStrings(diff.RetainedKeyIDs, document.RetainedKeyIDs) || !equalStrings(diff.RemovedKeyIDs, document.RemovedKeyIDs) {
		return errors.New("audit trust transition diff does not match its bundles")
	}
	switch document.Reason {
	case TrustTransitionRotation:
		if len(document.AddedKeyIDs) < 1 || len(document.RemovedKeyIDs) != 0 {
			return errors.New("rotation-overlap must only add one or more keys")
		}
	case TrustTransitionRetirement, TrustTransitionEmergency:
		if len(document.AddedKeyIDs) != 0 || len(document.RemovedKeyIDs) < 1 || len(document.RetainedKeyIDs) < 1 {
			return errors.New("trust key removal must retain at least one existing key and add none")
		}
	default:
		return errors.New("audit trust transition reason is invalid")
	}
	return nil
}

func normalizedTrustSet(set TrustSet) (TrustBundle, error) {
	bundle, err := NewTrustBundle(set.Keys)
	if err != nil {
		return TrustBundle{}, err
	}
	if set.KeySetID != "" && set.KeySetID != bundle.KeySetID {
		return TrustBundle{}, errors.New("audit trust set ID does not match its keys")
	}
	return bundle, nil
}

func parsedEmbeddedTrustBundle(bundle TrustBundle) (TrustBundle, error) {
	data, err := json.Marshal(bundle)
	if err != nil {
		return TrustBundle{}, err
	}
	return ParseTrustBundle(append(data, '\n'))
}

func validTrustTransitionAccepter(document TrustTransitionDocument, keyID string) bool {
	if document.Reason == TrustTransitionRotation {
		return containsString(document.AddedKeyIDs, keyID)
	}
	return containsString(document.RetainedKeyIDs, keyID)
}

func validTrustTransitionAuthorizer(document TrustTransitionDocument, keyID string) bool {
	if document.Reason == TrustTransitionRotation {
		return containsString(bundleKeyIDs(document.Current), keyID)
	}
	return containsString(document.RetainedKeyIDs, keyID)
}

func bundleKeyIDs(bundle TrustBundle) []string {
	result := make([]string, len(bundle.Keys))
	for index, key := range bundle.Keys {
		result[index] = key.KeyID
	}
	return result
}

func containsString(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func trustTransitionLineageID(initialKeySetID string) string {
	digest := sha256.Sum256(append([]byte(trustTransitionLineageDomain), []byte(initialKeySetID)...))
	return "lineage-sha256-" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func validTrustTransitionLineageID(value string) bool {
	const prefix = "lineage-sha256-"
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, prefix))
	return err == nil && len(decoded) == sha256.Size && prefix+base64.RawURLEncoding.EncodeToString(decoded) == value
}

func validLowerHexSHA256(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == value
}

func readStrictTrustTransitionFile(path string) ([]byte, error) {
	if path == "" || path != filepath.Clean(path) || path == "." {
		return nil, errors.New("audit trust transition path must be a non-empty clean path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect audit trust transition: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("audit trust transition path must be a regular file, not a symlink")
	}
	if info.Size() <= 0 || info.Size() > MaxTrustTransitionBytes {
		return nil, errors.New("audit trust transition file size is invalid")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open audit trust transition: %w", err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errors.New("audit trust transition changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxTrustTransitionBytes+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, errors.New("audit trust transition changed or failed while it was read")
	}
	return data, nil
}

func readTrustTransitionDirectory(path string) ([][]byte, error) {
	if path == "" || path != filepath.Clean(path) || path == "." {
		return nil, errors.New("audit trust transition directory must be a non-empty clean path")
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("inspect audit trust transition directory: %w", err)
	}
	if !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("audit trust transition path must be a directory, not a symlink")
	}
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) < 1 || len(entries) > MaxTrustTransitionChainItems {
		return nil, errors.New("audit trust transition directory entry count is invalid")
	}
	names := make([]string, len(entries))
	files := make([][]byte, 0, len(entries))
	for index, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil, errors.New("audit trust transition directory contains a non-regular entry")
		}
		names[index] = entry.Name()
		data, readErr := readStrictTrustTransitionFile(filepath.Join(path, entry.Name()))
		if readErr != nil {
			return nil, readErr
		}
		files = append(files, data)
	}
	after, err := os.Lstat(path)
	if err != nil || !after.IsDir() || !os.SameFile(before, after) {
		return nil, errors.New("audit trust transition directory changed while it was read")
	}
	afterEntries, err := os.ReadDir(path)
	if err != nil || len(afterEntries) != len(names) {
		return nil, errors.New("audit trust transition directory changed while it was read")
	}
	for index, entry := range afterEntries {
		if entry.Name() != names[index] {
			return nil, errors.New("audit trust transition directory changed while it was read")
		}
	}
	return files, nil
}
