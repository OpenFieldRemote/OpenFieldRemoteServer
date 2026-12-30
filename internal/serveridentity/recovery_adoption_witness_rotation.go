package serveridentity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	RecoveryAdoptionWitnessRotationPayloadFormat   = "openfield-server-identity-recovery-adoption-witness-bundle-rotation-payload"
	RecoveryAdoptionWitnessRotationSignatureFormat = "openfield-server-identity-recovery-adoption-witness-bundle-rotation-signature"
	RecoveryAdoptionWitnessRotationEnvelopeFormat  = "openfield-server-identity-recovery-adoption-witness-bundle-rotation"
	RecoveryAdoptionWitnessRotationChainFormat     = "openfield-server-identity-recovery-adoption-witness-bundle-rotation-chain"
	RecoveryAdoptionWitnessRotationVersion         = 1
	RecoveryAdoptionWitnessRotationAuthorize       = "authorize"
	RecoveryAdoptionWitnessRotationAccept          = "accept"
	MaxRecoveryAdoptionWitnessBundleRevision       = 16
	maxRecoveryAdoptionWitnessRotationDraftBytes   = 32 << 10
	maxRecoveryAdoptionWitnessRotationSignature    = 64 << 10
	maxRecoveryAdoptionWitnessRotationBytes        = 96 << 10
	maxRecoveryAdoptionWitnessRotationChainBytes   = 2 << 20
	maxRecoveryAdoptionWitnessRotationLifetime     = 366 * 24 * time.Hour
	recoveryAdoptionWitnessRotationAuthorizeDomain = "openfield/server-identity/recovery-adoption-witness-bundle-rotation/authorize/v1\x00"
	recoveryAdoptionWitnessRotationAcceptDomain    = "openfield/server-identity/recovery-adoption-witness-bundle-rotation/accept/v1\x00"
)

type RecoveryAdoptionWitnessRotationPayload struct {
	Format            string                             `json:"format"`
	Version           int                                `json:"version"`
	Origin            string                             `json:"origin"`
	InstanceLineageID string                             `json:"instanceLineageId"`
	Revision          uint64                             `json:"revision"`
	PreviousBundleID  string                             `json:"previousBundleId"`
	PreviousWitnesses []RecoveryAdoptionWitnessPublicKey `json:"previousWitnesses"`
	BundleID          string                             `json:"bundleId"`
	Witnesses         []RecoveryAdoptionWitnessPublicKey `json:"witnesses"`
	NotBefore         int64                              `json:"notBefore"`
	ExpiresAt         int64                              `json:"expiresAt"`
}

type RecoveryAdoptionWitnessRotationDraft struct {
	RecoveryAdoptionWitnessRotationPayload
	document []byte
	previous *RecoveryAdoptionWitnessBundle
	next     *RecoveryAdoptionWitnessBundle
}

type recoveryAdoptionWitnessRotationSignatureEnvelope struct {
	Format    string `json:"format"`
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	Role      string `json:"role"`
	Payload   string `json:"payload"`
	ViewerID  string `json:"viewerId"`
	KeyID     string `json:"keyId"`
	Signature string `json:"signature"`
}

type RecoveryAdoptionWitnessRotationSignature struct {
	role      string
	viewerID  string
	keyID     string
	signature string
	payload   []byte
	document  []byte
	draft     *RecoveryAdoptionWitnessRotationDraft
}

type recoveryAdoptionWitnessRotationSignatureEntry struct {
	ViewerID  string `json:"viewerId"`
	KeyID     string `json:"keyId"`
	Signature string `json:"signature"`
}

type recoveryAdoptionWitnessRotationEnvelope struct {
	Format                string                                          `json:"format"`
	Version               int                                             `json:"version"`
	Algorithm             string                                          `json:"algorithm"`
	Payload               string                                          `json:"payload"`
	AuthorizingSignatures []recoveryAdoptionWitnessRotationSignatureEntry `json:"authorizingSignatures"`
	AcceptanceSignatures  []recoveryAdoptionWitnessRotationSignatureEntry `json:"acceptanceSignatures"`
}

type recoveryAdoptionWitnessRotationChainFile struct {
	Format      string   `json:"format"`
	Version     int      `json:"version"`
	Algorithm   string   `json:"algorithm"`
	Transitions []string `json:"transitions"`
}

type RecoveryAdoptionWitnessRotation struct {
	RecoveryAdoptionWitnessRotationPayload
	document []byte
}

type RecoveryAdoptionWitnessRotationChain struct {
	origin      string
	lineageID   string
	revision    uint64
	bundleID    string
	witnesses   int
	transitions []RecoveryAdoptionWitnessRotation
}

type RecoveryAdoptionWitnessRotationEvidence struct {
	trustedBundleID string
	trustedRevision uint64
	bundleID        string
	revision        uint64
	origin          string
	lineageID       string
}

func CreateRecoveryAdoptionWitnessRotationDraft(previous, next *RecoveryAdoptionWitnessBundle, origin, lineageID string,
	revision uint64, notBefore, expiresAt time.Time) ([]byte, error) {
	if previous == nil || next == nil || previous.bundleID == next.bundleID || revision < 2 ||
		revision > MaxRecoveryAdoptionWitnessBundleRevision || notBefore.IsZero() || expiresAt.IsZero() ||
		notBefore.Unix() <= 0 || expiresAt.Unix() <= notBefore.Unix() ||
		expiresAt.Unix()-notBefore.Unix() > int64(maxRecoveryAdoptionWitnessRotationLifetime/time.Second) {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation draft context is invalid")
	}
	canonicalOrigin, err := ValidateOrigin(origin)
	if err != nil || canonicalOrigin != origin || !ValidLineageID(lineageID) {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation origin or lineage is invalid")
	}
	payload := RecoveryAdoptionWitnessRotationPayload{
		Format: RecoveryAdoptionWitnessRotationPayloadFormat, Version: RecoveryAdoptionWitnessRotationVersion,
		Origin: canonicalOrigin, InstanceLineageID: lineageID, Revision: revision,
		PreviousBundleID: previous.bundleID, PreviousWitnesses: previous.Witnesses(),
		BundleID: next.bundleID, Witnesses: next.Witnesses(),
		NotBefore: notBefore.UTC().Unix(), ExpiresAt: expiresAt.UTC().Unix(),
	}
	document, err := json.Marshal(payload)
	if err != nil || len(document) > maxRecoveryAdoptionWitnessRotationDraftBytes {
		return nil, errors.New("encode Server identity recovery adoption witness bundle rotation draft failed or exceeded its limit")
	}
	return document, nil
}

func SaveRecoveryAdoptionWitnessRotationDraft(path string, document []byte) (*RecoveryAdoptionWitnessRotationDraft, error) {
	draft, err := parseRecoveryAdoptionWitnessRotationDraft(bytes.TrimSuffix(document, []byte{'\n'}))
	if err != nil {
		return nil, err
	}
	canonical := append([]byte(nil), draft.document...)
	if err := writeExclusive(path, append(canonical, '\n')); err != nil {
		return nil, err
	}
	return draft, nil
}

func LoadRecoveryAdoptionWitnessRotationDraft(path string) (*RecoveryAdoptionWitnessRotationDraft, error) {
	document, err := readOwnerFile(path, maxRecoveryAdoptionWitnessRotationDraftBytes,
		"Server identity recovery adoption witness bundle rotation draft")
	if err != nil {
		return nil, err
	}
	return parseRecoveryAdoptionWitnessRotationDraft(bytes.TrimSuffix(document, []byte{'\n'}))
}

func parseRecoveryAdoptionWitnessRotationDraft(document []byte) (*RecoveryAdoptionWitnessRotationDraft, error) {
	if len(document) == 0 || len(document) > maxRecoveryAdoptionWitnessRotationDraftBytes {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation draft is empty or oversized")
	}
	var payload RecoveryAdoptionWitnessRotationPayload
	if err := decodeStrict(document, &payload); err != nil {
		return nil, fmt.Errorf("decode Server identity recovery adoption witness bundle rotation draft: %w", err)
	}
	canonical, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(canonical, document) || payload.Format != RecoveryAdoptionWitnessRotationPayloadFormat ||
		payload.Version != RecoveryAdoptionWitnessRotationVersion || payload.Revision < 2 ||
		payload.Revision > MaxRecoveryAdoptionWitnessBundleRevision || payload.PreviousBundleID == payload.BundleID ||
		!ValidFingerprint(payload.PreviousBundleID) || !ValidFingerprint(payload.BundleID) ||
		payload.NotBefore <= 0 || payload.ExpiresAt <= payload.NotBefore ||
		payload.ExpiresAt-payload.NotBefore > int64(maxRecoveryAdoptionWitnessRotationLifetime/time.Second) ||
		!ValidLineageID(payload.InstanceLineageID) {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation draft is invalid or not canonical")
	}
	if origin, err := ValidateOrigin(payload.Origin); err != nil || origin != payload.Origin {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation origin is invalid")
	}
	previous, err := newRecoveryAdoptionWitnessBundle(payload.PreviousWitnesses)
	if err != nil || previous.bundleID != payload.PreviousBundleID || !sameRecoveryAdoptionWitnesses(previous.witnesses, payload.PreviousWitnesses) {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation previous policy is invalid")
	}
	next, err := newRecoveryAdoptionWitnessBundle(payload.Witnesses)
	if err != nil || next.bundleID != payload.BundleID || !sameRecoveryAdoptionWitnesses(next.witnesses, payload.Witnesses) {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation next policy is invalid")
	}
	return &RecoveryAdoptionWitnessRotationDraft{RecoveryAdoptionWitnessRotationPayload: payload,
		document: append([]byte(nil), document...), previous: previous, next: next}, nil
}

func CreateRecoveryAdoptionWitnessRotationSignature(draftDocument []byte, role, viewerID, publicKey string,
	privateKey ed25519.PrivateKey) ([]byte, error) {
	draft, err := parseRecoveryAdoptionWitnessRotationDraft(bytes.TrimSuffix(draftDocument, []byte{'\n'}))
	if err != nil {
		return nil, err
	}
	witness, rawPublic, err := validateRecoveryAdoptionWitness(viewerID, publicKey)
	bundle := draft.previous
	if role == RecoveryAdoptionWitnessRotationAccept {
		bundle = draft.next
	} else if role != RecoveryAdoptionWitnessRotationAuthorize {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation signature role is invalid")
	}
	trusted, exists := bundle.public[witness.KeyID]
	if err != nil || !exists || witness.ViewerID != viewerID || !bytes.Equal(trusted, rawPublic) ||
		len(privateKey) != ed25519.PrivateKeySize || !bytes.Equal(rawPublic, privateKey.Public().(ed25519.PublicKey)) {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation signer is not in the selected policy")
	}
	document, err := json.Marshal(recoveryAdoptionWitnessRotationSignatureEnvelope{
		Format: RecoveryAdoptionWitnessRotationSignatureFormat, Version: RecoveryAdoptionWitnessRotationVersion,
		Algorithm: Algorithm, Role: role, Payload: encode(draft.document), ViewerID: witness.ViewerID,
		KeyID: witness.KeyID, Signature: encode(ed25519.Sign(privateKey,
			recoveryAdoptionWitnessRotationSigningPayload(role, draft.document))),
	})
	if err != nil || len(document) > maxRecoveryAdoptionWitnessRotationSignature {
		return nil, errors.New("encode Server identity recovery adoption witness bundle rotation signature failed or exceeded its limit")
	}
	return document, nil
}

func SaveRecoveryAdoptionWitnessRotationSignature(path string, document []byte) (*RecoveryAdoptionWitnessRotationSignature, error) {
	signature, err := parseRecoveryAdoptionWitnessRotationSignature(bytes.TrimSuffix(document, []byte{'\n'}))
	if err != nil {
		return nil, err
	}
	canonical := append([]byte(nil), signature.document...)
	if err := writeExclusive(path, append(canonical, '\n')); err != nil {
		return nil, err
	}
	return signature, nil
}

func LoadRecoveryAdoptionWitnessRotationSignature(path string) (*RecoveryAdoptionWitnessRotationSignature, error) {
	document, err := readOwnerFile(path, maxRecoveryAdoptionWitnessRotationSignature,
		"Server identity recovery adoption witness bundle rotation signature")
	if err != nil {
		return nil, err
	}
	return parseRecoveryAdoptionWitnessRotationSignature(bytes.TrimSuffix(document, []byte{'\n'}))
}

func parseRecoveryAdoptionWitnessRotationSignature(document []byte) (*RecoveryAdoptionWitnessRotationSignature, error) {
	if len(document) == 0 || len(document) > maxRecoveryAdoptionWitnessRotationSignature {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation signature is empty or oversized")
	}
	var envelope recoveryAdoptionWitnessRotationSignatureEnvelope
	if err := decodeStrict(document, &envelope); err != nil {
		return nil, fmt.Errorf("decode Server identity recovery adoption witness bundle rotation signature: %w", err)
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonical, document) || envelope.Format != RecoveryAdoptionWitnessRotationSignatureFormat ||
		envelope.Version != RecoveryAdoptionWitnessRotationVersion || envelope.Algorithm != Algorithm ||
		(envelope.Role != RecoveryAdoptionWitnessRotationAuthorize && envelope.Role != RecoveryAdoptionWitnessRotationAccept) {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation signature is invalid or not canonical")
	}
	payload, err := decodeBounded(envelope.Payload, maxRecoveryAdoptionWitnessRotationDraftBytes,
		"recovery adoption witness bundle rotation signature payload")
	if err != nil {
		return nil, err
	}
	draft, err := parseRecoveryAdoptionWitnessRotationDraft(payload)
	if err != nil {
		return nil, err
	}
	bundle := draft.previous
	if envelope.Role == RecoveryAdoptionWitnessRotationAccept {
		bundle = draft.next
	}
	publicKey, exists := bundle.public[envelope.KeyID]
	witness, rawPublic, witnessErr := validateRecoveryAdoptionWitness(envelope.ViewerID, encode(publicKey))
	signature, signatureErr := decodeExact(envelope.Signature, ed25519.SignatureSize,
		"recovery adoption witness bundle rotation signature")
	if !exists || witnessErr != nil || witness.KeyID != envelope.KeyID || !bytes.Equal(publicKey, rawPublic) ||
		signatureErr != nil || !ed25519.Verify(publicKey,
		recoveryAdoptionWitnessRotationSigningPayload(envelope.Role, payload), signature) {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation signature is invalid")
	}
	return &RecoveryAdoptionWitnessRotationSignature{role: envelope.Role, viewerID: envelope.ViewerID,
		keyID: envelope.KeyID, signature: envelope.Signature, payload: append([]byte(nil), payload...),
		document: append([]byte(nil), document...), draft: draft}, nil
}

func CreateRecoveryAdoptionWitnessRotation(draftDocument []byte, signatures []*RecoveryAdoptionWitnessRotationSignature) ([]byte, error) {
	draft, err := parseRecoveryAdoptionWitnessRotationDraft(bytes.TrimSuffix(draftDocument, []byte{'\n'}))
	if err != nil {
		return nil, err
	}
	authorizing := make([]recoveryAdoptionWitnessRotationSignatureEntry, 0, len(draft.previous.witnesses))
	acceptance := make([]recoveryAdoptionWitnessRotationSignatureEntry, 0, len(draft.next.witnesses))
	seen := make(map[string]struct{}, len(signatures))
	for _, supplied := range signatures {
		if supplied == nil || len(supplied.document) == 0 {
			return nil, errors.New("Server identity recovery adoption witness bundle rotation signature is missing")
		}
		parsed, parseErr := parseRecoveryAdoptionWitnessRotationSignature(supplied.document)
		if parseErr != nil || !bytes.Equal(parsed.payload, draft.document) || parsed.role != supplied.role ||
			parsed.viewerID != supplied.viewerID || parsed.keyID != supplied.keyID || parsed.signature != supplied.signature {
			return nil, errors.New("Server identity recovery adoption witness bundle rotation signature changed after verification")
		}
		key := parsed.role + "\x00" + parsed.keyID
		if _, duplicate := seen[key]; duplicate {
			return nil, errors.New("Server identity recovery adoption witness bundle rotation contains a duplicate signature")
		}
		seen[key] = struct{}{}
		entry := recoveryAdoptionWitnessRotationSignatureEntry{ViewerID: parsed.viewerID, KeyID: parsed.keyID, Signature: parsed.signature}
		if parsed.role == RecoveryAdoptionWitnessRotationAuthorize {
			authorizing = append(authorizing, entry)
		} else {
			acceptance = append(acceptance, entry)
		}
	}
	if len(authorizing) != len(draft.previous.witnesses) || len(acceptance) != len(draft.next.witnesses) {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation requires every old and new witness")
	}
	sort.Slice(authorizing, func(i, j int) bool { return authorizing[i].KeyID < authorizing[j].KeyID })
	sort.Slice(acceptance, func(i, j int) bool { return acceptance[i].KeyID < acceptance[j].KeyID })
	document, err := json.Marshal(recoveryAdoptionWitnessRotationEnvelope{
		Format: RecoveryAdoptionWitnessRotationEnvelopeFormat, Version: RecoveryAdoptionWitnessRotationVersion,
		Algorithm: Algorithm, Payload: encode(draft.document), AuthorizingSignatures: authorizing,
		AcceptanceSignatures: acceptance,
	})
	if err != nil || len(document) > maxRecoveryAdoptionWitnessRotationBytes {
		return nil, errors.New("encode Server identity recovery adoption witness bundle rotation failed or exceeded its limit")
	}
	return document, nil
}

func parseRecoveryAdoptionWitnessRotation(document []byte) (*RecoveryAdoptionWitnessRotation, error) {
	if len(document) == 0 || len(document) > maxRecoveryAdoptionWitnessRotationBytes {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation is empty or oversized")
	}
	var envelope recoveryAdoptionWitnessRotationEnvelope
	if err := decodeStrict(document, &envelope); err != nil {
		return nil, fmt.Errorf("decode Server identity recovery adoption witness bundle rotation: %w", err)
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonical, document) || envelope.Format != RecoveryAdoptionWitnessRotationEnvelopeFormat ||
		envelope.Version != RecoveryAdoptionWitnessRotationVersion || envelope.Algorithm != Algorithm {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation is invalid or not canonical")
	}
	payload, err := decodeBounded(envelope.Payload, maxRecoveryAdoptionWitnessRotationDraftBytes,
		"recovery adoption witness bundle rotation payload")
	if err != nil {
		return nil, err
	}
	draft, err := parseRecoveryAdoptionWitnessRotationDraft(payload)
	if err != nil {
		return nil, err
	}
	if err := verifyRecoveryAdoptionWitnessRotationEntries(draft.previous, envelope.AuthorizingSignatures,
		RecoveryAdoptionWitnessRotationAuthorize, payload); err != nil {
		return nil, err
	}
	if err := verifyRecoveryAdoptionWitnessRotationEntries(draft.next, envelope.AcceptanceSignatures,
		RecoveryAdoptionWitnessRotationAccept, payload); err != nil {
		return nil, err
	}
	return &RecoveryAdoptionWitnessRotation{RecoveryAdoptionWitnessRotationPayload: draft.RecoveryAdoptionWitnessRotationPayload,
		document: append([]byte(nil), document...)}, nil
}

func verifyRecoveryAdoptionWitnessRotationEntries(bundle *RecoveryAdoptionWitnessBundle,
	entries []recoveryAdoptionWitnessRotationSignatureEntry, role string, payload []byte) error {
	if bundle == nil || len(entries) != len(bundle.witnesses) {
		return errors.New("Server identity recovery adoption witness bundle rotation does not contain every required signature")
	}
	seen := make(map[string]struct{}, len(entries))
	previousKeyID := ""
	for _, entry := range entries {
		publicKey, exists := bundle.public[entry.KeyID]
		witness, rawPublic, witnessErr := validateRecoveryAdoptionWitness(entry.ViewerID, encode(publicKey))
		signature, signatureErr := decodeExact(entry.Signature, ed25519.SignatureSize,
			"recovery adoption witness bundle rotation signature")
		if !exists || witnessErr != nil || witness.KeyID != entry.KeyID || !bytes.Equal(publicKey, rawPublic) ||
			previousKeyID >= entry.KeyID || signatureErr != nil || !ed25519.Verify(publicKey,
			recoveryAdoptionWitnessRotationSigningPayload(role, payload), signature) {
			return errors.New("Server identity recovery adoption witness bundle rotation contains an invalid signature")
		}
		if _, duplicate := seen[entry.KeyID]; duplicate {
			return errors.New("Server identity recovery adoption witness bundle rotation contains a duplicate signer")
		}
		seen[entry.KeyID] = struct{}{}
		previousKeyID = entry.KeyID
	}
	return nil
}

func SaveRecoveryAdoptionWitnessRotationChain(path, previousPath string, transition []byte,
	previous, next *RecoveryAdoptionWitnessBundle) (*RecoveryAdoptionWitnessRotationChain, error) {
	if previous == nil || next == nil {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation chain context is invalid")
	}
	parsed, err := parseRecoveryAdoptionWitnessRotation(bytes.TrimSuffix(transition, []byte{'\n'}))
	if err != nil {
		return nil, err
	}
	if parsed.PreviousBundleID != previous.bundleID || parsed.BundleID != next.bundleID {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation does not match the supplied policies")
	}
	encoded := make([]string, 0, MaxRecoveryAdoptionWitnessBundleRevision-1)
	if strings.TrimSpace(previousPath) != "" {
		prior, loadErr := LoadRecoveryAdoptionWitnessRotationChain(previousPath)
		if loadErr != nil {
			return nil, loadErr
		}
		if prior.bundleID != previous.bundleID || parsed.Revision != prior.revision+1 {
			return nil, errors.New("Server identity recovery adoption witness bundle rotation chain does not continue the previous policy")
		}
		for _, item := range prior.transitions {
			encoded = append(encoded, encode(item.document))
		}
	} else if parsed.Revision != 2 {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation chain must begin at revision 2")
	}
	encoded = append(encoded, encode(parsed.document))
	chain, err := validateRecoveryAdoptionWitnessRotationChain(encoded)
	if err != nil {
		return nil, err
	}
	document, err := json.Marshal(recoveryAdoptionWitnessRotationChainFile{
		Format: RecoveryAdoptionWitnessRotationChainFormat, Version: RecoveryAdoptionWitnessRotationVersion,
		Algorithm: Algorithm, Transitions: encoded,
	})
	if err != nil || len(document) > maxRecoveryAdoptionWitnessRotationChainBytes {
		return nil, errors.New("encode Server identity recovery adoption witness bundle rotation chain failed or exceeded its limit")
	}
	if err := writeExclusive(path, append(document, '\n')); err != nil {
		return nil, err
	}
	return chain, nil
}

func LoadRecoveryAdoptionWitnessRotationChain(path string) (*RecoveryAdoptionWitnessRotationChain, error) {
	document, err := readOwnerFile(path, maxRecoveryAdoptionWitnessRotationChainBytes,
		"Server identity recovery adoption witness bundle rotation chain")
	if err != nil {
		return nil, err
	}
	document = bytes.TrimSuffix(document, []byte{'\n'})
	var file recoveryAdoptionWitnessRotationChainFile
	if err := decodeStrict(document, &file); err != nil {
		return nil, fmt.Errorf("decode Server identity recovery adoption witness bundle rotation chain: %w", err)
	}
	canonical, err := json.Marshal(file)
	if err != nil || !bytes.Equal(canonical, document) || file.Format != RecoveryAdoptionWitnessRotationChainFormat ||
		file.Version != RecoveryAdoptionWitnessRotationVersion || file.Algorithm != Algorithm {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation chain is invalid or not canonical")
	}
	return validateRecoveryAdoptionWitnessRotationChain(file.Transitions)
}

func validateRecoveryAdoptionWitnessRotationChain(encoded []string) (*RecoveryAdoptionWitnessRotationChain, error) {
	if len(encoded) == 0 || len(encoded) >= MaxRecoveryAdoptionWitnessBundleRevision {
		return nil, errors.New("Server identity recovery adoption witness bundle rotation chain length is invalid")
	}
	transitions := make([]RecoveryAdoptionWitnessRotation, 0, len(encoded))
	seen := make(map[string]struct{}, len(encoded)+1)
	var origin, lineage, previousID string
	for index, item := range encoded {
		raw, err := decodeBounded(item, maxRecoveryAdoptionWitnessRotationBytes,
			"recovery adoption witness bundle rotation chain transition")
		if err != nil {
			return nil, err
		}
		rotation, err := parseRecoveryAdoptionWitnessRotation(raw)
		if err != nil || encode(raw) != item || rotation.Revision != uint64(index+2) {
			return nil, errors.New("Server identity recovery adoption witness bundle rotation chain is discontinuous")
		}
		if index == 0 {
			origin, lineage, previousID = rotation.Origin, rotation.InstanceLineageID, rotation.PreviousBundleID
			seen[previousID] = struct{}{}
		} else if rotation.Origin != origin || rotation.InstanceLineageID != lineage || rotation.PreviousBundleID != previousID ||
			!sameRecoveryAdoptionWitnesses(rotation.PreviousWitnesses, transitions[index-1].Witnesses) {
			return nil, errors.New("Server identity recovery adoption witness bundle rotation chain changed origin, lineage, or previous policy")
		}
		if _, reused := seen[rotation.BundleID]; reused {
			return nil, errors.New("Server identity recovery adoption witness bundle rotation chain reused a retired policy")
		}
		seen[rotation.BundleID] = struct{}{}
		previousID = rotation.BundleID
		transitions = append(transitions, *rotation)
	}
	last := transitions[len(transitions)-1]
	return &RecoveryAdoptionWitnessRotationChain{origin: origin, lineageID: lineage, revision: last.Revision,
		bundleID: last.BundleID, witnesses: len(last.Witnesses), transitions: transitions}, nil
}

func VerifyRecoveryAdoptionWitnessRotationChain(chain *RecoveryAdoptionWitnessRotationChain,
	trusted, target *RecoveryAdoptionWitnessBundle, expectedTrustedBundleID string, trustedRevision uint64,
	expectedOrigin, expectedLineageID string, now time.Time) (RecoveryAdoptionWitnessRotationEvidence, error) {
	if chain == nil || trusted == nil || target == nil || !ValidFingerprint(expectedTrustedBundleID) ||
		trusted.bundleID != expectedTrustedBundleID || trustedRevision == 0 || trustedRevision >= chain.revision ||
		now.IsZero() || !ValidLineageID(expectedLineageID) || chain.origin != expectedOrigin || chain.lineageID != expectedLineageID {
		return RecoveryAdoptionWitnessRotationEvidence{}, errors.New("Server identity recovery adoption witness bundle rotation verification context is invalid")
	}
	if origin, err := ValidateOrigin(expectedOrigin); err != nil || origin != expectedOrigin {
		return RecoveryAdoptionWitnessRotationEvidence{}, errors.New("Server identity recovery adoption witness bundle rotation expected origin is invalid")
	}
	trustedAtRevision, ok := chain.recoveryAdoptionWitnessBundleAtRevision(trustedRevision)
	if !ok || trustedAtRevision.bundleID != trusted.bundleID || target.bundleID != chain.bundleID {
		return RecoveryAdoptionWitnessRotationEvidence{}, errors.New("Server identity recovery adoption witness bundle rotation does not connect the trusted and target policies")
	}
	for revision := trustedRevision + 1; revision <= chain.revision; revision++ {
		transition := chain.transitions[revision-2]
		if now.Unix() < transition.NotBefore || now.Unix() > transition.ExpiresAt {
			return RecoveryAdoptionWitnessRotationEvidence{}, errors.New("Server identity recovery adoption witness bundle rotation is outside its adoption window")
		}
	}
	return RecoveryAdoptionWitnessRotationEvidence{trustedBundleID: trusted.bundleID, trustedRevision: trustedRevision,
		bundleID: target.bundleID, revision: chain.revision, origin: chain.origin, lineageID: chain.lineageID}, nil
}

func (chain *RecoveryAdoptionWitnessRotationChain) recoveryAdoptionWitnessBundleAtRevision(revision uint64) (*RecoveryAdoptionWitnessBundle, bool) {
	if chain == nil || revision == 0 || revision > chain.revision || len(chain.transitions) == 0 {
		return nil, false
	}
	var witnesses []RecoveryAdoptionWitnessPublicKey
	if revision == 1 {
		witnesses = chain.transitions[0].PreviousWitnesses
	} else {
		witnesses = chain.transitions[revision-2].Witnesses
	}
	bundle, err := newRecoveryAdoptionWitnessBundle(witnesses)
	return bundle, err == nil
}

func recoveryAdoptionWitnessRotationSigningPayload(role string, payload []byte) []byte {
	domain := recoveryAdoptionWitnessRotationAuthorizeDomain
	if role == RecoveryAdoptionWitnessRotationAccept {
		domain = recoveryAdoptionWitnessRotationAcceptDomain
	}
	result := make([]byte, 0, len(domain)+len(payload))
	result = append(result, domain...)
	return append(result, payload...)
}

func sameRecoveryAdoptionWitnesses(left, right []RecoveryAdoptionWitnessPublicKey) bool {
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

func (draft *RecoveryAdoptionWitnessRotationDraft) Document() []byte {
	if draft == nil {
		return nil
	}
	return append([]byte(nil), draft.document...)
}

func (signature *RecoveryAdoptionWitnessRotationSignature) Role() string {
	if signature == nil {
		return ""
	}
	return signature.role
}

func (signature *RecoveryAdoptionWitnessRotationSignature) ViewerID() string {
	if signature == nil {
		return ""
	}
	return signature.viewerID
}

func (signature *RecoveryAdoptionWitnessRotationSignature) KeyID() string {
	if signature == nil {
		return ""
	}
	return signature.keyID
}

func (signature *RecoveryAdoptionWitnessRotationSignature) Draft() *RecoveryAdoptionWitnessRotationDraft {
	if signature == nil {
		return nil
	}
	return signature.draft
}

func (chain *RecoveryAdoptionWitnessRotationChain) Revision() uint64 {
	if chain == nil {
		return 0
	}
	return chain.revision
}

func (chain *RecoveryAdoptionWitnessRotationChain) BundleID() string {
	if chain == nil {
		return ""
	}
	return chain.bundleID
}

func (chain *RecoveryAdoptionWitnessRotationChain) Witnesses() int {
	if chain == nil {
		return 0
	}
	return chain.witnesses
}

func (chain *RecoveryAdoptionWitnessRotationChain) Origin() string {
	if chain == nil {
		return ""
	}
	return chain.origin
}

func (chain *RecoveryAdoptionWitnessRotationChain) InstanceLineageID() string {
	if chain == nil {
		return ""
	}
	return chain.lineageID
}

func (e RecoveryAdoptionWitnessRotationEvidence) TrustedBundleID() string { return e.trustedBundleID }
func (e RecoveryAdoptionWitnessRotationEvidence) TrustedRevision() uint64 { return e.trustedRevision }
func (e RecoveryAdoptionWitnessRotationEvidence) BundleID() string        { return e.bundleID }
func (e RecoveryAdoptionWitnessRotationEvidence) Revision() uint64        { return e.revision }
func (e RecoveryAdoptionWitnessRotationEvidence) Origin() string          { return e.origin }
func (e RecoveryAdoptionWitnessRotationEvidence) InstanceLineageID() string {
	return e.lineageID
}
