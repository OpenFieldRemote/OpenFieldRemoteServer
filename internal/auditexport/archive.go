package auditexport

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

const (
	ArchiveFormat             = "openfield-audit-archive-segment"
	ArchiveVersion            = 1
	ArchiveOrder              = "insertionSequenceAscending"
	ArchiveIntegrityCanonical = "compact JSON bytes of entries array"
	MaxArchiveEvents          = 1000
)

// ArchiveDocument is an append-order segment. Sequence is assigned by the
// database when an event is inserted, so wall-clock corrections cannot make a
// late event disappear behind a time cursor.
type ArchiveDocument struct {
	Format      string           `json:"format"`
	Version     int              `json:"version"`
	GeneratedAt time.Time        `json:"generatedAt"`
	Instance    Instance         `json:"instance"`
	Chain       ArchiveChain     `json:"chain"`
	Order       string           `json:"order"`
	EventCount  int              `json:"eventCount"`
	Integrity   ArchiveIntegrity `json:"integrity"`
	Entries     []ArchiveEntry   `json:"entries"`
}

type ArchiveChain struct {
	FirstSequence      int64  `json:"firstSequence"`
	LastSequence       int64  `json:"lastSequence"`
	PreviousFileSHA256 string `json:"previousFileSha256,omitempty"`
}

type ArchiveIntegrity struct {
	Algorithm     string `json:"algorithm"`
	Canonical     string `json:"canonical"`
	EntriesSHA256 string `json:"entriesSha256"`
}

type ArchiveEntry struct {
	Sequence int64            `json:"sequence"`
	Event    store.AuditEvent `json:"event"`
}

// EncodeArchiveSegment creates a signed, size-bounded archive segment. Empty
// heartbeat files are deliberately unsupported: every file advances the
// insertion cursor and can therefore be checked for exact continuity.
func EncodeArchiveSegment(instance Instance, generatedAt time.Time, previousFileSHA256 string, entries []ArchiveEntry, signer *Signer) ([]byte, error) {
	if signer == nil {
		return nil, errors.New("audit archive segment requires a signing key")
	}
	if len(entries) == 0 || len(entries) > MaxArchiveEvents {
		return nil, fmt.Errorf("audit archive segment must contain 1 to %d events", MaxArchiveEvents)
	}
	document := ArchiveDocument{
		Format: ArchiveFormat, Version: ArchiveVersion, GeneratedAt: generatedAt.UTC(), Instance: instance,
		Chain: ArchiveChain{
			FirstSequence: entries[0].Sequence, LastSequence: entries[len(entries)-1].Sequence,
			PreviousFileSHA256: previousFileSHA256,
		},
		Order: ArchiveOrder, EventCount: len(entries), Entries: append([]ArchiveEntry(nil), entries...),
	}
	entriesJSON, err := json.Marshal(document.Entries)
	if err != nil {
		return nil, fmt.Errorf("encode audit archive entries: %w", err)
	}
	entriesDigest := sha256.Sum256(entriesJSON)
	document.Integrity = ArchiveIntegrity{
		Algorithm: IntegrityAlgorithm, Canonical: ArchiveIntegrityCanonical,
		EntriesSHA256: hex.EncodeToString(entriesDigest[:]),
	}
	if _, err := validateArchiveDocument(document); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("encode audit archive segment: %w", err)
	}
	result, err := signer.Wrap(payload)
	if err != nil {
		return nil, err
	}
	if len(result) > MaxBytes {
		return nil, fmt.Errorf("audit archive segment exceeds %d bytes", MaxBytes)
	}
	return result, nil
}

// InspectArchive verifies strict JSON structure, the declared payload digest,
// entry integrity, and file digest without claiming that the signature key is
// trusted. It is used for crash recovery; external verification must call
// VerifyWithTrust with an independently pinned TrustKey.
func InspectArchive(data []byte) (Verification, error) {
	envelope, fileDigest, err := inspectSignedEnvelope(data)
	if err != nil {
		return Verification{}, err
	}
	var probe struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(envelope.Payload, &probe); err != nil || probe.Format != ArchiveFormat {
		return Verification{}, errors.New("signed payload is not an audit archive segment")
	}
	verified, err := verifyArchivePayload(envelope.Payload)
	if err != nil {
		return Verification{}, err
	}
	verified.FileSHA256 = hex.EncodeToString(fileDigest[:])
	verified.Signed = true
	verified.SignatureAlgorithm = envelope.Signature.Algorithm
	verified.SignatureKeyID = envelope.Signature.KeyID
	verified.PayloadSHA256 = envelope.Signature.PayloadSHA256
	return verified, nil
}

func inspectSignedEnvelope(data []byte) (signedEnvelope, [sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if len(data) == 0 || len(data) > MaxBytes || !utf8.Valid(data) {
		return signedEnvelope{}, zero, errors.New("signed audit archive size or encoding is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return signedEnvelope{}, zero, err
	}
	var envelope signedEnvelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return signedEnvelope{}, zero, fmt.Errorf("decode signed audit archive: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return signedEnvelope{}, zero, errors.New("signed audit archive must contain exactly one JSON document")
	}
	if envelope.Format != SignedFormat || envelope.Version != SignedVersion || len(envelope.Payload) == 0 ||
		envelope.Signature.Algorithm != SignatureAlgorithm || envelope.Signature.Payload != SignaturePayloadContract ||
		envelope.Signature.KeyID == "" {
		return signedEnvelope{}, zero, errors.New("signed audit archive envelope is invalid")
	}
	payloadDigest := sha256.Sum256(envelope.Payload)
	declaredDigest, err := decodeLowerHexDigest(envelope.Signature.PayloadSHA256)
	if err != nil || subtle.ConstantTimeCompare(payloadDigest[:], declaredDigest) != 1 {
		return signedEnvelope{}, zero, errors.New("signed audit archive payload digest does not match")
	}
	if _, err := decodeCanonicalBase64URL(envelope.Signature.Value, 64); err != nil {
		return signedEnvelope{}, zero, errors.New("signed audit archive signature is invalid")
	}
	return envelope, sha256.Sum256(data), nil
}

func verifyArchivePayload(payload []byte) (Verification, error) {
	if err := rejectAmbiguousJSON(payload); err != nil {
		return Verification{}, err
	}
	var document ArchiveDocument
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return Verification{}, fmt.Errorf("decode audit archive payload: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Verification{}, errors.New("audit archive payload must contain exactly one JSON document")
	}
	lastEventDigest, err := validateArchiveDocument(document)
	if err != nil {
		return Verification{}, err
	}
	return Verification{
		Format: document.Format, Version: document.Version, GeneratedAt: document.GeneratedAt,
		InstanceID: document.Instance.ID, InstanceName: document.Instance.Name,
		Scope: "global", Redacted: false, EventCount: document.EventCount,
		Archive: true, FirstSequence: document.Chain.FirstSequence, LastSequence: document.Chain.LastSequence,
		PreviousFileSHA256: document.Chain.PreviousFileSHA256,
		EntriesSHA256:      document.Integrity.EntriesSHA256,
		LastEventID:        document.Entries[len(document.Entries)-1].Event.ID,
		LastEventSHA256:    lastEventDigest,
	}, nil
}

func validateArchiveDocument(document ArchiveDocument) (string, error) {
	if document.Format != ArchiveFormat || document.Version != ArchiveVersion || document.GeneratedAt.IsZero() ||
		document.Instance.ID == "" || strings.TrimSpace(document.Instance.Name) == "" {
		return "", errors.New("audit archive identity or version is invalid")
	}
	if document.Order != ArchiveOrder || document.EventCount != len(document.Entries) ||
		document.EventCount < 1 || document.EventCount > MaxArchiveEvents {
		return "", errors.New("audit archive count or order contract is invalid")
	}
	if document.Chain.FirstSequence != document.Entries[0].Sequence ||
		document.Chain.LastSequence != document.Entries[len(document.Entries)-1].Sequence {
		return "", errors.New("audit archive chain boundary does not match its entries")
	}
	if document.Chain.FirstSequence == 1 {
		if document.Chain.PreviousFileSHA256 != "" {
			return "", errors.New("first audit archive segment cannot have a previous digest")
		}
	} else {
		if document.Chain.FirstSequence < 1 {
			return "", errors.New("audit archive sequence is invalid")
		}
		if _, err := decodeLowerHexDigest(document.Chain.PreviousFileSHA256); err != nil {
			return "", errors.New("audit archive previous file digest is invalid")
		}
	}
	for index, entry := range document.Entries {
		if entry.Sequence != document.Chain.FirstSequence+int64(index) {
			return "", fmt.Errorf("audit archive entry %d is not contiguous", index)
		}
		if err := validateArchiveEvent(entry.Event); err != nil {
			return "", fmt.Errorf("audit archive entry %d: %w", index, err)
		}
	}
	if document.Integrity.Algorithm != IntegrityAlgorithm || document.Integrity.Canonical != ArchiveIntegrityCanonical {
		return "", errors.New("audit archive integrity contract is unsupported")
	}
	entriesJSON, err := json.Marshal(document.Entries)
	if err != nil {
		return "", fmt.Errorf("encode audit archive entries for verification: %w", err)
	}
	entriesDigest := sha256.Sum256(entriesJSON)
	declaredDigest, err := decodeLowerHexDigest(document.Integrity.EntriesSHA256)
	if err != nil || subtle.ConstantTimeCompare(entriesDigest[:], declaredDigest) != 1 {
		return "", errors.New("audit archive entry digest does not match")
	}
	lastEventJSON, err := json.Marshal(document.Entries[len(document.Entries)-1].Event)
	if err != nil {
		return "", fmt.Errorf("encode last audit archive event: %w", err)
	}
	lastEventDigest := sha256.Sum256(lastEventJSON)
	return hex.EncodeToString(lastEventDigest[:]), nil
}

func validateArchiveEvent(event store.AuditEvent) error {
	if event.ID == "" || event.OccurredAt.IsZero() || event.ActorType == "" || event.Action == "" || event.Outcome == "" {
		return errors.New("audit event is incomplete")
	}
	return nil
}

// ParseArchiveExpectedDigest accepts the same two digest forms as audit-verify
// and is exported for the directory-chain verifier.
func ParseArchiveExpectedDigest(value string) ([]byte, string, error) {
	return parseExpectedFileDigest(value)
}
