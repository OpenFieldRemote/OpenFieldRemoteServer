// Package auditexport verifies portable OpenField audit snapshots without
// requiring access to the instance database or Relay process.
package auditexport

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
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
	Format             = "openfield-audit-export"
	Version            = 1
	MaxBytes           = 16 << 20
	IntegrityAlgorithm = "SHA-256"
	IntegrityCanonical = "compact JSON bytes of events array"
)

type Document struct {
	Format      string             `json:"format"`
	Version     int                `json:"version"`
	GeneratedAt time.Time          `json:"generatedAt"`
	Instance    Instance           `json:"instance"`
	Scope       Scope              `json:"scope"`
	Filter      Filter             `json:"filter"`
	Order       string             `json:"order"`
	EventCount  int                `json:"eventCount"`
	Truncated   bool               `json:"truncated"`
	Integrity   Integrity          `json:"integrity"`
	Events      []store.AuditEvent `json:"events"`
}

type Instance struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Scope struct {
	Mode     string `json:"mode"`
	Redacted bool   `json:"redacted"`
}

type Filter struct {
	From  *time.Time `json:"from,omitempty"`
	Until time.Time  `json:"until"`
	Limit int        `json:"limit"`
}

type Integrity struct {
	Algorithm    string `json:"algorithm"`
	Canonical    string `json:"canonical"`
	EventsSHA256 string `json:"eventsSha256"`
}

type Verification struct {
	Format              string     `json:"format"`
	Version             int        `json:"version"`
	GeneratedAt         time.Time  `json:"generatedAt"`
	InstanceID          string     `json:"instanceId"`
	InstanceName        string     `json:"instanceName"`
	Scope               string     `json:"scope"`
	Redacted            bool       `json:"redacted"`
	From                *time.Time `json:"from,omitempty"`
	Until               time.Time  `json:"until"`
	Limit               int        `json:"limit"`
	EventCount          int        `json:"eventCount"`
	Truncated           bool       `json:"truncated"`
	EventsSHA256        string     `json:"eventsSha256"`
	FileSHA256          string     `json:"fileSha256"`
	ExpectedFileSHA256  string     `json:"expectedFileSha256,omitempty"`
	Signed              bool       `json:"signed"`
	SignatureVerified   bool       `json:"signatureVerified"`
	SignatureTrusted    bool       `json:"signatureTrusted"`
	SignatureAlgorithm  string     `json:"signatureAlgorithm,omitempty"`
	SignatureKeyID      string     `json:"signatureKeyId,omitempty"`
	PayloadSHA256       string     `json:"payloadSha256,omitempty"`
	Archive             bool       `json:"archive"`
	Checkpoint          bool       `json:"checkpoint"`
	FirstSequence       int64      `json:"firstSequence,omitempty"`
	LastSequence        int64      `json:"lastSequence,omitempty"`
	PreviousFileSHA256  string     `json:"previousFileSha256,omitempty"`
	HeadFileSHA256      string     `json:"headFileSha256,omitempty"`
	ArchiveSigningKeyID string     `json:"archiveSigningKeyId,omitempty"`
	EntriesSHA256       string     `json:"entriesSha256,omitempty"`
	LastEventID         string     `json:"lastEventId,omitempty"`
	LastEventSHA256     string     `json:"lastEventSha256,omitempty"`
}

// VerifyWithTrust accepts both legacy integrity-only documents and signed
// envelopes. A signed envelope is never considered valid without an
// independently supplied TrustKey matching its key ID.
func VerifyWithTrust(data []byte, expectedFileDigest string, trusted []TrustKey) (Verification, error) {
	if len(data) == 0 {
		return Verification{}, errors.New("audit export is empty")
	}
	if len(data) > MaxBytes {
		return Verification{}, fmt.Errorf("audit export exceeds %d bytes", MaxBytes)
	}
	if !utf8.Valid(data) {
		return Verification{}, errors.New("audit export is not valid UTF-8")
	}
	var probe struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return Verification{}, fmt.Errorf("decode audit export: %w", err)
	}
	if probe.Format == SignedFormat {
		return verifySignedEnvelope(data, expectedFileDigest, trusted)
	}
	if probe.Format == ArchiveFormat {
		return Verification{}, errors.New("audit archive segments must use a signed envelope")
	}
	return Verify(data, expectedFileDigest)
}

func Verify(data []byte, expectedFileDigest string) (Verification, error) {
	if len(data) == 0 {
		return Verification{}, errors.New("audit export is empty")
	}
	if len(data) > MaxBytes {
		return Verification{}, fmt.Errorf("audit export exceeds %d bytes", MaxBytes)
	}
	if !utf8.Valid(data) {
		return Verification{}, errors.New("audit export is not valid UTF-8")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return Verification{}, err
	}
	var document Document
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return Verification{}, fmt.Errorf("decode audit export: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Verification{}, errors.New("audit export must contain exactly one JSON document")
	}
	if err := validateDocument(document); err != nil {
		return Verification{}, err
	}
	eventsJSON, err := json.Marshal(document.Events)
	if err != nil {
		return Verification{}, fmt.Errorf("encode audit events for verification: %w", err)
	}
	eventsDigest := sha256.Sum256(eventsJSON)
	declaredEventsDigest, err := decodeLowerHexDigest(document.Integrity.EventsSHA256)
	if err != nil || subtle.ConstantTimeCompare(eventsDigest[:], declaredEventsDigest) != 1 {
		return Verification{}, errors.New("audit event digest does not match")
	}
	fileDigest := sha256.Sum256(data)
	expectedDigest, normalizedExpected, err := parseExpectedFileDigest(expectedFileDigest)
	if err != nil {
		return Verification{}, err
	}
	if expectedDigest != nil && subtle.ConstantTimeCompare(fileDigest[:], expectedDigest) != 1 {
		return Verification{}, errors.New("audit file digest does not match the expected value")
	}
	return Verification{
		Format: document.Format, Version: document.Version, GeneratedAt: document.GeneratedAt,
		InstanceID: document.Instance.ID, InstanceName: document.Instance.Name,
		Scope: document.Scope.Mode, Redacted: document.Scope.Redacted,
		From: document.Filter.From, Until: document.Filter.Until, Limit: document.Filter.Limit,
		EventCount: document.EventCount, Truncated: document.Truncated,
		EventsSHA256: document.Integrity.EventsSHA256, FileSHA256: hex.EncodeToString(fileDigest[:]),
		ExpectedFileSHA256: normalizedExpected,
	}, nil
}

func rejectAmbiguousJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := consumeJSONValue(decoder, 0); err != nil {
		return fmt.Errorf("decode audit export: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("audit export must contain exactly one JSON document")
	}
	return nil
}

func consumeJSONValue(decoder *json.Decoder, depth int) error {
	if depth > 128 {
		return errors.New("JSON nesting exceeds 128 levels")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, isDelimiter := token.(json.Delim)
	if !isDelimiter {
		return nil
	}
	switch delimiter {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("JSON object key is not a string")
			}
			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate JSON field %q", key)
			}
			seen[key] = struct{}{}
			if err := consumeJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return errors.New("JSON object is not closed")
		}
	case '[':
		for decoder.More() {
			if err := consumeJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim(']') {
			return errors.New("JSON array is not closed")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

func validateDocument(document Document) error {
	if document.Format != Format || document.Version != Version {
		return fmt.Errorf("unsupported audit export format or version")
	}
	if document.GeneratedAt.IsZero() || document.Instance.ID == "" || strings.TrimSpace(document.Instance.Name) == "" {
		return errors.New("audit export identity is incomplete")
	}
	switch document.Scope.Mode {
	case "global":
		if document.Scope.Redacted {
			return errors.New("global audit export cannot be marked redacted")
		}
	case "scoped":
		if !document.Scope.Redacted {
			return errors.New("scoped audit export must be marked redacted")
		}
	default:
		return errors.New("audit export scope is invalid")
	}
	if document.Filter.Until.IsZero() || document.Filter.Limit < 1 || document.Filter.Limit > store.MaxAuditExportEvents ||
		(document.Filter.From != nil && !document.Filter.From.Before(document.Filter.Until)) {
		return errors.New("audit export filter is invalid")
	}
	if document.Order != "occurredAtAscending" || document.Events == nil || document.EventCount != len(document.Events) ||
		document.EventCount > document.Filter.Limit || (document.Truncated && document.EventCount == 0) {
		return errors.New("audit export count or order contract is invalid")
	}
	if document.Integrity.Algorithm != IntegrityAlgorithm || document.Integrity.Canonical != IntegrityCanonical {
		return errors.New("audit export integrity contract is unsupported")
	}
	for index, event := range document.Events {
		if event.ID == "" || event.OccurredAt.IsZero() || event.ActorType == "" || event.Action == "" || event.Outcome == "" {
			return fmt.Errorf("audit event %d is incomplete", index)
		}
		if index > 0 && event.OccurredAt.Before(document.Events[index-1].OccurredAt) {
			return fmt.Errorf("audit event %d is not chronological", index)
		}
		if document.Filter.From != nil && event.OccurredAt.Before(*document.Filter.From) {
			return fmt.Errorf("audit event %d is before the inclusive filter", index)
		}
		if !event.OccurredAt.Before(document.Filter.Until) {
			return fmt.Errorf("audit event %d is at or after the exclusive filter", index)
		}
		if document.Scope.Mode == "scoped" && (event.RemoteIP != "" || event.Metadata != nil) {
			return fmt.Errorf("scoped audit event %d contains redacted fields", index)
		}
	}
	return nil
}

func decodeLowerHexDigest(value string) ([]byte, error) {
	if len(value) != sha256.Size*2 {
		return nil, errors.New("invalid SHA-256 digest")
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || hex.EncodeToString(decoded) != value {
		return nil, errors.New("invalid lowercase SHA-256 digest")
	}
	return decoded, nil
}

func parseExpectedFileDigest(value string) ([]byte, string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, "", nil
	}
	if decoded, err := decodeLowerHexDigest(strings.ToLower(value)); err == nil {
		return decoded, hex.EncodeToString(decoded), nil
	}
	const prefix = "sha-256=:"
	if !strings.HasPrefix(value, prefix) || !strings.HasSuffix(value, ":") {
		return nil, "", errors.New("expected digest must be SHA-256 hex or a Content-Digest sha-256 value")
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(value, prefix), ":"))
	if err != nil || len(decoded) != sha256.Size {
		return nil, "", errors.New("expected Content-Digest is invalid")
	}
	return decoded, hex.EncodeToString(decoded), nil
}
