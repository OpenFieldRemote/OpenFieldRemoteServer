package auditexport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	ApprovalReceiptFormat                 = "openfield-team-host-policy-plan-approval-receipt"
	ApprovalReceiptVersion                = 1
	SignedApprovalReceiptFormat           = "openfield-team-host-policy-plan-approval-receipt-signed"
	SignedApprovalReceiptVersion          = 1
	ApprovalReceiptSignaturePayload       = "exact compact JSON bytes of team Host policy plan approval receipt"
	MaxApprovalReceiptBytes         int64 = 64 << 10

	approvalReceiptSignatureDomain = "openfield-team-host-policy-plan-approval-receipt-v1\x00"
	approvalReceiptInstanceDomain  = "openfield-team-host-policy-plan-approval-receipt-instance-v1\x00"
	approvalReceiptActorDomain     = "openfield-team-host-policy-plan-approval-receipt-actor-v1\x00"
)

// ApprovalReceiptSource is the immutable database evidence used to build one
// deterministic signed receipt. Raw account IDs are transformed to
// instance-scoped digests and never enter the portable payload.
type ApprovalReceiptSource struct {
	InstanceID             string
	ApprovalID             string
	Status                 string
	FileSHA256             string
	PoliciesSHA256         string
	RevisionsSHA256        string
	TargetCount            int
	PreparedBy             string
	PreparedAt             time.Time
	ApprovalExpiresAt      time.Time
	ApprovedBy             string
	ApprovedAt             time.Time
	AppliedBy              string
	AppliedAt              time.Time
	PlanSignatureSHA256    string
	PlanSigningKeyID       string
	PlanSignatureExpiresAt time.Time
}

type ApprovalReceiptDocument struct {
	Format         string                        `json:"format"`
	Version        int                           `json:"version"`
	InstanceDigest string                        `json:"instanceDigest"`
	ApprovalID     string                        `json:"approvalId"`
	Status         string                        `json:"status"`
	Plan           ApprovalReceiptPlan           `json:"plan"`
	Authorization  ApprovalReceiptAuthorization  `json:"authorization"`
	PlanSignature  *ApprovalReceiptPlanSignature `json:"planSignature,omitempty"`
}

type ApprovalReceiptPlan struct {
	FileSHA256      string `json:"fileSha256"`
	PoliciesSHA256  string `json:"policiesSha256"`
	RevisionsSHA256 string `json:"revisionsSha256"`
	TargetCount     int    `json:"targetCount"`
}

type ApprovalReceiptAuthorization struct {
	PreparedActorDigest string    `json:"preparedActorDigest"`
	PreparedAt          time.Time `json:"preparedAt"`
	ExpiresAt           time.Time `json:"expiresAt"`
	ApprovedActorDigest string    `json:"approvedActorDigest"`
	ApprovedAt          time.Time `json:"approvedAt"`
	AppliedActorDigest  string    `json:"appliedActorDigest"`
	AppliedAt           time.Time `json:"appliedAt"`
}

type ApprovalReceiptPlanSignature struct {
	FileSHA256 string    `json:"fileSha256"`
	KeyID      string    `json:"keyId"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

type signedApprovalReceiptEnvelope struct {
	Format    string                           `json:"format"`
	Version   int                              `json:"version"`
	Payload   json.RawMessage                  `json:"payload"`
	Signature signedApprovalReceiptEnvelopeSig `json:"signature"`
}

type signedApprovalReceiptEnvelopeSig struct {
	Algorithm     string `json:"algorithm"`
	KeyID         string `json:"keyId"`
	Payload       string `json:"payload"`
	PayloadSHA256 string `json:"payloadSha256"`
	Value         string `json:"value"`
}

// ApprovalReceiptVerification deliberately reports pseudonymous account
// digests rather than raw account IDs. It proves only a signed Server record.
type ApprovalReceiptVerification struct {
	Format                 string    `json:"format"`
	Version                int       `json:"version"`
	InstanceDigest         string    `json:"instanceDigest"`
	ApprovalID             string    `json:"approvalId"`
	Status                 string    `json:"status"`
	FileSHA256             string    `json:"planFileSha256"`
	PoliciesSHA256         string    `json:"policiesSha256"`
	RevisionsSHA256        string    `json:"revisionsSha256"`
	TargetCount            int       `json:"targetCount"`
	PreparedActorDigest    string    `json:"preparedActorDigest"`
	ApprovedActorDigest    string    `json:"approvedActorDigest"`
	AppliedActorDigest     string    `json:"appliedActorDigest"`
	PreparedAt             time.Time `json:"preparedAt"`
	ApprovalExpiresAt      time.Time `json:"approvalExpiresAt"`
	ApprovedAt             time.Time `json:"approvedAt"`
	AppliedAt              time.Time `json:"appliedAt"`
	DistinctApprover       bool      `json:"distinctApprover"`
	PlanSignatureBound     bool      `json:"planSignatureBound"`
	PlanSignatureSHA256    string    `json:"planSignatureSha256,omitempty"`
	PlanSigningKeyID       string    `json:"planSigningKeyId,omitempty"`
	PlanSignatureExpiresAt time.Time `json:"planSignatureExpiresAt,omitempty"`
	FileDigestSHA256       string    `json:"fileSha256"`
	ExpectedFileSHA256     string    `json:"expectedFileSha256,omitempty"`
	PayloadSHA256          string    `json:"payloadSha256"`
	SignatureAlgorithm     string    `json:"signatureAlgorithm"`
	ReceiptSigningKeyID    string    `json:"receiptSigningKeyId"`
	SignatureVerified      bool      `json:"signatureVerified"`
	SignatureTrusted       bool      `json:"signatureTrusted"`
}

// SignApprovalReceipt produces deterministic bytes for an immutable applied
// approval. The audit key is reused under a separate signature domain.
func (s *Signer) SignApprovalReceipt(source ApprovalReceiptSource) ([]byte, ApprovalReceiptVerification, error) {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize || s.keyID == "" {
		return nil, ApprovalReceiptVerification{}, errors.New("audit signer is not initialized")
	}
	document, err := approvalReceiptDocument(source)
	if err != nil {
		return nil, ApprovalReceiptVerification{}, err
	}
	payload, err := json.Marshal(document)
	if err != nil {
		return nil, ApprovalReceiptVerification{}, err
	}
	payloadDigest := sha256.Sum256(payload)
	signature := ed25519.Sign(s.privateKey, approvalReceiptSignatureMessage(payload))
	signatureJSON, err := json.Marshal(signedApprovalReceiptEnvelopeSig{
		Algorithm: SignatureAlgorithm, KeyID: s.keyID, Payload: ApprovalReceiptSignaturePayload,
		PayloadSHA256: hex.EncodeToString(payloadDigest[:]), Value: base64.RawURLEncoding.EncodeToString(signature),
	})
	if err != nil {
		return nil, ApprovalReceiptVerification{}, err
	}
	result := make([]byte, 0, len(payload)+len(signatureJSON)+160)
	result = append(result, `{"format":"openfield-team-host-policy-plan-approval-receipt-signed","version":1,"payload":`...)
	result = append(result, payload...)
	result = append(result, `,"signature":`...)
	result = append(result, signatureJSON...)
	result = append(result, '}', '\n')
	verified, err := VerifyApprovalReceipt(result, "", []TrustKey{s.TrustKey()})
	if err != nil {
		return nil, ApprovalReceiptVerification{}, fmt.Errorf("verify newly signed approval receipt: %w", err)
	}
	return result, verified, nil
}

// VerifyApprovalReceipt requires an independently pinned audit trust key. It
// never learns trust from the receipt itself.
func VerifyApprovalReceipt(data []byte, expectedFileDigest string, trusted []TrustKey) (ApprovalReceiptVerification, error) {
	if len(data) == 0 || int64(len(data)) > MaxApprovalReceiptBytes || !utf8.Valid(data) {
		return ApprovalReceiptVerification{}, errors.New("team Host policy plan approval receipt size or UTF-8 is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return ApprovalReceiptVerification{}, err
	}
	var envelope signedApprovalReceiptEnvelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return ApprovalReceiptVerification{}, fmt.Errorf("decode signed approval receipt: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ApprovalReceiptVerification{}, errors.New("signed approval receipt must contain exactly one JSON document")
	}
	if envelope.Format != SignedApprovalReceiptFormat || envelope.Version != SignedApprovalReceiptVersion || len(envelope.Payload) == 0 ||
		envelope.Signature.Algorithm != SignatureAlgorithm || envelope.Signature.Payload != ApprovalReceiptSignaturePayload || envelope.Signature.KeyID == "" {
		return ApprovalReceiptVerification{}, errors.New("signed approval receipt contract is invalid")
	}
	payloadDigest := sha256.Sum256(envelope.Payload)
	declaredPayloadDigest, err := decodeLowerHexDigest(envelope.Signature.PayloadSHA256)
	if err != nil || subtle.ConstantTimeCompare(payloadDigest[:], declaredPayloadDigest) != 1 {
		return ApprovalReceiptVerification{}, errors.New("approval receipt payload digest does not match")
	}
	signature, err := decodeCanonicalBase64URL(envelope.Signature.Value, ed25519.SignatureSize)
	if err != nil {
		return ApprovalReceiptVerification{}, errors.New("approval receipt signature is invalid")
	}
	publicKey, err := trustedPublicKey(envelope.Signature.KeyID, trusted)
	if err != nil {
		return ApprovalReceiptVerification{}, err
	}
	if !ed25519.Verify(publicKey, approvalReceiptSignatureMessage(envelope.Payload), signature) {
		return ApprovalReceiptVerification{}, errors.New("approval receipt signature verification failed")
	}
	var document ApprovalReceiptDocument
	payloadDecoder := json.NewDecoder(bytes.NewReader(envelope.Payload))
	payloadDecoder.DisallowUnknownFields()
	if err := payloadDecoder.Decode(&document); err != nil {
		return ApprovalReceiptVerification{}, fmt.Errorf("decode approval receipt payload: %w", err)
	}
	if err := payloadDecoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ApprovalReceiptVerification{}, errors.New("approval receipt payload must contain exactly one JSON document")
	}
	canonicalPayload, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonicalPayload, envelope.Payload) {
		return ApprovalReceiptVerification{}, errors.New("approval receipt payload is not canonical")
	}
	if err := validateApprovalReceiptDocument(document); err != nil {
		return ApprovalReceiptVerification{}, err
	}
	canonicalSignature, _ := json.Marshal(envelope.Signature)
	canonicalFile := make([]byte, 0, len(envelope.Payload)+len(canonicalSignature)+160)
	canonicalFile = append(canonicalFile, `{"format":"openfield-team-host-policy-plan-approval-receipt-signed","version":1,"payload":`...)
	canonicalFile = append(canonicalFile, envelope.Payload...)
	canonicalFile = append(canonicalFile, `,"signature":`...)
	canonicalFile = append(canonicalFile, canonicalSignature...)
	canonicalFile = append(canonicalFile, '}', '\n')
	if !bytes.Equal(canonicalFile, data) {
		return ApprovalReceiptVerification{}, errors.New("signed approval receipt is not canonical")
	}
	fileDigest := sha256.Sum256(data)
	expectedDigest, normalizedExpected, err := parseExpectedFileDigest(expectedFileDigest)
	if err != nil {
		return ApprovalReceiptVerification{}, err
	}
	if expectedDigest != nil && subtle.ConstantTimeCompare(fileDigest[:], expectedDigest) != 1 {
		return ApprovalReceiptVerification{}, errors.New("approval receipt file digest does not match the expected value")
	}
	verification := ApprovalReceiptVerification{
		Format: document.Format, Version: document.Version, InstanceDigest: document.InstanceDigest,
		ApprovalID: document.ApprovalID, Status: document.Status,
		FileSHA256: document.Plan.FileSHA256, PoliciesSHA256: document.Plan.PoliciesSHA256,
		RevisionsSHA256: document.Plan.RevisionsSHA256, TargetCount: document.Plan.TargetCount,
		PreparedActorDigest: document.Authorization.PreparedActorDigest, ApprovedActorDigest: document.Authorization.ApprovedActorDigest,
		AppliedActorDigest: document.Authorization.AppliedActorDigest, PreparedAt: document.Authorization.PreparedAt,
		ApprovalExpiresAt: document.Authorization.ExpiresAt, ApprovedAt: document.Authorization.ApprovedAt, AppliedAt: document.Authorization.AppliedAt,
		DistinctApprover: true, FileDigestSHA256: hex.EncodeToString(fileDigest[:]), ExpectedFileSHA256: normalizedExpected,
		PayloadSHA256: envelope.Signature.PayloadSHA256, SignatureAlgorithm: SignatureAlgorithm,
		ReceiptSigningKeyID: envelope.Signature.KeyID, SignatureVerified: true, SignatureTrusted: true,
	}
	if document.PlanSignature != nil {
		verification.PlanSignatureBound = true
		verification.PlanSignatureSHA256 = document.PlanSignature.FileSHA256
		verification.PlanSigningKeyID = document.PlanSignature.KeyID
		verification.PlanSignatureExpiresAt = document.PlanSignature.ExpiresAt
	}
	return verification, nil
}

func approvalReceiptDocument(source ApprovalReceiptSource) (ApprovalReceiptDocument, error) {
	if strings.TrimSpace(source.InstanceID) == "" || strings.TrimSpace(source.PreparedBy) == "" ||
		strings.TrimSpace(source.ApprovedBy) == "" || strings.TrimSpace(source.AppliedBy) == "" {
		return ApprovalReceiptDocument{}, errors.New("approval receipt source identifiers are invalid")
	}
	document := ApprovalReceiptDocument{
		Format: ApprovalReceiptFormat, Version: ApprovalReceiptVersion,
		InstanceDigest: approvalReceiptDigest(approvalReceiptInstanceDomain, source.InstanceID),
		ApprovalID:     source.ApprovalID, Status: source.Status,
		Plan: ApprovalReceiptPlan{FileSHA256: source.FileSHA256, PoliciesSHA256: source.PoliciesSHA256, RevisionsSHA256: source.RevisionsSHA256, TargetCount: source.TargetCount},
		Authorization: ApprovalReceiptAuthorization{
			PreparedActorDigest: approvalReceiptActorDigest(source.InstanceID, source.PreparedBy), PreparedAt: source.PreparedAt.UTC(),
			ExpiresAt: source.ApprovalExpiresAt.UTC(), ApprovedActorDigest: approvalReceiptActorDigest(source.InstanceID, source.ApprovedBy),
			ApprovedAt: source.ApprovedAt.UTC(), AppliedActorDigest: approvalReceiptActorDigest(source.InstanceID, source.AppliedBy), AppliedAt: source.AppliedAt.UTC(),
		},
	}
	if source.PlanSignatureSHA256 != "" || source.PlanSigningKeyID != "" || !source.PlanSignatureExpiresAt.IsZero() {
		document.PlanSignature = &ApprovalReceiptPlanSignature{
			FileSHA256: source.PlanSignatureSHA256, KeyID: source.PlanSigningKeyID, ExpiresAt: source.PlanSignatureExpiresAt.UTC(),
		}
	}
	if err := validateApprovalReceiptDocument(document); err != nil {
		return ApprovalReceiptDocument{}, err
	}
	return document, nil
}

func validateApprovalReceiptDocument(document ApprovalReceiptDocument) error {
	if document.Format != ApprovalReceiptFormat || document.Version != ApprovalReceiptVersion || document.Status != "applied" ||
		!validApprovalReceiptIdentifier(document.ApprovalID) || !validApprovalReceiptDigest(document.InstanceDigest) ||
		!validApprovalReceiptDigest(document.Plan.FileSHA256) || !validApprovalReceiptDigest(document.Plan.PoliciesSHA256) ||
		!validApprovalReceiptDigest(document.Plan.RevisionsSHA256) || document.Plan.TargetCount < 1 || document.Plan.TargetCount > 1000 {
		return errors.New("approval receipt metadata is invalid")
	}
	authorization := document.Authorization
	if !validApprovalReceiptDigest(authorization.PreparedActorDigest) || !validApprovalReceiptDigest(authorization.ApprovedActorDigest) ||
		!validApprovalReceiptDigest(authorization.AppliedActorDigest) || authorization.PreparedActorDigest == authorization.ApprovedActorDigest ||
		!canonicalApprovalReceiptTime(authorization.PreparedAt) || !canonicalApprovalReceiptTime(authorization.ExpiresAt) ||
		!canonicalApprovalReceiptTime(authorization.ApprovedAt) || !canonicalApprovalReceiptTime(authorization.AppliedAt) ||
		!authorization.ExpiresAt.After(authorization.PreparedAt) || authorization.ApprovedAt.Before(authorization.PreparedAt) ||
		authorization.ApprovedAt.After(authorization.ExpiresAt) || authorization.AppliedAt.Before(authorization.ApprovedAt) ||
		authorization.AppliedAt.After(authorization.ExpiresAt) {
		return errors.New("approval receipt authorization evidence is invalid")
	}
	if document.PlanSignature != nil {
		if !validApprovalReceiptDigest(document.PlanSignature.FileSHA256) || !validApprovalReceiptKeyID(document.PlanSignature.KeyID) ||
			!canonicalApprovalReceiptTime(document.PlanSignature.ExpiresAt) || document.PlanSignature.ExpiresAt.Before(authorization.ExpiresAt) {
			return errors.New("approval receipt plan signature evidence is invalid")
		}
	}
	return nil
}

func approvalReceiptActorDigest(instanceID, actorID string) string {
	digest := sha256.New()
	_, _ = digest.Write([]byte(approvalReceiptActorDomain))
	_, _ = digest.Write([]byte(instanceID))
	_, _ = digest.Write([]byte{0})
	_, _ = digest.Write([]byte(actorID))
	return hex.EncodeToString(digest.Sum(nil))
}

func approvalReceiptDigest(domain, value string) string {
	digest := sha256.New()
	_, _ = digest.Write([]byte(domain))
	_, _ = digest.Write([]byte(value))
	return hex.EncodeToString(digest.Sum(nil))
}

func approvalReceiptSignatureMessage(payload []byte) []byte {
	message := make([]byte, 0, len(approvalReceiptSignatureDomain)+8+len(payload))
	message = append(message, approvalReceiptSignatureDomain...)
	length := make([]byte, 8)
	binary.BigEndian.PutUint64(length, uint64(len(payload)))
	message = append(message, length...)
	message = append(message, payload...)
	return message
}

func validApprovalReceiptDigest(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) || value != strings.TrimSpace(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}

func validApprovalReceiptKeyID(value string) bool {
	if !strings.HasPrefix(value, "ed25519-") {
		return false
	}
	_, err := decodeCanonicalBase64URL(strings.TrimPrefix(value, "ed25519-"), sha256.Size)
	return err == nil
}

func validApprovalReceiptIdentifier(value string) bool {
	if !strings.HasPrefix(value, "policy-approval-") || len(value) != len("policy-approval-")+16 || strings.TrimSpace(value) != value || !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) || !(character == '-' || character == '_' || character >= '0' && character <= '9' ||
			character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z') {
			return false
		}
	}
	return true
}

func canonicalApprovalReceiptTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond() == 0 && value.Format(time.RFC3339) == value.Format(time.RFC3339Nano)
}
