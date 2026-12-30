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
	RolloutReceiptFormat                 = "openfield-team-host-policy-rollout-transition-receipt"
	RolloutReceiptVersion                = 1
	SignedRolloutReceiptFormat           = "openfield-team-host-policy-rollout-transition-receipt-signed"
	SignedRolloutReceiptVersion          = 1
	RolloutReceiptSignaturePayload       = "exact compact JSON bytes of team Host policy rollout transition receipt"
	MaxRolloutReceiptBytes         int64 = 64 << 10

	rolloutReceiptSignatureDomain = "openfield-team-host-policy-rollout-transition-receipt-v1\x00"
	rolloutReceiptInstanceDomain  = "openfield-team-host-policy-rollout-transition-receipt-instance-v1\x00"
	rolloutReceiptActorDomain     = "openfield-team-host-policy-rollout-transition-receipt-actor-v1\x00"
)

// RolloutReceiptSource is immutable Server database evidence for one terminal
// rollout transition. Delivery attempts are deliberately excluded: they can
// change after transition and are not proof that an Agent applied policy.
type RolloutReceiptSource struct {
	InstanceID             string
	RolloutID              string
	ApprovalID             string
	Status                 string
	FailureCode            string
	FileSHA256             string
	PoliciesSHA256         string
	RevisionsSHA256        string
	TargetCount            int
	PreparedBy             string
	PreparedAt             time.Time
	ApprovalExpiresAt      time.Time
	ApprovedBy             string
	ApprovedAt             time.Time
	ScheduledBy            string
	TerminalBy             string
	CreatedAt              time.Time
	ScheduledFor           time.Time
	CompletedAt            time.Time
	PlanSignatureSHA256    string
	PlanSigningKeyID       string
	PlanSignatureExpiresAt time.Time
}

type RolloutReceiptDocument struct {
	Format         string                        `json:"format"`
	Version        int                           `json:"version"`
	InstanceDigest string                        `json:"instanceDigest"`
	RolloutID      string                        `json:"rolloutId"`
	ApprovalID     string                        `json:"approvalId"`
	Status         string                        `json:"status"`
	FailureCode    string                        `json:"failureCode,omitempty"`
	Plan           ApprovalReceiptPlan           `json:"plan"`
	Authorization  RolloutReceiptAuthorization   `json:"authorization"`
	Schedule       RolloutReceiptSchedule        `json:"schedule"`
	PlanSignature  *ApprovalReceiptPlanSignature `json:"planSignature,omitempty"`
}

type RolloutReceiptAuthorization struct {
	PreparedActorDigest string    `json:"preparedActorDigest"`
	PreparedAt          time.Time `json:"preparedAt"`
	ExpiresAt           time.Time `json:"expiresAt"`
	ApprovedActorDigest string    `json:"approvedActorDigest"`
	ApprovedAt          time.Time `json:"approvedAt"`
}

type RolloutReceiptSchedule struct {
	ScheduledActorDigest string    `json:"scheduledActorDigest"`
	TerminalActorKind    string    `json:"terminalActorKind"`
	TerminalActorDigest  string    `json:"terminalActorDigest,omitempty"`
	CreatedAt            time.Time `json:"createdAt"`
	ScheduledFor         time.Time `json:"scheduledFor"`
	CompletedAt          time.Time `json:"completedAt"`
}

type signedRolloutReceiptEnvelope struct {
	Format    string                           `json:"format"`
	Version   int                              `json:"version"`
	Payload   json.RawMessage                  `json:"payload"`
	Signature signedApprovalReceiptEnvelopeSig `json:"signature"`
}

// RolloutReceiptVerification proves only a signed Server transition. It does
// not report delivery state and must not be interpreted as Agent execution.
type RolloutReceiptVerification struct {
	Format                 string    `json:"format"`
	Version                int       `json:"version"`
	InstanceDigest         string    `json:"instanceDigest"`
	RolloutID              string    `json:"rolloutId"`
	ApprovalID             string    `json:"approvalId"`
	Status                 string    `json:"status"`
	FailureCode            string    `json:"failureCode,omitempty"`
	FileSHA256             string    `json:"planFileSha256"`
	PoliciesSHA256         string    `json:"policiesSha256"`
	RevisionsSHA256        string    `json:"revisionsSha256"`
	TargetCount            int       `json:"targetCount"`
	PreparedActorDigest    string    `json:"preparedActorDigest"`
	ApprovedActorDigest    string    `json:"approvedActorDigest"`
	ScheduledActorDigest   string    `json:"scheduledActorDigest"`
	TerminalActorKind      string    `json:"terminalActorKind"`
	TerminalActorDigest    string    `json:"terminalActorDigest,omitempty"`
	PreparedAt             time.Time `json:"preparedAt"`
	ApprovalExpiresAt      time.Time `json:"approvalExpiresAt"`
	ApprovedAt             time.Time `json:"approvedAt"`
	CreatedAt              time.Time `json:"createdAt"`
	ScheduledFor           time.Time `json:"scheduledFor"`
	CompletedAt            time.Time `json:"completedAt"`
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
	ServerTransitionOnly   bool      `json:"serverTransitionOnly"`
}

func (s *Signer) SignRolloutReceipt(source RolloutReceiptSource) ([]byte, RolloutReceiptVerification, error) {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize || s.keyID == "" {
		return nil, RolloutReceiptVerification{}, errors.New("audit signer is not initialized")
	}
	document, err := rolloutReceiptDocument(source)
	if err != nil {
		return nil, RolloutReceiptVerification{}, err
	}
	payload, err := json.Marshal(document)
	if err != nil {
		return nil, RolloutReceiptVerification{}, err
	}
	payloadDigest := sha256.Sum256(payload)
	signature := ed25519.Sign(s.privateKey, rolloutReceiptSignatureMessage(payload))
	signatureJSON, err := json.Marshal(signedApprovalReceiptEnvelopeSig{
		Algorithm: SignatureAlgorithm, KeyID: s.keyID, Payload: RolloutReceiptSignaturePayload,
		PayloadSHA256: hex.EncodeToString(payloadDigest[:]), Value: base64.RawURLEncoding.EncodeToString(signature),
	})
	if err != nil {
		return nil, RolloutReceiptVerification{}, err
	}
	result := make([]byte, 0, len(payload)+len(signatureJSON)+180)
	result = append(result, `{"format":"openfield-team-host-policy-rollout-transition-receipt-signed","version":1,"payload":`...)
	result = append(result, payload...)
	result = append(result, `,"signature":`...)
	result = append(result, signatureJSON...)
	result = append(result, '}', '\n')
	verified, err := VerifyRolloutReceipt(result, "", []TrustKey{s.TrustKey()})
	if err != nil {
		return nil, RolloutReceiptVerification{}, fmt.Errorf("verify newly signed rollout receipt: %w", err)
	}
	return result, verified, nil
}

func VerifyRolloutReceipt(data []byte, expectedFileDigest string, trusted []TrustKey) (RolloutReceiptVerification, error) {
	if len(data) == 0 || int64(len(data)) > MaxRolloutReceiptBytes || !utf8.Valid(data) {
		return RolloutReceiptVerification{}, errors.New("team Host policy rollout receipt size or UTF-8 is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return RolloutReceiptVerification{}, err
	}
	var envelope signedRolloutReceiptEnvelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return RolloutReceiptVerification{}, fmt.Errorf("decode signed rollout receipt: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return RolloutReceiptVerification{}, errors.New("signed rollout receipt must contain exactly one JSON document")
	}
	if envelope.Format != SignedRolloutReceiptFormat || envelope.Version != SignedRolloutReceiptVersion || len(envelope.Payload) == 0 ||
		envelope.Signature.Algorithm != SignatureAlgorithm || envelope.Signature.Payload != RolloutReceiptSignaturePayload || envelope.Signature.KeyID == "" {
		return RolloutReceiptVerification{}, errors.New("signed rollout receipt contract is invalid")
	}
	payloadDigest := sha256.Sum256(envelope.Payload)
	declaredPayloadDigest, err := decodeLowerHexDigest(envelope.Signature.PayloadSHA256)
	if err != nil || subtle.ConstantTimeCompare(payloadDigest[:], declaredPayloadDigest) != 1 {
		return RolloutReceiptVerification{}, errors.New("rollout receipt payload digest does not match")
	}
	signature, err := decodeCanonicalBase64URL(envelope.Signature.Value, ed25519.SignatureSize)
	if err != nil {
		return RolloutReceiptVerification{}, errors.New("rollout receipt signature is invalid")
	}
	publicKey, err := trustedPublicKey(envelope.Signature.KeyID, trusted)
	if err != nil {
		return RolloutReceiptVerification{}, err
	}
	if !ed25519.Verify(publicKey, rolloutReceiptSignatureMessage(envelope.Payload), signature) {
		return RolloutReceiptVerification{}, errors.New("rollout receipt signature verification failed")
	}
	var document RolloutReceiptDocument
	payloadDecoder := json.NewDecoder(bytes.NewReader(envelope.Payload))
	payloadDecoder.DisallowUnknownFields()
	if err := payloadDecoder.Decode(&document); err != nil {
		return RolloutReceiptVerification{}, fmt.Errorf("decode rollout receipt payload: %w", err)
	}
	if err := payloadDecoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return RolloutReceiptVerification{}, errors.New("rollout receipt payload must contain exactly one JSON document")
	}
	canonicalPayload, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonicalPayload, envelope.Payload) {
		return RolloutReceiptVerification{}, errors.New("rollout receipt payload is not canonical")
	}
	if err := validateRolloutReceiptDocument(document); err != nil {
		return RolloutReceiptVerification{}, err
	}
	canonicalSignature, _ := json.Marshal(envelope.Signature)
	canonicalFile := make([]byte, 0, len(envelope.Payload)+len(canonicalSignature)+180)
	canonicalFile = append(canonicalFile, `{"format":"openfield-team-host-policy-rollout-transition-receipt-signed","version":1,"payload":`...)
	canonicalFile = append(canonicalFile, envelope.Payload...)
	canonicalFile = append(canonicalFile, `,"signature":`...)
	canonicalFile = append(canonicalFile, canonicalSignature...)
	canonicalFile = append(canonicalFile, '}', '\n')
	if !bytes.Equal(canonicalFile, data) {
		return RolloutReceiptVerification{}, errors.New("signed rollout receipt is not canonical")
	}
	fileDigest := sha256.Sum256(data)
	expectedDigest, normalizedExpected, err := parseExpectedFileDigest(expectedFileDigest)
	if err != nil {
		return RolloutReceiptVerification{}, err
	}
	if expectedDigest != nil && subtle.ConstantTimeCompare(fileDigest[:], expectedDigest) != 1 {
		return RolloutReceiptVerification{}, errors.New("rollout receipt file digest does not match the expected value")
	}
	verification := RolloutReceiptVerification{
		Format: document.Format, Version: document.Version, InstanceDigest: document.InstanceDigest,
		RolloutID: document.RolloutID, ApprovalID: document.ApprovalID, Status: document.Status, FailureCode: document.FailureCode,
		FileSHA256: document.Plan.FileSHA256, PoliciesSHA256: document.Plan.PoliciesSHA256, RevisionsSHA256: document.Plan.RevisionsSHA256,
		TargetCount: document.Plan.TargetCount, PreparedActorDigest: document.Authorization.PreparedActorDigest,
		ApprovedActorDigest: document.Authorization.ApprovedActorDigest, ScheduledActorDigest: document.Schedule.ScheduledActorDigest,
		TerminalActorKind: document.Schedule.TerminalActorKind, TerminalActorDigest: document.Schedule.TerminalActorDigest,
		PreparedAt: document.Authorization.PreparedAt, ApprovalExpiresAt: document.Authorization.ExpiresAt,
		ApprovedAt: document.Authorization.ApprovedAt, CreatedAt: document.Schedule.CreatedAt,
		ScheduledFor: document.Schedule.ScheduledFor, CompletedAt: document.Schedule.CompletedAt,
		DistinctApprover: true, FileDigestSHA256: hex.EncodeToString(fileDigest[:]), ExpectedFileSHA256: normalizedExpected,
		PayloadSHA256: envelope.Signature.PayloadSHA256, SignatureAlgorithm: SignatureAlgorithm,
		ReceiptSigningKeyID: envelope.Signature.KeyID, SignatureVerified: true, SignatureTrusted: true, ServerTransitionOnly: true,
	}
	if document.PlanSignature != nil {
		verification.PlanSignatureBound = true
		verification.PlanSignatureSHA256 = document.PlanSignature.FileSHA256
		verification.PlanSigningKeyID = document.PlanSignature.KeyID
		verification.PlanSignatureExpiresAt = document.PlanSignature.ExpiresAt
	}
	return verification, nil
}

func rolloutReceiptDocument(source RolloutReceiptSource) (RolloutReceiptDocument, error) {
	if strings.TrimSpace(source.InstanceID) == "" || strings.TrimSpace(source.PreparedBy) == "" || strings.TrimSpace(source.ApprovedBy) == "" || strings.TrimSpace(source.ScheduledBy) == "" {
		return RolloutReceiptDocument{}, errors.New("rollout receipt source identifiers are invalid")
	}
	document := RolloutReceiptDocument{
		Format: RolloutReceiptFormat, Version: RolloutReceiptVersion,
		InstanceDigest: approvalReceiptDigest(rolloutReceiptInstanceDomain, source.InstanceID),
		RolloutID:      source.RolloutID, ApprovalID: source.ApprovalID, Status: source.Status, FailureCode: source.FailureCode,
		Plan: ApprovalReceiptPlan{FileSHA256: source.FileSHA256, PoliciesSHA256: source.PoliciesSHA256, RevisionsSHA256: source.RevisionsSHA256, TargetCount: source.TargetCount},
		Authorization: RolloutReceiptAuthorization{
			PreparedActorDigest: rolloutReceiptActorDigest(source.InstanceID, source.PreparedBy), PreparedAt: source.PreparedAt.UTC(),
			ExpiresAt: source.ApprovalExpiresAt.UTC(), ApprovedActorDigest: rolloutReceiptActorDigest(source.InstanceID, source.ApprovedBy), ApprovedAt: source.ApprovedAt.UTC(),
		},
		Schedule: RolloutReceiptSchedule{
			ScheduledActorDigest: rolloutReceiptActorDigest(source.InstanceID, source.ScheduledBy), CreatedAt: source.CreatedAt.UTC(),
			ScheduledFor: source.ScheduledFor.UTC(), CompletedAt: source.CompletedAt.UTC(),
		},
	}
	switch source.Status {
	case "applied":
		document.Schedule.TerminalActorKind = "scheduled_account"
		document.Schedule.TerminalActorDigest = document.Schedule.ScheduledActorDigest
	case "cancelled":
		if strings.TrimSpace(source.TerminalBy) == "" {
			return RolloutReceiptDocument{}, errors.New("rollout receipt cancelling actor is invalid")
		}
		document.Schedule.TerminalActorKind = "cancelling_account"
		document.Schedule.TerminalActorDigest = rolloutReceiptActorDigest(source.InstanceID, source.TerminalBy)
	case "failed", "expired":
		document.Schedule.TerminalActorKind = "local_scheduler"
	}
	if source.PlanSignatureSHA256 != "" || source.PlanSigningKeyID != "" || !source.PlanSignatureExpiresAt.IsZero() {
		document.PlanSignature = &ApprovalReceiptPlanSignature{FileSHA256: source.PlanSignatureSHA256, KeyID: source.PlanSigningKeyID, ExpiresAt: source.PlanSignatureExpiresAt.UTC()}
	}
	if err := validateRolloutReceiptDocument(document); err != nil {
		return RolloutReceiptDocument{}, err
	}
	return document, nil
}

func validateRolloutReceiptDocument(document RolloutReceiptDocument) error {
	if document.Format != RolloutReceiptFormat || document.Version != RolloutReceiptVersion || !validRolloutReceiptIdentifier(document.RolloutID) ||
		!validApprovalReceiptIdentifier(document.ApprovalID) || !validApprovalReceiptDigest(document.InstanceDigest) ||
		!validApprovalReceiptDigest(document.Plan.FileSHA256) || !validApprovalReceiptDigest(document.Plan.PoliciesSHA256) ||
		!validApprovalReceiptDigest(document.Plan.RevisionsSHA256) || document.Plan.TargetCount < 1 || document.Plan.TargetCount > 1000 {
		return errors.New("rollout receipt metadata is invalid")
	}
	if document.Status != "applied" && document.Status != "failed" && document.Status != "expired" && document.Status != "cancelled" {
		return errors.New("rollout receipt terminal status is invalid")
	}
	if (document.Status == "failed" && document.FailureCode != "stale_revision" && document.FailureCode != "invalid_binding") ||
		(document.Status != "failed" && document.FailureCode != "") {
		return errors.New("rollout receipt failure evidence is invalid")
	}
	authorization, schedule := document.Authorization, document.Schedule
	if !validApprovalReceiptDigest(authorization.PreparedActorDigest) || !validApprovalReceiptDigest(authorization.ApprovedActorDigest) ||
		authorization.PreparedActorDigest == authorization.ApprovedActorDigest || !validApprovalReceiptDigest(schedule.ScheduledActorDigest) ||
		!canonicalApprovalReceiptTime(authorization.PreparedAt) || !canonicalApprovalReceiptTime(authorization.ExpiresAt) ||
		!canonicalApprovalReceiptTime(authorization.ApprovedAt) || !canonicalApprovalReceiptTime(schedule.CreatedAt) ||
		!canonicalApprovalReceiptTime(schedule.ScheduledFor) || !canonicalApprovalReceiptTime(schedule.CompletedAt) ||
		!authorization.ExpiresAt.After(authorization.PreparedAt) || authorization.ApprovedAt.Before(authorization.PreparedAt) ||
		!authorization.ApprovedAt.Before(authorization.ExpiresAt) || schedule.CreatedAt.Before(authorization.ApprovedAt) ||
		!schedule.ScheduledFor.After(schedule.CreatedAt) || !schedule.ScheduledFor.Before(authorization.ExpiresAt) ||
		schedule.CompletedAt.Before(schedule.CreatedAt) {
		return errors.New("rollout receipt authorization or schedule evidence is invalid")
	}
	if document.Status == "applied" && (schedule.TerminalActorKind != "scheduled_account" || schedule.TerminalActorDigest != schedule.ScheduledActorDigest) ||
		document.Status == "cancelled" && (schedule.TerminalActorKind != "cancelling_account" || !validApprovalReceiptDigest(schedule.TerminalActorDigest)) ||
		(document.Status == "failed" || document.Status == "expired") && (schedule.TerminalActorKind != "local_scheduler" || schedule.TerminalActorDigest != "") {
		return errors.New("rollout receipt terminal authority evidence is invalid")
	}
	if (document.Status == "applied" || document.Status == "failed") &&
		(schedule.CompletedAt.Before(schedule.ScheduledFor) || !schedule.CompletedAt.Before(authorization.ExpiresAt)) {
		return errors.New("rollout receipt execution time is invalid")
	}
	if document.Status == "expired" && schedule.CompletedAt.Before(schedule.ScheduledFor) {
		return errors.New("rollout receipt expiry time is invalid")
	}
	if document.PlanSignature != nil && (!validApprovalReceiptDigest(document.PlanSignature.FileSHA256) ||
		!validApprovalReceiptKeyID(document.PlanSignature.KeyID) || !canonicalApprovalReceiptTime(document.PlanSignature.ExpiresAt) ||
		document.PlanSignature.ExpiresAt.Before(authorization.ExpiresAt)) {
		return errors.New("rollout receipt plan signature evidence is invalid")
	}
	return nil
}

func rolloutReceiptActorDigest(instanceID, actorID string) string {
	digest := sha256.New()
	_, _ = digest.Write([]byte(rolloutReceiptActorDomain))
	_, _ = digest.Write([]byte(instanceID))
	_, _ = digest.Write([]byte{0})
	_, _ = digest.Write([]byte(actorID))
	return hex.EncodeToString(digest.Sum(nil))
}

func rolloutReceiptSignatureMessage(payload []byte) []byte {
	message := make([]byte, 0, len(rolloutReceiptSignatureDomain)+8+len(payload))
	message = append(message, rolloutReceiptSignatureDomain...)
	length := make([]byte, 8)
	binary.BigEndian.PutUint64(length, uint64(len(payload)))
	message = append(message, length...)
	message = append(message, payload...)
	return message
}

func validRolloutReceiptIdentifier(value string) bool {
	if !strings.HasPrefix(value, "policy-rollout-") || len(value) != len("policy-rollout-")+16 || strings.TrimSpace(value) != value || !utf8.ValidString(value) {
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
