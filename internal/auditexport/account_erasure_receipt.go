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
	"unicode/utf8"
)

const (
	AccountErasureReceiptFormat                 = "openfield-account-erasure-receipt"
	AccountErasureReceiptVersion                = 1
	SignedAccountErasureReceiptFormat           = "openfield-account-erasure-receipt-signed"
	SignedAccountErasureReceiptVersion          = 1
	AccountErasureReceiptSignaturePayload       = "exact compact JSON bytes of account erasure receipt"
	MaxAccountErasureReceiptBytes         int64 = 64 << 10

	accountErasureReceiptSignatureDomain = "openfield-account-erasure-receipt-v1\x00"
	accountErasureReceiptInstanceDomain  = "openfield-account-erasure-receipt-instance-v1\x00"
	accountErasureReceiptAccountDomain   = "openfield-account-erasure-receipt-account-v1\x00"
	accountErasureReceiptTombstoneDomain = "openfield-account-erasure-receipt-tombstone-v1\x00"
)

type AccountErasureReceiptSource struct {
	InstanceID                   string
	ApprovalID                   string
	Status                       string
	TargetUserID                 string
	StateToken                   string
	SchemaVersion                int
	RetentionPolicyID            string
	RetentionDisclosureVersion   int
	RowsErased                   int
	RowsPseudonymized            int
	RowsRetained                 int
	PreparedBy                   string
	PreparedAuthenticationMethod string
	PreparedAt                   time.Time
	ApprovalExpiresAt            time.Time
	ApprovedBy                   string
	ApprovedAuthenticationMethod string
	ApprovedAt                   time.Time
	TombstoneUsername            string
}

type AccountErasureReceiptDocument struct {
	Format         string                             `json:"format"`
	Version        int                                `json:"version"`
	InstanceDigest string                             `json:"instanceDigest"`
	ApprovalID     string                             `json:"approvalId"`
	Status         string                             `json:"status"`
	Target         AccountErasureReceiptTarget        `json:"target"`
	Binding        AccountErasureReceiptBinding       `json:"binding"`
	Impact         AccountErasureReceiptImpact        `json:"impact"`
	Authorization  AccountErasureReceiptAuthorization `json:"authorization"`
	Application    AccountErasureReceiptApplication   `json:"application"`
}

type AccountErasureReceiptTarget struct {
	AccountDigest string `json:"accountDigest"`
}

type AccountErasureReceiptBinding struct {
	StateToken                 string `json:"stateToken"`
	SchemaVersion              int    `json:"schemaVersion"`
	RetentionPolicyID          string `json:"retentionPolicyId"`
	RetentionDisclosureVersion int    `json:"retentionDisclosureVersion"`
}

type AccountErasureReceiptImpact struct {
	RowsErased        int `json:"rowsErased"`
	RowsPseudonymized int `json:"rowsPseudonymized"`
	RowsRetained      int `json:"rowsRetained"`
}

type AccountErasureReceiptAuthorization struct {
	PreparedActorDigest          string    `json:"preparedActorDigest"`
	PreparedAuthenticationMethod string    `json:"preparedAuthenticationMethod"`
	PreparedAt                   time.Time `json:"preparedAt"`
	ApprovalExpiresAt            time.Time `json:"approvalExpiresAt"`
	ApprovedActorDigest          string    `json:"approvedActorDigest"`
	ApprovedAuthenticationMethod string    `json:"approvedAuthenticationMethod"`
	ApprovedAt                   time.Time `json:"approvedAt"`
}

type AccountErasureReceiptApplication struct {
	TombstoneDigest string `json:"tombstoneDigest"`
}

type signedAccountErasureReceiptEnvelope struct {
	Format    string                                 `json:"format"`
	Version   int                                    `json:"version"`
	Payload   json.RawMessage                        `json:"payload"`
	Signature signedAccountErasureReceiptEnvelopeSig `json:"signature"`
}

type signedAccountErasureReceiptEnvelopeSig struct {
	Algorithm     string `json:"algorithm"`
	KeyID         string `json:"keyId"`
	Payload       string `json:"payload"`
	PayloadSHA256 string `json:"payloadSha256"`
	Value         string `json:"value"`
}

type AccountErasureReceiptVerification struct {
	Format                       string    `json:"format"`
	Version                      int       `json:"version"`
	InstanceDigest               string    `json:"instanceDigest"`
	ApprovalID                   string    `json:"approvalId"`
	Status                       string    `json:"status"`
	TargetAccountDigest          string    `json:"targetAccountDigest"`
	StateToken                   string    `json:"stateToken"`
	SchemaVersion                int       `json:"schemaVersion"`
	RetentionPolicyID            string    `json:"retentionPolicyId"`
	RetentionDisclosureVersion   int       `json:"retentionDisclosureVersion"`
	RowsErased                   int       `json:"rowsErased"`
	RowsPseudonymized            int       `json:"rowsPseudonymized"`
	RowsRetained                 int       `json:"rowsRetained"`
	PreparedActorDigest          string    `json:"preparedActorDigest"`
	PreparedAuthenticationMethod string    `json:"preparedAuthenticationMethod"`
	PreparedAt                   time.Time `json:"preparedAt"`
	ApprovalExpiresAt            time.Time `json:"approvalExpiresAt"`
	ApprovedActorDigest          string    `json:"approvedActorDigest"`
	ApprovedAuthenticationMethod string    `json:"approvedAuthenticationMethod"`
	ApprovedAt                   time.Time `json:"approvedAt"`
	TombstoneDigest              string    `json:"tombstoneDigest"`
	DistinctAccounts             bool      `json:"distinctAccounts"`
	FileDigestSHA256             string    `json:"fileSha256"`
	ExpectedFileSHA256           string    `json:"expectedFileSha256,omitempty"`
	PayloadSHA256                string    `json:"payloadSha256"`
	SignatureAlgorithm           string    `json:"signatureAlgorithm"`
	ReceiptSigningKeyID          string    `json:"receiptSigningKeyId"`
	SignatureVerified            bool      `json:"signatureVerified"`
	SignatureTrusted             bool      `json:"signatureTrusted"`
}

func (s *Signer) SignAccountErasureReceipt(source AccountErasureReceiptSource) ([]byte, AccountErasureReceiptVerification, error) {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize || s.keyID == "" {
		return nil, AccountErasureReceiptVerification{}, errors.New("audit signer is not initialized")
	}
	document, err := accountErasureReceiptDocument(source)
	if err != nil {
		return nil, AccountErasureReceiptVerification{}, err
	}
	payload, err := json.Marshal(document)
	if err != nil {
		return nil, AccountErasureReceiptVerification{}, err
	}
	payloadDigest := sha256.Sum256(payload)
	signature := ed25519.Sign(s.privateKey, accountErasureReceiptSignatureMessage(payload))
	signatureJSON, err := json.Marshal(signedAccountErasureReceiptEnvelopeSig{
		Algorithm: SignatureAlgorithm, KeyID: s.keyID, Payload: AccountErasureReceiptSignaturePayload,
		PayloadSHA256: hex.EncodeToString(payloadDigest[:]), Value: base64.RawURLEncoding.EncodeToString(signature),
	})
	if err != nil {
		return nil, AccountErasureReceiptVerification{}, err
	}
	result := make([]byte, 0, len(payload)+len(signatureJSON)+128)
	result = append(result, `{"format":"openfield-account-erasure-receipt-signed","version":1,"payload":`...)
	result = append(result, payload...)
	result = append(result, `,"signature":`...)
	result = append(result, signatureJSON...)
	result = append(result, '}', '\n')
	verified, err := VerifyAccountErasureReceipt(result, "", []TrustKey{s.TrustKey()})
	if err != nil {
		return nil, AccountErasureReceiptVerification{}, fmt.Errorf("verify newly signed account erasure receipt: %w", err)
	}
	return result, verified, nil
}

func VerifyAccountErasureReceipt(data []byte, expectedFileDigest string, trusted []TrustKey) (AccountErasureReceiptVerification, error) {
	if len(data) == 0 || int64(len(data)) > MaxAccountErasureReceiptBytes || !utf8.Valid(data) {
		return AccountErasureReceiptVerification{}, errors.New("account erasure receipt size or UTF-8 is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return AccountErasureReceiptVerification{}, err
	}
	var envelope signedAccountErasureReceiptEnvelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return AccountErasureReceiptVerification{}, fmt.Errorf("decode signed account erasure receipt: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return AccountErasureReceiptVerification{}, errors.New("signed account erasure receipt must contain exactly one JSON document")
	}
	if envelope.Format != SignedAccountErasureReceiptFormat || envelope.Version != SignedAccountErasureReceiptVersion || len(envelope.Payload) == 0 ||
		envelope.Signature.Algorithm != SignatureAlgorithm || envelope.Signature.Payload != AccountErasureReceiptSignaturePayload || envelope.Signature.KeyID == "" {
		return AccountErasureReceiptVerification{}, errors.New("signed account erasure receipt contract is invalid")
	}
	payloadDigest := sha256.Sum256(envelope.Payload)
	declaredPayloadDigest, err := decodeLowerHexDigest(envelope.Signature.PayloadSHA256)
	if err != nil || subtle.ConstantTimeCompare(payloadDigest[:], declaredPayloadDigest) != 1 {
		return AccountErasureReceiptVerification{}, errors.New("account erasure receipt payload digest does not match")
	}
	signature, err := decodeCanonicalBase64URL(envelope.Signature.Value, ed25519.SignatureSize)
	if err != nil {
		return AccountErasureReceiptVerification{}, errors.New("account erasure receipt signature is invalid")
	}
	publicKey, err := trustedPublicKey(envelope.Signature.KeyID, trusted)
	if err != nil {
		return AccountErasureReceiptVerification{}, err
	}
	if !ed25519.Verify(publicKey, accountErasureReceiptSignatureMessage(envelope.Payload), signature) {
		return AccountErasureReceiptVerification{}, errors.New("account erasure receipt signature verification failed")
	}
	var document AccountErasureReceiptDocument
	payloadDecoder := json.NewDecoder(bytes.NewReader(envelope.Payload))
	payloadDecoder.DisallowUnknownFields()
	if err := payloadDecoder.Decode(&document); err != nil {
		return AccountErasureReceiptVerification{}, fmt.Errorf("decode account erasure receipt payload: %w", err)
	}
	if err := payloadDecoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return AccountErasureReceiptVerification{}, errors.New("account erasure receipt payload must contain exactly one JSON document")
	}
	canonicalPayload, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonicalPayload, envelope.Payload) {
		return AccountErasureReceiptVerification{}, errors.New("account erasure receipt payload is not canonical")
	}
	if err := validateAccountErasureReceiptDocument(document); err != nil {
		return AccountErasureReceiptVerification{}, err
	}
	canonicalSignature, _ := json.Marshal(envelope.Signature)
	canonicalFile := make([]byte, 0, len(envelope.Payload)+len(canonicalSignature)+128)
	canonicalFile = append(canonicalFile, `{"format":"openfield-account-erasure-receipt-signed","version":1,"payload":`...)
	canonicalFile = append(canonicalFile, envelope.Payload...)
	canonicalFile = append(canonicalFile, `,"signature":`...)
	canonicalFile = append(canonicalFile, canonicalSignature...)
	canonicalFile = append(canonicalFile, '}', '\n')
	if !bytes.Equal(canonicalFile, data) {
		return AccountErasureReceiptVerification{}, errors.New("signed account erasure receipt is not canonical")
	}
	fileDigest := sha256.Sum256(data)
	expectedDigest, normalizedExpected, err := parseExpectedFileDigest(expectedFileDigest)
	if err != nil {
		return AccountErasureReceiptVerification{}, err
	}
	if expectedDigest != nil && subtle.ConstantTimeCompare(fileDigest[:], expectedDigest) != 1 {
		return AccountErasureReceiptVerification{}, errors.New("account erasure receipt file digest does not match the expected value")
	}
	return AccountErasureReceiptVerification{
		Format: document.Format, Version: document.Version, InstanceDigest: document.InstanceDigest,
		ApprovalID: document.ApprovalID, Status: document.Status, TargetAccountDigest: document.Target.AccountDigest,
		StateToken: document.Binding.StateToken, SchemaVersion: document.Binding.SchemaVersion,
		RetentionPolicyID: document.Binding.RetentionPolicyID, RetentionDisclosureVersion: document.Binding.RetentionDisclosureVersion,
		RowsErased: document.Impact.RowsErased, RowsPseudonymized: document.Impact.RowsPseudonymized, RowsRetained: document.Impact.RowsRetained,
		PreparedActorDigest: document.Authorization.PreparedActorDigest, PreparedAuthenticationMethod: document.Authorization.PreparedAuthenticationMethod,
		PreparedAt: document.Authorization.PreparedAt, ApprovalExpiresAt: document.Authorization.ApprovalExpiresAt,
		ApprovedActorDigest: document.Authorization.ApprovedActorDigest, ApprovedAuthenticationMethod: document.Authorization.ApprovedAuthenticationMethod,
		ApprovedAt: document.Authorization.ApprovedAt, TombstoneDigest: document.Application.TombstoneDigest,
		DistinctAccounts: document.Authorization.PreparedActorDigest != document.Authorization.ApprovedActorDigest,
		FileDigestSHA256: hex.EncodeToString(fileDigest[:]), ExpectedFileSHA256: normalizedExpected,
		PayloadSHA256: envelope.Signature.PayloadSHA256, SignatureAlgorithm: envelope.Signature.Algorithm,
		ReceiptSigningKeyID: envelope.Signature.KeyID, SignatureVerified: true, SignatureTrusted: true,
	}, nil
}

func accountErasureReceiptDocument(source AccountErasureReceiptSource) (AccountErasureReceiptDocument, error) {
	if strings.TrimSpace(source.InstanceID) == "" || strings.TrimSpace(source.TargetUserID) == "" || strings.TrimSpace(source.PreparedBy) == "" ||
		strings.TrimSpace(source.ApprovedBy) == "" || strings.TrimSpace(source.TombstoneUsername) == "" {
		return AccountErasureReceiptDocument{}, errors.New("account erasure receipt source is incomplete")
	}
	document := AccountErasureReceiptDocument{
		Format: AccountErasureReceiptFormat, Version: AccountErasureReceiptVersion,
		InstanceDigest: accountErasureReceiptDigest(accountErasureReceiptInstanceDomain, source.InstanceID, ""),
		ApprovalID:     source.ApprovalID, Status: source.Status,
		Target: AccountErasureReceiptTarget{AccountDigest: accountErasureReceiptDigest(accountErasureReceiptAccountDomain, source.InstanceID, source.TargetUserID)},
		Binding: AccountErasureReceiptBinding{StateToken: source.StateToken, SchemaVersion: source.SchemaVersion,
			RetentionPolicyID: source.RetentionPolicyID, RetentionDisclosureVersion: source.RetentionDisclosureVersion},
		Impact: AccountErasureReceiptImpact{RowsErased: source.RowsErased, RowsPseudonymized: source.RowsPseudonymized, RowsRetained: source.RowsRetained},
		Authorization: AccountErasureReceiptAuthorization{
			PreparedActorDigest:          accountErasureReceiptDigest(accountErasureReceiptAccountDomain, source.InstanceID, source.PreparedBy),
			PreparedAuthenticationMethod: source.PreparedAuthenticationMethod, PreparedAt: source.PreparedAt.UTC(), ApprovalExpiresAt: source.ApprovalExpiresAt.UTC(),
			ApprovedActorDigest:          accountErasureReceiptDigest(accountErasureReceiptAccountDomain, source.InstanceID, source.ApprovedBy),
			ApprovedAuthenticationMethod: source.ApprovedAuthenticationMethod, ApprovedAt: source.ApprovedAt.UTC(),
		},
		Application: AccountErasureReceiptApplication{TombstoneDigest: accountErasureReceiptDigest(accountErasureReceiptTombstoneDomain, source.InstanceID, source.TombstoneUsername)},
	}
	if err := validateAccountErasureReceiptDocument(document); err != nil {
		return AccountErasureReceiptDocument{}, err
	}
	return document, nil
}

func validateAccountErasureReceiptDocument(document AccountErasureReceiptDocument) error {
	auth := document.Authorization
	if document.Format != AccountErasureReceiptFormat || document.Version != AccountErasureReceiptVersion || document.Status != "applied" ||
		!validAccountErasureReceiptApprovalID(document.ApprovalID) || !validAccountErasureReceiptDigest(document.InstanceDigest) ||
		!validAccountErasureReceiptDigest(document.Target.AccountDigest) || !validAccountErasureReceiptDigest(auth.PreparedActorDigest) ||
		!validAccountErasureReceiptDigest(auth.ApprovedActorDigest) || auth.PreparedActorDigest == auth.ApprovedActorDigest ||
		auth.PreparedActorDigest == document.Target.AccountDigest || auth.ApprovedActorDigest == document.Target.AccountDigest ||
		!validAccountErasureReceiptDigest(document.Application.TombstoneDigest) || !validAccountErasureReceiptBinding(document.Binding) ||
		document.Impact.RowsErased < 0 || document.Impact.RowsPseudonymized < 1 || document.Impact.RowsRetained < 0 ||
		!validAccountErasureAuthenticationMethod(auth.PreparedAuthenticationMethod) || !validAccountErasureAuthenticationMethod(auth.ApprovedAuthenticationMethod) ||
		!validAccountErasureReceiptTime(auth.PreparedAt) || !validAccountErasureReceiptTime(auth.ApprovalExpiresAt) || !validAccountErasureReceiptTime(auth.ApprovedAt) ||
		!auth.PreparedAt.Before(auth.ApprovalExpiresAt) || auth.ApprovedAt.Before(auth.PreparedAt) || auth.ApprovedAt.After(auth.ApprovalExpiresAt) {
		return errors.New("account erasure receipt contract is invalid")
	}
	return nil
}

func validAccountErasureReceiptBinding(binding AccountErasureReceiptBinding) bool {
	return len(binding.StateToken) == 50 && strings.HasPrefix(binding.StateToken, "sha256-") &&
		len(binding.RetentionPolicyID) == 50 && strings.HasPrefix(binding.RetentionPolicyID, "sha256-") &&
		binding.SchemaVersion >= 36 && binding.RetentionDisclosureVersion == 3
}

func validAccountErasureReceiptApprovalID(value string) bool {
	if len(value) != 33 || !strings.HasPrefix(value, "erasure-approval-") {
		return false
	}
	for _, character := range value {
		if !(character >= 'A' && character <= 'Z') && !(character >= 'a' && character <= 'z') && !(character >= '0' && character <= '9') && character != '-' && character != '_' {
			return false
		}
	}
	return true
}

func validAccountErasureReceiptDigest(value string) bool {
	if len(value) != 50 || !strings.HasPrefix(value, "sha256-") {
		return false
	}
	_, err := decodeCanonicalBase64URL(strings.TrimPrefix(value, "sha256-"), sha256.Size)
	return err == nil
}

func validAccountErasureAuthenticationMethod(value string) bool {
	return value == "totp" || value == "passkey"
}

func validAccountErasureReceiptTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond() == 0 && value.Year() >= 2000 && value.Year() <= 3000
}

func accountErasureReceiptDigest(domain, instanceID, value string) string {
	digest := sha256.Sum256([]byte(domain + instanceID + "\x00" + value))
	return "sha256-" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func accountErasureReceiptSignatureMessage(payload []byte) []byte {
	result := make([]byte, 0, len(accountErasureReceiptSignatureDomain)+8+len(payload))
	result = append(result, accountErasureReceiptSignatureDomain...)
	length := make([]byte, 8)
	binary.BigEndian.PutUint64(length, uint64(len(payload)))
	result = append(result, length...)
	return append(result, payload...)
}
