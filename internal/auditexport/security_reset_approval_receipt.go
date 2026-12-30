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
	SecurityResetApprovalReceiptFormat                 = "openfield-account-security-reset-approval-receipt"
	SecurityResetApprovalReceiptVersion                = 1
	SignedSecurityResetApprovalReceiptFormat           = "openfield-account-security-reset-approval-receipt-signed"
	SignedSecurityResetApprovalReceiptVersion          = 1
	SecurityResetApprovalReceiptSignaturePayload       = "exact compact JSON bytes of account security reset approval receipt"
	MaxSecurityResetApprovalReceiptBytes         int64 = 64 << 10

	securityResetApprovalReceiptSignatureDomain = "openfield-account-security-reset-approval-receipt-v1\x00"
	securityResetApprovalReceiptInstanceDomain  = "openfield-account-security-reset-approval-receipt-instance-v1\x00"
	securityResetApprovalReceiptAccountDomain   = "openfield-account-security-reset-approval-receipt-account-v1\x00"
	securityResetApprovalReceiptResetDomain     = "openfield-account-security-reset-approval-receipt-reset-v1\x00"
)

// SecurityResetApprovalReceiptSource contains only the durable authorization
// evidence needed to produce a portable receipt. Raw account and reset IDs are
// transformed to instance-scoped digests before entering the signed payload.
type SecurityResetApprovalReceiptSource struct {
	InstanceID                   string
	ApprovalID                   string
	Status                       string
	TargetUserID                 string
	ResetID                      string
	ResetLifetimeSeconds         int64
	PreparedBy                   string
	PreparedAuthenticationMethod string
	PreparedAt                   time.Time
	ApprovalExpiresAt            time.Time
	ApprovedBy                   string
	ApprovedAuthenticationMethod string
	ApprovedAt                   time.Time
}

type SecurityResetApprovalReceiptDocument struct {
	Format         string                                    `json:"format"`
	Version        int                                       `json:"version"`
	InstanceDigest string                                    `json:"instanceDigest"`
	ApprovalID     string                                    `json:"approvalId"`
	Status         string                                    `json:"status"`
	Reset          SecurityResetApprovalReceiptReset         `json:"reset"`
	Authorization  SecurityResetApprovalReceiptAuthorization `json:"authorization"`
}

type SecurityResetApprovalReceiptReset struct {
	TargetAccountDigest string    `json:"targetAccountDigest"`
	ResetDigest         string    `json:"resetDigest"`
	LifetimeSeconds     int64     `json:"lifetimeSeconds"`
	ExpiresAt           time.Time `json:"expiresAt"`
}

type SecurityResetApprovalReceiptAuthorization struct {
	PreparedActorDigest          string    `json:"preparedActorDigest"`
	PreparedAuthenticationMethod string    `json:"preparedAuthenticationMethod"`
	PreparedAt                   time.Time `json:"preparedAt"`
	ApprovalExpiresAt            time.Time `json:"approvalExpiresAt"`
	ApprovedActorDigest          string    `json:"approvedActorDigest"`
	ApprovedAuthenticationMethod string    `json:"approvedAuthenticationMethod"`
	ApprovedAt                   time.Time `json:"approvedAt"`
}

type signedSecurityResetApprovalReceiptEnvelope struct {
	Format    string                                        `json:"format"`
	Version   int                                           `json:"version"`
	Payload   json.RawMessage                               `json:"payload"`
	Signature signedSecurityResetApprovalReceiptEnvelopeSig `json:"signature"`
}

type signedSecurityResetApprovalReceiptEnvelopeSig struct {
	Algorithm     string `json:"algorithm"`
	KeyID         string `json:"keyId"`
	Payload       string `json:"payload"`
	PayloadSHA256 string `json:"payloadSha256"`
	Value         string `json:"value"`
}

// SecurityResetApprovalReceiptVerification reports only pseudonymous account
// digests. It proves a Server-signed record, not two humans, independent
// devices, phishing resistance, or trusted wall-clock time.
type SecurityResetApprovalReceiptVerification struct {
	Format                       string    `json:"format"`
	Version                      int       `json:"version"`
	InstanceDigest               string    `json:"instanceDigest"`
	ApprovalID                   string    `json:"approvalId"`
	Status                       string    `json:"status"`
	TargetAccountDigest          string    `json:"targetAccountDigest"`
	ResetDigest                  string    `json:"resetDigest"`
	ResetLifetimeSeconds         int64     `json:"resetLifetimeSeconds"`
	ResetExpiresAt               time.Time `json:"resetExpiresAt"`
	PreparedActorDigest          string    `json:"preparedActorDigest"`
	PreparedAuthenticationMethod string    `json:"preparedAuthenticationMethod"`
	PreparedAt                   time.Time `json:"preparedAt"`
	ApprovalExpiresAt            time.Time `json:"approvalExpiresAt"`
	ApprovedActorDigest          string    `json:"approvedActorDigest"`
	ApprovedAuthenticationMethod string    `json:"approvedAuthenticationMethod"`
	ApprovedAt                   time.Time `json:"approvedAt"`
	DistinctAccounts             bool      `json:"distinctAccounts"`
	FileDigestSHA256             string    `json:"fileSha256"`
	ExpectedFileSHA256           string    `json:"expectedFileSha256,omitempty"`
	PayloadSHA256                string    `json:"payloadSha256"`
	SignatureAlgorithm           string    `json:"signatureAlgorithm"`
	ReceiptSigningKeyID          string    `json:"receiptSigningKeyId"`
	SignatureVerified            bool      `json:"signatureVerified"`
	SignatureTrusted             bool      `json:"signatureTrusted"`
}

// SignSecurityResetApprovalReceipt creates deterministic bytes for one issued
// approval. The audit key is reused under a dedicated signature domain.
func (s *Signer) SignSecurityResetApprovalReceipt(source SecurityResetApprovalReceiptSource) ([]byte, SecurityResetApprovalReceiptVerification, error) {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize || s.keyID == "" {
		return nil, SecurityResetApprovalReceiptVerification{}, errors.New("audit signer is not initialized")
	}
	document, err := securityResetApprovalReceiptDocument(source)
	if err != nil {
		return nil, SecurityResetApprovalReceiptVerification{}, err
	}
	payload, err := json.Marshal(document)
	if err != nil {
		return nil, SecurityResetApprovalReceiptVerification{}, err
	}
	payloadDigest := sha256.Sum256(payload)
	signature := ed25519.Sign(s.privateKey, securityResetApprovalReceiptSignatureMessage(payload))
	signatureJSON, err := json.Marshal(signedSecurityResetApprovalReceiptEnvelopeSig{
		Algorithm: SignatureAlgorithm, KeyID: s.keyID, Payload: SecurityResetApprovalReceiptSignaturePayload,
		PayloadSHA256: hex.EncodeToString(payloadDigest[:]), Value: base64.RawURLEncoding.EncodeToString(signature),
	})
	if err != nil {
		return nil, SecurityResetApprovalReceiptVerification{}, err
	}
	result := make([]byte, 0, len(payload)+len(signatureJSON)+160)
	result = append(result, `{"format":"openfield-account-security-reset-approval-receipt-signed","version":1,"payload":`...)
	result = append(result, payload...)
	result = append(result, `,"signature":`...)
	result = append(result, signatureJSON...)
	result = append(result, '}', '\n')
	verified, err := VerifySecurityResetApprovalReceipt(result, "", []TrustKey{s.TrustKey()})
	if err != nil {
		return nil, SecurityResetApprovalReceiptVerification{}, fmt.Errorf("verify newly signed security reset approval receipt: %w", err)
	}
	return result, verified, nil
}

// VerifySecurityResetApprovalReceipt requires an independently pinned audit
// trust key and never adopts trust material from the receipt itself.
func VerifySecurityResetApprovalReceipt(data []byte, expectedFileDigest string, trusted []TrustKey) (SecurityResetApprovalReceiptVerification, error) {
	if len(data) == 0 || int64(len(data)) > MaxSecurityResetApprovalReceiptBytes || !utf8.Valid(data) {
		return SecurityResetApprovalReceiptVerification{}, errors.New("account security reset approval receipt size or UTF-8 is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return SecurityResetApprovalReceiptVerification{}, err
	}
	var envelope signedSecurityResetApprovalReceiptEnvelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return SecurityResetApprovalReceiptVerification{}, fmt.Errorf("decode signed security reset approval receipt: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return SecurityResetApprovalReceiptVerification{}, errors.New("signed security reset approval receipt must contain exactly one JSON document")
	}
	if envelope.Format != SignedSecurityResetApprovalReceiptFormat || envelope.Version != SignedSecurityResetApprovalReceiptVersion || len(envelope.Payload) == 0 ||
		envelope.Signature.Algorithm != SignatureAlgorithm || envelope.Signature.Payload != SecurityResetApprovalReceiptSignaturePayload || envelope.Signature.KeyID == "" {
		return SecurityResetApprovalReceiptVerification{}, errors.New("signed security reset approval receipt contract is invalid")
	}
	payloadDigest := sha256.Sum256(envelope.Payload)
	declaredPayloadDigest, err := decodeLowerHexDigest(envelope.Signature.PayloadSHA256)
	if err != nil || subtle.ConstantTimeCompare(payloadDigest[:], declaredPayloadDigest) != 1 {
		return SecurityResetApprovalReceiptVerification{}, errors.New("security reset approval receipt payload digest does not match")
	}
	signature, err := decodeCanonicalBase64URL(envelope.Signature.Value, ed25519.SignatureSize)
	if err != nil {
		return SecurityResetApprovalReceiptVerification{}, errors.New("security reset approval receipt signature is invalid")
	}
	publicKey, err := trustedPublicKey(envelope.Signature.KeyID, trusted)
	if err != nil {
		return SecurityResetApprovalReceiptVerification{}, err
	}
	if !ed25519.Verify(publicKey, securityResetApprovalReceiptSignatureMessage(envelope.Payload), signature) {
		return SecurityResetApprovalReceiptVerification{}, errors.New("security reset approval receipt signature verification failed")
	}
	var document SecurityResetApprovalReceiptDocument
	payloadDecoder := json.NewDecoder(bytes.NewReader(envelope.Payload))
	payloadDecoder.DisallowUnknownFields()
	if err := payloadDecoder.Decode(&document); err != nil {
		return SecurityResetApprovalReceiptVerification{}, fmt.Errorf("decode security reset approval receipt payload: %w", err)
	}
	if err := payloadDecoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return SecurityResetApprovalReceiptVerification{}, errors.New("security reset approval receipt payload must contain exactly one JSON document")
	}
	canonicalPayload, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonicalPayload, envelope.Payload) {
		return SecurityResetApprovalReceiptVerification{}, errors.New("security reset approval receipt payload is not canonical")
	}
	if err := validateSecurityResetApprovalReceiptDocument(document); err != nil {
		return SecurityResetApprovalReceiptVerification{}, err
	}
	canonicalSignature, _ := json.Marshal(envelope.Signature)
	canonicalFile := make([]byte, 0, len(envelope.Payload)+len(canonicalSignature)+160)
	canonicalFile = append(canonicalFile, `{"format":"openfield-account-security-reset-approval-receipt-signed","version":1,"payload":`...)
	canonicalFile = append(canonicalFile, envelope.Payload...)
	canonicalFile = append(canonicalFile, `,"signature":`...)
	canonicalFile = append(canonicalFile, canonicalSignature...)
	canonicalFile = append(canonicalFile, '}', '\n')
	if !bytes.Equal(canonicalFile, data) {
		return SecurityResetApprovalReceiptVerification{}, errors.New("signed security reset approval receipt is not canonical")
	}
	fileDigest := sha256.Sum256(data)
	expectedDigest, normalizedExpected, err := parseExpectedFileDigest(expectedFileDigest)
	if err != nil {
		return SecurityResetApprovalReceiptVerification{}, err
	}
	if expectedDigest != nil && subtle.ConstantTimeCompare(fileDigest[:], expectedDigest) != 1 {
		return SecurityResetApprovalReceiptVerification{}, errors.New("security reset approval receipt file digest does not match the expected value")
	}
	return SecurityResetApprovalReceiptVerification{
		Format: document.Format, Version: document.Version, InstanceDigest: document.InstanceDigest,
		ApprovalID: document.ApprovalID, Status: document.Status,
		TargetAccountDigest: document.Reset.TargetAccountDigest, ResetDigest: document.Reset.ResetDigest,
		ResetLifetimeSeconds: document.Reset.LifetimeSeconds, ResetExpiresAt: document.Reset.ExpiresAt,
		PreparedActorDigest:          document.Authorization.PreparedActorDigest,
		PreparedAuthenticationMethod: document.Authorization.PreparedAuthenticationMethod,
		PreparedAt:                   document.Authorization.PreparedAt, ApprovalExpiresAt: document.Authorization.ApprovalExpiresAt,
		ApprovedActorDigest:          document.Authorization.ApprovedActorDigest,
		ApprovedAuthenticationMethod: document.Authorization.ApprovedAuthenticationMethod,
		ApprovedAt:                   document.Authorization.ApprovedAt, DistinctAccounts: true,
		FileDigestSHA256: hex.EncodeToString(fileDigest[:]), ExpectedFileSHA256: normalizedExpected,
		PayloadSHA256: envelope.Signature.PayloadSHA256, SignatureAlgorithm: SignatureAlgorithm,
		ReceiptSigningKeyID: envelope.Signature.KeyID, SignatureVerified: true, SignatureTrusted: true,
	}, nil
}

func securityResetApprovalReceiptDocument(source SecurityResetApprovalReceiptSource) (SecurityResetApprovalReceiptDocument, error) {
	if strings.TrimSpace(source.InstanceID) == "" || strings.TrimSpace(source.TargetUserID) == "" || strings.TrimSpace(source.ResetID) == "" ||
		strings.TrimSpace(source.PreparedBy) == "" || strings.TrimSpace(source.ApprovedBy) == "" ||
		source.ResetLifetimeSeconds < int64(time.Hour/time.Second) || source.ResetLifetimeSeconds > int64(24*time.Hour/time.Second) ||
		source.ResetLifetimeSeconds%int64(time.Hour/time.Second) != 0 {
		return SecurityResetApprovalReceiptDocument{}, errors.New("security reset approval receipt source identifiers are invalid")
	}
	document := SecurityResetApprovalReceiptDocument{
		Format: SecurityResetApprovalReceiptFormat, Version: SecurityResetApprovalReceiptVersion,
		InstanceDigest: securityResetApprovalReceiptDigest(securityResetApprovalReceiptInstanceDomain, source.InstanceID),
		ApprovalID:     source.ApprovalID, Status: source.Status,
		Reset: SecurityResetApprovalReceiptReset{
			TargetAccountDigest: securityResetApprovalReceiptAccountDigest(source.InstanceID, source.TargetUserID),
			ResetDigest:         securityResetApprovalReceiptDigest(securityResetApprovalReceiptResetDomain+source.InstanceID+"\x00", source.ResetID),
			LifetimeSeconds:     source.ResetLifetimeSeconds,
			ExpiresAt:           source.ApprovedAt.UTC().Add(time.Duration(source.ResetLifetimeSeconds) * time.Second),
		},
		Authorization: SecurityResetApprovalReceiptAuthorization{
			PreparedActorDigest:          securityResetApprovalReceiptAccountDigest(source.InstanceID, source.PreparedBy),
			PreparedAuthenticationMethod: source.PreparedAuthenticationMethod,
			PreparedAt:                   source.PreparedAt.UTC(), ApprovalExpiresAt: source.ApprovalExpiresAt.UTC(),
			ApprovedActorDigest:          securityResetApprovalReceiptAccountDigest(source.InstanceID, source.ApprovedBy),
			ApprovedAuthenticationMethod: source.ApprovedAuthenticationMethod, ApprovedAt: source.ApprovedAt.UTC(),
		},
	}
	if err := validateSecurityResetApprovalReceiptDocument(document); err != nil {
		return SecurityResetApprovalReceiptDocument{}, err
	}
	return document, nil
}

func validateSecurityResetApprovalReceiptDocument(document SecurityResetApprovalReceiptDocument) error {
	if document.Format != SecurityResetApprovalReceiptFormat || document.Version != SecurityResetApprovalReceiptVersion || document.Status != "issued" ||
		!validSecurityResetApprovalReceiptIdentifier(document.ApprovalID) || !validApprovalReceiptDigest(document.InstanceDigest) ||
		!validApprovalReceiptDigest(document.Reset.TargetAccountDigest) || !validApprovalReceiptDigest(document.Reset.ResetDigest) ||
		document.Reset.LifetimeSeconds < int64(time.Hour/time.Second) || document.Reset.LifetimeSeconds > int64(24*time.Hour/time.Second) ||
		document.Reset.LifetimeSeconds%int64(time.Hour/time.Second) != 0 || !canonicalApprovalReceiptTime(document.Reset.ExpiresAt) {
		return errors.New("security reset approval receipt metadata is invalid")
	}
	authorization := document.Authorization
	if !validApprovalReceiptDigest(authorization.PreparedActorDigest) || !validApprovalReceiptDigest(authorization.ApprovedActorDigest) ||
		!validSecurityResetApprovalReceiptAuthenticationMethod(authorization.PreparedAuthenticationMethod) ||
		!validSecurityResetApprovalReceiptAuthenticationMethod(authorization.ApprovedAuthenticationMethod) ||
		authorization.PreparedActorDigest == authorization.ApprovedActorDigest ||
		authorization.PreparedActorDigest == document.Reset.TargetAccountDigest || authorization.ApprovedActorDigest == document.Reset.TargetAccountDigest ||
		!canonicalApprovalReceiptTime(authorization.PreparedAt) || !canonicalApprovalReceiptTime(authorization.ApprovalExpiresAt) ||
		!canonicalApprovalReceiptTime(authorization.ApprovedAt) || !authorization.ApprovalExpiresAt.After(authorization.PreparedAt) ||
		authorization.ApprovedAt.Before(authorization.PreparedAt) || authorization.ApprovedAt.After(authorization.ApprovalExpiresAt) ||
		!document.Reset.ExpiresAt.Equal(authorization.ApprovedAt.Add(time.Duration(document.Reset.LifetimeSeconds)*time.Second)) {
		return errors.New("security reset approval receipt authorization evidence is invalid")
	}
	return nil
}

func securityResetApprovalReceiptAccountDigest(instanceID, accountID string) string {
	digest := sha256.New()
	_, _ = digest.Write([]byte(securityResetApprovalReceiptAccountDomain))
	_, _ = digest.Write([]byte(instanceID))
	_, _ = digest.Write([]byte{0})
	_, _ = digest.Write([]byte(accountID))
	return hex.EncodeToString(digest.Sum(nil))
}

func securityResetApprovalReceiptDigest(domain, value string) string {
	digest := sha256.New()
	_, _ = digest.Write([]byte(domain))
	_, _ = digest.Write([]byte(value))
	return hex.EncodeToString(digest.Sum(nil))
}

func securityResetApprovalReceiptSignatureMessage(payload []byte) []byte {
	message := make([]byte, 0, len(securityResetApprovalReceiptSignatureDomain)+8+len(payload))
	message = append(message, securityResetApprovalReceiptSignatureDomain...)
	length := make([]byte, 8)
	binary.BigEndian.PutUint64(length, uint64(len(payload)))
	message = append(message, length...)
	message = append(message, payload...)
	return message
}

func validSecurityResetApprovalReceiptAuthenticationMethod(value string) bool {
	return value == "totp" || value == "passkey"
}

func validSecurityResetApprovalReceiptIdentifier(value string) bool {
	if !strings.HasPrefix(value, "reset-approval-") || len(value) != len("reset-approval-")+16 || strings.TrimSpace(value) != value || !utf8.ValidString(value) {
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
