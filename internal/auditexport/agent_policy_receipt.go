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

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

const (
	AgentPolicyReceiptFormat                 = "openfield-agent-team-host-policy-acceptance-receipt"
	AgentPolicyReceiptVersion                = 1
	SignedAgentPolicyReceiptFormat           = "openfield-agent-team-host-policy-acceptance-receipt-signed"
	SignedAgentPolicyReceiptVersion          = 1
	AgentPolicyReceiptSignaturePayload       = "exact compact JSON bytes of Agent team Host policy acceptance receipt"
	MaxAgentPolicyReceiptBytes         int64 = 64 << 10

	agentPolicyReceiptSignatureDomain = "openfield-agent-team-host-policy-acceptance-receipt-v1\x00"
	agentPolicyReceiptInstanceDomain  = "openfield-agent-team-host-policy-acceptance-receipt-instance-v1\x00"
)

// AgentPolicyReceiptSource contains an acknowledgement already verified by
// both Relay and Store against the enrolled Agent identity.
type AgentPolicyReceiptSource struct {
	InstanceID      string
	Acknowledgement protocol.TeamTrustPolicyAck
	AgentPublicKey  []byte
	AgentSignature  []byte
	RecordedAt      time.Time
}

type AgentPolicyReceiptDocument struct {
	Format          string                     `json:"format"`
	Version         int                        `json:"version"`
	InstanceDigest  string                     `json:"instanceDigest"`
	Acknowledgement AgentPolicyAcknowledgement `json:"acknowledgement"`
	AgentIdentity   AgentPolicyReceiptIdentity `json:"agentIdentity"`
	ServerWitness   AgentPolicyReceiptWitness  `json:"serverWitness"`
}

type AgentPolicyAcknowledgement struct {
	PolicyVersion               int      `json:"policyVersion"`
	DeviceID                    string   `json:"deviceId"`
	Revision                    int64    `json:"revision"`
	PolicyKeyID                 string   `json:"policyKeyId"`
	PolicyExpiresAt             int64    `json:"policyExpiresAt"`
	EffectiveMaxTrustLease      string   `json:"effectiveMaxTrustLease"`
	EffectiveMaxSessionDuration string   `json:"effectiveMaxSessionDuration,omitempty"`
	EffectiveCapabilities       []string `json:"effectiveCapabilities"`
	State                       string   `json:"state"`
	AcceptedAt                  int64    `json:"acceptedAt"`
}

type AgentPolicyReceiptIdentity struct {
	Algorithm      string `json:"algorithm"`
	PublicKey      string `json:"publicKey"`
	KeyFingerprint string `json:"keyFingerprint"`
	Signature      string `json:"signature"`
}

type AgentPolicyReceiptWitness struct {
	RecordedAt    time.Time `json:"recordedAt"`
	EvidenceScope string    `json:"evidenceScope"`
}

type signedAgentPolicyReceiptEnvelope struct {
	Format    string                           `json:"format"`
	Version   int                              `json:"version"`
	Payload   json.RawMessage                  `json:"payload"`
	Signature signedApprovalReceiptEnvelopeSig `json:"signature"`
}

type AgentPolicyReceiptVerification struct {
	Format                      string    `json:"format"`
	Version                     int       `json:"version"`
	InstanceDigest              string    `json:"instanceDigest"`
	DeviceID                    string    `json:"deviceId"`
	PolicyVersion               int       `json:"policyVersion"`
	Revision                    int64     `json:"revision"`
	PolicyKeyID                 string    `json:"policyKeyId"`
	State                       string    `json:"state"`
	AcceptedAt                  time.Time `json:"acceptedAt"`
	PolicyExpiresAt             time.Time `json:"policyExpiresAt"`
	RecordedAt                  time.Time `json:"recordedAt"`
	AgentKeyFingerprint         string    `json:"agentKeyFingerprint"`
	AgentSignatureVerified      bool      `json:"agentSignatureVerified"`
	AgentKeyIndependentlyPinned bool      `json:"agentKeyIndependentlyPinned"`
	ServerWitnessVerified       bool      `json:"serverWitnessVerified"`
	ServerWitnessTrusted        bool      `json:"serverWitnessTrusted"`
	ReceiptSigningKeyID         string    `json:"receiptSigningKeyId"`
	FileDigestSHA256            string    `json:"fileSha256"`
	ExpectedFileSHA256          string    `json:"expectedFileSha256,omitempty"`
	CurrentComplianceProven     bool      `json:"currentComplianceProven"`
}

func (s *Signer) SignAgentPolicyReceipt(source AgentPolicyReceiptSource) ([]byte, AgentPolicyReceiptVerification, error) {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize || s.keyID == "" {
		return nil, AgentPolicyReceiptVerification{}, errors.New("audit signer is not initialized")
	}
	document, err := agentPolicyReceiptDocument(source)
	if err != nil {
		return nil, AgentPolicyReceiptVerification{}, err
	}
	payload, err := json.Marshal(document)
	if err != nil {
		return nil, AgentPolicyReceiptVerification{}, err
	}
	payloadDigest := sha256.Sum256(payload)
	signature := ed25519.Sign(s.privateKey, agentPolicyReceiptSignatureMessage(payload))
	sig, err := json.Marshal(signedApprovalReceiptEnvelopeSig{Algorithm: SignatureAlgorithm, KeyID: s.keyID,
		Payload: AgentPolicyReceiptSignaturePayload, PayloadSHA256: hex.EncodeToString(payloadDigest[:]),
		Value: base64.RawURLEncoding.EncodeToString(signature)})
	if err != nil {
		return nil, AgentPolicyReceiptVerification{}, err
	}
	result := append([]byte(`{"format":"openfield-agent-team-host-policy-acceptance-receipt-signed","version":1,"payload":`), payload...)
	result = append(result, `,"signature":`...)
	result = append(result, sig...)
	result = append(result, '}', '\n')
	verified, err := VerifyAgentPolicyReceipt(result, "", []TrustKey{s.TrustKey()}, "")
	if err != nil {
		return nil, AgentPolicyReceiptVerification{}, fmt.Errorf("verify newly signed Agent policy receipt: %w", err)
	}
	return result, verified, nil
}

func VerifyAgentPolicyReceipt(data []byte, expectedFileDigest string, trusted []TrustKey, trustedAgentFingerprint string) (AgentPolicyReceiptVerification, error) {
	if len(data) == 0 || int64(len(data)) > MaxAgentPolicyReceiptBytes || !utf8.Valid(data) {
		return AgentPolicyReceiptVerification{}, errors.New("Agent policy receipt size or UTF-8 is invalid")
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return AgentPolicyReceiptVerification{}, err
	}
	var envelope signedAgentPolicyReceiptEnvelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return AgentPolicyReceiptVerification{}, fmt.Errorf("decode signed Agent policy receipt: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return AgentPolicyReceiptVerification{}, errors.New("signed Agent policy receipt must contain exactly one JSON document")
	}
	if envelope.Format != SignedAgentPolicyReceiptFormat || envelope.Version != SignedAgentPolicyReceiptVersion || len(envelope.Payload) == 0 ||
		envelope.Signature.Algorithm != SignatureAlgorithm || envelope.Signature.Payload != AgentPolicyReceiptSignaturePayload || envelope.Signature.KeyID == "" {
		return AgentPolicyReceiptVerification{}, errors.New("signed Agent policy receipt contract is invalid")
	}
	payloadDigest := sha256.Sum256(envelope.Payload)
	declaredDigest, err := decodeLowerHexDigest(envelope.Signature.PayloadSHA256)
	if err != nil || subtle.ConstantTimeCompare(payloadDigest[:], declaredDigest) != 1 {
		return AgentPolicyReceiptVerification{}, errors.New("Agent policy receipt payload digest does not match")
	}
	serverSignature, err := decodeCanonicalBase64URL(envelope.Signature.Value, ed25519.SignatureSize)
	if err != nil {
		return AgentPolicyReceiptVerification{}, errors.New("Agent policy receipt witness signature is invalid")
	}
	witnessKey, err := trustedPublicKey(envelope.Signature.KeyID, trusted)
	if err != nil {
		return AgentPolicyReceiptVerification{}, err
	}
	if !ed25519.Verify(witnessKey, agentPolicyReceiptSignatureMessage(envelope.Payload), serverSignature) {
		return AgentPolicyReceiptVerification{}, errors.New("Agent policy receipt witness signature verification failed")
	}
	var document AgentPolicyReceiptDocument
	payloadDecoder := json.NewDecoder(bytes.NewReader(envelope.Payload))
	payloadDecoder.DisallowUnknownFields()
	if err := payloadDecoder.Decode(&document); err != nil {
		return AgentPolicyReceiptVerification{}, fmt.Errorf("decode Agent policy receipt payload: %w", err)
	}
	if err := payloadDecoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return AgentPolicyReceiptVerification{}, errors.New("Agent policy receipt payload must contain exactly one JSON document")
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonical, envelope.Payload) {
		return AgentPolicyReceiptVerification{}, errors.New("Agent policy receipt payload is not canonical JSON")
	}
	ack, publicKey, signature, err := validateAgentPolicyReceiptDocument(document)
	if err != nil {
		return AgentPolicyReceiptVerification{}, err
	}
	if !ed25519.Verify(publicKey, protocol.TeamTrustPolicyAckPayload(ack), signature) {
		return AgentPolicyReceiptVerification{}, errors.New("Agent policy acknowledgement signature verification failed")
	}
	canonicalSignature, _ := json.Marshal(envelope.Signature)
	canonicalFile := make([]byte, 0, len(envelope.Payload)+len(canonicalSignature)+192)
	canonicalFile = append(canonicalFile, `{"format":"openfield-agent-team-host-policy-acceptance-receipt-signed","version":1,"payload":`...)
	canonicalFile = append(canonicalFile, envelope.Payload...)
	canonicalFile = append(canonicalFile, `,"signature":`...)
	canonicalFile = append(canonicalFile, canonicalSignature...)
	canonicalFile = append(canonicalFile, '}', '\n')
	if !bytes.Equal(canonicalFile, data) {
		return AgentPolicyReceiptVerification{}, errors.New("signed Agent policy receipt is not canonical JSON")
	}
	fileDigest := sha256.Sum256(data)
	fileHex := hex.EncodeToString(fileDigest[:])
	if expectedFileDigest != "" {
		expected, err := normalizeExpectedAgentPolicyDigest(expectedFileDigest)
		if err != nil || subtle.ConstantTimeCompare([]byte(fileHex), []byte(expected)) != 1 {
			return AgentPolicyReceiptVerification{}, errors.New("Agent policy receipt file digest does not match")
		}
	}
	fingerprint := agentPolicyFingerprint(publicKey)
	pinned := trustedAgentFingerprint != "" && subtle.ConstantTimeCompare([]byte(fingerprint), []byte(trustedAgentFingerprint)) == 1
	if trustedAgentFingerprint != "" && !pinned {
		return AgentPolicyReceiptVerification{}, errors.New("Agent policy receipt key does not match independently pinned fingerprint")
	}
	return AgentPolicyReceiptVerification{Format: document.Format, Version: document.Version, InstanceDigest: document.InstanceDigest,
		DeviceID: ack.DeviceID, PolicyVersion: ack.Version, Revision: ack.Revision, PolicyKeyID: ack.PolicyKeyID, State: ack.State,
		AcceptedAt: time.Unix(ack.AcceptedAt, 0).UTC(), PolicyExpiresAt: time.Unix(ack.PolicyExpiresAt, 0).UTC(), RecordedAt: document.ServerWitness.RecordedAt,
		AgentKeyFingerprint: fingerprint, AgentSignatureVerified: true, AgentKeyIndependentlyPinned: pinned,
		ServerWitnessVerified: true, ServerWitnessTrusted: true, ReceiptSigningKeyID: envelope.Signature.KeyID,
		FileDigestSHA256: fileHex, ExpectedFileSHA256: expectedFileDigest, CurrentComplianceProven: false}, nil
}

func agentPolicyReceiptDocument(source AgentPolicyReceiptSource) (AgentPolicyReceiptDocument, error) {
	ack := source.Acknowledgement
	ack.Signature = ""
	document := AgentPolicyReceiptDocument{Format: AgentPolicyReceiptFormat, Version: AgentPolicyReceiptVersion,
		InstanceDigest: agentPolicyInstanceDigest(source.InstanceID),
		Acknowledgement: AgentPolicyAcknowledgement{PolicyVersion: ack.Version, DeviceID: ack.DeviceID, Revision: ack.Revision,
			PolicyKeyID: ack.PolicyKeyID, PolicyExpiresAt: ack.PolicyExpiresAt, EffectiveMaxTrustLease: ack.EffectiveMaxTrustLease,
			EffectiveMaxSessionDuration: ack.EffectiveMaxSessionDuration, EffectiveCapabilities: append([]string(nil), ack.EffectiveCapabilities...),
			State: ack.State, AcceptedAt: ack.AcceptedAt},
		AgentIdentity: AgentPolicyReceiptIdentity{Algorithm: SignatureAlgorithm, PublicKey: base64.RawURLEncoding.EncodeToString(source.AgentPublicKey),
			KeyFingerprint: agentPolicyFingerprint(source.AgentPublicKey), Signature: base64.RawURLEncoding.EncodeToString(source.AgentSignature)},
		ServerWitness: AgentPolicyReceiptWitness{RecordedAt: source.RecordedAt.UTC(), EvidenceScope: "point_in_time_agent_policy_acceptance"}}
	if _, _, _, err := validateAgentPolicyReceiptDocument(document); err != nil || strings.TrimSpace(source.InstanceID) == "" {
		if err == nil {
			err = errors.New("Agent policy receipt instance is invalid")
		}
		return AgentPolicyReceiptDocument{}, err
	}
	return document, nil
}

func validateAgentPolicyReceiptDocument(document AgentPolicyReceiptDocument) (protocol.TeamTrustPolicyAck, ed25519.PublicKey, []byte, error) {
	a := document.Acknowledgement
	if document.Format != AgentPolicyReceiptFormat || document.Version != AgentPolicyReceiptVersion || len(document.InstanceDigest) != 64 ||
		!validAgentPolicyDeviceID(a.DeviceID) || a.PolicyVersion != 2 || a.Revision < 1 ||
		!validApprovalReceiptKeyID(a.PolicyKeyID) || a.AcceptedAt <= 0 || a.PolicyExpiresAt <= a.AcceptedAt ||
		(a.State != "enforced" && a.State != "removed") || !validAgentPolicyLease(a.EffectiveMaxTrustLease) ||
		document.AgentIdentity.Algorithm != SignatureAlgorithm || document.ServerWitness.EvidenceScope != "point_in_time_agent_policy_acceptance" ||
		!canonicalApprovalReceiptTime(document.ServerWitness.RecordedAt) {
		return protocol.TeamTrustPolicyAck{}, nil, nil, errors.New("Agent policy receipt payload contract is invalid")
	}
	if _, err := hex.DecodeString(document.InstanceDigest); err != nil || strings.ToLower(document.InstanceDigest) != document.InstanceDigest {
		return protocol.TeamTrustPolicyAck{}, nil, nil, errors.New("Agent policy receipt instance digest is invalid")
	}
	if !validAgentPolicyExecution(a.EffectiveMaxSessionDuration, a.EffectiveCapabilities) {
		return protocol.TeamTrustPolicyAck{}, nil, nil, errors.New("Agent policy v2 execution intersection is invalid")
	}
	publicKey, err := decodeCanonicalBase64URL(document.AgentIdentity.PublicKey, ed25519.PublicKeySize)
	if err != nil || document.AgentIdentity.KeyFingerprint != agentPolicyFingerprint(publicKey) {
		return protocol.TeamTrustPolicyAck{}, nil, nil, errors.New("Agent policy identity is invalid")
	}
	signature, err := decodeCanonicalBase64URL(document.AgentIdentity.Signature, ed25519.SignatureSize)
	if err != nil {
		return protocol.TeamTrustPolicyAck{}, nil, nil, errors.New("Agent policy acknowledgement signature is invalid")
	}
	ack := protocol.TeamTrustPolicyAck{Version: a.PolicyVersion, DeviceID: a.DeviceID, Revision: a.Revision, PolicyKeyID: a.PolicyKeyID,
		PolicyExpiresAt: a.PolicyExpiresAt, EffectiveMaxTrustLease: a.EffectiveMaxTrustLease,
		EffectiveMaxSessionDuration: a.EffectiveMaxSessionDuration, EffectiveCapabilities: append([]string(nil), a.EffectiveCapabilities...),
		State: a.State, AcceptedAt: a.AcceptedAt}
	return ack, ed25519.PublicKey(publicKey), signature, nil
}

func validAgentPolicyDeviceID(value string) bool {
	if value == "" || len(value) > 128 || strings.TrimSpace(value) != value || !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func validAgentPolicyLease(value string) bool {
	return value == "8h" || value == "7d" || value == "30d" || value == "manual"
}

func validAgentPolicyExecution(duration string, capabilities []string) bool {
	if duration != "30m" && duration != "1h" && duration != "4h" && duration != "manual" {
		return false
	}
	normalized, valid := protocol.NormalizeCapabilities(capabilities)
	if !valid || len(normalized) != len(capabilities) {
		return false
	}
	for i := range normalized {
		if normalized[i] != capabilities[i] {
			return false
		}
	}
	return true
}

func agentPolicyFingerprint(publicKey []byte) string {
	digest := sha256.Sum256(publicKey)
	return "SHA256:" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func agentPolicyInstanceDigest(instanceID string) string {
	digest := sha256.Sum256(append([]byte(agentPolicyReceiptInstanceDomain), []byte(instanceID)...))
	return hex.EncodeToString(digest[:])
}

func agentPolicyReceiptSignatureMessage(payload []byte) []byte {
	message := append([]byte(nil), []byte(agentPolicyReceiptSignatureDomain)...)
	length := make([]byte, 8)
	binary.BigEndian.PutUint64(length, uint64(len(payload)))
	message = append(message, length...)
	return append(message, payload...)
}

func normalizeExpectedAgentPolicyDigest(value string) (string, error) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "sha-256=:") && strings.HasSuffix(value, ":") {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimPrefix(value, "sha-256=:"), ":"))
		if err != nil || len(decoded) != sha256.Size {
			return "", errors.New("invalid Content-Digest")
		}
		return hex.EncodeToString(decoded), nil
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size || value != strings.ToLower(value) {
		return "", errors.New("invalid SHA-256 digest")
	}
	return value, nil
}
