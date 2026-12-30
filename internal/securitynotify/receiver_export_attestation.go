package securitynotify

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

const (
	ReceiverExportAttestationFormat  = "openfield-security-event-export-attestation"
	ReceiverExportAttestationVersion = 1
)

type receiverExportAttestationPayload struct {
	Format  string                     `json:"format"`
	Version int                        `json:"version"`
	Chain   ReceiverExportChainSummary `json:"chain"`
}

// ReceiverExportAttestationSummary is safe for routine CLI output. It does
// not include paths, page names, event bodies, or opaque receiver references.
type ReceiverExportAttestationSummary struct {
	Format                   string `json:"format"`
	Version                  int    `json:"version"`
	SnapshotHighWater        int64  `json:"snapshotHighWater"`
	ThroughSequence          int64  `json:"throughSequence"`
	PageCount                int    `json:"pageCount"`
	BatchCount               int64  `json:"batchCount"`
	EventCount               int64  `json:"eventCount"`
	PagesSHA256              string `json:"pagesSha256"`
	AttestationFileSHA256    string `json:"attestationFileSha256"`
	AttestationPayloadSHA256 string `json:"attestationPayloadSha256"`
	SignatureAlgorithm       string `json:"signatureAlgorithm"`
	SigningKeyID             string `json:"signingKeyId"`
	SignatureVerified        bool   `json:"signatureVerified"`
	SignatureTrusted         bool   `json:"signatureTrusted"`
}

// CreateReceiverExportAttestation verifies a complete export directory and
// signs its canonical chain summary with a deployment-controlled key.
func CreateReceiverExportAttestation(path string, signer *auditexport.Signer) ([]byte, ReceiverExportAttestationSummary, error) {
	if signer == nil || signer.KeyID() == "" {
		return nil, ReceiverExportAttestationSummary{}, ErrReceiverInvalid
	}
	chain, err := VerifyReceiverExportDirectory(path)
	if err != nil {
		return nil, ReceiverExportAttestationSummary{}, err
	}
	payload, err := json.Marshal(receiverExportAttestationPayload{
		Format: ReceiverExportAttestationFormat, Version: ReceiverExportAttestationVersion, Chain: chain,
	})
	if err != nil {
		return nil, ReceiverExportAttestationSummary{}, errors.New("encode security event export attestation")
	}
	envelope, err := signer.Wrap(payload)
	if err != nil {
		return nil, ReceiverExportAttestationSummary{}, errors.New("sign security event export attestation")
	}
	summary, err := VerifyReceiverExportAttestation(path, envelope, []auditexport.TrustKey{signer.TrustKey()})
	if err != nil {
		return nil, ReceiverExportAttestationSummary{}, errors.New("self-verify security event export attestation")
	}
	summary.SignatureTrusted = false
	return envelope, summary, nil
}

// WriteReceiverExportAttestationExclusive keeps the detached attestation out
// of the page directory so signing cannot turn a valid chain into one with an
// unexpected extra file.
func WriteReceiverExportAttestationExclusive(directory, path string, data []byte) error {
	if err := validateReceiverExportPath(directory); err != nil {
		return err
	}
	if err := validateReceiverExportPath(path); err != nil {
		return err
	}
	if filepath.Dir(path) == directory {
		return errors.New("security event export attestation must be detached from its page directory")
	}
	return WriteReceiverExportExclusive(path, data)
}

// VerifyReceiverExportAttestation verifies both the live page directory and
// a detached signed chain summary using independently supplied trust keys.
func VerifyReceiverExportAttestation(path string, envelope []byte, trusted []auditexport.TrustKey) (ReceiverExportAttestationSummary, error) {
	chain, err := VerifyReceiverExportDirectory(path)
	if err != nil {
		return ReceiverExportAttestationSummary{}, err
	}
	signed, err := auditexport.VerifySignedPayload(envelope, trusted)
	if err != nil {
		return ReceiverExportAttestationSummary{}, errors.New("verify security event export attestation signature")
	}
	var payload receiverExportAttestationPayload
	decoder := json.NewDecoder(bytes.NewReader(signed.Payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil {
		return ReceiverExportAttestationSummary{}, errors.New("decode security event export attestation payload")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ReceiverExportAttestationSummary{}, errors.New("security event export attestation payload must contain one document")
	}
	if payload.Format != ReceiverExportAttestationFormat || payload.Version != ReceiverExportAttestationVersion ||
		payload.Chain.Format != ReceiverExportChainFormat || payload.Chain.Version != ReceiverExportChainVersion {
		return ReceiverExportAttestationSummary{}, ErrReceiverInvalid
	}
	canonical, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(canonical, signed.Payload) {
		return ReceiverExportAttestationSummary{}, errors.New("security event export attestation payload is not canonical")
	}
	if payload.Chain != chain {
		return ReceiverExportAttestationSummary{}, errors.New("security event export attestation does not match directory")
	}
	fileDigest := sha256.Sum256(envelope)
	return ReceiverExportAttestationSummary{
		Format: payload.Format, Version: payload.Version,
		SnapshotHighWater: chain.SnapshotHighWater, ThroughSequence: chain.ThroughSequence,
		PageCount: chain.PageCount, BatchCount: chain.BatchCount, EventCount: chain.EventCount,
		PagesSHA256:              chain.PagesSHA256,
		AttestationFileSHA256:    "sha256-" + hex.EncodeToString(fileDigest[:]),
		AttestationPayloadSHA256: "sha256-" + signed.PayloadSHA256,
		SignatureAlgorithm:       signed.SignatureAlgorithm, SigningKeyID: signed.SignatureKeyID,
		SignatureVerified: true, SignatureTrusted: true,
	}, nil
}
