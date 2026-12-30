package auditexport

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	CheckpointFormat  = "openfield-audit-archive-checkpoint"
	CheckpointVersion = 1
)

// ArchiveCheckpoint is the privacy-minimum statement sent to an independently
// operated retention, transparency-log, or monitoring endpoint. It commits to
// the archive head without copying audit event bodies outside the Relay.
type ArchiveCheckpoint struct {
	Format              string    `json:"format"`
	Version             int       `json:"version"`
	GeneratedAt         time.Time `json:"generatedAt"`
	InstanceID          string    `json:"instanceId"`
	LastSequence        int64     `json:"lastSequence"`
	HeadFileSHA256      string    `json:"headFileSha256"`
	ArchiveSigningKeyID string    `json:"archiveSigningKeyId"`
}

// EncodeArchiveCheckpoint signs one exact archive head. The outer envelope
// deliberately omits a public key, so recipients must pin a TrustKey outside
// the webhook channel before accepting the checkpoint.
func EncodeArchiveCheckpoint(instanceID string, lastSequence int64, headFileSHA256, archiveSigningKeyID string, generatedAt time.Time, signer *Signer) ([]byte, error) {
	if signer == nil {
		return nil, errors.New("audit archive checkpoint requires a signing key")
	}
	document := ArchiveCheckpoint{
		Format: CheckpointFormat, Version: CheckpointVersion, GeneratedAt: generatedAt.UTC(),
		InstanceID: instanceID, LastSequence: lastSequence, HeadFileSHA256: headFileSHA256,
		ArchiveSigningKeyID: archiveSigningKeyID,
	}
	if err := validateArchiveCheckpoint(document); err != nil {
		return nil, err
	}
	if document.ArchiveSigningKeyID != signer.KeyID() {
		return nil, errors.New("audit archive checkpoint head was not signed by the active key")
	}
	payload, err := json.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("encode audit archive checkpoint: %w", err)
	}
	return signer.Wrap(payload)
}

func verifyArchiveCheckpointPayload(payload []byte) (Verification, error) {
	if err := rejectAmbiguousJSON(payload); err != nil {
		return Verification{}, err
	}
	var document ArchiveCheckpoint
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return Verification{}, fmt.Errorf("decode audit archive checkpoint: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Verification{}, errors.New("audit archive checkpoint must contain exactly one JSON document")
	}
	if err := validateArchiveCheckpoint(document); err != nil {
		return Verification{}, err
	}
	return Verification{
		Format: document.Format, Version: document.Version, GeneratedAt: document.GeneratedAt,
		InstanceID: document.InstanceID, Scope: "global", Redacted: false, Checkpoint: true,
		LastSequence: document.LastSequence, HeadFileSHA256: document.HeadFileSHA256,
		ArchiveSigningKeyID: document.ArchiveSigningKeyID,
	}, nil
}

func validateArchiveCheckpoint(document ArchiveCheckpoint) error {
	if document.Format != CheckpointFormat || document.Version != CheckpointVersion || document.GeneratedAt.IsZero() ||
		strings.TrimSpace(document.InstanceID) == "" || document.InstanceID != strings.TrimSpace(document.InstanceID) {
		return errors.New("audit archive checkpoint identity or version is invalid")
	}
	if document.LastSequence < 1 {
		return errors.New("audit archive checkpoint sequence is invalid")
	}
	if _, err := decodeLowerHexDigest(document.HeadFileSHA256); err != nil {
		return errors.New("audit archive checkpoint head digest is invalid")
	}
	const keyPrefix = "ed25519-"
	if !strings.HasPrefix(document.ArchiveSigningKeyID, keyPrefix) {
		return errors.New("audit archive checkpoint signing key ID is invalid")
	}
	if _, err := decodeCanonicalBase64URL(strings.TrimPrefix(document.ArchiveSigningKeyID, keyPrefix), sha256.Size); err != nil {
		return errors.New("audit archive checkpoint signing key ID is invalid")
	}
	return nil
}
