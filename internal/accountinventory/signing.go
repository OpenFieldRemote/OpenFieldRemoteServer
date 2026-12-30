package accountinventory

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

const (
	// SignedContentVersion is the HTTP/file transport version for a current
	// v2 inventory wrapped by the deployment's independently trusted Ed25519
	// evidence signer. The inner inventory version deliberately remains v2.
	SignedContentVersion = 3
	SignedFormat         = auditexport.SignedFormat
)

// Sign wraps one already verified current inventory in the deployment's
// signed evidence envelope and self-checks the result before it can be sent.
// The trust key returned by the signer is suitable for this issuer-side
// self-check only; recipients must independently obtain and pin that key.
func Sign(data []byte, signer *auditexport.Signer) ([]byte, Verification, error) {
	inner, err := Verify(data)
	if err != nil {
		return nil, Verification{}, fmt.Errorf("verify account inventory before signing: %w", err)
	}
	if inner.Version != Version || inner.Profile != Profile {
		return nil, Verification{}, errors.New("only the current account inventory can be signed")
	}
	if signer == nil {
		return nil, Verification{}, errors.New("account inventory signer is not configured")
	}
	signed, err := signer.Wrap(data)
	if err != nil {
		return nil, Verification{}, fmt.Errorf("sign account inventory: %w", err)
	}
	verified, err := VerifySigned(signed, []auditexport.TrustKey{signer.TrustKey()})
	if err != nil {
		return nil, Verification{}, fmt.Errorf("self-verify signed account inventory: %w", err)
	}
	return signed, verified, nil
}

// VerifyWithTrust accepts historical unsigned v1/v2 files and signed v3
// transport files. Signed files never learn trust from their own contents:
// at least one independently loaded audit trust key must match the envelope.
func VerifyWithTrust(data []byte, trusted []auditexport.TrustKey) (Verification, error) {
	var probe struct {
		Format string `json:"format"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return Verification{}, errors.New("account inventory is not valid JSON")
	}
	if probe.Format == SignedFormat {
		return VerifySigned(data, trusted)
	}
	return Verify(data)
}

// VerifySigned authenticates the outer signature using independently pinned
// trust, then applies the existing strict canonical v2 verifier to the exact
// signed payload bytes. A generic signed payload is never adopted directly.
func VerifySigned(data []byte, trusted []auditexport.TrustKey) (Verification, error) {
	if len(data) == 0 || len(data) > MaxSignedBytes {
		return Verification{}, fmt.Errorf("signed account inventory exceeds %d bytes or is empty", MaxSignedBytes)
	}
	signed, err := auditexport.VerifySignedPayload(data, trusted)
	if err != nil {
		return Verification{}, fmt.Errorf("verify account inventory signature: %w", err)
	}
	verified, err := Verify(signed.Payload)
	if err != nil {
		return Verification{}, fmt.Errorf("verify signed account inventory payload: %w", err)
	}
	if verified.Version != Version || verified.Profile != Profile {
		return Verification{}, errors.New("signed account inventory payload must use the current v2 contract")
	}
	if verified.FileSHA256 != signed.PayloadSHA256 {
		return Verification{}, errors.New("signed account inventory payload digest does not match its strict verification")
	}
	verified.InventorySHA256 = verified.FileSHA256
	verified.FileSHA256 = signed.FileSHA256
	verified.Signed = true
	verified.SignatureVerified = true
	verified.SignatureTrusted = true
	verified.SignatureAlgorithm = signed.SignatureAlgorithm
	verified.SignatureKeyID = signed.SignatureKeyID
	return verified, nil
}
