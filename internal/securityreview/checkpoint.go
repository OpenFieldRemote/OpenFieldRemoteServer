// Package securityreview issues short-lived opaque checkpoints for the
// account security review cursor. A browser can replay a valid checkpoint
// idempotently, but cannot choose or advance its audit sequence.
package securityreview

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

const (
	Version       = 1
	TokenLifetime = 5 * time.Minute
	tokenBytes    = 1 + 8 + 8 + sha256.Size + sha256.Size
)

var tokenDomain = []byte("openfield-security-review-checkpoint-v1\x00")
var userDomain = []byte("openfield-security-review-user-v1\x00")

type Signer struct {
	key [sha256.Size]byte
	now func() time.Time
}

type Checkpoint struct {
	Version   int       `json:"version"`
	Token     string    `json:"checkpoint"`
	ExpiresAt time.Time `json:"expiresAt"`
}

func NewSigner() (*Signer, error) {
	return newSigner(rand.Reader, time.Now)
}

func newSigner(random io.Reader, now func() time.Time) (*Signer, error) {
	if random == nil || now == nil {
		return nil, errors.New("security review signer dependencies are missing")
	}
	signer := &Signer{now: now}
	if _, err := io.ReadFull(random, signer.key[:]); err != nil {
		return nil, err
	}
	return signer, nil
}

func (s *Signer) Issue(userID string, auditSequence int64) (Checkpoint, error) {
	if s == nil || userID == "" || auditSequence < 0 {
		return Checkpoint{}, errors.New("security review checkpoint input is invalid")
	}
	expiresAt := s.now().UTC().Add(TokenLifetime).Truncate(time.Second)
	payload := make([]byte, tokenBytes)
	payload[0] = Version
	binary.BigEndian.PutUint64(payload[1:9], uint64(auditSequence))
	binary.BigEndian.PutUint64(payload[9:17], uint64(expiresAt.Unix()))
	userHash := hashUser(userID)
	copy(payload[17:17+sha256.Size], userHash[:])
	mac := hmac.New(sha256.New, s.key[:])
	_, _ = mac.Write(tokenDomain)
	_, _ = mac.Write(payload[:tokenBytes-sha256.Size])
	copy(payload[tokenBytes-sha256.Size:], mac.Sum(nil))
	return Checkpoint{Version: Version, Token: base64.RawURLEncoding.EncodeToString(payload), ExpiresAt: expiresAt}, nil
}

func (s *Signer) Verify(token, userID string) (int64, bool) {
	if s == nil || token == "" || userID == "" {
		return 0, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(payload) != tokenBytes || payload[0] != Version {
		return 0, false
	}
	mac := hmac.New(sha256.New, s.key[:])
	_, _ = mac.Write(tokenDomain)
	_, _ = mac.Write(payload[:tokenBytes-sha256.Size])
	if !hmac.Equal(payload[tokenBytes-sha256.Size:], mac.Sum(nil)) {
		return 0, false
	}
	wantUser := hashUser(userID)
	if !hmac.Equal(payload[17:17+sha256.Size], wantUser[:]) {
		return 0, false
	}
	expiresAt := time.Unix(int64(binary.BigEndian.Uint64(payload[9:17])), 0).UTC()
	if s.now().UTC().After(expiresAt) {
		return 0, false
	}
	sequenceValue := binary.BigEndian.Uint64(payload[1:9])
	if sequenceValue > uint64(^uint64(0)>>1) {
		return 0, false
	}
	return int64(sequenceValue), true
}

func hashUser(userID string) [sha256.Size]byte {
	hash := sha256.New()
	_, _ = hash.Write(userDomain)
	_, _ = hash.Write([]byte(userID))
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}
