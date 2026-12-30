// Package totp implements the RFC 6238 time-based one-time password profile
// used by the owner account. It intentionally keeps provisioning, validation,
// replay handling, and seed encryption separate from HTTP and persistence.
package totp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // RFC 6238 interoperability profile; used only as HMAC-SHA-1.
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	PeriodSeconds = 30
	Digits        = 6
	SecretBytes   = 20
	Algorithm     = "SHA1"
)

var (
	ErrEncryptionKeyUnavailable = errors.New("TOTP encryption key is not configured")
	ErrInvalidEncryptionKey     = errors.New("TOTP encryption key must be canonical unpadded base64url for exactly 32 bytes")
	ErrInvalidSealedSecret      = errors.New("invalid encrypted TOTP secret")
)

var secretEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

var ownerSeedAAD = []byte("openfield-totp-seed-v1\nowner")

func userSeedAAD(userID string) ([]byte, error) {
	if userID == "" || userID != strings.TrimSpace(userID) || len(userID) > 128 || strings.ContainsAny(userID, "\r\n") {
		return nil, errors.New("invalid TOTP user identity")
	}
	return []byte("openfield-totp-seed-v2\n" + userID), nil
}

// GenerateSecret returns a random RFC 6238 seed and its canonical base32 form.
func GenerateSecret() ([]byte, string, error) {
	secret := make([]byte, SecretBytes)
	if _, err := rand.Read(secret); err != nil {
		return nil, "", fmt.Errorf("generate TOTP secret: %w", err)
	}
	return secret, secretEncoding.EncodeToString(secret), nil
}

func DecodeSecret(encoded string) ([]byte, error) {
	if encoded == "" || encoded != strings.ToUpper(encoded) || strings.Contains(encoded, "=") {
		return nil, errors.New("invalid canonical TOTP secret")
	}
	secret, err := secretEncoding.DecodeString(encoded)
	if err != nil || len(secret) != SecretBytes || secretEncoding.EncodeToString(secret) != encoded {
		return nil, errors.New("invalid canonical TOTP secret")
	}
	return secret, nil
}

// ProvisioningURI creates the conventional Key URI Format consumed by TOTP
// authenticator applications. The caller must treat the result as a secret.
func ProvisioningURI(encodedSecret, issuer, account string) (string, error) {
	secret, err := DecodeSecret(encodedSecret)
	if err != nil {
		return "", err
	}
	Zero(secret)
	issuer = strings.TrimSpace(issuer)
	account = strings.TrimSpace(account)
	if issuer == "" || account == "" || len(issuer) > 80 || len(account) > 80 || strings.ContainsAny(issuer+account, "\r\n") {
		return "", errors.New("invalid TOTP provisioning identity")
	}
	query := url.Values{}
	query.Set("secret", encodedSecret)
	query.Set("issuer", issuer)
	query.Set("algorithm", Algorithm)
	query.Set("digits", fmt.Sprint(Digits))
	query.Set("period", fmt.Sprint(PeriodSeconds))
	return (&url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + issuer + ":" + account, RawQuery: query.Encode()}).String(), nil
}

// Generate produces an OTP for a specific time. Eight digits are supported so
// the RFC 6238 test vectors can directly verify the implementation; production
// enrollment uses the six-digit profile above.
func Generate(secret []byte, at time.Time, digits int) (string, error) {
	if len(secret) < 16 || (digits != 6 && digits != 8) {
		return "", errors.New("invalid TOTP parameters")
	}
	return generateAtStep(secret, at.UTC().Unix()/PeriodSeconds, digits), nil
}

// Validate accepts the current time step and at most one adjacent step for
// clock skew. A matched step must be newer than lastUsedStep, making a
// successfully consumed OTP unusable again even within the same 30 seconds.
func Validate(secret []byte, code string, at time.Time, lastUsedStep int64) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(secret) < 16 || len(code) != Digits {
		return 0, false
	}
	for i := range code {
		if code[i] < '0' || code[i] > '9' {
			return 0, false
		}
	}
	current := at.UTC().Unix() / PeriodSeconds
	// Prefer the current step, then tolerate one past/future step. The
	// monotonic replay gate remains authoritative for all three.
	for _, candidate := range []int64{current, current - 1, current + 1} {
		if candidate <= lastUsedStep || candidate < 0 {
			continue
		}
		expected := generateAtStep(secret, candidate, Digits)
		if subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 {
			return candidate, true
		}
	}
	return 0, false
}

func generateAtStep(secret []byte, step int64, digits int) string {
	var movingFactor [8]byte
	binary.BigEndian.PutUint64(movingFactor[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(movingFactor[:])
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 0x0f
	value := (uint32(digest[offset])&0x7f)<<24 |
		uint32(digest[offset+1])<<16 |
		uint32(digest[offset+2])<<8 |
		uint32(digest[offset+3])
	modulus := uint32(1_000_000)
	if digits == 8 {
		modulus = 100_000_000
	}
	return fmt.Sprintf("%0*d", digits, value%modulus)
}

// ParseEncryptionKey accepts one deliberately strict deployment format so a
// typo cannot silently create a different seed-encryption key after restart.
func ParseEncryptionKey(value string) ([]byte, error) {
	if value == "" {
		return nil, ErrEncryptionKeyUnavailable
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, ErrInvalidEncryptionKey
	}
	return decoded, nil
}

// Seal encrypts one seed with AES-256-GCM. Version, nonce, ciphertext and tag
// are stored together; the deployment key never enters SQLite.
func Seal(key, secret []byte) ([]byte, error) {
	return seal(key, secret, 1, ownerSeedAAD)
}

// SealForUser binds a seed ciphertext to one durable user ID. Copying the
// ciphertext to another account therefore cannot transfer its second factor.
func SealForUser(key []byte, userID string, secret []byte) ([]byte, error) {
	aad, err := userSeedAAD(userID)
	if err != nil {
		return nil, err
	}
	return seal(key, secret, 2, aad)
}

func seal(key, secret []byte, version byte, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrInvalidEncryptionKey
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize TOTP seed encryption: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate TOTP seed nonce: %w", err)
	}
	sealed := make([]byte, 1, 1+len(nonce)+len(secret)+gcm.Overhead())
	sealed[0] = version
	sealed = append(sealed, nonce...)
	sealed = gcm.Seal(sealed, nonce, secret, aad)
	return sealed, nil
}

func Unseal(key, sealed []byte) ([]byte, error) {
	return unseal(key, sealed, 1, ownerSeedAAD)
}

func UnsealForUser(key []byte, userID string, sealed []byte) ([]byte, error) {
	if len(sealed) > 0 && sealed[0] == 1 && userID == "owner" {
		return Unseal(key, sealed)
	}
	aad, err := userSeedAAD(userID)
	if err != nil {
		return nil, err
	}
	return unseal(key, sealed, 2, aad)
}

func unseal(key, sealed []byte, version byte, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrInvalidEncryptionKey
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrInvalidSealedSecret
	}
	if len(sealed) < 1+gcm.NonceSize()+gcm.Overhead() || sealed[0] != version {
		return nil, ErrInvalidSealedSecret
	}
	nonce := sealed[1 : 1+gcm.NonceSize()]
	plaintext, err := gcm.Open(nil, nonce, sealed[1+gcm.NonceSize():], aad)
	if err != nil || len(plaintext) != SecretBytes {
		return nil, ErrInvalidSealedSecret
	}
	return plaintext, nil
}

// Zero reduces the lifetime of seed and deployment-key copies under the
// caller's control. It cannot guarantee removal of compiler/runtime copies.
func Zero(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
