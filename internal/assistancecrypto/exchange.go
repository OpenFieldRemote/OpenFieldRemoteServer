// Package assistancecrypto seals a short temporary-assistance code directly
// to the host Agent. The Relay routes the ciphertext but receives neither the
// code nor a low-entropy digest that could be brute-forced offline.
package assistancecrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"golang.org/x/crypto/hkdf"
)

const keyInfo = "openfield-assistance-code-key-v1"

var ErrInvalidExchange = errors.New("invalid sealed assistance credential")

type Signer interface {
	SignPayload([]byte) string
}

// Exchange is a per-assistance-code P-256 recipient key authenticated by the
// Agent's persistent Ed25519 identity. It is replaced whenever the code is
// rotated and never leaves the Agent with its private component.
type Exchange struct {
	deviceID    string
	identityKey string
	privateKey  *ecdh.PrivateKey
	publicKey   string
	signature   string
	expiresAt   int64
}

func New(deviceID, identityKey string, expiresAt int64, signer Signer) (*Exchange, error) {
	if deviceID == "" || identityKey == "" || expiresAt <= 0 || signer == nil {
		return nil, ErrInvalidExchange
	}
	privateKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	publicKey := base64.RawURLEncoding.EncodeToString(privateKey.PublicKey().Bytes())
	signature := signer.SignPayload(protocol.AssistanceKeyPayload(deviceID, identityKey, publicKey, expiresAt))
	decodedSignature, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil || len(decodedSignature) != 64 {
		return nil, ErrInvalidExchange
	}
	return &Exchange{
		deviceID: deviceID, identityKey: identityKey, privateKey: privateKey,
		publicKey: publicKey, signature: signature, expiresAt: expiresAt,
	}, nil
}

func (e *Exchange) PublicKey() string { return e.publicKey }
func (e *Exchange) Signature() string { return e.signature }
func (e *Exchange) ExpiresAt() int64  { return e.expiresAt }

// Open decrypts a Viewer response only when every AAD field refers to this
// exact exchange epoch. The returned code exists only in Agent memory.
func (e *Exchange) Open(message protocol.Message) (string, error) {
	if e == nil || message.AssistanceKeyExpiresAt != e.expiresAt ||
		len(message.AssistanceKey) != len(e.publicKey) ||
		subtle.ConstantTimeCompare([]byte(message.AssistanceKey), []byte(e.publicKey)) != 1 {
		return "", ErrInvalidExchange
	}
	viewerBytes, err := base64.RawURLEncoding.DecodeString(message.AssistanceViewerKey)
	if err != nil || len(viewerBytes) != 65 {
		return "", ErrInvalidExchange
	}
	viewerKey, err := ecdh.P256().NewPublicKey(viewerBytes)
	if err != nil {
		return "", ErrInvalidExchange
	}
	sealed, err := base64.RawURLEncoding.DecodeString(message.AssistanceCiphertext)
	if err != nil || len(sealed) < 12+16+4 || len(sealed) > 12+16+32 {
		return "", ErrInvalidExchange
	}
	shared, err := e.privateKey.ECDH(viewerKey)
	if err != nil {
		return "", ErrInvalidExchange
	}
	aad := protocol.AssistanceCodeAAD(message)
	key, err := deriveKey(shared, aad)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	plaintext, err := aead.Open(nil, sealed[:12], sealed[12:], aad)
	if err != nil || !protocol.ValidAssistanceCode(string(plaintext)) {
		return "", ErrInvalidExchange
	}
	return string(plaintext), nil
}

// Seal is the Go-side interoperable Viewer implementation used by protocol
// and Relay tests. The browser implements the same WebCrypto construction.
func Seal(message protocol.Message, code string) (viewerKey, ciphertext string, err error) {
	if !protocol.ValidAssistanceCode(code) || message.AssistanceKeyExpiresAt <= 0 {
		return "", "", ErrInvalidExchange
	}
	agentBytes, err := base64.RawURLEncoding.DecodeString(message.AssistanceKey)
	if err != nil || len(agentBytes) != 65 {
		return "", "", ErrInvalidExchange
	}
	agentKey, err := ecdh.P256().NewPublicKey(agentBytes)
	if err != nil {
		return "", "", ErrInvalidExchange
	}
	privateKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	shared, err := privateKey.ECDH(agentKey)
	if err != nil {
		return "", "", ErrInvalidExchange
	}
	aad := protocol.AssistanceCodeAAD(message)
	key, err := deriveKey(shared, aad)
	if err != nil {
		return "", "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", "", err
	}
	sealed := aead.Seal(append([]byte(nil), nonce...), nonce, []byte(code), aad)
	return base64.RawURLEncoding.EncodeToString(privateKey.PublicKey().Bytes()),
		base64.RawURLEncoding.EncodeToString(sealed), nil
}

func deriveKey(shared, aad []byte) ([]byte, error) {
	salt := sha256.Sum256(aad)
	key := make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, shared, salt[:], []byte(keyInfo)), key); err != nil {
		return nil, err
	}
	return key, nil
}
