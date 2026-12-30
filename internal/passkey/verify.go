package passkey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/fxamacker/cbor/v2"
)

const (
	AlgorithmES256 = -7
	AlgorithmEdDSA = -8
	AlgorithmRS256 = -257

	flagUserPresent    = 0x01
	flagUserVerified   = 0x04
	flagBackupEligible = 0x08
	flagBackupState    = 0x10
	flagAttestedData   = 0x40
	flagExtensions     = 0x80
	flagReserved       = 0x22
)

var strictCBOR = mustCBORMode()

type RegistrationCredential struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string   `json:"clientDataJSON"`
		AttestationObject string   `json:"attestationObject"`
		Transports        []string `json:"transports"`
	} `json:"response"`
}

type AssertionCredential struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
		UserHandle        string `json:"userHandle"`
	} `json:"response"`
}

type RegistrationResult struct {
	CredentialID   []byte
	PublicKeyDER   []byte
	Algorithm      int
	SignCount      uint32
	Transports     []string
	BackupEligible bool
	BackupState    bool
}

type StoredCredential struct {
	CredentialID   []byte
	UserHandle     []byte
	RPID           string
	PublicKeyDER   []byte
	Algorithm      int
	SignCount      uint32
	BackupEligible bool
}

type AuthenticationResult struct {
	SignCount   uint32
	BackupState bool
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
	TopOrigin   string `json:"topOrigin"`
}

type attestationObject struct {
	Format    string                     `cbor:"fmt"`
	AuthData  []byte                     `cbor:"authData"`
	Statement map[string]cbor.RawMessage `cbor:"attStmt"`
}

type authenticatorData struct {
	Flags          byte
	SignCount      uint32
	BackupEligible bool
	BackupState    bool
	CredentialID   []byte
	COSEKey        []byte
}

func ClientChallenge(encodedClientData string) (string, error) {
	raw, err := decodeBase64URL(encodedClientData, 8192)
	if err != nil {
		return "", err
	}
	data, err := parseClientData(raw)
	if err != nil {
		return "", err
	}
	return data.Challenge, nil
}

func VerifyRegistration(input RegistrationCredential, ceremony Ceremony) (RegistrationResult, error) {
	credentialID, clientJSON, err := validateCredentialEnvelope(input.ID, input.RawID, input.Type, input.Response.ClientDataJSON)
	if err != nil {
		return RegistrationResult{}, err
	}
	if err := verifyClientData(clientJSON, "webauthn.create", ceremony); err != nil {
		return RegistrationResult{}, err
	}
	attestationBytes, err := decodeBase64URL(input.Response.AttestationObject, 16384)
	if err != nil {
		return RegistrationResult{}, errors.New("attestation object is invalid")
	}
	var object attestationObject
	if err := strictCBOR.Unmarshal(attestationBytes, &object); err != nil || object.Format != "none" || len(object.Statement) != 0 {
		return RegistrationResult{}, errors.New("only empty none attestation is accepted")
	}
	authData, err := parseAuthenticatorData(object.AuthData, ceremony.RPID, true)
	if err != nil {
		return RegistrationResult{}, err
	}
	if subtle.ConstantTimeCompare(credentialID, authData.CredentialID) != 1 {
		return RegistrationResult{}, errors.New("credential ID does not match attested data")
	}
	publicKey, algorithm, err := parseCOSEPublicKey(authData.COSEKey)
	if err != nil {
		return RegistrationResult{}, err
	}
	publicKeyDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return RegistrationResult{}, errors.New("passkey public key is invalid")
	}
	transports, err := normalizeTransports(input.Response.Transports)
	if err != nil {
		return RegistrationResult{}, err
	}
	return RegistrationResult{CredentialID: credentialID, PublicKeyDER: publicKeyDER, Algorithm: algorithm,
		SignCount: authData.SignCount, Transports: transports, BackupEligible: authData.BackupEligible, BackupState: authData.BackupState}, nil
}

func VerifyAuthentication(input AssertionCredential, ceremony Ceremony, stored StoredCredential) (AuthenticationResult, error) {
	credentialID, clientJSON, err := validateCredentialEnvelope(input.ID, input.RawID, input.Type, input.Response.ClientDataJSON)
	if err != nil {
		return AuthenticationResult{}, err
	}
	if subtle.ConstantTimeCompare(credentialID, stored.CredentialID) != 1 || stored.RPID != ceremony.RPID {
		return AuthenticationResult{}, errors.New("passkey credential does not match")
	}
	userHandle, err := decodeBase64URL(input.Response.UserHandle, 128)
	if err != nil || len(userHandle) == 0 || subtle.ConstantTimeCompare(userHandle, stored.UserHandle) != 1 ||
		(len(ceremony.UserHandle) > 0 && subtle.ConstantTimeCompare(userHandle, ceremony.UserHandle) != 1) {
		return AuthenticationResult{}, errors.New("passkey user handle does not match")
	}
	if err := verifyClientData(clientJSON, "webauthn.get", ceremony); err != nil {
		return AuthenticationResult{}, err
	}
	authenticatorBytes, err := decodeBase64URL(input.Response.AuthenticatorData, 8192)
	if err != nil {
		return AuthenticationResult{}, errors.New("authenticator data is invalid")
	}
	authData, err := parseAuthenticatorData(authenticatorBytes, ceremony.RPID, false)
	if err != nil {
		return AuthenticationResult{}, err
	}
	if authData.BackupEligible != stored.BackupEligible || !validCounter(stored.SignCount, authData.SignCount) {
		return AuthenticationResult{}, errors.New("passkey authenticator state is invalid")
	}
	signature, err := decodeBase64URL(input.Response.Signature, 4096)
	if err != nil || len(signature) == 0 {
		return AuthenticationResult{}, errors.New("passkey signature is invalid")
	}
	clientHash := sha256.Sum256(clientJSON)
	signed := make([]byte, 0, len(authenticatorBytes)+len(clientHash))
	signed = append(signed, authenticatorBytes...)
	signed = append(signed, clientHash[:]...)
	if err := verifySignature(stored, signed, signature); err != nil {
		return AuthenticationResult{}, err
	}
	return AuthenticationResult{SignCount: authData.SignCount, BackupState: authData.BackupState}, nil
}

func validateCredentialEnvelope(id, rawID, credentialType, encodedClientData string) ([]byte, []byte, error) {
	if credentialType != "public-key" || id == "" || rawID == "" {
		return nil, nil, errors.New("WebAuthn credential envelope is invalid")
	}
	decodedID, err := decodeBase64URL(id, 1023)
	if err != nil || len(decodedID) == 0 {
		return nil, nil, errors.New("credential ID is invalid")
	}
	decodedRawID, err := decodeBase64URL(rawID, 1023)
	if err != nil || subtle.ConstantTimeCompare(decodedID, decodedRawID) != 1 {
		return nil, nil, errors.New("credential raw ID does not match")
	}
	clientJSON, err := decodeBase64URL(encodedClientData, 8192)
	if err != nil || len(clientJSON) == 0 {
		return nil, nil, errors.New("client data is invalid")
	}
	return decodedID, clientJSON, nil
}

func verifyClientData(raw []byte, expectedType string, ceremony Ceremony) error {
	data, err := parseClientData(raw)
	if err != nil {
		return err
	}
	providedChallenge, err := base64.RawURLEncoding.DecodeString(data.Challenge)
	if err != nil {
		return errors.New("WebAuthn challenge is invalid")
	}
	expectedChallenge, err := base64.RawURLEncoding.DecodeString(ceremony.Challenge)
	if err != nil || subtle.ConstantTimeCompare(providedChallenge, expectedChallenge) != 1 || data.Type != expectedType || data.Origin != ceremony.Origin || data.CrossOrigin || data.TopOrigin != "" {
		return errors.New("WebAuthn client data does not match the ceremony")
	}
	return nil
}

func parseClientData(raw []byte) (clientData, error) {
	var data clientData
	if len(raw) == 0 || len(raw) > 8192 || json.Unmarshal(raw, &data) != nil || data.Type == "" || data.Challenge == "" || data.Origin == "" {
		return clientData{}, errors.New("WebAuthn client data is invalid")
	}
	return data, nil
}

func parseAuthenticatorData(raw []byte, rpID string, registration bool) (authenticatorData, error) {
	if len(raw) < 37 {
		return authenticatorData{}, errors.New("authenticator data is too short")
	}
	expectedRPHash := sha256.Sum256([]byte(rpID))
	if subtle.ConstantTimeCompare(raw[:32], expectedRPHash[:]) != 1 {
		return authenticatorData{}, errors.New("authenticator RP ID hash does not match")
	}
	flags := raw[32]
	if flags&flagReserved != 0 || flags&flagUserPresent == 0 || flags&flagUserVerified == 0 || (flags&flagBackupState != 0 && flags&flagBackupEligible == 0) {
		return authenticatorData{}, errors.New("authenticator flags are invalid")
	}
	result := authenticatorData{Flags: flags, SignCount: binary.BigEndian.Uint32(raw[33:37]), BackupEligible: flags&flagBackupEligible != 0, BackupState: flags&flagBackupState != 0}
	remaining := raw[37:]
	if registration {
		if flags&flagAttestedData == 0 || len(remaining) < 18 {
			return authenticatorData{}, errors.New("attested credential data is missing")
		}
		credentialLength := int(binary.BigEndian.Uint16(remaining[16:18]))
		if credentialLength < 1 || credentialLength > 1023 || len(remaining) < 18+credentialLength+1 {
			return authenticatorData{}, errors.New("attested credential ID is invalid")
		}
		result.CredentialID = append([]byte(nil), remaining[18:18+credentialLength]...)
		keyAndExtensions := remaining[18+credentialLength:]
		var key map[int64]cbor.RawMessage
		rest, err := strictCBOR.UnmarshalFirst(keyAndExtensions, &key)
		if err != nil {
			return authenticatorData{}, errors.New("attested public key is invalid")
		}
		result.COSEKey = append([]byte(nil), keyAndExtensions[:len(keyAndExtensions)-len(rest)]...)
		if err := validateExtensionRemainder(rest, flags&flagExtensions != 0); err != nil {
			return authenticatorData{}, err
		}
		return result, nil
	}
	if flags&flagAttestedData != 0 {
		return authenticatorData{}, errors.New("assertion unexpectedly contains attested credential data")
	}
	if err := validateExtensionRemainder(remaining, flags&flagExtensions != 0); err != nil {
		return authenticatorData{}, err
	}
	return result, nil
}

func validateExtensionRemainder(raw []byte, hasExtensions bool) error {
	if !hasExtensions {
		if len(raw) != 0 {
			return errors.New("authenticator data has trailing bytes")
		}
		return nil
	}
	var extensions map[string]cbor.RawMessage
	rest, err := strictCBOR.UnmarshalFirst(raw, &extensions)
	if err != nil || len(rest) != 0 {
		return errors.New("authenticator extensions are invalid")
	}
	return nil
}

func parseCOSEPublicKey(raw []byte) (crypto.PublicKey, int, error) {
	var values map[int64]cbor.RawMessage
	if err := strictCBOR.Unmarshal(raw, &values); err != nil {
		return nil, 0, errors.New("COSE public key is invalid")
	}
	for key := range values {
		if key != 1 && key != 3 && key != 4 && key != -1 && key != -2 && key != -3 {
			return nil, 0, errors.New("COSE public key contains an unsupported parameter")
		}
	}
	kty, err := coseInt(values, 1)
	if err != nil {
		return nil, 0, err
	}
	algorithm, err := coseInt(values, 3)
	if err != nil {
		return nil, 0, err
	}
	switch {
	case kty == 2 && algorithm == AlgorithmES256:
		curve, err := coseInt(values, -1)
		x, xErr := coseBytes(values, -2)
		y, yErr := coseBytes(values, -3)
		if err != nil || xErr != nil || yErr != nil || curve != 1 || len(x) != 32 || len(y) != 32 {
			return nil, 0, errors.New("ES256 COSE public key is invalid")
		}
		publicKey := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if !publicKey.Curve.IsOnCurve(publicKey.X, publicKey.Y) {
			return nil, 0, errors.New("ES256 public key is not on P-256")
		}
		return publicKey, algorithm, nil
	case kty == 1 && algorithm == AlgorithmEdDSA:
		curve, err := coseInt(values, -1)
		x, xErr := coseBytes(values, -2)
		if err != nil || xErr != nil || curve != 6 || len(x) != ed25519.PublicKeySize {
			return nil, 0, errors.New("EdDSA COSE public key is invalid")
		}
		return ed25519.PublicKey(append([]byte(nil), x...)), algorithm, nil
	case kty == 3 && algorithm == AlgorithmRS256:
		modulus, nErr := coseBytes(values, -1)
		exponentBytes, eErr := coseBytes(values, -2)
		if nErr != nil || eErr != nil || len(modulus) < 256 || len(modulus) > 512 || len(exponentBytes) == 0 || len(exponentBytes) > 4 {
			return nil, 0, errors.New("RS256 COSE public key is invalid")
		}
		exponentValue := new(big.Int).SetBytes(exponentBytes)
		if !exponentValue.IsInt64() || exponentValue.Int64() < 3 || exponentValue.Int64() > int64(^uint32(0)) || exponentValue.Int64()%2 == 0 {
			return nil, 0, errors.New("RS256 public exponent is invalid")
		}
		publicKey := &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: int(exponentValue.Int64())}
		if publicKey.N.BitLen() < 2048 || publicKey.N.BitLen() > 4096 {
			return nil, 0, errors.New("RS256 modulus size is invalid")
		}
		return publicKey, algorithm, nil
	default:
		return nil, 0, errors.New("COSE algorithm is unsupported")
	}
}

func verifySignature(stored StoredCredential, signed, signature []byte) error {
	publicKey, err := x509.ParsePKIXPublicKey(stored.PublicKeyDER)
	if err != nil {
		return errors.New("stored passkey public key is invalid")
	}
	digest := sha256.Sum256(signed)
	switch stored.Algorithm {
	case AlgorithmES256:
		key, ok := publicKey.(*ecdsa.PublicKey)
		if !ok || key.Curve != elliptic.P256() || !ecdsa.VerifyASN1(key, digest[:], signature) {
			return errors.New("passkey signature verification failed")
		}
	case AlgorithmRS256:
		key, ok := publicKey.(*rsa.PublicKey)
		if !ok || key.N.BitLen() < 2048 || rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) != nil {
			return errors.New("passkey signature verification failed")
		}
	case AlgorithmEdDSA:
		key, ok := publicKey.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(key, signed, signature) {
			return errors.New("passkey signature verification failed")
		}
	default:
		return errors.New("stored passkey algorithm is unsupported")
	}
	return nil
}

func coseInt(values map[int64]cbor.RawMessage, key int64) (int, error) {
	raw, ok := values[key]
	if !ok {
		return 0, errors.New("COSE integer parameter is missing")
	}
	var value int64
	if strictCBOR.Unmarshal(raw, &value) != nil || value < int64(^uint32(0))*-1 || value > int64(^uint32(0)) {
		return 0, errors.New("COSE integer parameter is invalid")
	}
	return int(value), nil
}

func coseBytes(values map[int64]cbor.RawMessage, key int64) ([]byte, error) {
	raw, ok := values[key]
	if !ok {
		return nil, errors.New("COSE byte string parameter is missing")
	}
	var value []byte
	if strictCBOR.Unmarshal(raw, &value) != nil || len(value) == 0 {
		return nil, errors.New("COSE byte string parameter is invalid")
	}
	return value, nil
}

func decodeBase64URL(value string, maximum int) ([]byte, error) {
	if value == "" || strings.Contains(value, "=") || len(value) > maximum*2 {
		return nil, errors.New("base64url value is invalid")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) > maximum {
		return nil, errors.New("base64url value is invalid")
	}
	return decoded, nil
}

func normalizeTransports(values []string) ([]string, error) {
	allowed := map[string]bool{"ble": true, "hybrid": true, "internal": true, "nfc": true, "smart-card": true, "usb": true}
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.TrimSpace(value))
		if !allowed[value] {
			return nil, fmt.Errorf("unsupported authenticator transport %q", value)
		}
		if !seen[value] {
			seen[value] = true
			result = append(result, value)
		}
	}
	return result, nil
}

func validCounter(stored, received uint32) bool {
	return stored == 0 && received == 0 || received > stored
}

func mustCBORMode() cbor.DecMode {
	mode, err := (cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, MaxNestedLevels: 8, MaxArrayElements: 64,
		MaxMapPairs: 32, IndefLength: cbor.IndefLengthForbidden, TagsMd: cbor.TagsForbidden,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField}).DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}
