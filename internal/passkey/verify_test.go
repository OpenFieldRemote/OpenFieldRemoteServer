package passkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

func TestES256RegistrationAndAuthentication(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credentialID := []byte("openfield-test-credential")
	userHandle := make([]byte, 32)
	userHandle[0] = 9
	ceremony := Ceremony{Kind: Registration, Challenge: testChallenge(1), RPID: "localhost", Origin: "http://localhost:8787", UserHandle: userHandle}

	cose, err := cbor.Marshal(map[int]any{1: 2, 3: AlgorithmES256, -1: 1, -2: paddedCoordinate(privateKey.X.Bytes()), -3: paddedCoordinate(privateKey.Y.Bytes())})
	if err != nil {
		t.Fatal(err)
	}
	authData := registrationAuthData(ceremony.RPID, credentialID, cose, flagUserPresent|flagUserVerified|flagAttestedData, 0)
	attestation, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	if err != nil {
		t.Fatal(err)
	}
	registrationClient := clientJSON(t, "webauthn.create", ceremony)
	var registration RegistrationCredential
	registration.ID = base64.RawURLEncoding.EncodeToString(credentialID)
	registration.RawID = registration.ID
	registration.Type = "public-key"
	registration.Response.ClientDataJSON = base64.RawURLEncoding.EncodeToString(registrationClient)
	registration.Response.AttestationObject = base64.RawURLEncoding.EncodeToString(attestation)
	registration.Response.Transports = []string{"internal", "hybrid"}
	registered, err := VerifyRegistration(registration, ceremony)
	if err != nil {
		t.Fatal(err)
	}
	if registered.Algorithm != AlgorithmES256 || string(registered.CredentialID) != string(credentialID) || len(registered.PublicKeyDER) == 0 || registered.BackupEligible {
		t.Fatalf("registration=%+v", registered)
	}

	ceremony.Kind, ceremony.Challenge = Authentication, testChallenge(2)
	assertionClient := clientJSON(t, "webauthn.get", ceremony)
	assertionAuthData := assertionAuthenticatorData(ceremony.RPID, flagUserPresent|flagUserVerified, 1)
	clientHash := sha256.Sum256(assertionClient)
	signed := append(append([]byte(nil), assertionAuthData...), clientHash[:]...)
	digest := sha256.Sum256(signed)
	signature, err := ecdsa.SignASN1(rand.Reader, privateKey, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	var assertion AssertionCredential
	assertion.ID, assertion.RawID, assertion.Type = registration.ID, registration.RawID, "public-key"
	assertion.Response.ClientDataJSON = base64.RawURLEncoding.EncodeToString(assertionClient)
	assertion.Response.AuthenticatorData = base64.RawURLEncoding.EncodeToString(assertionAuthData)
	assertion.Response.Signature = base64.RawURLEncoding.EncodeToString(signature)
	assertion.Response.UserHandle = base64.RawURLEncoding.EncodeToString(userHandle)
	verified, err := VerifyAuthentication(assertion, ceremony, StoredCredential{CredentialID: credentialID, UserHandle: userHandle,
		RPID: ceremony.RPID, PublicKeyDER: registered.PublicKeyDER, Algorithm: registered.Algorithm, SignCount: 0})
	if err != nil || verified.SignCount != 1 {
		t.Fatalf("authentication=%+v err=%v", verified, err)
	}
	discoverableCeremony := ceremony
	discoverableCeremony.UserHandle = nil
	if _, err := VerifyAuthentication(assertion, discoverableCeremony, StoredCredential{CredentialID: credentialID, UserHandle: userHandle,
		RPID: ceremony.RPID, PublicKeyDER: registered.PublicKeyDER, Algorithm: registered.Algorithm, SignCount: 0}); err != nil {
		t.Fatalf("discoverable authentication rejected server-resolved user handle: %v", err)
	}

	stored := StoredCredential{CredentialID: credentialID, UserHandle: userHandle, RPID: ceremony.RPID,
		PublicKeyDER: registered.PublicKeyDER, Algorithm: registered.Algorithm, SignCount: 1}
	if _, err := VerifyAuthentication(assertion, ceremony, stored); err == nil {
		t.Fatal("counter replay was accepted")
	}
	assertion.Response.UserHandle = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if _, err := VerifyAuthentication(assertion, ceremony, StoredCredential{CredentialID: credentialID, UserHandle: userHandle,
		RPID: ceremony.RPID, PublicKeyDER: registered.PublicKeyDER, Algorithm: registered.Algorithm}); err == nil {
		t.Fatal("wrong user handle was accepted")
	}
}

func TestRegistrationRejectsOriginRPAndUserVerificationChanges(t *testing.T) {
	privateKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	credentialID := []byte("credential")
	ceremony := Ceremony{Kind: Registration, Challenge: testChallenge(3), RPID: "example.test", Origin: "https://example.test"}
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: AlgorithmES256, -1: 1, -2: paddedCoordinate(privateKey.X.Bytes()), -3: paddedCoordinate(privateKey.Y.Bytes())})
	build := func(origin, rpID string, flags byte) RegistrationCredential {
		changed := ceremony
		changed.Origin = origin
		client := clientJSON(t, "webauthn.create", changed)
		authData := registrationAuthData(rpID, credentialID, cose, flags, 0)
		attestation, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
		var input RegistrationCredential
		input.ID = base64.RawURLEncoding.EncodeToString(credentialID)
		input.RawID, input.Type = input.ID, "public-key"
		input.Response.ClientDataJSON = base64.RawURLEncoding.EncodeToString(client)
		input.Response.AttestationObject = base64.RawURLEncoding.EncodeToString(attestation)
		return input
	}
	if _, err := VerifyRegistration(build("https://evil.test", ceremony.RPID, flagUserPresent|flagUserVerified|flagAttestedData), ceremony); err == nil {
		t.Fatal("wrong origin was accepted")
	}
	if _, err := VerifyRegistration(build(ceremony.Origin, "evil.test", flagUserPresent|flagUserVerified|flagAttestedData), ceremony); err == nil {
		t.Fatal("wrong RP ID was accepted")
	}
	if _, err := VerifyRegistration(build(ceremony.Origin, ceremony.RPID, flagUserPresent|flagAttestedData), ceremony); err == nil {
		t.Fatal("missing user verification was accepted")
	}
}

func TestChallengeStoreIsBoundExpiringAndSingleUse(t *testing.T) {
	now := time.Date(2026, 7, 20, 1, 0, 0, 0, time.UTC)
	store := NewChallengeStore()
	store.now = func() time.Time { return now }
	created, err := store.Begin(Ceremony{Kind: Registration, RPID: "localhost", Origin: "http://localhost:8787", Binding: "login-1", UserID: "user-one", Name: "Touch ID"})
	if err != nil || created.Challenge == "" || len(created.Challenge) < 40 {
		t.Fatalf("created=%+v err=%v", created, err)
	}
	if _, err := store.Consume(created.Challenge, CeremonyMatch{Kind: Registration, RPID: "localhost", Origin: "http://localhost:8787", Binding: "login-1", UserID: "user-two"}); err == nil {
		t.Fatal("wrong user was accepted")
	}
	if _, err := store.Consume(created.Challenge, CeremonyMatch{Kind: Registration, RPID: "localhost", Origin: "http://localhost:8787", Binding: "login-1", UserID: "user-one"}); err == nil {
		t.Fatal("failed challenge was reusable")
	}
	wrongBinding, _ := store.Begin(Ceremony{Kind: Registration, RPID: "localhost", Origin: "http://localhost:8787", Binding: "login-1", UserID: "user-one"})
	if _, err := store.Consume(wrongBinding.Challenge, CeremonyMatch{Kind: Registration, RPID: "localhost", Origin: "http://localhost:8787", Binding: "login-2", UserID: "user-one"}); err == nil {
		t.Fatal("wrong binding was accepted")
	}
	expiring, _ := store.Begin(Ceremony{Kind: Authentication, RPID: "localhost", Origin: "http://localhost:8787"})
	now = now.Add(6 * time.Minute)
	if _, err := store.Consume(expiring.Challenge, CeremonyMatch{Kind: Authentication, RPID: "localhost", Origin: "http://localhost:8787"}); err == nil {
		t.Fatal("expired challenge was accepted")
	}
	now = now.Add(-6 * time.Minute)
	reauthentication, err := store.Begin(Ceremony{Kind: Reauthentication, RPID: "localhost", Origin: "http://localhost:8787", Binding: "login-1", RemoteIP: "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Consume(reauthentication.Challenge, CeremonyMatch{Kind: Reauthentication, RPID: "localhost", Origin: "http://localhost:8787", Binding: "login-1", RemoteIP: "192.0.2.11"}); err == nil {
		t.Fatal("cross-source reauthentication challenge was accepted")
	}
}

func clientJSON(t *testing.T, credentialType string, ceremony Ceremony) []byte {
	t.Helper()
	value, err := json.Marshal(map[string]any{"type": credentialType, "challenge": ceremony.Challenge, "origin": ceremony.Origin, "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func registrationAuthData(rpID string, credentialID, cose []byte, flags byte, count uint32) []byte {
	result := assertionAuthenticatorData(rpID, flags, count)
	result = append(result, make([]byte, 16)...)
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(credentialID)))
	result = append(result, length[:]...)
	result = append(result, credentialID...)
	return append(result, cose...)
}

func assertionAuthenticatorData(rpID string, flags byte, count uint32) []byte {
	hash := sha256.Sum256([]byte(rpID))
	result := append([]byte(nil), hash[:]...)
	result = append(result, flags)
	var counter [4]byte
	binary.BigEndian.PutUint32(counter[:], count)
	return append(result, counter[:]...)
}

func paddedCoordinate(value []byte) []byte {
	result := make([]byte, 32)
	copy(result[len(result)-len(value):], value)
	return result
}

func testChallenge(marker byte) string {
	value := make([]byte, 32)
	value[0] = marker
	return base64.RawURLEncoding.EncodeToString(value)
}
