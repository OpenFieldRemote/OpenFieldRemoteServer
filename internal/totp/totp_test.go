package totp

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRFC6238SHA1Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	tests := []struct {
		unix int64
		want string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	}
	for _, test := range tests {
		got, err := Generate(secret, time.Unix(test.unix, 0), 8)
		if err != nil || got != test.want {
			t.Fatalf("time=%d got=%q want=%q err=%v", test.unix, got, test.want, err)
		}
	}
}

func TestValidateAllowsOneStepSkewAndRejectsReplay(t *testing.T) {
	secret := []byte("12345678901234567890")
	now := time.Unix(1_700_000_000, 0)
	current, _ := Generate(secret, now, 6)
	step, ok := Validate(secret, current, now, -1)
	if !ok || step != now.Unix()/PeriodSeconds {
		t.Fatalf("current step=%d ok=%v", step, ok)
	}
	if _, ok := Validate(secret, current, now, step); ok {
		t.Fatal("same successful OTP was accepted twice")
	}
	previous, _ := Generate(secret, now.Add(-PeriodSeconds*time.Second), 6)
	if _, ok := Validate(secret, previous, now, -1); !ok {
		t.Fatal("one previous time step was rejected")
	}
	tooOld, _ := Generate(secret, now.Add(-2*PeriodSeconds*time.Second), 6)
	if _, ok := Validate(secret, tooOld, now, -1); ok {
		t.Fatal("two-step-old OTP was accepted")
	}
	if _, ok := Validate(secret, "12345a", now, -1); ok {
		t.Fatal("non-numeric OTP was accepted")
	}
}

func TestProvisioningURIIsCanonicalAndSecret(t *testing.T) {
	secret := []byte("12345678901234567890")
	encoded := secretEncoding.EncodeToString(secret)
	uri, err := ProvisioningURI(encoded, "OpenField 家庭", "owner@example")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(uri)
	if err != nil || parsed.Scheme != "otpauth" || parsed.Host != "totp" || parsed.Query().Get("secret") != encoded ||
		parsed.Query().Get("issuer") != "OpenField 家庭" || parsed.Query().Get("algorithm") != Algorithm ||
		parsed.Query().Get("digits") != "6" || parsed.Query().Get("period") != "30" {
		t.Fatalf("uri=%q parsed=%+v err=%v", uri, parsed, err)
	}
	if strings.Contains(uri, " ") {
		t.Fatalf("provisioning URI contains an unescaped space: %q", uri)
	}
}

func TestSeedEncryptionRoundTripAndTamperDetection(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	secret := []byte("12345678901234567890")
	sealed, err := Seal(key, secret)
	if err != nil || string(sealed) == string(secret) {
		t.Fatalf("seal err=%v sealed=%x", err, sealed)
	}
	opened, err := Unseal(key, sealed)
	if err != nil || string(opened) != string(secret) {
		t.Fatalf("opened=%q err=%v", opened, err)
	}
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 1
	if _, err := Unseal(key, tampered); err == nil {
		t.Fatal("tampered seed was accepted")
	}
	wrongKey := append([]byte(nil), key...)
	wrongKey[0] ^= 1
	if _, err := Unseal(wrongKey, sealed); err == nil {
		t.Fatal("wrong encryption key was accepted")
	}
}

func TestParseEncryptionKeyIsStrict(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i)
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	parsed, err := ParseEncryptionKey(encoded)
	if err != nil || string(parsed) != string(raw) {
		t.Fatalf("parsed=%x err=%v", parsed, err)
	}
	for _, invalid := range []string{"", encoded + "=", base64.StdEncoding.EncodeToString(raw), encoded[:len(encoded)-1]} {
		if _, err := ParseEncryptionKey(invalid); err == nil {
			t.Fatalf("invalid key %q accepted", invalid)
		}
	}
}

func TestUserSealedSecretCannotMoveBetweenAccounts(t *testing.T) {
	key := make([]byte, 32)
	secret := make([]byte, SecretBytes)
	for index := range secret {
		secret[index] = byte(index + 1)
	}
	sealed, err := SealForUser(key, "user-member-one", secret)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := UnsealForUser(key, "user-member-one", sealed)
	if err != nil || string(opened) != string(secret) {
		t.Fatalf("opened=%x err=%v", opened, err)
	}
	Zero(opened)
	if _, err := UnsealForUser(key, "user-member-two", sealed); !errors.Is(err, ErrInvalidSealedSecret) {
		t.Fatalf("cross-user unseal err=%v", err)
	}
	legacy, err := Seal(key, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnsealForUser(key, "owner", legacy); err != nil {
		t.Fatalf("legacy owner seed migration err=%v", err)
	}
	if _, err := UnsealForUser(key, "user-member-one", legacy); !errors.Is(err, ErrInvalidSealedSecret) {
		t.Fatalf("legacy seed accepted for member err=%v", err)
	}
}
