package accountinventory

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

func fixture() Input {
	now := time.Date(2026, 7, 25, 10, 30, 0, 0, time.UTC)
	last := now.Add(-time.Hour)
	return Input{
		GeneratedAt: now, ProductVersion: "0.4.33-alpha",
		Instance: Instance{ID: "default", Name: "My OpenField"},
		Account:  Account{ID: "user-one", Username: "member", DisplayName: "Member", Role: "member", CreatedAt: now.Add(-24 * time.Hour), UpdatedAt: now.Add(-time.Hour)},
		Credentials: Credentials{
			PasswordConfigured: true,
			RecoveryCodes:      RecoveryCodes{Configured: true, Remaining: 8, GeneratedAt: &last},
			TOTP:               TOTP{Configured: true, Algorithm: "SHA1", Digits: 6, PeriodSeconds: 30, EnabledAt: &last, LastUsedAt: &last},
			Passkeys:           []Passkey{{ID: "passkey-one", Name: "Laptop", RPID: "relay.example", Algorithm: -7, SignCount: 4, Transports: []string{"usb", "internal"}, BackupEligible: true, BackupState: true, CreatedAt: last}},
			OIDCSubjects:       []OIDCSubject{{ID: "oidc-one", SubjectFingerprint: "SHA256:1234567890ab", CreatedAt: last}},
		},
		LoginSessions: []LoginSession{{ID: "session-one", Name: "Browser", RemoteIP: "203.0.113.8", CreatedAt: last, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), Current: true, RemoteConnections: 1,
			NativeScope: &NativeScope{Version: 1, Operation: "terminal"}}},
		Viewers:       []ViewerIdentity{{ID: "viewer-one", Name: "Controller", KeyFingerprint: "SHA256:abcdefghijkl", Status: "active", CreatedAt: last, LastSeenAt: now}},
		Authorization: Authorization{ScopeMode: "explicit-grants", DirectDevice: []Grant{{ResourceID: "device-one", Access: "control"}}, DeviceGroup: []Grant{{ResourceID: "group-one", Access: "view"}}},
	}
}

func replacePayload(t *testing.T, encoded []byte, replace func([]byte) []byte) []byte {
	t.Helper()
	var envelope Envelope
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	payload = replace(payload)
	digest := sha256.Sum256(payload)
	envelope.PayloadSHA256 = hex.EncodeToString(digest[:])
	envelope.Payload = base64.RawURLEncoding.EncodeToString(payload)
	result, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestBuildVerifyCanonicalAndSecretExclusions(t *testing.T) {
	encoded, built, err := Build(fixture())
	if err != nil {
		t.Fatal(err)
	}
	verified, err := Verify(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if verified != built || verified.Version != Version || verified.Profile != Profile || verified.SessionCount != 1 || verified.NativeSessionCount != 1 || verified.PasskeyCount != 1 || verified.ViewerCount != 1 || verified.DirectGrantCount != 1 {
		t.Fatalf("unexpected verification: %+v %+v", built, verified)
	}
	for _, forbidden := range []string{"password_digest", "totp-secret-value", "cookie-value", "credential-public-key", "studio-mac", "intentDigest", "pollToken"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("encoded inventory contains %q", forbidden)
		}
	}
	var envelope Envelope
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), `"remoteIp":"203.0.113.8"`) || !strings.Contains(string(payload), `"nativeScope":{"version":1,"operation":"terminal"}`) || !strings.Contains(string(payload), `"excluded":[`) {
		t.Fatalf("expected private inventory fields or exclusions are missing: %s", payload)
	}
}

func TestSignedInventoryRequiresIndependentTrustAndStrictInnerContract(t *testing.T) {
	input := fixture()
	encoded, unsigned, err := Build(input)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "audit-signing-key.json")
	publicPath := filepath.Join(directory, "audit-trust-key.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, input.GeneratedAt)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	signed, issued, err := Sign(encoded, signer)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyWithTrust(signed, []auditexport.TrustKey{trust})
	if err != nil {
		t.Fatal(err)
	}
	if verified != issued || !verified.Signed || !verified.SignatureVerified || !verified.SignatureTrusted ||
		verified.SignatureAlgorithm != auditexport.SignatureAlgorithm || verified.SignatureKeyID != trust.KeyID ||
		verified.InventorySHA256 != unsigned.FileSHA256 || verified.FileSHA256 == unsigned.FileSHA256 ||
		verified.PayloadSHA256 != unsigned.PayloadSHA256 || verified.Version != Version || verified.Profile != Profile {
		t.Fatalf("unsigned=%+v issued=%+v verified=%+v", unsigned, issued, verified)
	}
	if _, err := VerifyWithTrust(signed, nil); err == nil || !strings.Contains(err.Error(), "independently trusted") {
		t.Fatalf("signed inventory without independent trust err=%v", err)
	}
	otherDirectory := t.TempDir()
	otherTrust, err := auditexport.GenerateSigningKeyPair(
		filepath.Join(otherDirectory, "private.json"), filepath.Join(otherDirectory, "public.json"), input.GeneratedAt,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithTrust(signed, []auditexport.TrustKey{otherTrust}); err == nil || !strings.Contains(err.Error(), "no trusted") {
		t.Fatalf("signed inventory with wrong trust err=%v", err)
	}
	tampered := append([]byte(nil), signed...)
	tampered[len(tampered)-10] ^= 1
	if _, err := VerifyWithTrust(tampered, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("tampered signed inventory was accepted")
	}
	if unsignedVerified, err := VerifyWithTrust(encoded, nil); err != nil || unsignedVerified != unsigned {
		t.Fatalf("historical unsigned inventory verification=%+v err=%v", unsignedVerified, err)
	}
}

func TestSignedInventoryRejectsGenericAndLegacySignedPayloads(t *testing.T) {
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "private.json")
	publicPath := filepath.Join(directory, "public.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, fixture().GeneratedAt)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	generic, err := signer.Wrap([]byte(`{"format":"not-an-account-inventory"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySigned(generic, []auditexport.TrustKey{trust}); err == nil || !strings.Contains(err.Error(), "signed account inventory payload") {
		t.Fatalf("generic signed payload err=%v", err)
	}
}

func TestVerifyRejectsTamperingAmbiguityAndNonCanonicalInput(t *testing.T) {
	encoded, built, err := Build(fixture())
	if err != nil {
		t.Fatal(err)
	}
	mutated := append([]byte(nil), encoded...)
	mutated[len(mutated)-2] ^= 1
	if _, err := Verify(mutated); err == nil {
		t.Fatal("tampered inventory passed")
	}
	duplicate := []byte(strings.Replace(string(encoded), `{"format":`, `{"format":"openfield-account-security-inventory","format":`, 1))
	if _, err := Verify(duplicate); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate error=%v", err)
	}
	if _, err := Verify(append(encoded, '\n')); err == nil || !strings.Contains(err.Error(), "canonical") {
		t.Fatalf("noncanonical error=%v", err)
	}
	if err := VerifyFileDigest(encoded, strings.Repeat("0", 64)); err == nil {
		t.Fatal("wrong file digest passed")
	}
	if err := VerifyFileDigest(encoded, strings.ToUpper(built.FileSHA256)); err == nil || !strings.Contains(err.Error(), "lowercase") {
		t.Fatalf("uppercase file digest error=%v", err)
	}
}

func TestVerifyRejectsRehashedPayloadSchemaAndInvariantAttacks(t *testing.T) {
	encoded, _, err := Build(fixture())
	if err != nil {
		t.Fatal(err)
	}
	unknown := replacePayload(t, encoded, func(payload []byte) []byte {
		return []byte(strings.TrimSuffix(string(payload), "}") + `,"passwordVerifier":"attacker-value"}`)
	})
	if _, err := Verify(unknown); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("rehashed unknown private field error=%v", err)
	}
	reversedTime := replacePayload(t, encoded, func(payloadBytes []byte) []byte {
		var payload Payload
		if err := json.Unmarshal(payloadBytes, &payload); err != nil {
			t.Fatal(err)
		}
		payload.LoginSessions[0].LastSeenAt = payload.LoginSessions[0].CreatedAt.Add(-time.Second)
		result, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return result
	})
	if _, err := Verify(reversedTime); err == nil || !strings.Contains(err.Error(), "login session") {
		t.Fatalf("rehashed reversed session time error=%v", err)
	}
	unsorted := replacePayload(t, encoded, func(payloadBytes []byte) []byte {
		var payload Payload
		if err := json.Unmarshal(payloadBytes, &payload); err != nil {
			t.Fatal(err)
		}
		payload.Authorization.DirectDevice = []Grant{{ResourceID: "z-device", Access: "view"}, {ResourceID: "a-device", Access: "view"}}
		result, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return result
	})
	if _, err := Verify(unsorted); err == nil || !strings.Contains(err.Error(), "authorization grant") {
		t.Fatalf("rehashed unsorted grant error=%v", err)
	}
	for name, mutation := range map[string]func([]byte) []byte{
		"native extra field": func(payload []byte) []byte {
			return []byte(strings.Replace(string(payload), `"nativeScope":{"version":1,"operation":"terminal"}`, `"nativeScope":{"version":1,"operation":"terminal","deviceId":"studio-mac"}`, 1))
		},
		"native null": func(payload []byte) []byte {
			return []byte(strings.Replace(string(payload), `"nativeScope":{"version":1,"operation":"terminal"}`, `"nativeScope":null`, 1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			attack := replacePayload(t, encoded, mutation)
			if _, err := Verify(attack); err == nil {
				t.Fatalf("rehashed %s passed", name)
			}
		})
	}
	versionMismatch := replacePayload(t, encoded, func(payloadBytes []byte) []byte {
		var payload Payload
		if err := json.Unmarshal(payloadBytes, &payload); err != nil {
			t.Fatal(err)
		}
		payload.Version, payload.Profile = 1, "personal-security-inventory-v1"
		result, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return result
	})
	if _, err := Verify(versionMismatch); err == nil || !strings.Contains(err.Error(), "payload identity is invalid") {
		t.Fatalf("rehashed envelope/payload version mismatch error=%v", err)
	}
}

func TestDecodeCanonicalBase64URLRejectsUnusedBitAlias(t *testing.T) {
	if decoded, err := base64.RawURLEncoding.DecodeString("Zh"); err != nil || string(decoded) != "f" {
		t.Fatalf("test precondition failed: decoded=%q err=%v", decoded, err)
	}
	if _, err := decodeCanonicalBase64URL("Zh", 16); err == nil {
		t.Fatal("noncanonical base64url unused bits passed")
	}
}

func TestBuildRejectsAuthorityAndCredentialContradictions(t *testing.T) {
	input := fixture()
	input.Account.Role = "auditor"
	if _, _, err := Build(input); err == nil {
		t.Fatal("auditor control grant passed")
	}
	input = fixture()
	input.Credentials.TOTP.Configured = false
	if _, _, err := Build(input); err == nil {
		t.Fatal("unconfigured TOTP metadata passed")
	}
	input = fixture()
	input.LoginSessions[0].Current = false
	if _, _, err := Build(input); err == nil {
		t.Fatal("inventory without current session passed")
	}
	for _, scope := range []*NativeScope{{Version: 2, Operation: "terminal"}, {Version: 1, Operation: "root-shell"}, {Version: 1, Operation: " terminal"}} {
		input = fixture()
		input.LoginSessions[0].NativeScope = scope
		if _, _, err := Build(input); err == nil || !strings.Contains(err.Error(), "native session scope") {
			t.Fatalf("invalid native scope %+v err=%v", scope, err)
		}
	}
}

func TestOwnerScopeExcludesExplicitGrantRows(t *testing.T) {
	input := fixture()
	input.Account.Role = "owner"
	input.Authorization = Authorization{ScopeMode: "all-active-devices"}
	if _, _, err := Build(input); err != nil {
		t.Fatal(err)
	}
	input.Authorization.DirectDevice = []Grant{{ResourceID: "device-one", Access: "control"}}
	if _, _, err := Build(input); err == nil {
		t.Fatal("owner explicit grant passed")
	}
}
