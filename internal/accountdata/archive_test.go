package accountdata

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountinventory"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

func TestBuildVerifyAndSignAccountDataExport(t *testing.T) {
	now := time.Date(2026, 7, 30, 14, 0, 0, 0, time.UTC)
	inventoryBytes, inventory, err := accountinventory.Build(accountinventory.Input{
		GeneratedAt: now, ProductVersion: "0.4.221-alpha",
		Instance:      accountinventory.Instance{ID: "default", Name: "Data Export"},
		Account:       accountinventory.Account{ID: "user-data", Username: "data.user", DisplayName: "Data User", Role: "member", CreatedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Minute)},
		Credentials:   accountinventory.Credentials{PasswordConfigured: true, RecoveryCodes: accountinventory.RecoveryCodes{}, TOTP: accountinventory.TOTP{}, Passkeys: []accountinventory.Passkey{}, OIDCSubjects: []accountinventory.OIDCSubject{}},
		LoginSessions: []accountinventory.LoginSession{{ID: "session-data", Name: "Browser", RemoteIP: "192.0.2.30", CreatedAt: now.Add(-time.Hour), LastSeenAt: now, ExpiresAt: now.Add(time.Hour), Current: true}},
		Viewers:       []accountinventory.ViewerIdentity{}, Authorization: accountinventory.Authorization{ScopeMode: "explicit-grants", DirectDevice: []accountinventory.Grant{}, DeviceGroup: []accountinventory.Grant{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	digest := "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	data, verified, err := Build(Input{
		GeneratedAt: now, ProductVersion: "0.4.221-alpha", SchemaVersion: 40, AuditHighWaterSequence: 8, SecurityInventory: inventoryBytes,
		AuthenticationHistory:   []AuthenticationRecord{{Kind: "recovery-code", RecordDigest: digest, GroupDigest: digest, CreatedAt: now.Add(-time.Minute)}},
		Lifecycle:               []LifecycleRecord{{Kind: "security-reset", RecordDigest: digest, State: "active", CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), ActorRelationships: []string{"other-account:creator"}}},
		AuditActivities:         []AuditActivity{{Sequence: 8, RecordDigest: digest, OccurredAt: now, Action: "account.data.export", Outcome: "success", ActorRelation: "self", TargetType: "account", TargetRelation: "self", RemoteIP: "192.0.2.30"}},
		GovernanceRelationships: []GovernanceRelationship{{Source: "enrollment-token", RecordDigest: digest, Relation: "creator", OccurredAt: now, State: "active"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if verified.AccountDigest != inventory.AccountDigest || verified.SessionCount != 1 || verified.AuthenticationCount != 1 ||
		verified.LifecycleCount != 1 || verified.AuditActivityCount != 1 || verified.GovernanceCount != 1 || verified.Signed {
		t.Fatalf("verification=%+v", verified)
	}
	read, err := Verify(data)
	if err != nil || read != verified {
		t.Fatalf("read=%+v err=%v", read, err)
	}
	signer, trust := accountDataTestSigner(t, now)
	signed, signedVerification, err := Sign(data, signer)
	if err != nil {
		t.Fatal(err)
	}
	if !signedVerification.Signed || !signedVerification.SignatureVerified || !signedVerification.SignatureTrusted || signedVerification.ArchiveSHA256 != verified.FileSHA256 {
		t.Fatalf("signed=%+v", signedVerification)
	}
	trusted, err := VerifySigned(signed, []auditexport.TrustKey{trust})
	if err != nil || trusted != signedVerification {
		t.Fatalf("trusted=%+v err=%v", trusted, err)
	}
}

func TestAccountDataExportRejectsAmbiguityTamperAndForeignSignedPayload(t *testing.T) {
	now := time.Date(2026, 7, 30, 15, 0, 0, 0, time.UTC)
	inventoryBytes, _, err := accountinventory.Build(accountinventory.Input{
		GeneratedAt: now, ProductVersion: "0.4.221-alpha", Instance: accountinventory.Instance{ID: "default", Name: "Data Export"},
		Account:       accountinventory.Account{ID: "user-data", Username: "data.user", DisplayName: "Data User", Role: "admin", CreatedAt: now.Add(-time.Hour), UpdatedAt: now},
		Credentials:   accountinventory.Credentials{PasswordConfigured: true, RecoveryCodes: accountinventory.RecoveryCodes{}, TOTP: accountinventory.TOTP{}, Passkeys: []accountinventory.Passkey{}, OIDCSubjects: []accountinventory.OIDCSubject{}},
		LoginSessions: []accountinventory.LoginSession{{ID: "session-data", Name: "Browser", RemoteIP: "192.0.2.31", CreatedAt: now.Add(-time.Hour), LastSeenAt: now, ExpiresAt: now.Add(time.Hour), Current: true}},
		Viewers:       []accountinventory.ViewerIdentity{}, Authorization: accountinventory.Authorization{ScopeMode: "all-active-devices", DirectDevice: []accountinventory.Grant{}, DeviceGroup: []accountinventory.Grant{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := Build(Input{GeneratedAt: now, ProductVersion: "0.4.221-alpha", SchemaVersion: 40, SecurityInventory: inventoryBytes})
	if err != nil {
		t.Fatal(err)
	}
	for name, mutated := range map[string][]byte{
		"unknown":   bytes.Replace(data, []byte(`"profile":`), []byte(`"unknown":true,"profile":`), 1),
		"duplicate": bytes.Replace(data, []byte(`"format":`), []byte(`"format":"openfield-account-data-export","format":`), 1),
		"trailing":  append(append([]byte(nil), data...), []byte("\n{}")...),
		"tamper":    bytes.Replace(data, []byte(`"profile":"server-data-subject-export-v1"`), []byte(`"profile":"server-data-subject-export-v2"`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(mutated); err == nil {
				t.Fatal("mutated export passed")
			}
		})
	}
	signer, trust := accountDataTestSigner(t, now)
	foreign, err := signer.Wrap([]byte(`{"format":"not-account-data"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySigned(foreign, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("foreign signed payload passed")
	}
	var archive map[string]any
	if json.Unmarshal(data, &archive) != nil || len(archive["inventorySha256"].(string)) != 64 || archive["format"] != Format {
		t.Fatal("fixture did not remain valid JSON")
	}
}

func accountDataTestSigner(t *testing.T, now time.Time) (*auditexport.Signer, auditexport.TrustKey) {
	t.Helper()
	directory := t.TempDir()
	privatePath, publicPath := filepath.Join(directory, "audit-private.json"), filepath.Join(directory, "audit-public.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	return signer, trust
}
