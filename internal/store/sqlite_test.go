package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

func TestInstanceAndOwnerPersistAcrossRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "openfield.db")
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	instance, created, err := first.EnsureInstance(ctx, "家庭远程")
	if err != nil || !created || instance.Name != "家庭远程" || !ValidInstanceLineageID(instance.LineageID) {
		t.Fatalf("instance=%+v created=%v err=%v", instance, created, err)
	}
	lineageID := instance.LineageID
	credential, err := identity.DeriveOwnerCredential("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err := first.CreateOwner(ctx, credential); err != nil {
		t.Fatal(err)
	}
	instance, err = first.UpdateInstanceName(ctx, "工作室远程")
	if err != nil || instance.Name != "工作室远程" || instance.LineageID != lineageID {
		t.Fatalf("updated instance=%+v err=%v", instance, err)
	}
	if _, err := first.db.ExecContext(ctx, `UPDATE instance_lineages SET lineage_id=? WHERE instance_id='default'`, "ofi-"+strings.Repeat("A", 32)); err == nil {
		t.Fatal("direct SQL changed immutable instance lineage")
	}
	if _, err := first.db.ExecContext(ctx, `DELETE FROM instance_lineages WHERE instance_id='default'`); err == nil {
		t.Fatal("direct SQL deleted immutable instance lineage")
	}
	replacement := credential
	replacement.Salt = []byte("0123456789abcdef")
	replacement.Digest = []byte("0123456789abcdef0123456789abcdef")
	replacement.Iterations = 123
	if err := first.UpdateOwnerCredential(ctx, replacement); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	loaded, err := second.OwnerCredential(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Iterations != replacement.Iterations || string(loaded.Digest) != string(replacement.Digest) {
		t.Fatalf("persisted replacement credential=%+v", loaded)
	}
	instance, created, err = second.EnsureInstance(ctx, "ignored rename")
	if err != nil || created || instance.Name != "工作室远程" || instance.LineageID != lineageID {
		t.Fatalf("reopened instance=%+v created=%v err=%v", instance, created, err)
	}
}

func reshapeDatabaseForTest(t *testing.T, path string, statements ...string) {
	t.Helper()
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, statement := range statements {
		if _, err := raw.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
}

func TestOpenRejectsOlderSchemaVersion(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.EnsureInstance(ctx, "Old"); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	old := CurrentSchemaVersion - 1
	reshapeDatabaseForTest(t, path, `DELETE FROM schema_migrations`, fmt.Sprintf(`INSERT INTO schema_migrations(version, applied_at) VALUES(%d, 1)`, old))
	want := fmt.Sprintf("unsupported database schema %d; this build only supports a fresh database or schema %d", old, CurrentSchemaVersion)
	if reopened, err := Open(path); err == nil {
		reopened.Close()
		t.Fatal("older schema was accepted")
	} else if err.Error() != want {
		t.Fatalf("open err=%v", err)
	}
	if _, err := InspectDatabase(ctx, path); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("unsupported database schema %d", old)) {
		t.Fatalf("inspect err=%v", err)
	}
}

func TestOpenRejectsNonEmptyDatabaseWithoutSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "foreign.db")
	reshapeDatabaseForTest(t, path, `CREATE TABLE unrelated (id INTEGER PRIMARY KEY)`)
	if database, err := Open(path); err == nil {
		database.Close()
		t.Fatal("foreign database was accepted")
	} else if !strings.Contains(err.Error(), "has no OpenField schema") {
		t.Fatalf("open err=%v", err)
	}
}

func TestOpenAndInspectRejectMalformedCurrentSchema(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		statement string
		want      string
	}{
		{"account security resets", `DROP TABLE account_security_resets`, "missing account_security_resets"},
		{"OIDC subject mappings", `DROP TABLE oidc_subject_mappings`, "missing oidc_subject_mappings"},
		{"device key rotations", `DROP TABLE device_key_rotations`, "missing device_key_rotations"},
		{"device trust policies", `DROP TABLE device_trust_policies`, "missing device_trust_policies"},
		{"device trust policy receipts", `DROP TABLE device_trust_policy_receipts`, "missing device_trust_policy_receipts"},
		{"team Host policy plan approvals", `DROP TABLE team_host_policy_plan_approvals`, "missing team_host_policy_plan_approvals"},
		{"account security reset approvals", `DROP TABLE account_security_reset_approvals`, "missing account_security_reset_approvals"},
		{"account security review cursors", `DROP TABLE account_security_review_cursors`, "missing account_security_review_cursors"},
		{"security notification cursors", `DROP TABLE security_notification_webhook_cursors`, "missing security_notification_webhook_cursors"},
		{"Relay operations outbox", `DROP TABLE relay_operations_outbox`, "missing relay_operations_outbox"},
		{"Viewer Relay monitor samples", `DROP TABLE relay_viewer_monitor_samples`, "missing relay_viewer_monitor_samples"},
		{"team policy templates", `DROP TABLE team_policy_templates`, "missing team_policy_templates"},
		{"team Host policy rollouts", `DROP TABLE team_host_policy_rollouts`, "missing team_host_policy_rollouts"},
		{"device usage column", `ALTER TABLE devices DROP COLUMN last_connected_at`, `missing column "last_connected_at"`},
		{"instance lineage trigger", `DROP TRIGGER instance_lineage_reject_update`, `missing trigger "instance_lineage_reject_update"`},
		{"audit archive trigger", `DROP TRIGGER audit_events_archive_sequence_insert`, `missing trigger "audit_events_archive_sequence_insert"`},
		{"strong reset approval trigger", `DROP TRIGGER account_security_reset_approval_strong_issue`, `missing trigger "account_security_reset_approval_strong_issue"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "malformed.db")
			database, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := database.EnsureInstance(ctx, "Malformed"); err != nil {
				t.Fatal(err)
			}
			if err := database.Close(); err != nil {
				t.Fatal(err)
			}
			reshapeDatabaseForTest(t, path, tc.statement)
			if _, err := InspectDatabase(ctx, path); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("inspect err=%v", err)
			}
			if reopened, err := Open(path); err == nil {
				reopened.Close()
				t.Fatal("malformed schema was accepted")
			} else if !strings.Contains(err.Error(), fmt.Sprintf("database schema %d is malformed", CurrentSchemaVersion)) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("open err=%v", err)
			}
		})
	}
}

func TestInstanceLineageIDValidationAndIndependentDatabases(t *testing.T) {
	ctx := context.Background()
	var lineages []string
	for index := 0; index < 2; index++ {
		database, err := Open(filepath.Join(t.TempDir(), fmt.Sprintf("openfield-%d.db", index)))
		if err != nil {
			t.Fatal(err)
		}
		instance, _, err := database.EnsureInstance(ctx, "Same Visible Name")
		if err != nil {
			database.Close()
			t.Fatal(err)
		}
		if !ValidInstanceLineageID(instance.LineageID) || strings.Contains(instance.LineageID, instance.Name) {
			database.Close()
			t.Fatalf("invalid public lineage: %+v", instance)
		}
		lineages = append(lineages, instance.LineageID)
		if err := database.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if lineages[0] == lineages[1] {
		t.Fatalf("independent databases shared lineage %q", lineages[0])
	}
	for _, invalid := range []string{"", "default", "ofi-short", "ofi-" + strings.Repeat("A", 31), "ofi-" + strings.Repeat("!", 32), " ofi-" + strings.Repeat("A", 32)} {
		if ValidInstanceLineageID(invalid) {
			t.Errorf("accepted invalid lineage %q", invalid)
		}
	}
}

func TestConcurrentEnsureInstanceConvergesOnOneLineage(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()

	const workers = 16
	type result struct {
		instance Instance
		created  bool
		err      error
	}
	results := make(chan result, workers)
	var group sync.WaitGroup
	for index := 0; index < workers; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			instance, created, err := database.EnsureInstance(ctx, "Concurrent Instance")
			results <- result{instance: instance, created: created, err: err}
		}()
	}
	group.Wait()
	close(results)

	createdCount := 0
	lineageID := ""
	for item := range results {
		if item.err != nil || !ValidInstanceLineageID(item.instance.LineageID) {
			t.Fatalf("concurrent result=%+v", item)
		}
		if item.created {
			createdCount++
		}
		if lineageID == "" {
			lineageID = item.instance.LineageID
		} else if item.instance.LineageID != lineageID {
			t.Fatalf("concurrent initialization returned lineages %q and %q", lineageID, item.instance.LineageID)
		}
	}
	if createdCount != 1 {
		t.Fatalf("created count=%d, want 1", createdCount)
	}
}

func TestInstanceNameRejectsIdentitySpoofingCharacters(t *testing.T) {
	ctx := context.Background()
	for _, name := range []string{
		"line\nbreak", "tab\tname", "carriage\rreturn", "separator\u2028name",
		"paragraph\u2029name", "right\u202eto-left", "zero\u200bwidth", strings.Repeat("界", 81),
	} {
		database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := database.EnsureInstance(ctx, name); err == nil {
			t.Errorf("EnsureInstance accepted spoofable name %q", name)
		}
		if _, _, err := database.EnsureInstance(ctx, "Valid Instance"); err != nil {
			t.Fatal(err)
		}
		if _, err := database.UpdateInstanceName(ctx, name); err == nil {
			t.Errorf("UpdateInstanceName accepted spoofable name %q", name)
		}
		if err := database.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUserPasswordChangeRevokesOnlyThatUsersRecoveryCodes(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("owner original password")
	member, _ := identity.DeriveCredential("user-password-member", "password.member", "Password Member", "member", "member original password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	ownerCodes, _, err := database.ReplaceUserRecoveryCodes(ctx, owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
	memberCodes, _, err := database.ReplaceUserRecoveryCodes(ctx, member.UserID)
	if err != nil {
		t.Fatal(err)
	}
	replacement, _ := identity.DeriveCredential(member.UserID, member.Username, member.DisplayName, member.Role, "member replacement password")
	if err := database.UpdateUserCredential(ctx, replacement); err != nil {
		t.Fatal(err)
	}
	if valid, err := database.ConsumeUserRecoveryCode(ctx, member.UserID, memberCodes[0]); err != nil || valid {
		t.Fatalf("member stale code valid=%v err=%v", valid, err)
	}
	if valid, err := database.ConsumeUserRecoveryCode(ctx, owner.UserID, ownerCodes[0]); err != nil || !valid {
		t.Fatalf("owner code valid=%v err=%v", valid, err)
	}
	var digest []byte
	var iterations int
	if err := database.db.QueryRowContext(ctx, `SELECT password_digest, password_iterations FROM users WHERE id=?`, member.UserID).Scan(&digest, &iterations); err != nil {
		t.Fatal(err)
	}
	if string(digest) != string(replacement.Digest) || iterations != replacement.Iterations {
		t.Fatalf("stored member credential iterations=%d digest_matches=%v", iterations, string(digest) == string(replacement.Digest))
	}
	missing := replacement
	missing.UserID = "user-does-not-exist"
	if err := database.UpdateUserCredential(ctx, missing); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing user update err=%v", err)
	}
}

func TestOneTimeEnrollmentAndDeviceRevocation(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	secret, token, err := database.CreateEnrollmentToken(ctx, "owner", 10*time.Minute)
	if err != nil || secret == "" || token.MaxUses != 1 {
		t.Fatalf("secret=%q token=%+v err=%v", secret, token, err)
	}
	device := Device{ID: "studio-mac", Name: "Studio Mac", Platform: "darwin", Version: "test", PublicKey: []byte("public-key-one")}
	enrolled, err := database.AuthorizeDevice(ctx, device, secret, false)
	if err != nil || !enrolled {
		t.Fatalf("first enrollment: enrolled=%v err=%v", enrolled, err)
	}
	// A known device authenticates with its key and no longer needs the join token.
	enrolled, err = database.AuthorizeDevice(ctx, device, "", false)
	if err != nil || enrolled {
		t.Fatalf("known device: enrolled=%v err=%v", enrolled, err)
	}
	other := Device{ID: "office-pc", Name: "Office", Platform: "linux", Version: "test", PublicKey: []byte("public-key-two")}
	if _, err := database.AuthorizeDevice(ctx, other, secret, false); !errors.Is(err, ErrEnrollmentDenied) {
		t.Fatalf("reused token error = %v", err)
	}
	if _, err := database.AuthorizeDevice(ctx, Device{ID: device.ID, Name: device.Name, PublicKey: []byte("different-key")}, "", false); !errors.Is(err, ErrDeviceKeyMismatch) {
		t.Fatalf("key mismatch error = %v", err)
	}
	revoked, err := database.RevokeDevice(ctx, device.ID)
	if err != nil || !revoked {
		t.Fatalf("revoke: revoked=%v err=%v", revoked, err)
	}
	if _, err := database.AuthorizeDevice(ctx, device, "", false); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("revoked device error = %v", err)
	}
}

func TestDeviceSettingsPersistWithoutOverwritingAgentIdentity(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "openfield.db")
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	device := Device{ID: "studio-mac", Name: "Mac Studio", Platform: "darwin", Version: "0.3.6", PublicKey: []byte("public-key-one")}
	if _, err := database.AuthorizeDevice(ctx, device, "", true); err != nil {
		t.Fatal(err)
	}
	updated, err := database.UpdateDeviceSettings(ctx, device.ID, DeviceSettings{
		Alias: "剪辑工作站", Group: "工作室", Notes: "接入 UPS；仅允许受信任控制设备。", Favorite: true,
	})
	if err != nil || updated.Name != device.Name || updated.Alias != "剪辑工作站" || updated.Group != "工作室" || !updated.Favorite || updated.SettingsAt == nil {
		t.Fatalf("updated device=%+v err=%v", updated, err)
	}
	device.Name = "Agent Reported Name"
	if _, err := database.AuthorizeDevice(ctx, device, "", false); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	items, err := reopened.ListDevices(ctx)
	if err != nil || len(items) != 1 || items[0].Name != "Agent Reported Name" || items[0].Alias != "剪辑工作站" || items[0].Notes == "" || !items[0].Favorite {
		t.Fatalf("persisted devices=%+v err=%v", items, err)
	}
	if _, err := reopened.UpdateDeviceSettings(ctx, "missing-device", DeviceSettings{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing device settings error=%v", err)
	}
	if _, err := reopened.UpdateDeviceSettings(ctx, device.ID, DeviceSettings{Notes: strings.Repeat("注", 501)}); !errors.Is(err, ErrDeviceSettings) {
		t.Fatalf("oversized device notes error=%v", err)
	}
}

func TestDeviceIdentityKeyRotationIsAtomicAuditableContinuity(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	oldPublic, oldPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device := Device{ID: "rotation-host", Name: "Before", Platform: "darwin", Version: "old", PublicKey: oldPublic}
	if _, err := database.AuthorizeDevice(ctx, device, "", true); err != nil {
		t.Fatal(err)
	}
	oldEncoded := base64.RawURLEncoding.EncodeToString(oldPublic)
	newEncoded := base64.RawURLEncoding.EncodeToString(newPublic)
	certificate := ed25519.Sign(oldPrivate, protocol.AgentKeyRotationPayload(device.ID, oldEncoded, newEncoded))
	device.Name, device.Version, device.PublicKey = "After", "new", newPublic
	rotated, err := database.AuthorizeDeviceKeyRotation(ctx, device, oldPublic, certificate)
	if err != nil || !rotated {
		t.Fatalf("rotate=%v err=%v", rotated, err)
	}
	rotations, err := database.ListDeviceKeyRotations(ctx, device.ID, 32)
	if err != nil || len(rotations) != 1 || rotations[0].Sequence != 1 || !bytesEqual(rotations[0].PreviousPublicKey, oldPublic) ||
		!bytesEqual(rotations[0].PublicKey, newPublic) || !bytesEqual(rotations[0].Signature, certificate) {
		t.Fatalf("rotations=%+v err=%v", rotations, err)
	}
	devices, err := database.ListDevices(ctx)
	if err != nil || len(devices) != 1 || devices[0].Name != "After" || devices[0].Version != "new" || !bytesEqual(devices[0].PublicKey, newPublic) {
		t.Fatalf("devices=%+v err=%v", devices, err)
	}
	// A lost ready response retries the exact committed certificate without
	// creating a second history row.
	rotated, err = database.AuthorizeDeviceKeyRotation(ctx, device, oldPublic, certificate)
	if err != nil || rotated {
		t.Fatalf("idempotent rotate=%v err=%v", rotated, err)
	}
	rotations, _ = database.ListDeviceKeyRotations(ctx, device.ID, 32)
	if len(rotations) != 1 {
		t.Fatalf("idempotent history=%+v", rotations)
	}

	thirdPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	tampered := Device{ID: device.ID, Name: "Tampered", Platform: "darwin", Version: "bad", PublicKey: thirdPublic}
	if _, err := database.AuthorizeDeviceKeyRotation(ctx, tampered, newPublic, certificate); !errors.Is(err, ErrDeviceKeyMismatch) {
		t.Fatalf("tampered certificate err=%v", err)
	}
	if _, err := database.AuthorizeDeviceKeyRotation(ctx, tampered, oldPublic, ed25519.Sign(oldPrivate,
		protocol.AgentKeyRotationPayload(device.ID, oldEncoded, base64.RawURLEncoding.EncodeToString(thirdPublic)))); !errors.Is(err, ErrDeviceKeyMismatch) {
		t.Fatalf("stale previous key err=%v", err)
	}
	devices, _ = database.ListDevices(ctx)
	if !bytesEqual(devices[0].PublicKey, newPublic) || devices[0].Name != "After" {
		t.Fatalf("failed rotation changed device=%+v", devices[0])
	}
	if revoked, err := database.RevokeDevice(ctx, device.ID); err != nil || !revoked {
		t.Fatalf("revoke rotated device=%v err=%v", revoked, err)
	}
	if _, err := database.AuthorizeDeviceKeyRotation(ctx, device, oldPublic, certificate); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("revoked device accepted idempotent rotation err=%v", err)
	}
}

func TestConcurrentDeviceIdentityRotationsHaveSingleWinner(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	oldPublic, oldPrivate, _ := ed25519.GenerateKey(rand.Reader)
	const deviceID = "concurrent-rotation-host"
	if _, err := database.AuthorizeDevice(ctx, Device{ID: deviceID, Name: "Host", Platform: "linux", Version: "old", PublicKey: oldPublic}, "", true); err != nil {
		t.Fatal(err)
	}
	type candidate struct {
		publicKey   ed25519.PublicKey
		certificate []byte
	}
	candidates := make([]candidate, 2)
	oldEncoded := base64.RawURLEncoding.EncodeToString(oldPublic)
	for index := range candidates {
		publicKey, _, _ := ed25519.GenerateKey(rand.Reader)
		candidates[index] = candidate{publicKey: publicKey, certificate: ed25519.Sign(oldPrivate,
			protocol.AgentKeyRotationPayload(deviceID, oldEncoded, base64.RawURLEncoding.EncodeToString(publicKey)))}
	}
	start := make(chan struct{})
	results := make(chan error, len(candidates))
	var wait sync.WaitGroup
	for _, item := range candidates {
		item := item
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			rotated, err := database.AuthorizeDeviceKeyRotation(ctx, Device{ID: deviceID, Name: "Host", Platform: "linux", Version: "new", PublicKey: item.publicKey}, oldPublic, item.certificate)
			if err == nil && !rotated {
				err = errors.New("candidate was accepted without changing the key")
			}
			results <- err
		}()
	}
	close(start)
	wait.Wait()
	close(results)
	successes, mismatches := 0, 0
	for err := range results {
		switch {
		case err == nil:
			successes++
		case errors.Is(err, ErrDeviceKeyMismatch):
			mismatches++
		default:
			t.Fatalf("unexpected rotation error=%v", err)
		}
	}
	if successes != 1 || mismatches != 1 {
		t.Fatalf("successes=%d mismatches=%d", successes, mismatches)
	}
	rotations, err := database.ListDeviceKeyRotations(ctx, deviceID, 32)
	if err != nil || len(rotations) != 1 {
		t.Fatalf("history=%+v err=%v", rotations, err)
	}
}

func TestDeviceLastConnectedTracksSuccessfulRemoteUseOnly(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	device := Device{ID: "recent-mac", Name: "Recent Mac", Platform: "darwin", Version: "test", PublicKey: []byte("recent-public-key")}
	if _, err := database.AuthorizeDevice(ctx, device, "", true); err != nil {
		t.Fatal(err)
	}
	items, err := database.ListDevices(ctx)
	if err != nil || len(items) != 1 || items[0].LastConnectedAt != nil {
		t.Fatalf("new device recent use=%+v err=%v", items, err)
	}
	usedAt := time.Date(2026, 7, 19, 9, 30, 0, 0, time.UTC)
	database.now = func() time.Time { return usedAt }
	if err := database.MarkDeviceConnected(ctx, device.ID); err != nil {
		t.Fatal(err)
	}
	items, err = database.ListDevices(ctx)
	if err != nil || len(items) != 1 || items[0].LastConnectedAt == nil || !items[0].LastConnectedAt.Equal(usedAt) {
		t.Fatalf("recorded recent use=%+v err=%v", items, err)
	}
	if err := database.MarkDeviceConnected(ctx, "missing-device"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing device recent use error=%v", err)
	}
	if revoked, err := database.RevokeDevice(ctx, device.ID); err != nil || !revoked {
		t.Fatalf("revoke=%v err=%v", revoked, err)
	}
	if err := database.MarkDeviceConnected(ctx, device.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked device recent use error=%v", err)
	}
}

func TestAuditPersistsWithoutSecrets(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err := database.RecordAudit(ctx, AuditEvent{
		ActorType: "user", ActorID: "owner", Action: "device.revoke",
		TargetType: "device", TargetID: "studio-mac", Outcome: "success",
		RemoteIP: "127.0.0.1", Metadata: map[string]any{"reason": "test"},
	}); err != nil {
		t.Fatal(err)
	}
	events, err := database.ListAudit(ctx, 10)
	if err != nil || len(events) != 1 {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	if events[0].Action != "device.revoke" || events[0].Metadata["reason"] != "test" {
		t.Fatalf("event=%+v", events[0])
	}
}

func TestScopedAuditIncludesOnlyCurrentResourcesAndRedactsCrossUserDetails(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	memberCredential, _ := identity.DeriveCredential("user-audit-member", "audit.member", "Audit Member", "member", "audit member password")
	otherCredential, _ := identity.DeriveCredential("user-audit-other", "audit.other", "Audit Other", "member", "audit other password")
	if _, err := database.CreateUser(ctx, memberCredential, false); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, otherCredential, false); err != nil {
		t.Fatal(err)
	}
	allowedDevice := Device{ID: "audit-allowed-device", Name: "Allowed", PublicKey: []byte("allowed-device-key")}
	hiddenDevice := Device{ID: "audit-hidden-device", Name: "Hidden", PublicKey: []byte("hidden-device-key")}
	if _, err := database.AuthorizeDevice(ctx, allowedDevice, "", true); err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeDevice(ctx, hiddenDevice, "", true); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserDeviceAccess(ctx, memberCredential.UserID, allowedDevice.ID, AccessControl, ownerID); err != nil {
		t.Fatal(err)
	}
	group, err := database.CreateDeviceGroup(ctx, "Scoped audit group", "", ownerID)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserGroupAccess(ctx, memberCredential.UserID, group.ID, AccessView, ownerID); err != nil {
		t.Fatal(err)
	}
	ownViewer := ViewerIdentity{ID: "viewer-audit-own", Name: "Own Viewer", PublicKey: make([]byte, 32)}
	otherViewer := ViewerIdentity{ID: "viewer-audit-other", Name: "Other Viewer", PublicKey: make([]byte, 32)}
	ownViewer.PublicKey[0], otherViewer.PublicKey[0] = 1, 2
	if _, _, err := database.RegisterViewerIdentityForUser(ctx, memberCredential.UserID, ownViewer); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.RegisterViewerIdentityForUser(ctx, otherCredential.UserID, otherViewer); err != nil {
		t.Fatal(err)
	}
	record := func(event AuditEvent) {
		event.RemoteIP = "203.0.113.44"
		event.Metadata = map[string]any{"viewerId": otherViewer.ID, "sessionId": "secret-session", "userId": otherCredential.UserID}
		if err := database.RecordAudit(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	record(AuditEvent{ActorType: "user", ActorID: memberCredential.UserID, Action: "self.login", TargetType: "instance", TargetID: "default", Outcome: "success"})
	record(AuditEvent{ActorType: "user", ActorID: otherCredential.UserID, Action: "other.login", TargetType: "instance", TargetID: "default", Outcome: "success"})
	record(AuditEvent{ActorType: "viewer", ActorID: otherViewer.ID, Action: "scoped.session", TargetType: "device", TargetID: allowedDevice.ID, Outcome: "success"})
	record(AuditEvent{ActorType: "device", ActorID: allowedDevice.ID, Action: "scoped.device", TargetType: "device", TargetID: allowedDevice.ID, Outcome: "success"})
	record(AuditEvent{ActorType: "viewer", ActorID: ownViewer.ID, Action: "hidden.session", TargetType: "device", TargetID: hiddenDevice.ID, Outcome: "success"})
	record(AuditEvent{ActorType: "viewer", ActorID: ownViewer.ID, Action: "own.viewer", TargetType: "viewer_identity", TargetID: ownViewer.ID, Outcome: "success"})
	record(AuditEvent{ActorType: "viewer", ActorID: otherViewer.ID, Action: "other.viewer", TargetType: "viewer_identity", TargetID: otherViewer.ID, Outcome: "success"})
	record(AuditEvent{ActorType: "user", ActorID: ownerID, Action: "self.user.update", TargetType: "user", TargetID: memberCredential.UserID, Outcome: "success"})
	record(AuditEvent{ActorType: "user", ActorID: ownerID, Action: "other.user.update", TargetType: "user", TargetID: otherCredential.UserID, Outcome: "success"})
	record(AuditEvent{ActorType: "user", ActorID: ownerID, Action: "scoped.group", TargetType: "device_group", TargetID: group.ID, Outcome: "success"})
	record(AuditEvent{ActorType: "user", ActorID: memberCredential.UserID, Action: "former.admin.token", TargetType: "enrollment_token", TargetID: "enroll-hidden", Outcome: "success"})

	events, err := database.ListAuditForUser(ctx, memberCredential.UserID, 100)
	if err != nil {
		t.Fatal(err)
	}
	byAction := make(map[string]AuditEvent, len(events))
	for _, event := range events {
		byAction[event.Action] = event
		if event.RemoteIP != "" || event.Metadata != nil {
			t.Fatalf("scoped event leaked details: %+v", event)
		}
	}
	for _, action := range []string{"self.login", "scoped.session", "scoped.device", "own.viewer", "self.user.update", "scoped.group"} {
		if _, ok := byAction[action]; !ok {
			t.Fatalf("missing scoped action %q in %+v", action, events)
		}
	}
	for _, action := range []string{"other.login", "hidden.session", "other.viewer", "other.user.update", "former.admin.token"} {
		if _, ok := byAction[action]; ok {
			t.Fatalf("unexpected scoped action %q in %+v", action, events)
		}
	}
	if byAction["scoped.session"].ActorID != "" || byAction["self.user.update"].ActorID != "" {
		t.Fatalf("cross-user actors were not redacted: session=%+v update=%+v", byAction["scoped.session"], byAction["self.user.update"])
	}
	if byAction["self.login"].ActorID != memberCredential.UserID || byAction["own.viewer"].ActorID != ownViewer.ID || byAction["scoped.device"].ActorID != allowedDevice.ID {
		t.Fatalf("owned actors were unexpectedly redacted: %+v", byAction)
	}
	if _, err := database.UpdateUser(ctx, memberCredential.UserID, "Audit Member", "auditor", false); err != nil {
		t.Fatal(err)
	}
	if events, err := database.ListAuditForUser(ctx, memberCredential.UserID, 2); err != nil || len(events) != 2 {
		t.Fatalf("auditor scoped events=%+v err=%v", events, err)
	}
	if _, err := database.UpdateUser(ctx, memberCredential.UserID, "Audit Member", "auditor", true); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ListAuditForUser(ctx, memberCredential.UserID, 100); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("disabled scoped audit err=%v", err)
	}
}

func TestViewerIdentityRegistrationAuthorizationAndRevocation(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	viewer := ViewerIdentity{ID: "viewer-browser-one", Name: "Owner Browser", PublicKey: make([]byte, 32)}
	viewer.PublicKey[0] = 7
	created, stored, err := database.RegisterViewerIdentity(ctx, viewer)
	if err != nil || !created || stored.KeyFingerprint == "" || stored.Status != "active" {
		t.Fatalf("register viewer: created=%v stored=%+v err=%v", created, stored, err)
	}
	created, stored, err = database.RegisterViewerIdentity(ctx, ViewerIdentity{ID: viewer.ID, Name: "Renamed Browser", PublicKey: viewer.PublicKey})
	if err != nil || created || stored.Name != "Renamed Browser" {
		t.Fatalf("repeat viewer registration: created=%v stored=%+v err=%v", created, stored, err)
	}
	if _, _, err := database.RegisterViewerIdentity(ctx, ViewerIdentity{ID: viewer.ID, Name: viewer.Name, PublicKey: make([]byte, 32)}); !errors.Is(err, ErrViewerKeyMismatch) {
		t.Fatalf("viewer key mismatch error=%v", err)
	}
	authorized, err := database.AuthorizeViewerIdentity(ctx, viewer.ID, viewer.PublicKey)
	if err != nil || authorized.ID != viewer.ID {
		t.Fatalf("authorize viewer: identity=%+v err=%v", authorized, err)
	}
	items, err := database.ListViewerIdentities(ctx)
	if err != nil || len(items) != 1 || items[0].ID != viewer.ID {
		t.Fatalf("viewer list=%+v err=%v", items, err)
	}
	revoked, err := database.RevokeViewerIdentity(ctx, viewer.ID)
	if err != nil || !revoked {
		t.Fatalf("revoke viewer: revoked=%v err=%v", revoked, err)
	}
	if _, err := database.AuthorizeViewerIdentity(ctx, viewer.ID, viewer.PublicKey); !errors.Is(err, ErrViewerRevoked) {
		t.Fatalf("revoked viewer authorization error=%v", err)
	}
	if _, _, err := database.RegisterViewerIdentity(ctx, viewer); !errors.Is(err, ErrViewerRevoked) {
		t.Fatalf("revoked viewer re-registration error=%v", err)
	}
}

func TestDeviceTrustPolicyUsesMonotonicSignedRemovalBaseline(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Unix(1784649600, 0).UTC()
	database.now = func() time.Time { return now }
	device := Device{ID: "studio-mac", Name: "Studio Mac", Platform: "darwin", Version: "test", PublicKey: []byte("device-public-key")}
	if _, err := database.AuthorizeDevice(ctx, device, "", true); err != nil {
		t.Fatal(err)
	}
	virtual, err := database.DeviceTrustPolicy(ctx, device.ID)
	if err != nil || virtual.DeviceID != device.ID || virtual.Configured || virtual.Enforced || virtual.MaxTrustLease != "" || virtual.Revision != 1 || virtual.UpdatedAt != nil {
		t.Fatalf("virtual=%+v err=%v", virtual, err)
	}
	for _, invalid := range []struct {
		enforced bool
		lease    string
	}{
		{enforced: true, lease: ""},
		{enforced: false, lease: "7d"},
		{enforced: true, lease: "7D"},
		{enforced: true, lease: "forever"},
	} {
		if _, _, err := database.UpdateDeviceTrustPolicy(ctx, device.ID, "owner", invalid.enforced, invalid.lease); !errors.Is(err, ErrDeviceTrustPolicy) {
			t.Fatalf("invalid=%+v err=%v", invalid, err)
		}
	}
	first, changed, err := database.UpdateDeviceTrustPolicy(ctx, device.ID, "owner", true, "7d")
	if err != nil || !changed || !first.Configured || !first.Enforced || first.MaxTrustLease != "7d" || first.Revision != 2 || first.UpdatedAt == nil || !first.UpdatedAt.Equal(now) {
		t.Fatalf("first=%+v changed=%v err=%v", first, changed, err)
	}
	now = now.Add(time.Minute)
	idempotent, changed, err := database.UpdateDeviceTrustPolicy(ctx, device.ID, "admin-two", true, "7d")
	if err != nil || changed || idempotent.Revision != 2 || idempotent.UpdatedBy != "owner" || !idempotent.UpdatedAt.Equal(first.UpdatedAt.UTC()) {
		t.Fatalf("idempotent=%+v changed=%v err=%v", idempotent, changed, err)
	}
	tight, changed, err := database.UpdateDeviceTrustPolicy(ctx, device.ID, "admin-two", true, "8h")
	if err != nil || !changed || tight.Revision != 3 || tight.MaxTrustLease != "8h" || tight.UpdatedBy != "admin-two" {
		t.Fatalf("tight=%+v changed=%v err=%v", tight, changed, err)
	}
	now = now.Add(time.Minute)
	removed, changed, err := database.UpdateDeviceTrustPolicy(ctx, device.ID, "owner", false, "")
	if err != nil || !changed || removed.Revision != 4 || removed.Enforced || removed.MaxTrustLease != "" {
		t.Fatalf("removed=%+v changed=%v err=%v", removed, changed, err)
	}
	loaded, err := database.DeviceTrustPolicy(ctx, device.ID)
	if err != nil || loaded.Revision != removed.Revision || loaded.Enforced || loaded.UpdatedBy != "owner" {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
	if revoked, err := database.RevokeDevice(ctx, device.ID); err != nil || !revoked {
		t.Fatalf("revoke=%v err=%v", revoked, err)
	}
	if _, _, err := database.UpdateDeviceTrustPolicy(ctx, device.ID, "owner", true, "7d"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked policy mutation err=%v", err)
	}
}

func TestDeviceTrustPolicyPersistsCanonicalHostCeilings(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.now = func() time.Time { return time.Unix(1784649600, 0).UTC() }
	device := Device{ID: "policy-host", Name: "Policy Host", Platform: "darwin", Version: "test", PublicKey: []byte("device-public-key")}
	if _, err := database.AuthorizeDevice(ctx, device, "", true); err != nil {
		t.Fatal(err)
	}
	ceilings := DevicePolicyCeilings{
		MaxSessionDuration:  "1h",
		AllowedCapabilities: []string{protocol.CapabilityScreen, protocol.CapabilityFiles, protocol.CapabilityTerminal},
	}
	policy, changed, err := database.UpdateDeviceTrustPolicy(ctx, device.ID, "owner", true, "7d", ceilings)
	if err != nil || !changed || policy.MaxSessionDuration != "1h" || !samePolicyCapabilities(policy.AllowedCapabilities, ceilings.AllowedCapabilities) {
		t.Fatalf("policy=%+v changed=%v err=%v", policy, changed, err)
	}
	loaded, err := database.DeviceTrustPolicy(ctx, device.ID)
	if err != nil || loaded.Revision != 2 || loaded.MaxSessionDuration != "1h" || !samePolicyCapabilities(loaded.AllowedCapabilities, ceilings.AllowedCapabilities) {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
	for _, invalid := range []DevicePolicyCeilings{
		{MaxSessionDuration: "forever", AllowedCapabilities: []string{protocol.CapabilityScreen}},
		{MaxSessionDuration: "1h", AllowedCapabilities: []string{protocol.CapabilityFiles, protocol.CapabilityScreen}},
		{MaxSessionDuration: "1h", AllowedCapabilities: []string{}},
	} {
		if _, _, err := database.UpdateDeviceTrustPolicy(ctx, device.ID, "owner", true, "7d", invalid); !errors.Is(err, ErrDeviceTrustPolicy) {
			t.Fatalf("invalid=%+v err=%v", invalid, err)
		}
	}
	removed, changed, err := database.UpdateDeviceTrustPolicy(ctx, device.ID, "owner", false, "", DevicePolicyCeilings{})
	if err != nil || !changed || removed.MaxSessionDuration != "" || len(removed.AllowedCapabilities) != 0 {
		t.Fatalf("removed=%+v changed=%v err=%v", removed, changed, err)
	}
}

func TestDeviceTrustPolicyBatchPreviewAndAtomicRevisionGuard(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Unix(1784736000, 0).UTC()
	database.now = func() time.Time { return now }
	for _, id := range []string{"batch-mac", "batch-pc", "batch-offline"} {
		device := Device{ID: id, Name: id, Platform: "darwin", Version: "test", PublicKey: []byte("key-" + id)}
		if _, err := database.AuthorizeDevice(ctx, device, "", true); err != nil {
			t.Fatal(err)
		}
	}
	pcPolicy, changed, err := database.UpdateDeviceTrustPolicy(ctx, "batch-pc", "owner", true, "7d")
	if err != nil || !changed || pcPolicy.Revision != 2 {
		t.Fatalf("seed pc policy=%+v changed=%v err=%v", pcPolicy, changed, err)
	}
	targets := []DeviceTrustPolicyBatchTarget{
		{DeviceID: "batch-mac", ExpectedRevision: 1},
		{DeviceID: "batch-pc", ExpectedRevision: 2},
	}
	preview, err := database.PreviewDeviceTrustPolicyBatch(ctx, targets, true, "8h")
	if err != nil || len(preview) != 2 || !preview[0].Changed || preview[0].PreviousRevision != 1 || preview[0].TeamTrustPolicy.Revision != 2 ||
		!preview[1].Changed || preview[1].PreviousRevision != 2 || preview[1].TeamTrustPolicy.Revision != 3 {
		t.Fatalf("preview=%+v err=%v", preview, err)
	}
	if current, err := database.DeviceTrustPolicy(ctx, "batch-mac"); err != nil || current.Configured || current.Revision != 1 {
		t.Fatalf("preview persisted mac=%+v err=%v", current, err)
	}
	if current, err := database.DeviceTrustPolicy(ctx, "batch-pc"); err != nil || current.MaxTrustLease != "7d" || current.Revision != 2 {
		t.Fatalf("preview persisted pc=%+v err=%v", current, err)
	}

	now = now.Add(time.Minute)
	applied, err := database.UpdateDeviceTrustPolicyBatch(ctx, targets, "admin-batch", true, "8h")
	if err != nil || len(applied) != 2 {
		t.Fatalf("applied=%+v err=%v", applied, err)
	}
	for index, result := range applied {
		if !result.Changed || result.TeamTrustPolicy.UpdatedBy != "admin-batch" || result.TeamTrustPolicy.UpdatedAt == nil || !result.TeamTrustPolicy.UpdatedAt.Equal(now) ||
			result.TeamTrustPolicy.Revision != int64(index+2) {
			t.Fatalf("applied[%d]=%+v", index, result)
		}
	}

	idempotentTargets := []DeviceTrustPolicyBatchTarget{
		{DeviceID: "batch-mac", ExpectedRevision: 2},
		{DeviceID: "batch-pc", ExpectedRevision: 3},
	}
	idempotent, err := database.UpdateDeviceTrustPolicyBatch(ctx, idempotentTargets, "owner", true, "8h")
	if err != nil || len(idempotent) != 2 || idempotent[0].Changed || idempotent[1].Changed ||
		idempotent[0].TeamTrustPolicy.UpdatedBy != "admin-batch" {
		t.Fatalf("idempotent=%+v err=%v", idempotent, err)
	}

	staleTargets := []DeviceTrustPolicyBatchTarget{
		{DeviceID: "batch-offline", ExpectedRevision: 1},
		{DeviceID: "batch-pc", ExpectedRevision: 2},
	}
	if _, err := database.UpdateDeviceTrustPolicyBatch(ctx, staleTargets, "owner", true, "30d"); !errors.Is(err, ErrDeviceTrustPolicyConflict) {
		t.Fatalf("stale batch err=%v", err)
	}
	if current, err := database.DeviceTrustPolicy(ctx, "batch-offline"); err != nil || current.Configured || current.Revision != 1 {
		t.Fatalf("stale batch partially persisted=%+v err=%v", current, err)
	}

	if revoked, err := database.RevokeDevice(ctx, "batch-pc"); err != nil || !revoked {
		t.Fatalf("revoke pc=%v err=%v", revoked, err)
	}
	if _, err := database.UpdateDeviceTrustPolicyBatch(ctx, idempotentTargets, "owner", false, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked target err=%v", err)
	}
	for _, invalid := range [][]DeviceTrustPolicyBatchTarget{
		nil,
		{{DeviceID: "batch-mac", ExpectedRevision: 0}},
		{{DeviceID: "batch-mac", ExpectedRevision: 2}, {DeviceID: "batch-mac", ExpectedRevision: 2}},
	} {
		if _, err := database.PreviewDeviceTrustPolicyBatch(ctx, invalid, true, "7d"); !errors.Is(err, ErrDeviceTrustPolicy) {
			t.Fatalf("invalid targets=%+v err=%v", invalid, err)
		}
	}
	tooMany := make([]DeviceTrustPolicyBatchTarget, MaxDeviceTrustPolicyBatchTargets+1)
	for index := range tooMany {
		tooMany[index] = DeviceTrustPolicyBatchTarget{DeviceID: fmt.Sprintf("device-%03d", index), ExpectedRevision: 1}
	}
	if _, err := database.PreviewDeviceTrustPolicyBatch(ctx, tooMany, true, "7d"); !errors.Is(err, ErrDeviceTrustPolicy) {
		t.Fatalf("oversized batch err=%v", err)
	}
}

func TestDeviceTrustPolicyBatchSnapshotIsOrderedExactAndReadOnly(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	for _, id := range []string{"snapshot-virtual", "snapshot-explicit", "snapshot-revoked"} {
		if _, err := database.AuthorizeDevice(ctx, Device{
			ID: id, Name: id, Platform: "darwin", Version: "test", PublicKey: []byte("key-" + id),
		}, "", true); err != nil {
			t.Fatal(err)
		}
	}
	explicit, changed, err := database.UpdateDeviceTrustPolicy(ctx, "snapshot-explicit", "owner", true, "7d")
	if err != nil || !changed || explicit.Revision != 2 {
		t.Fatalf("explicit=%+v changed=%v err=%v", explicit, changed, err)
	}
	targets := []DeviceTrustPolicyBatchTarget{
		{DeviceID: "snapshot-explicit", ExpectedRevision: 2},
		{DeviceID: "snapshot-virtual", ExpectedRevision: 1},
	}
	policies, err := database.DeviceTrustPolicyBatchSnapshot(ctx, targets)
	if err != nil || len(policies) != 2 || policies[0].DeviceID != "snapshot-explicit" || !policies[0].Configured ||
		policies[0].Revision != 2 || policies[0].MaxTrustLease != "7d" || policies[1].DeviceID != "snapshot-virtual" ||
		policies[1].Configured || policies[1].Revision != 1 {
		t.Fatalf("policies=%+v err=%v", policies, err)
	}
	if current, err := database.DeviceTrustPolicy(ctx, "snapshot-virtual"); err != nil || current.Configured || current.Revision != 1 {
		t.Fatalf("snapshot wrote virtual row: current=%+v err=%v", current, err)
	}
	staleSecond := []DeviceTrustPolicyBatchTarget{
		{DeviceID: "snapshot-virtual", ExpectedRevision: 1},
		{DeviceID: "snapshot-explicit", ExpectedRevision: 1},
	}
	if _, err := database.DeviceTrustPolicyBatchSnapshot(ctx, staleSecond); !errors.Is(err, ErrDeviceTrustPolicyConflict) {
		t.Fatalf("stale snapshot err=%v", err)
	}
	if revoked, err := database.RevokeDevice(ctx, "snapshot-revoked"); err != nil || !revoked {
		t.Fatalf("revoke=%v err=%v", revoked, err)
	}
	if _, err := database.DeviceTrustPolicyBatchSnapshot(ctx, []DeviceTrustPolicyBatchTarget{{DeviceID: "snapshot-revoked", ExpectedRevision: 1}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked snapshot err=%v", err)
	}
	for _, invalid := range [][]DeviceTrustPolicyBatchTarget{
		nil,
		{{DeviceID: "snapshot-virtual", ExpectedRevision: 0}},
		{{DeviceID: "snapshot-virtual", ExpectedRevision: 1}, {DeviceID: "snapshot-virtual", ExpectedRevision: 1}},
	} {
		if _, err := database.DeviceTrustPolicyBatchSnapshot(ctx, invalid); !errors.Is(err, ErrDeviceTrustPolicy) {
			t.Fatalf("invalid targets=%+v err=%v", invalid, err)
		}
	}
	tooMany := make([]DeviceTrustPolicyBatchTarget, MaxDeviceTrustPolicyBatchTargets+1)
	for index := range tooMany {
		tooMany[index] = DeviceTrustPolicyBatchTarget{DeviceID: fmt.Sprintf("snapshot-%03d", index), ExpectedRevision: 1}
	}
	if _, err := database.DeviceTrustPolicyBatchSnapshot(ctx, tooMany); !errors.Is(err, ErrDeviceTrustPolicy) {
		t.Fatalf("oversized snapshot err=%v", err)
	}
}

func TestDeviceTrustPolicyComplianceSnapshotIsTransactionalOrderedAndActiveOnly(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	for _, id := range []string{"compliance-b", "compliance-a", "compliance-revoked"} {
		publicKey, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := database.AuthorizeDevice(ctx, Device{ID: id, Name: id, Platform: "darwin", Version: "test", PublicKey: publicKey}, "", true); err != nil {
			t.Fatal(err)
		}
	}
	if _, changed, err := database.UpdateDeviceTrustPolicy(ctx, "compliance-b", "owner", true, "7d", DevicePolicyCeilings{
		MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen", "control"},
	}); err != nil || !changed {
		t.Fatalf("update changed=%v err=%v", changed, err)
	}
	if revoked, err := database.RevokeDevice(ctx, "compliance-revoked"); err != nil || !revoked {
		t.Fatalf("revoke=%v err=%v", revoked, err)
	}
	targets, err := database.DeviceTrustPolicyComplianceSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[0].DeviceID != "compliance-a" || targets[1].DeviceID != "compliance-b" {
		t.Fatalf("targets=%+v", targets)
	}
	if len(targets[0].AgentPublicKey) != ed25519.PublicKeySize || targets[0].AgentKeyFingerprint == "" ||
		targets[0].TeamTrustPolicy.Configured || targets[0].TeamTrustPolicy.Revision != 1 ||
		!targets[1].TeamTrustPolicy.Configured || targets[1].TeamTrustPolicy.Revision != 2 ||
		targets[1].TeamTrustPolicy.MaxSessionDuration != "1h" {
		t.Fatalf("targets=%+v", targets)
	}
	targets[0].AgentPublicKey[0] ^= 0xff
	again, err := database.DeviceTrustPolicyComplianceSnapshot(ctx)
	if err != nil || bytesEqual(targets[0].AgentPublicKey, again[0].AgentPublicKey) {
		t.Fatalf("snapshot key alias or reload error: err=%v", err)
	}
}

func TestDeviceTrustPolicyPlanIsHeterogeneousIdempotentAndAtomic(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Unix(1784912400, 0).UTC()
	database.now = func() time.Time { return now }
	for _, id := range []string{"plan-a", "plan-b", "plan-c", "plan-revoked"} {
		if _, err := database.AuthorizeDevice(ctx, Device{
			ID: id, Name: id, Platform: "darwin", Version: "test", PublicKey: []byte("key-" + id),
		}, "", true); err != nil {
			t.Fatal(err)
		}
	}
	seed, changed, err := database.UpdateDeviceTrustPolicy(ctx, "plan-b", "owner", true, "7d", DevicePolicyCeilings{
		MaxSessionDuration: "4h", AllowedCapabilities: []string{"screen", "control", "clipboard", "files", "terminal", "ports", "audio", "wake", "power"},
	})
	if err != nil || !changed || seed.Revision != 2 {
		t.Fatalf("seed=%+v changed=%v err=%v", seed, changed, err)
	}
	if revoked, err := database.RevokeDevice(ctx, "plan-revoked"); err != nil || !revoked {
		t.Fatalf("revoke=%v err=%v", revoked, err)
	}
	snapshot, err := database.DeviceTrustPolicyPlanSnapshot(ctx)
	if err != nil || len(snapshot) != 3 || snapshot[0].DeviceID != "plan-a" || snapshot[1].DeviceID != "plan-b" || snapshot[2].DeviceID != "plan-c" ||
		snapshot[0].Configured || !snapshot[1].Enforced || snapshot[1].Revision != 2 || snapshot[2].Configured {
		t.Fatalf("snapshot=%+v err=%v", snapshot, err)
	}
	entries := []DeviceTrustPolicyPlanEntry{
		{DeviceID: "plan-a", Enforced: true, MaxTrustLease: "8h", MaxSessionDuration: "30m", AllowedCapabilities: []string{"screen"}},
		{DeviceID: "plan-b", AllowedCapabilities: []string{}},
		{DeviceID: "plan-c", AllowedCapabilities: []string{}},
	}
	preview, err := database.PreviewDeviceTrustPolicyPlan(ctx, entries)
	if err != nil || len(preview) != 3 || !preview[0].Changed || preview[0].PreviousRevision != 1 || preview[0].TeamTrustPolicy.Revision != 2 ||
		!preview[1].Changed || preview[1].PreviousRevision != 2 || preview[1].TeamTrustPolicy.Revision != 3 ||
		preview[2].Changed || preview[2].PreviousRevision != 1 || preview[2].TeamTrustPolicy.Configured {
		t.Fatalf("preview=%+v err=%v", preview, err)
	}
	targets := make([]DeviceTrustPolicyPlanTarget, 0, len(entries))
	for index, entry := range entries {
		targets = append(targets, DeviceTrustPolicyPlanTarget{Policy: entry, ExpectedRevision: preview[index].PreviousRevision})
	}
	now = now.Add(time.Minute)
	applied, err := database.UpdateDeviceTrustPolicyPlan(ctx, targets, "plan-admin")
	if err != nil || len(applied) != 3 || !applied[0].Changed || !applied[1].Changed || applied[2].Changed ||
		applied[0].TeamTrustPolicy.UpdatedBy != "plan-admin" || applied[1].TeamTrustPolicy.UpdatedBy != "plan-admin" {
		t.Fatalf("applied=%+v err=%v", applied, err)
	}
	idempotentPreview, err := database.PreviewDeviceTrustPolicyPlan(ctx, entries)
	if err != nil || idempotentPreview[0].Changed || idempotentPreview[1].Changed || idempotentPreview[2].Changed {
		t.Fatalf("idempotent preview=%+v err=%v", idempotentPreview, err)
	}
	stale := []DeviceTrustPolicyPlanTarget{
		{Policy: DeviceTrustPolicyPlanEntry{DeviceID: "plan-a", AllowedCapabilities: []string{}}, ExpectedRevision: 1},
		{Policy: DeviceTrustPolicyPlanEntry{DeviceID: "plan-b", Enforced: true, MaxTrustLease: "30d", MaxSessionDuration: "1h", AllowedCapabilities: []string{"screen", "control"}}, ExpectedRevision: 3},
	}
	if _, err := database.UpdateDeviceTrustPolicyPlan(ctx, stale, "owner"); !errors.Is(err, ErrDeviceTrustPolicyConflict) {
		t.Fatalf("stale plan err=%v", err)
	}
	if current, err := database.DeviceTrustPolicy(ctx, "plan-b"); err != nil || current.Enforced || current.Revision != 3 {
		t.Fatalf("stale plan partially wrote plan-b=%+v err=%v", current, err)
	}
	for _, invalid := range [][]DeviceTrustPolicyPlanEntry{
		nil,
		{{DeviceID: "plan-b", AllowedCapabilities: []string{}}, {DeviceID: "plan-a", AllowedCapabilities: []string{}}},
		{{DeviceID: "plan-a", AllowedCapabilities: []string{}}, {DeviceID: "plan-a", AllowedCapabilities: []string{}}},
		{{DeviceID: "plan-a", Enforced: true, MaxTrustLease: "8h", MaxSessionDuration: "30m", AllowedCapabilities: []string{"control", "screen"}}},
	} {
		if _, err := database.PreviewDeviceTrustPolicyPlan(ctx, invalid); !errors.Is(err, ErrDeviceTrustPolicy) {
			t.Fatalf("invalid entries=%+v err=%v", invalid, err)
		}
	}
}

func TestDeviceTrustPolicyReceiptsAreHistoricalBoundedAndMonotonic(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	now := time.Unix(1784653200, 0).UTC()
	database.now = func() time.Time { return now }
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	device := Device{ID: "rotation-host", Name: "Rotation Host", Platform: "darwin", Version: "test", PublicKey: publicKey}
	if _, err := database.AuthorizeDevice(ctx, device, "", true); err != nil {
		t.Fatal(err)
	}
	keyID := func(label string) string {
		digest := sha256.Sum256([]byte(label))
		return "ed25519-" + base64.RawURLEncoding.EncodeToString(digest[:])
	}
	first := DeviceTrustPolicyReceipt{
		DeviceID: device.ID, PolicyKeyID: keyID("candidate"), Revision: 3,
		PolicyExpiresAt: now.Add(24 * time.Hour), State: "enforced", EffectiveMaxTrustLease: "7d",
		AcceptedAt: now.Add(-time.Minute),
	}
	sign := func(receipt DeviceTrustPolicyReceipt) DeviceTrustPolicyReceipt {
		receipt.PolicyVersion = 2
		if receipt.EffectiveMaxSessionDuration == "" {
			receipt.EffectiveMaxSessionDuration = "1h"
			receipt.EffectiveCapabilities = []string{"screen"}
		}
		ack := protocol.TeamTrustPolicyAck{Version: 2, DeviceID: receipt.DeviceID, Revision: receipt.Revision, PolicyKeyID: receipt.PolicyKeyID,
			PolicyExpiresAt: receipt.PolicyExpiresAt.Unix(), EffectiveMaxTrustLease: receipt.EffectiveMaxTrustLease,
			EffectiveMaxSessionDuration: receipt.EffectiveMaxSessionDuration, EffectiveCapabilities: receipt.EffectiveCapabilities,
			State: receipt.State, AcceptedAt: receipt.AcceptedAt.Unix()}
		receipt.AgentPublicKey = append([]byte(nil), publicKey...)
		receipt.AgentSignature = ed25519.Sign(privateKey, protocol.TeamTrustPolicyAckPayload(ack))
		return receipt
	}
	first = sign(first)
	changed, err := database.RecordDeviceTrustPolicyReceipt(ctx, first)
	if err != nil || !changed {
		t.Fatalf("record first changed=%v err=%v", changed, err)
	}
	loaded, err := database.ListDeviceTrustPolicyReceipts(ctx, device.ID, 32)
	if err != nil || len(loaded) != 1 || loaded[0].PolicyKeyID != first.PolicyKeyID || loaded[0].Revision != 3 || !loaded[0].RecordedAt.Equal(now) {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
	stale := first
	stale.Revision = 2
	stale.AcceptedAt = now
	stale = sign(stale)
	if changed, err := database.RecordDeviceTrustPolicyReceipt(ctx, stale); err != nil || changed {
		t.Fatalf("stale changed=%v err=%v", changed, err)
	}
	equivocation := first
	equivocation.State = "removed"
	equivocation.AcceptedAt = now
	equivocation = sign(equivocation)
	if changed, err := database.RecordDeviceTrustPolicyReceipt(ctx, equivocation); err != nil || changed {
		t.Fatalf("equivocation changed=%v err=%v", changed, err)
	}
	refreshed := first
	refreshed.AcceptedAt = now
	refreshed.PolicyExpiresAt = now.Add(48 * time.Hour)
	refreshed = sign(refreshed)
	now = now.Add(time.Minute)
	if changed, err := database.RecordDeviceTrustPolicyReceipt(ctx, refreshed); err != nil || !changed {
		t.Fatalf("refresh changed=%v err=%v", changed, err)
	}
	for i := 0; i < 35; i++ {
		receipt := DeviceTrustPolicyReceipt{
			DeviceID: device.ID, PolicyKeyID: keyID(fmt.Sprintf("key-%02d", i)), Revision: int64(4 + i),
			PolicyExpiresAt: now.Add(72 * time.Hour), State: "removed", EffectiveMaxTrustLease: "30d",
			AcceptedAt: now.Add(time.Duration(i) * time.Minute),
		}
		receipt = sign(receipt)
		if changed, err := database.RecordDeviceTrustPolicyReceipt(ctx, receipt); err != nil || !changed {
			t.Fatalf("receipt %d changed=%v err=%v", i, changed, err)
		}
	}
	loaded, err = database.ListDeviceTrustPolicyReceipts(ctx, device.ID, 0)
	if err != nil || len(loaded) != 32 || loaded[0].PolicyKeyID != keyID("key-34") || loaded[len(loaded)-1].PolicyKeyID != keyID("key-03") {
		t.Fatalf("bounded loaded=%+v err=%v", loaded, err)
	}
	invalid := first
	invalid.PolicyKeyID = "ed25519-not-a-canonical-digest"
	if _, err := database.RecordDeviceTrustPolicyReceipt(ctx, invalid); !errors.Is(err, ErrDeviceTrustPolicy) {
		t.Fatalf("invalid key id err=%v", err)
	}
	if revoked, err := database.RevokeDevice(ctx, device.ID); err != nil || !revoked {
		t.Fatalf("revoke=%v err=%v", revoked, err)
	}
	if _, err := database.RecordDeviceTrustPolicyReceipt(ctx, first); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked receipt err=%v", err)
	}
	if loaded, err := database.ListDeviceTrustPolicyReceipts(ctx, device.ID, 1); err != nil || len(loaded) != 1 {
		t.Fatalf("revoked historical loaded=%+v err=%v", loaded, err)
	}
}

func TestOwnerRecoveryCodesAreHashedSingleUseRotatedAndPasswordBound(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	credential, err := identity.DeriveOwnerCredential("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateOwner(ctx, credential); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 20, 5, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	codes, status, err := database.ReplaceOwnerRecoveryCodes(ctx)
	if err != nil || len(codes) != ownerRecoveryCodeCount || !status.Configured || status.Remaining != ownerRecoveryCodeCount || status.GeneratedAt == nil || !status.GeneratedAt.Equal(now) {
		t.Fatalf("codes=%v status=%+v err=%v", len(codes), status, err)
	}
	for _, code := range codes {
		if compact, ok := normalizeRecoveryCode(code); !ok || !strings.HasPrefix(code, "OFR-") || strings.Contains(compact, "-") {
			t.Fatalf("invalid generated code %q compact=%q ok=%v", code, compact, ok)
		}
	}
	var plaintextMatches int
	if err := database.db.QueryRow(`SELECT COUNT(*) FROM user_recovery_codes WHERE CAST(secret_hash AS TEXT) IN (`+strings.TrimRight(strings.Repeat("?,", len(codes)), ",")+`)`, stringsToAny(codes)...).Scan(&plaintextMatches); err != nil {
		t.Fatal(err)
	}
	if plaintextMatches != 0 {
		t.Fatal("recovery code plaintext was persisted")
	}
	variant := strings.ToLower(strings.ReplaceAll(codes[0], "-", " "))
	if valid, err := database.ConsumeOwnerRecoveryCode(ctx, variant); err != nil || !valid {
		t.Fatalf("consume valid code valid=%v err=%v", valid, err)
	}
	if valid, err := database.ConsumeOwnerRecoveryCode(ctx, codes[0]); err != nil || valid {
		t.Fatalf("replay valid=%v err=%v", valid, err)
	}
	if valid, err := database.ConsumeOwnerRecoveryCode(ctx, "OFR-NOT-A-VALID-CODE"); err != nil || valid {
		t.Fatalf("malformed valid=%v err=%v", valid, err)
	}
	status, err = database.OwnerRecoveryCodeStatus(ctx)
	if err != nil || status.Remaining != ownerRecoveryCodeCount-1 {
		t.Fatalf("after use status=%+v err=%v", status, err)
	}

	replacement, _, err := database.ReplaceOwnerRecoveryCodes(ctx)
	if err != nil || replacement[0] == codes[0] {
		t.Fatalf("replacement=%v err=%v", replacement, err)
	}
	if valid, err := database.ConsumeOwnerRecoveryCode(ctx, codes[1]); err != nil || valid {
		t.Fatalf("old batch survived rotation valid=%v err=%v", valid, err)
	}
	if err := database.UpdateOwnerCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	status, err = database.OwnerRecoveryCodeStatus(ctx)
	if err != nil || status.Configured || status.Remaining != 0 || status.GeneratedAt != nil {
		t.Fatalf("password change status=%+v err=%v", status, err)
	}
	if valid, err := database.ConsumeOwnerRecoveryCode(ctx, replacement[0]); err != nil || valid {
		t.Fatalf("password change left code valid=%v err=%v", valid, err)
	}
}

func TestOwnerRecoveryCodeConcurrentReplayHasSingleWinner(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	credential, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	if err := database.CreateOwner(ctx, credential); err != nil {
		t.Fatal(err)
	}
	codes, _, err := database.ReplaceOwnerRecoveryCodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan bool, 2)
	errorsSeen := make(chan error, 2)
	for attempt := 0; attempt < 2; attempt++ {
		go func() {
			valid, consumeErr := database.ConsumeOwnerRecoveryCode(ctx, codes[0])
			results <- valid
			errorsSeen <- consumeErr
		}()
	}
	winners := 0
	for attempt := 0; attempt < 2; attempt++ {
		if <-results {
			winners++
		}
		if err := <-errorsSeen; err != nil {
			t.Fatal(err)
		}
	}
	if winners != 1 {
		t.Fatalf("concurrent recovery code winners=%d", winners)
	}
}

func stringsToAny(values []string) []any {
	result := make([]any, len(values))
	for index := range values {
		result[index] = values[index]
	}
	return result
}

func TestCurrentSchemaMissingRequiredMigrationStateIsRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "openfield.db")
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`ALTER TABLE devices DROP COLUMN last_connected_at`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	if database, err := Open(path); err == nil {
		database.Close()
		t.Fatal("current schema without last_connected_at unexpectedly opened")
	}

	path = filepath.Join(t.TempDir(), "missing-recovery.db")
	database, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err = sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DROP TABLE user_recovery_codes`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	if database, err := Open(path); err == nil {
		database.Close()
		t.Fatal("current schema without user_recovery_codes unexpectedly opened")
	}

	path = filepath.Join(t.TempDir(), "missing-passkeys.db")
	database, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err = sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DROP TABLE passkey_credentials`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	if database, err := Open(path); err == nil {
		database.Close()
		t.Fatal("current schema without passkey_credentials unexpectedly opened")
	}

	path = filepath.Join(t.TempDir(), "missing-team-groups.db")
	database, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err = sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DROP TABLE device_groups`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	if database, err := Open(path); err == nil {
		database.Close()
		t.Fatal("current schema without device_groups unexpectedly opened")
	}

	path = filepath.Join(t.TempDir(), "malformed-team-groups.db")
	database, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err = sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`ALTER TABLE device_groups DROP COLUMN description`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	if database, err := Open(path); err == nil {
		database.Close()
		t.Fatal("current schema with malformed device_groups unexpectedly opened")
	}
}

func TestOwnerPasskeysPersistWithoutSecretsInViewsAndEnforceCounter(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	credential, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	if err := database.CreateOwner(ctx, credential); err != nil {
		t.Fatal(err)
	}
	handle, err := database.PasskeyUserHandle(ctx, ownerID)
	if err != nil || len(handle) != 32 {
		t.Fatalf("handle length=%d err=%v", len(handle), err)
	}
	again, err := database.PasskeyUserHandle(ctx, ownerID)
	if err != nil || !bytesEqual(handle, again) {
		t.Fatal("owner passkey handle was not stable")
	}
	created, err := database.CreateOwnerPasskey(ctx, PasskeyCredential{Name: " MacBook Touch ID ", RPID: "LOCALHOST",
		CredentialID: []byte("credential-id"), PublicKeyDER: []byte("public-key-der"), Algorithm: -7,
		Transports: []string{"internal", "hybrid", "internal"}})
	if err != nil || created.ID == "" || created.Name != "MacBook Touch ID" || created.RPID != "localhost" || len(created.Transports) != 2 {
		t.Fatalf("created=%+v err=%v", created, err)
	}
	if _, err := database.CreateOwnerPasskey(ctx, PasskeyCredential{Name: "duplicate", RPID: "localhost",
		CredentialID: []byte("credential-id"), PublicKeyDER: []byte("other-key"), Algorithm: -7}); !errors.Is(err, ErrPasskeyExists) {
		t.Fatalf("duplicate err=%v", err)
	}
	listed, err := database.ListOwnerPasskeys(ctx)
	if err != nil || len(listed) != 1 || !bytesEqual(listed[0].CredentialID, []byte("credential-id")) {
		t.Fatalf("listed=%+v err=%v", listed, err)
	}
	encoded, err := json.Marshal(listed[0])
	if err != nil || strings.Contains(string(encoded), "credential-id") || strings.Contains(string(encoded), "public-key-der") {
		t.Fatalf("public passkey JSON leaks credential material: %s err=%v", encoded, err)
	}
	if err := database.CompleteOwnerPasskeyAssertion(ctx, []byte("credential-id"), 1, false, false); err != nil {
		t.Fatal(err)
	}
	if err := database.CompleteOwnerPasskeyAssertion(ctx, []byte("credential-id"), 1, false, false); !errors.Is(err, ErrPasskeyCounter) {
		t.Fatalf("counter replay err=%v", err)
	}
	updated, err := database.OwnerPasskeyByCredentialID(ctx, []byte("credential-id"))
	if err != nil || updated.SignCount != 1 || updated.LastUsedAt == nil {
		t.Fatalf("updated=%+v err=%v", updated, err)
	}
	if err := database.UpdateOwnerCredential(ctx, credential); err != nil {
		t.Fatal(err)
	}
	if items, err := database.ListOwnerPasskeys(ctx); err != nil || len(items) != 1 {
		t.Fatalf("password change unexpectedly deleted passkeys: %d err=%v", len(items), err)
	}
	if deleted, err := database.DeleteOwnerPasskey(ctx, created.ID); err != nil || !deleted {
		t.Fatalf("deleted=%v err=%v", deleted, err)
	}
}

func TestMultiUserPasskeysAreIsolatedAndGloballyResolvable(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	member, _ := identity.DeriveCredential("user-passkey-member", "passkey.member", "Passkey Member", "member", "member passkey password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	ownerHandle, err := database.PasskeyUserHandle(ctx, owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
	memberHandle, err := database.PasskeyUserHandle(ctx, member.UserID)
	if err != nil || len(memberHandle) != 32 || bytesEqual(ownerHandle, memberHandle) {
		t.Fatalf("ownerHandle=%x memberHandle=%x err=%v", ownerHandle, memberHandle, err)
	}
	ownerPasskey, err := database.CreateUserPasskey(ctx, owner.UserID, PasskeyCredential{Name: "Owner Touch ID", RPID: "localhost",
		CredentialID: []byte("owner-passkey-credential"), PublicKeyDER: []byte("owner-passkey-public-key"), Algorithm: -8})
	if err != nil {
		t.Fatal(err)
	}
	memberPasskey, err := database.CreateUserPasskey(ctx, member.UserID, PasskeyCredential{Name: "Member Touch ID", RPID: "localhost",
		CredentialID: []byte("member-passkey-credential"), PublicKeyDER: []byte("member-passkey-public-key"), Algorithm: -8})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUserPasskey(ctx, member.UserID, PasskeyCredential{Name: "Borrowed Owner Credential", RPID: "localhost",
		CredentialID: []byte("owner-passkey-credential"), PublicKeyDER: []byte("different-key"), Algorithm: -8}); !errors.Is(err, ErrPasskeyExists) {
		t.Fatalf("cross-user duplicate credential err=%v", err)
	}
	ownerItems, ownerErr := database.ListUserPasskeys(ctx, owner.UserID)
	memberItems, memberErr := database.ListUserPasskeys(ctx, member.UserID)
	if ownerErr != nil || memberErr != nil || len(ownerItems) != 1 || ownerItems[0].ID != ownerPasskey.ID || ownerItems[0].UserID != owner.UserID ||
		len(memberItems) != 1 || memberItems[0].ID != memberPasskey.ID || memberItems[0].UserID != member.UserID {
		t.Fatalf("owner=%+v ownerErr=%v member=%+v memberErr=%v", ownerItems, ownerErr, memberItems, memberErr)
	}
	resolved, err := database.PasskeyByCredentialID(ctx, []byte("member-passkey-credential"))
	if err != nil || resolved.UserID != member.UserID || resolved.ID != memberPasskey.ID {
		t.Fatalf("resolved=%+v err=%v", resolved, err)
	}
	if deleted, err := database.DeleteUserPasskey(ctx, member.UserID, ownerPasskey.ID); err != nil || deleted {
		t.Fatalf("member deleted owner passkey=%v err=%v", deleted, err)
	}
	if err := database.CompleteUserPasskeyAssertion(ctx, member.UserID, []byte("owner-passkey-credential"), 1, false, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("member advanced owner counter err=%v", err)
	}
	if configured, err := database.HasPasskeyForRP(ctx, "LOCALHOST"); err != nil || !configured {
		t.Fatalf("configured=%v err=%v", configured, err)
	}
	for index := 1; index < passkeyLimitPerUser; index++ {
		if _, err := database.CreateUserPasskey(ctx, member.UserID, PasskeyCredential{
			Name: fmt.Sprintf("Member Passkey %d", index+1), RPID: "localhost",
			CredentialID: []byte(fmt.Sprintf("member-passkey-credential-%d", index)),
			PublicKeyDER: []byte("member-passkey-public-key"), Algorithm: -8,
		}); err != nil {
			t.Fatalf("create member passkey %d: %v", index+1, err)
		}
	}
	if _, err := database.CreateUserPasskey(ctx, member.UserID, PasskeyCredential{
		Name: "Member Passkey Over Limit", RPID: "localhost", CredentialID: []byte("member-passkey-over-limit"),
		PublicKeyDER: []byte("member-passkey-public-key"), Algorithm: -8,
	}); !errors.Is(err, ErrPasskeyLimit) {
		t.Fatalf("member passkey limit err=%v", err)
	}
	if _, err := database.UpdateUser(ctx, member.UserID, member.DisplayName, member.Role, true); err != nil {
		t.Fatal(err)
	}
	if _, err := database.PasskeyByCredentialID(ctx, []byte("member-passkey-credential")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("disabled member passkey resolution err=%v", err)
	}
}
