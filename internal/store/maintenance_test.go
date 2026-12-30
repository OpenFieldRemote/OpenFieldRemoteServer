package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestDatabaseLocksCoordinateServerBackupAndRestore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "openfield.db")
	server, err := AcquireServerLock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if second, err := AcquireServerLock(path); !errors.Is(err, ErrDatabaseInUse) {
		if second != nil {
			second.Close()
		}
		t.Fatalf("second server lock error=%v", err)
	}
	backupOne, err := AcquireBackupLock(path)
	if err != nil {
		t.Fatalf("online backup lock with server: %v", err)
	}
	defer backupOne.Close()
	backupTwo, err := AcquireBackupLock(path)
	if err != nil {
		t.Fatalf("second backup lock: %v", err)
	}
	defer backupTwo.Close()
	if restore, err := AcquireRestoreLock(path); !errors.Is(err, ErrDatabaseInUse) {
		if restore != nil {
			restore.Close()
		}
		t.Fatalf("restore with server error=%v", err)
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	server = nil
	if restore, err := AcquireRestoreLock(path); !errors.Is(err, ErrDatabaseInUse) {
		if restore != nil {
			restore.Close()
		}
		t.Fatalf("restore with backup error=%v", err)
	}
	if err := backupOne.Close(); err != nil {
		t.Fatal(err)
	}
	backupOne = nil
	if err := backupTwo.Close(); err != nil {
		t.Fatal(err)
	}
	backupTwo = nil
	restore, err := AcquireRestoreLock(path)
	if err != nil {
		t.Fatalf("restore lock after releases: %v", err)
	}
	if err := restore.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestInspectDatabaseRejectsMissingDefaultInstanceLineage(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "openfield.db")
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.EnsureInstance(ctx, "Tamper Fixture"); err != nil {
		database.Close()
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DROP TRIGGER instance_lineage_reject_delete`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.Exec(`DELETE FROM instance_lineages WHERE instance_id='default'`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TRIGGER instance_lineage_reject_delete BEFORE DELETE ON instance_lineages
		BEGIN SELECT RAISE(ABORT, 'instance lineage is immutable'); END`); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := InspectDatabase(ctx, path); err == nil {
		t.Fatal("inspection accepted a v24 database without its default instance lineage")
	} else if !strings.Contains(err.Error(), "missing the default instance lineage") {
		t.Fatalf("unexpected inspection error: %v", err)
	}
}

func TestBackupInspectAndRestorePreserveControlPlane(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	source := filepath.Join(directory, "source.db")
	database, err := Open(source)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	instance, _, err := database.EnsureInstance(ctx, "家庭实例")
	if err != nil {
		t.Fatal(err)
	}
	credential, err := identity.DeriveOwnerCredential("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateOwner(ctx, credential); err != nil {
		t.Fatal(err)
	}
	if _, err := database.PasskeyUserHandle(ctx, ownerID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateOwnerPasskey(ctx, PasskeyCredential{Name: "Backup Touch ID", RPID: "localhost",
		CredentialID: []byte("backup-passkey-id"), PublicKeyDER: []byte("backup-passkey-public-key"), Algorithm: -7, Transports: []string{"internal"}}); err != nil {
		t.Fatal(err)
	}
	recoveryCodes, _, err := database.ReplaceOwnerRecoveryCodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	device := Device{ID: "studio-mac", Name: "Studio Mac", Platform: "darwin", Version: "test", PublicKey: []byte("backup-device-public-key")}
	if _, err := database.AuthorizeDevice(ctx, device, "", true); err != nil {
		t.Fatal(err)
	}
	group, err := database.CreateDeviceGroup(ctx, "工作室", "备份设备组", ownerID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.SetDeviceGroupMembership(ctx, group.ID, device.ID, ownerID, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.CreateTeamInvitation(ctx, ownerID, "backup.operator", "备份操作员", "member", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := database.MarkDeviceConnected(ctx, device.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.UpdateDeviceSettings(ctx, device.ID, DeviceSettings{Alias: "剪辑工作站", Group: "工作室", Notes: "备份必须保留", Favorite: true}); err != nil {
		t.Fatal(err)
	}
	viewer := ViewerIdentity{ID: "viewer-backup-browser", Name: "Owner Browser", PublicKey: make([]byte, 32)}
	viewer.PublicKey[0] = 7
	if _, _, err := database.RegisterViewerIdentity(ctx, viewer); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordAudit(ctx, AuditEvent{ActorType: "user", ActorID: "owner", Action: "backup.fixture", TargetType: "instance", TargetID: "default", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}

	serverLock, err := AcquireServerLock(source)
	if err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(directory, "backup.db")
	info, err := BackupDatabase(ctx, source, backup)
	if err != nil {
		serverLock.Close()
		t.Fatal(err)
	}
	if err := serverLock.Close(); err != nil {
		t.Fatal(err)
	}
	if info.SchemaVersion != CurrentSchemaVersion || info.Integrity != "ok" || info.InstanceName != "家庭实例" || info.InstanceLineageID != instance.LineageID || info.Users != 1 || info.Devices != 1 || info.DeviceGroups != 1 || info.OpenInvitations != 1 || info.ViewerIdentities != 1 || info.RecoveryCodes != len(recoveryCodes) || info.Passkeys != 1 || info.AuditEvents != 1 {
		t.Fatalf("backup info=%+v", info)
	}
	if mode := fileMode(t, backup); mode.Perm() != 0o600 {
		t.Fatalf("backup mode=%v", mode)
	}
	if err := database.RecordAudit(ctx, AuditEvent{ActorType: "user", ActorID: "owner", Action: "after.backup", TargetType: "instance", TargetID: "default", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	verified, err := InspectDatabase(ctx, backup)
	if err != nil || verified.AuditEvents != 1 || verified.InstanceLineageID != instance.LineageID {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}

	restoredPath := filepath.Join(directory, "restored.db")
	restored, err := RestoreDatabase(ctx, backup, restoredPath, false)
	if err != nil || restored.Previous != "" || restored.Database.Devices != 1 {
		t.Fatalf("initial restore=%+v err=%v", restored, err)
	}
	restoredStore, err := Open(restoredPath)
	if err != nil {
		t.Fatal(err)
	}
	restoredInstance, err := restoredStore.Instance(ctx)
	if err != nil || restoredInstance.LineageID != instance.LineageID {
		restoredStore.Close()
		t.Fatalf("restored instance=%+v err=%v", restoredInstance, err)
	}
	items, err := restoredStore.ListDevices(ctx)
	if err != nil || len(items) != 1 || items[0].Alias != "剪辑工作站" || items[0].Notes != "备份必须保留" || !items[0].Favorite || items[0].LastConnectedAt == nil {
		t.Fatalf("restored devices=%+v err=%v", items, err)
	}
	recoveryStatus, err := restoredStore.OwnerRecoveryCodeStatus(ctx)
	if err != nil || !recoveryStatus.Configured || recoveryStatus.Remaining != len(recoveryCodes) {
		t.Fatalf("restored recovery status=%+v err=%v", recoveryStatus, err)
	}
	if consumed, err := restoredStore.ConsumeOwnerRecoveryCode(ctx, recoveryCodes[0]); err != nil || !consumed {
		t.Fatalf("consume restored recovery code=%v err=%v", consumed, err)
	}
	if passkeys, err := restoredStore.ListOwnerPasskeys(ctx); err != nil || len(passkeys) != 1 || passkeys[0].Name != "Backup Touch ID" {
		t.Fatalf("restored passkeys=%+v err=%v", passkeys, err)
	}
	if _, err := restoredStore.UpdateInstanceName(ctx, "将被替换的实例"); err != nil {
		t.Fatal(err)
	}
	if err := restoredStore.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreDatabase(ctx, backup, restoredPath, false); err == nil {
		t.Fatal("restore unexpectedly replaced a target without replace")
	}
	activeLock, err := AcquireServerLock(restoredPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreDatabase(ctx, backup, restoredPath, true); !errors.Is(err, ErrDatabaseInUse) {
		t.Fatalf("restore running server error=%v", err)
	}
	if err := activeLock.Close(); err != nil {
		t.Fatal(err)
	}
	replaced, err := RestoreDatabase(ctx, backup, restoredPath, true)
	if err != nil {
		t.Fatal(err)
	}
	if replaced.Previous == "" {
		t.Fatal("replacement did not preserve the prior database")
	}
	previous, err := InspectDatabase(ctx, replaced.Previous)
	if err != nil || previous.InstanceName != "将被替换的实例" {
		t.Fatalf("previous=%+v err=%v", previous, err)
	}
	current, err := InspectDatabase(ctx, restoredPath)
	if err != nil || current.InstanceName != "家庭实例" || current.AuditEvents != 1 {
		t.Fatalf("current=%+v err=%v", current, err)
	}
}

func TestMaintenanceRejectsExistingBackupCorruptionAndFutureSchema(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	source := filepath.Join(directory, "source.db")
	database, err := Open(source)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.EnsureInstance(ctx, "Test"); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(directory, "backup.db")
	if _, err := database.Backup(ctx, backup); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Backup(ctx, backup); err == nil {
		t.Fatal("backup unexpectedly overwrote an existing file")
	}
	if _, err := database.Backup(ctx, source); err == nil {
		t.Fatal("backup unexpectedly targeted the source database")
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	corrupt := filepath.Join(directory, "corrupt.db")
	if err := os.WriteFile(corrupt, []byte("not sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectDatabase(ctx, corrupt); err == nil {
		t.Fatal("corrupt database unexpectedly verified")
	}

	future := filepath.Join(directory, "future.db")
	input, err := os.ReadFile(backup)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(future, input, 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", future)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec("INSERT INTO schema_migrations(version, applied_at) VALUES(999, 1)"); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectDatabase(ctx, future); err == nil {
		t.Fatal("future schema unexpectedly verified")
	}
	if database, err := Open(future); err == nil {
		database.Close()
		t.Fatal("future schema unexpectedly opened by the server store")
	}

	malformed := filepath.Join(directory, "malformed.db")
	input, err = os.ReadFile(backup)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(malformed, input, 0o600); err != nil {
		t.Fatal(err)
	}
	raw, err = sql.Open("sqlite", malformed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec("ALTER TABLE device_settings DROP COLUMN notes"); err != nil {
		raw.Close()
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := InspectDatabase(ctx, malformed); err == nil {
		t.Fatal("database with a missing schema column unexpectedly verified")
	}
}

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	stat, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return stat.Mode()
}
