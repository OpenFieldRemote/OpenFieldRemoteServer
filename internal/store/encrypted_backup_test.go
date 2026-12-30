package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEncryptedBackupRoundTripAndTamperSafety(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	source := filepath.Join(directory, "source.db")
	database, err := Open(source)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.EnsureInstance(ctx, "Encrypted Backup Test"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.db.ExecContext(ctx, `CREATE TABLE encrypted_backup_chunk_fixture(payload BLOB NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	fixtureSize := encryptedBackupChunkSize*2 + 317
	if _, err := database.db.ExecContext(ctx, `INSERT INTO encrypted_backup_chunk_fixture(payload) VALUES(zeroblob(?))`, fixtureSize); err != nil {
		t.Fatal(err)
	}
	serverLock, err := AcquireServerLock(source)
	if err != nil {
		t.Fatal(err)
	}
	passphrase := []byte("correct horse battery staple for OFB1")
	backup := filepath.Join(directory, "control-plane.ofb")
	info, err := BackupDatabaseEncrypted(ctx, source, backup, passphrase)
	if err != nil {
		_ = serverLock.Close()
		_ = database.Close()
		t.Fatal(err)
	}
	if err := serverLock.Close(); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	resolvedBackup, err := ResolveDatabasePath(backup)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Encrypted || info.ArtifactFormat != EncryptedBackupFormat || info.InstanceName != "Encrypted Backup Test" || info.Path != resolvedBackup || info.SizeBytes <= int64(fixtureSize) {
		t.Fatalf("encrypted backup info=%+v", info)
	}
	if mode := fileMode(t, backup); mode.Perm() != 0o600 {
		t.Fatalf("encrypted backup mode=%v", mode)
	}
	artifact, err := os.ReadFile(backup)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(artifact, []byte("SQLite format 3")) || bytes.Contains(artifact, []byte("Encrypted Backup Test")) || bytes.Contains(artifact, passphrase) {
		t.Fatal("encrypted artifact contains a plaintext database marker, instance name, or passphrase")
	}
	if encrypted, err := IsEncryptedBackup(backup); err != nil || !encrypted {
		t.Fatalf("encrypted format detection=%v err=%v", encrypted, err)
	}
	verified, err := InspectEncryptedBackupInDirectory(ctx, backup, passphrase, directory)
	if err != nil || !verified.Encrypted || verified.ArtifactFormat != EncryptedBackupFormat || verified.InstanceName != "Encrypted Backup Test" {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}

	newPassphrase := []byte("rotated correct horse battery staple for OFB1")
	rekeyed := filepath.Join(directory, "control-plane-rekeyed.ofb")
	rekeyedInfo, err := RekeyEncryptedBackup(ctx, backup, rekeyed, passphrase, newPassphrase, directory)
	if err != nil || !rekeyedInfo.Encrypted || rekeyedInfo.ArtifactFormat != EncryptedBackupFormat || rekeyedInfo.InstanceName != "Encrypted Backup Test" {
		t.Fatalf("rekeyed=%+v err=%v", rekeyedInfo, err)
	}
	if mode := fileMode(t, rekeyed); mode.Perm() != 0o600 {
		t.Fatalf("rekeyed backup mode=%v", mode)
	}
	rekeyedArtifact, err := os.ReadFile(rekeyed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(rekeyedArtifact, artifact) {
		t.Fatal("rekeyed artifact reused the original encrypted bytes")
	}
	if bytes.Contains(rekeyedArtifact, []byte("Encrypted Backup Test")) || bytes.Contains(rekeyedArtifact, passphrase) || bytes.Contains(rekeyedArtifact, newPassphrase) {
		t.Fatal("rekeyed artifact contains an instance name or passphrase")
	}
	if _, err := InspectEncryptedBackupInDirectory(ctx, rekeyed, passphrase, directory); err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("old passphrase opened rekeyed artifact: %v", err)
	}
	if rotated, err := InspectEncryptedBackupInDirectory(ctx, rekeyed, newPassphrase, directory); err != nil || rotated.InstanceName != "Encrypted Backup Test" {
		t.Fatalf("new passphrase verification=%+v err=%v", rotated, err)
	}
	if original, err := InspectEncryptedBackupInDirectory(ctx, backup, passphrase, directory); err != nil || original.InstanceName != "Encrypted Backup Test" {
		t.Fatalf("rekey modified original artifact: %+v err=%v", original, err)
	}
	if originalArtifact, err := os.ReadFile(backup); err != nil || !bytes.Equal(originalArtifact, artifact) {
		t.Fatalf("rekey changed original artifact bytes: err=%v", err)
	}
	samePathArtifact := append([]byte(nil), artifact...)
	if _, err := RekeyEncryptedBackup(ctx, backup, backup, passphrase, newPassphrase, directory); err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Fatalf("same-path rekey error=%v", err)
	}
	if originalArtifact, err := os.ReadFile(backup); err != nil || !bytes.Equal(originalArtifact, samePathArtifact) {
		t.Fatalf("same-path rekey changed original artifact: err=%v", err)
	}
	assertNoEncryptedBackupPlaintextTemps(t, directory)

	wrongPassphrase := []byte("wrong horse battery staple for OFB1")
	if _, err := InspectEncryptedBackupInDirectory(ctx, backup, wrongPassphrase, directory); err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("wrong passphrase error=%v", err)
	}
	wrongRekeyOutput := filepath.Join(directory, "wrong-rekey.ofb")
	if _, err := RekeyEncryptedBackup(ctx, backup, wrongRekeyOutput, wrongPassphrase, newPassphrase, directory); err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("wrong old passphrase rekey error=%v", err)
	}
	if _, err := os.Stat(wrongRekeyOutput); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wrong old passphrase rekey created output: %v", err)
	}
	samePassphraseOutput := filepath.Join(directory, "same-passphrase-rekey.ofb")
	if _, err := RekeyEncryptedBackup(ctx, backup, samePassphraseOutput, passphrase, append([]byte(nil), passphrase...), directory); err == nil || !strings.Contains(err.Error(), "must differ") {
		t.Fatalf("same passphrase rekey error=%v", err)
	}
	if _, err := os.Stat(samePassphraseOutput); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("same passphrase rekey created output: %v", err)
	}
	plaintextRekeyOutput := filepath.Join(directory, "plaintext-rekey.ofb")
	if _, err := RekeyEncryptedBackup(ctx, source, plaintextRekeyOutput, passphrase, newPassphrase, directory); err == nil || !strings.Contains(err.Error(), "must be an OFB1") {
		t.Fatalf("plaintext rekey error=%v", err)
	}
	if _, err := os.Stat(plaintextRekeyOutput); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("plaintext rekey created output: %v", err)
	}
	assertNoEncryptedBackupPlaintextTemps(t, directory)
	wrongTarget := filepath.Join(directory, "wrong-passphrase.db")
	if _, err := RestoreEncryptedDatabase(ctx, backup, wrongTarget, false, wrongPassphrase); err == nil {
		t.Fatal("wrong passphrase restored a database")
	}
	if _, err := os.Stat(wrongTarget); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wrong passphrase created target: %v", err)
	}
	assertNoEncryptedBackupPlaintextTemps(t, directory)

	restored := filepath.Join(directory, "restored.db")
	result, err := RestoreEncryptedDatabase(ctx, backup, restored, false, passphrase)
	if err != nil || result.Database.InstanceName != "Encrypted Backup Test" || result.Database.Encrypted || result.Database.ArtifactFormat != PlainDatabaseFormat {
		t.Fatalf("restore=%+v err=%v", result, err)
	}
	restoredDatabase, err := Open(restored)
	if err != nil {
		t.Fatal(err)
	}
	var restoredFixtureSize int
	if err := restoredDatabase.db.QueryRowContext(ctx, `SELECT length(payload) FROM encrypted_backup_chunk_fixture`).Scan(&restoredFixtureSize); err != nil {
		_ = restoredDatabase.Close()
		t.Fatal(err)
	}
	if err := restoredDatabase.Close(); err != nil {
		t.Fatal(err)
	}
	if restoredFixtureSize != fixtureSize {
		t.Fatalf("restored multi-chunk fixture size=%d want=%d", restoredFixtureSize, fixtureSize)
	}
	assertNoEncryptedBackupPlaintextTemps(t, directory)

	lockedTarget := filepath.Join(directory, "locked-target.db")
	lock, err := AcquireServerLock(lockedTarget)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RestoreEncryptedDatabase(ctx, backup, lockedTarget, false, passphrase); !errors.Is(err, ErrDatabaseInUse) {
		_ = lock.Close()
		t.Fatalf("restore ignored active Server lock: %v", err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(lockedTarget); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("locked restore created target: %v", err)
	}
	assertNoEncryptedBackupPlaintextTemps(t, directory)

	for name, testCase := range map[string]struct {
		mutate   func([]byte) []byte
		expected string
	}{
		"ciphertext": {mutate: func(data []byte) []byte { data[encryptedBackupHeaderSize+97] ^= 0x80; return data }, expected: "authentication failed"},
		"header":     {mutate: func(data []byte) []byte { data[12] = encryptedBackupScryptLogN - 1; return data }, expected: "unsupported or non-canonical"},
		"truncated":  {mutate: func(data []byte) []byte { return data[:len(data)-1] }, expected: "size does not match"},
		"appended":   {mutate: func(data []byte) []byte { return append(data, 0) }, expected: "size does not match"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(directory, "tampered-"+name+".ofb")
			data := testCase.mutate(append([]byte(nil), artifact...))
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := InspectEncryptedBackupInDirectory(ctx, path, passphrase, directory); err == nil || !strings.Contains(err.Error(), testCase.expected) {
				t.Fatalf("tampered backup error=%v want substring %q", err, testCase.expected)
			}
			if name == "ciphertext" {
				rekeyOutput := filepath.Join(directory, "tampered-rekey.ofb")
				if _, err := RekeyEncryptedBackup(ctx, path, rekeyOutput, passphrase, newPassphrase, directory); err == nil || !strings.Contains(err.Error(), "authentication failed") {
					t.Fatalf("tampered rekey error=%v", err)
				}
				if _, err := os.Stat(rekeyOutput); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("tampered rekey created output: %v", err)
				}
			}
			assertNoEncryptedBackupPlaintextTemps(t, directory)
		})
	}

	existing := filepath.Join(directory, "existing.ofb")
	if err := os.WriteFile(existing, []byte("do not replace"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := BackupDatabaseEncrypted(ctx, source, existing, passphrase); err == nil {
		t.Fatal("encrypted backup replaced an existing artifact")
	}
	if data, err := os.ReadFile(existing); err != nil || string(data) != "do not replace" {
		t.Fatalf("existing artifact changed: %q err=%v", data, err)
	}
	if _, err := RekeyEncryptedBackup(ctx, backup, existing, passphrase, newPassphrase, directory); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("rekey replaced an existing artifact: %v", err)
	}
	if data, err := os.ReadFile(existing); err != nil || string(data) != "do not replace" {
		t.Fatalf("existing artifact changed after rekey: %q err=%v", data, err)
	}
}

func TestEncryptedBackupRejectsInvalidPassphraseAndCancelledWork(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	source := filepath.Join(directory, "source.db")
	database, err := Open(source)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.EnsureInstance(ctx, "Cancelled Backup"); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := BackupDatabaseEncrypted(ctx, source, filepath.Join(directory, "short.ofb"), []byte("too-short")); err == nil {
		t.Fatal("short passphrase was accepted")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	output := filepath.Join(directory, "cancelled.ofb")
	if _, err := BackupDatabaseEncrypted(cancelled, source, output, []byte("valid passphrase for cancellation")); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled backup error=%v", err)
	}
	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled backup left output: %v", err)
	}
	backup := filepath.Join(directory, "valid.ofb")
	oldPassphrase := []byte("valid old passphrase for rekey cancellation")
	if _, err := BackupDatabaseEncrypted(ctx, source, backup, oldPassphrase); err != nil {
		t.Fatal(err)
	}
	rekeyOutput := filepath.Join(directory, "cancelled-rekey.ofb")
	if _, err := RekeyEncryptedBackup(cancelled, backup, rekeyOutput, oldPassphrase, []byte("valid new passphrase for rekey cancellation"), directory); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled rekey error=%v", err)
	}
	if _, err := os.Stat(rekeyOutput); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled rekey left output: %v", err)
	}
	assertNoEncryptedBackupPlaintextTemps(t, directory)
}

func assertNoEncryptedBackupPlaintextTemps(t *testing.T, directory string) {
	t.Helper()
	for _, pattern := range []string{".openfield-backup-create-*", ".openfield-backup-rekey-*", "openfield-backup-verify-*", ".openfield-encrypted-restore-*"} {
		matches, err := filepath.Glob(filepath.Join(directory, pattern))
		if err != nil {
			t.Fatal(err)
		}
		if len(matches) != 0 {
			t.Fatalf("plaintext temporary files remain for %s: %v", pattern, matches)
		}
	}
}
