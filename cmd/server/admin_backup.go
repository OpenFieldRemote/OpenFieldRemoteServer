package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/deploymentsecret"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

// Restore is deliberately offline. The store requires exclusive maintenance
// and server locks, validates the whole backup and preserves the previous DB.
func runRestoreCommand(args []string) bool {
	if len(args) == 0 || args[0] != "--restore" {
		return false
	}
	if len(args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: openfieldremote-server --restore FILE.ofb TARGET.db < PASSWORD_FILE")
		os.Exit(2)
	}
	previous, err := restoreOffline(args[1], args[2], os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "restore failed:", err)
		os.Exit(1)
	}
	if previous != "" {
		fmt.Fprintln(os.Stdout, "previous database:", previous)
	}
	return true
}
func restoreOffline(input, target string, from io.Reader) (string, error) {
	secret, err := io.ReadAll(io.LimitReader(from, 4099))
	defer clear(secret)
	if err != nil || len(secret) > 4098 {
		return "", errors.New("cannot read backup password")
	}
	result, err := store.RestoreEncryptedDatabase(context.Background(), input, target, true, bytes.TrimSuffix(bytes.TrimSuffix(secret, []byte("\n")), []byte("\r")))
	return result.Previous, err
}

// Keep even ciphertext in a private directory next to the database. Verification
// never writes a DB path supplied by the client. Serialize memory-hard operations.
func (c *adminConsole) backup(w http.ResponseWriter, r *http.Request, actor identity.Principal) {
	if actor.Role != "owner" {
		adminError(w, 403, "owner_required")
		return
	}
	if !c.backupLock.TryLock() {
		adminError(w, 409, "busy")
		return
	}
	defer c.backupLock.Unlock()
	dir, err := os.MkdirTemp(filepath.Dir(c.databasePath), ".ofr-backup-*")
	if err != nil {
		adminError(w, 500, "backup_failed")
		return
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "backup.ofb")
	if r.URL.Path == "/api/v1/admin/backup/verify" {
		r.Body = http.MaxBytesReader(w, r.Body, (1<<30)+(64<<10))
		reader, err := r.MultipartReader()
		if err != nil {
			adminError(w, 400, "invalid_request")
			return
		}
		part, err := reader.NextPart()
		if err != nil || part.FormName() != "password" {
			adminError(w, 400, "invalid_request")
			return
		}
		password, err := io.ReadAll(io.LimitReader(part, 4097))
		defer clear(password)
		if err != nil || len(password) > 4096 {
			adminError(w, 400, "invalid_request")
			return
		}
		filePart, err := reader.NextPart()
		if err != nil || filePart.FormName() != "backup" {
			adminError(w, 400, "invalid_request")
			return
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			adminError(w, 500, "backup_failed")
			return
		}
		size, err := io.Copy(f, filePart)
		if closeErr := f.Close(); err != nil || closeErr != nil || size > 1<<30 {
			adminError(w, 400, "invalid_backup")
			return
		}
		info, err := store.InspectEncryptedBackupInDirectory(r.Context(), path, password, dir)
		if err != nil {
			adminError(w, 400, "invalid_backup")
			return
		}
		writeJSON(w, 200, map[string]any{"schema": info.SchemaVersion, "users": info.Users, "devices": info.Devices, "name": info.InstanceName})
		return
	}
	var input struct {
		Password string `json:"password"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if decodeJSONBody(r, &input) != nil || len(input.Password) < 16 || len(input.Password) > 4096 {
		adminError(w, 400, "invalid_request")
		return
	}
	password := []byte(input.Password)
	defer clear(password)
	if _, err = store.BackupDatabaseEncrypted(r.Context(), c.databasePath, path, password); err != nil {
		adminError(w, 500, "backup_failed")
		return
	}
	c.auth.recordAudit(r, "instance.backup", actor.UserID, "success", nil)
	c.auth.database.SetSettings(r.Context(), map[string]string{"backup.last": time.Now().UTC().Format(time.RFC3339)})
	w.Header().Set("Content-Disposition", `attachment; filename="openfield.ofb"`)
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(w, r, path)
}

// Optional upgrade guard for operators who replace the binary in place.
// Run under the server writer lock, before Open applies any schema changes.
// A missing marker on an existing database is treated as an unknown prior
// version. A backup failure stops the upgrade rather than silently proceeding.
func protectUpgrade(databasePath, passwordFile, currentVersion string) error {
	if passwordFile == "" {
		return nil
	}
	marker := databasePath + ".backup-version"
	prior, err := os.ReadFile(marker)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if string(prior) == currentVersion {
		return nil
	}
	raw, err := deploymentsecret.Resolve("OPENFIELD_BACKUP_PASSWORD", "", passwordFile, 4096)
	if err != nil || len(raw) < 16 {
		return errors.New("invalid OPENFIELD_BACKUP_PASSWORD_FILE")
	}
	pass := []byte(raw)
	defer clear(pass)
	if _, err := os.Stat(databasePath); err == nil {
		output := databasePath + ".before-" + time.Now().UTC().Format("20060102T150405.000000000Z") + ".ofb"
		if _, err := store.BackupDatabaseEncrypted(context.Background(), databasePath, output, pass); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(databasePath), ".version-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = io.WriteString(tmp, currentVersion)
	if err := errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), marker)
}
