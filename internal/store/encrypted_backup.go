package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/crypto/scrypt"
)

const (
	PlainDatabaseFormat       = "sqlite"
	EncryptedBackupFormat     = "openfield-encrypted-backup-v1"
	encryptedBackupVersion    = 1
	encryptedBackupKDFScrypt  = 1
	encryptedBackupAEADAESGCM = 1
	encryptedBackupHeaderSize = 64
	encryptedBackupChunkSize  = 1 << 20
	encryptedBackupScryptLogN = 16
	encryptedBackupScryptR    = 8
	encryptedBackupScryptP    = 1
	minBackupPassphraseBytes  = 16
	maxBackupPassphraseBytes  = 4096
	maxEncryptedBackupBytes   = uint64(1 << 40)
)

var encryptedBackupMagic = [8]byte{'O', 'F', 'B', '1', '\r', '\n', 0x1a, '\n'}

type encryptedBackupHeader struct {
	raw           [encryptedBackupHeaderSize]byte
	plaintextSize uint64
}

// BackupDatabaseEncrypted creates the same transactionally consistent SQLite
// image as BackupDatabase, then wraps it in the documented OFB1 streaming
// envelope. Its private plaintext workspace is created beside the source
// database so operators can keep it on the same encrypted volume. Cleanup is
// checked before success is returned, but it is neither crash-proof nor secure
// erase.
func BackupDatabaseEncrypted(ctx context.Context, source, destination string, passphrase []byte) (info DatabaseInfo, resultErr error) {
	if err := validateBackupPassphrase(passphrase); err != nil {
		return DatabaseInfo{}, err
	}
	resolved, err := ResolveDatabasePath(source)
	if err != nil {
		return DatabaseInfo{}, err
	}
	stat, err := os.Stat(resolved)
	if err != nil {
		return DatabaseInfo{}, fmt.Errorf("stat source database: %w", err)
	}
	if !stat.Mode().IsRegular() {
		return DatabaseInfo{}, errors.New("source database is not a regular file")
	}
	output, err := ResolveDatabasePath(destination)
	if err != nil {
		return DatabaseInfo{}, err
	}
	if output == "" || output == ":memory:" {
		return DatabaseInfo{}, errors.New("encrypted backup destination requires a file path")
	}
	if sameDatabasePath(resolved, output) {
		return DatabaseInfo{}, errors.New("encrypted backup destination must differ from the source database")
	}
	if _, err := os.Lstat(output); err == nil {
		return DatabaseInfo{}, errors.New("encrypted backup destination already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return DatabaseInfo{}, fmt.Errorf("inspect encrypted backup destination: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(output), 0o700); err != nil {
		return DatabaseInfo{}, fmt.Errorf("create encrypted backup directory: %w", err)
	}

	lock, err := AcquireBackupLock(resolved)
	if err != nil {
		return DatabaseInfo{}, err
	}
	defer lock.Close()
	if _, err := InspectDatabase(ctx, resolved); err != nil {
		return DatabaseInfo{}, fmt.Errorf("verify source database: %w", err)
	}
	workspace, err := encryptedBackupTemporaryWorkspace(filepath.Dir(resolved), ".openfield-backup-create-*")
	if err != nil {
		return DatabaseInfo{}, err
	}
	defer func() {
		if workspace != "" {
			if err := os.RemoveAll(workspace); err != nil {
				info = DatabaseInfo{}
				resultErr = errors.Join(resultErr, fmt.Errorf("remove plaintext backup workspace: %w", err))
			}
		}
	}()
	plaintext := filepath.Join(workspace, "database.db")
	if err := vacuumDatabase(ctx, resolved, plaintext); err != nil {
		return DatabaseInfo{}, fmt.Errorf("create consistent SQLite backup: %w", err)
	}
	if err := protectAndSyncDatabase(plaintext); err != nil {
		return DatabaseInfo{}, err
	}
	if _, err := InspectDatabase(ctx, plaintext); err != nil {
		return DatabaseInfo{}, fmt.Errorf("verify consistent SQLite backup: %w", err)
	}
	if err := encryptBackupFile(ctx, plaintext, output, passphrase); err != nil {
		return DatabaseInfo{}, err
	}
	if err := os.RemoveAll(workspace); err != nil {
		return DatabaseInfo{}, removeEncryptedBackupOutput(output, fmt.Errorf("remove plaintext backup workspace: %w", err))
	}
	workspace = ""
	info, err = inspectEncryptedBackupInDirectory(ctx, output, passphrase, filepath.Dir(resolved))
	if err != nil {
		return DatabaseInfo{}, removeEncryptedBackupOutput(output, fmt.Errorf("verify created encrypted backup: %w", err))
	}
	return info, nil
}

// InspectEncryptedBackup authenticates every OFB1 chunk, writes a temporary
// 0600 SQLite image in a private 0700 workspace below the OS temporary
// directory, and applies the same schema/integrity checks as a plaintext
// backup. Returned metadata never exposes the temporary plaintext path.
func InspectEncryptedBackup(ctx context.Context, path string, passphrase []byte) (DatabaseInfo, error) {
	return inspectEncryptedBackupInDirectory(ctx, path, passphrase, "")
}

// InspectEncryptedBackupInDirectory is equivalent to InspectEncryptedBackup,
// but creates its private 0700 plaintext workspace below temporaryDirectory.
// Use an encrypted local filesystem for high-risk verification workflows.
func InspectEncryptedBackupInDirectory(ctx context.Context, path string, passphrase []byte, temporaryDirectory string) (DatabaseInfo, error) {
	if temporaryDirectory == "" {
		return DatabaseInfo{}, errors.New("encrypted backup temporary directory is required")
	}
	return inspectEncryptedBackupInDirectory(ctx, path, passphrase, temporaryDirectory)
}

// RekeyEncryptedBackup authenticates and validates an existing OFB1 artifact,
// then creates a distinct OFB1 artifact protected by a different passphrase
// and fresh random salt/nonce parameters. The source is never modified. Its
// private plaintext workspace defaults to the source artifact's directory and
// can be placed on an explicitly selected encrypted filesystem.
func RekeyEncryptedBackup(ctx context.Context, input, destination string, oldPassphrase, newPassphrase []byte, temporaryDirectory string) (info DatabaseInfo, resultErr error) {
	if err := validateBackupPassphrase(oldPassphrase); err != nil {
		return DatabaseInfo{}, fmt.Errorf("old %w", err)
	}
	if err := validateBackupPassphrase(newPassphrase); err != nil {
		return DatabaseInfo{}, fmt.Errorf("new %w", err)
	}
	if subtle.ConstantTimeCompare(oldPassphrase, newPassphrase) == 1 {
		return DatabaseInfo{}, errors.New("old and new backup passphrases must differ")
	}
	source, err := ResolveDatabasePath(input)
	if err != nil {
		return DatabaseInfo{}, err
	}
	output, err := ResolveDatabasePath(destination)
	if err != nil {
		return DatabaseInfo{}, err
	}
	if source == "" || output == "" || source == ":memory:" || output == ":memory:" {
		return DatabaseInfo{}, errors.New("encrypted backup rekey requires input and output file paths")
	}
	if sameDatabasePath(source, output) {
		return DatabaseInfo{}, errors.New("rekey output must differ from the input backup")
	}
	stat, err := os.Stat(source)
	if err != nil {
		return DatabaseInfo{}, fmt.Errorf("stat rekey input: %w", err)
	}
	if !stat.Mode().IsRegular() {
		return DatabaseInfo{}, errors.New("rekey input is not a regular file")
	}
	encrypted, err := IsEncryptedBackup(source)
	if err != nil {
		return DatabaseInfo{}, fmt.Errorf("inspect rekey input format: %w", err)
	}
	if !encrypted {
		return DatabaseInfo{}, errors.New("rekey input must be an OFB1 encrypted backup")
	}
	if _, err := os.Lstat(output); err == nil {
		return DatabaseInfo{}, errors.New("rekey output already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return DatabaseInfo{}, fmt.Errorf("inspect rekey output: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(output), 0o700); err != nil {
		return DatabaseInfo{}, fmt.Errorf("create rekey output directory: %w", err)
	}
	workspaceParent := temporaryDirectory
	if workspaceParent == "" {
		workspaceParent = filepath.Dir(source)
	}
	workspace, err := encryptedBackupTemporaryWorkspace(workspaceParent, ".openfield-backup-rekey-*")
	if err != nil {
		return DatabaseInfo{}, err
	}
	defer func() {
		if workspace != "" {
			if err := os.RemoveAll(workspace); err != nil {
				info = DatabaseInfo{}
				resultErr = errors.Join(resultErr, fmt.Errorf("remove plaintext rekey workspace: %w", err))
			}
		}
	}()
	plaintext := filepath.Join(workspace, "database.db")
	if err := decryptBackupFile(ctx, source, plaintext, oldPassphrase); err != nil {
		return DatabaseInfo{}, err
	}
	if _, err := InspectDatabase(ctx, plaintext); err != nil {
		return DatabaseInfo{}, fmt.Errorf("verify decrypted rekey input: %w", err)
	}
	if err := encryptBackupFile(ctx, plaintext, output, newPassphrase); err != nil {
		return DatabaseInfo{}, err
	}
	if err := os.RemoveAll(workspace); err != nil {
		return DatabaseInfo{}, removeEncryptedBackupOutput(output, fmt.Errorf("remove plaintext rekey workspace: %w", err))
	}
	workspace = ""
	info, err = inspectEncryptedBackupInDirectory(ctx, output, newPassphrase, workspaceParent)
	if err != nil {
		return DatabaseInfo{}, removeEncryptedBackupOutput(output, fmt.Errorf("verify rekeyed encrypted backup: %w", err))
	}
	return info, nil
}

func inspectEncryptedBackupInDirectory(ctx context.Context, path string, passphrase []byte, temporaryDirectory string) (info DatabaseInfo, resultErr error) {
	if err := validateBackupPassphrase(passphrase); err != nil {
		return DatabaseInfo{}, err
	}
	resolved, err := ResolveDatabasePath(path)
	if err != nil {
		return DatabaseInfo{}, err
	}
	stat, err := os.Stat(resolved)
	if err != nil {
		return DatabaseInfo{}, fmt.Errorf("stat encrypted backup: %w", err)
	}
	if !stat.Mode().IsRegular() {
		return DatabaseInfo{}, errors.New("encrypted backup is not a regular file")
	}
	workspace, err := encryptedBackupTemporaryWorkspace(temporaryDirectory, "openfield-backup-verify-*")
	if err != nil {
		return DatabaseInfo{}, err
	}
	defer func() {
		if err := os.RemoveAll(workspace); err != nil {
			info = DatabaseInfo{}
			resultErr = errors.Join(resultErr, fmt.Errorf("remove decrypted verification workspace: %w", err))
		}
	}()
	temporary := filepath.Join(workspace, "database.db")
	if err := decryptBackupFile(ctx, resolved, temporary, passphrase); err != nil {
		return DatabaseInfo{}, err
	}
	info, err = InspectDatabase(ctx, temporary)
	if err != nil {
		return DatabaseInfo{}, fmt.Errorf("verify decrypted database: %w", err)
	}
	info.Path = resolved
	info.ArtifactFormat = EncryptedBackupFormat
	info.Encrypted = true
	info.SizeBytes = stat.Size()
	return info, nil
}

// RestoreEncryptedDatabase authenticates and validates an OFB1 input before
// delegating to the existing exclusive, atomic restore path. Its private
// plaintext workspace is created beside the target database. A wrong
// passphrase or modified envelope cannot create or replace the target.
func RestoreEncryptedDatabase(ctx context.Context, input, target string, replace bool, passphrase []byte) (result RestoreResult, resultErr error) {
	if err := validateBackupPassphrase(passphrase); err != nil {
		return RestoreResult{}, err
	}
	source, err := ResolveDatabasePath(input)
	if err != nil {
		return RestoreResult{}, err
	}
	destination, err := ResolveDatabasePath(target)
	if err != nil {
		return RestoreResult{}, err
	}
	if source == "" || destination == "" || source == ":memory:" || destination == ":memory:" {
		return RestoreResult{}, errors.New("encrypted restore requires input and target file paths")
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return RestoreResult{}, fmt.Errorf("create restore directory: %w", err)
	}
	workspace, err := encryptedBackupTemporaryWorkspace(filepath.Dir(destination), ".openfield-encrypted-restore-*")
	if err != nil {
		return RestoreResult{}, err
	}
	defer func() {
		if err := os.RemoveAll(workspace); err != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove decrypted restore workspace: %w", err))
		}
	}()
	temporary := filepath.Join(workspace, "database.db")
	if err := decryptBackupFile(ctx, source, temporary, passphrase); err != nil {
		return RestoreResult{}, err
	}
	if _, err := InspectDatabase(ctx, temporary); err != nil {
		return RestoreResult{}, fmt.Errorf("verify decrypted restore input: %w", err)
	}
	return RestoreDatabase(ctx, temporary, destination, replace)
}

func IsEncryptedBackup(path string) (bool, error) {
	resolved, err := ResolveDatabasePath(path)
	if err != nil {
		return false, err
	}
	file, err := os.Open(resolved)
	if err != nil {
		return false, err
	}
	defer file.Close()
	var magic [len(encryptedBackupMagic)]byte
	if _, err := io.ReadFull(file, magic[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, nil
		}
		return false, err
	}
	return magic == encryptedBackupMagic, nil
}

func encryptBackupFile(ctx context.Context, source, destination string, passphrase []byte) (result error) {
	if err := validateBackupPassphrase(passphrase); err != nil {
		return err
	}
	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open plaintext backup: %w", err)
	}
	defer input.Close()
	stat, err := input.Stat()
	if err != nil {
		return fmt.Errorf("inspect plaintext backup: %w", err)
	}
	if !stat.Mode().IsRegular() || stat.Size() <= 0 || uint64(stat.Size()) > maxEncryptedBackupBytes {
		return errors.New("plaintext backup size is outside the OFB1 limit")
	}
	header, err := newEncryptedBackupHeader(uint64(stat.Size()))
	if err != nil {
		return err
	}
	aead, key, err := encryptedBackupAEAD(passphrase, header.raw[28:44])
	if err != nil {
		return err
	}
	defer clear(key)

	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return errors.New("encrypted backup destination already exists")
		}
		return fmt.Errorf("create encrypted backup: %w", err)
	}
	committed := false
	defer func() {
		closeErr := output.Close()
		if result == nil && closeErr != nil {
			result = fmt.Errorf("close encrypted backup: %w", closeErr)
		}
		if !committed || result != nil {
			result = removeEncryptedBackupOutput(destination, result)
		}
	}()
	if err := os.Chmod(destination, 0o600); err != nil {
		return fmt.Errorf("protect encrypted backup: %w", err)
	}
	if _, err := output.Write(header.raw[:]); err != nil {
		return fmt.Errorf("write encrypted backup header: %w", err)
	}
	remaining := header.plaintextSize
	for index := uint64(0); remaining > 0; index++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		length := encryptedBackupChunkLength(remaining)
		plaintext := make([]byte, length)
		if _, err := io.ReadFull(input, plaintext); err != nil {
			clear(plaintext)
			return fmt.Errorf("read plaintext backup chunk: %w", err)
		}
		nonce := encryptedBackupNonce(header.raw[44:48], index)
		aad := encryptedBackupAAD(header.raw[:], index, uint32(length))
		ciphertext := aead.Seal(nil, nonce[:], plaintext, aad)
		clear(plaintext)
		if _, err := output.Write(ciphertext); err != nil {
			clear(ciphertext)
			return fmt.Errorf("write encrypted backup chunk: %w", err)
		}
		clear(ciphertext)
		remaining -= uint64(length)
	}
	var extra [1]byte
	if count, err := input.Read(extra[:]); err != io.EOF || count != 0 {
		return errors.New("plaintext backup changed while it was encrypted")
	}
	if err := output.Sync(); err != nil {
		return fmt.Errorf("sync encrypted backup: %w", err)
	}
	committed = true
	return nil
}

func decryptBackupFile(ctx context.Context, source, destination string, passphrase []byte) (result error) {
	if err := validateBackupPassphrase(passphrase); err != nil {
		return err
	}
	input, err := os.Open(source)
	if err != nil {
		return fmt.Errorf("open encrypted backup: %w", err)
	}
	defer input.Close()
	stat, err := input.Stat()
	if err != nil {
		return fmt.Errorf("inspect encrypted backup: %w", err)
	}
	if !stat.Mode().IsRegular() {
		return errors.New("encrypted backup is not a regular file")
	}
	var raw [encryptedBackupHeaderSize]byte
	if _, err := io.ReadFull(input, raw[:]); err != nil {
		return errors.New("encrypted backup header is incomplete")
	}
	header, err := parseEncryptedBackupHeader(raw, stat.Size())
	if err != nil {
		return err
	}
	aead, key, err := encryptedBackupAEAD(passphrase, header.raw[28:44])
	if err != nil {
		return err
	}
	defer clear(key)
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create decrypted database: %w", err)
	}
	committed := false
	defer func() {
		closeErr := output.Close()
		if result == nil && closeErr != nil {
			result = fmt.Errorf("close decrypted database: %w", closeErr)
		}
		if !committed || result != nil {
			_ = os.Remove(destination)
		}
	}()
	if err := os.Chmod(destination, 0o600); err != nil {
		return fmt.Errorf("protect decrypted database: %w", err)
	}
	remaining := header.plaintextSize
	for index := uint64(0); remaining > 0; index++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		length := encryptedBackupChunkLength(remaining)
		ciphertext := make([]byte, length+aead.Overhead())
		if _, err := io.ReadFull(input, ciphertext); err != nil {
			clear(ciphertext)
			return errors.New("encrypted backup payload is incomplete")
		}
		nonce := encryptedBackupNonce(header.raw[44:48], index)
		aad := encryptedBackupAAD(header.raw[:], index, uint32(length))
		plaintext, err := aead.Open(nil, nonce[:], ciphertext, aad)
		clear(ciphertext)
		if err != nil {
			return errors.New("encrypted backup authentication failed")
		}
		if _, err := output.Write(plaintext); err != nil {
			clear(plaintext)
			return fmt.Errorf("write decrypted database: %w", err)
		}
		clear(plaintext)
		remaining -= uint64(length)
	}
	var extra [1]byte
	if count, err := input.Read(extra[:]); err != io.EOF || count != 0 {
		return errors.New("encrypted backup has trailing data")
	}
	if err := output.Sync(); err != nil {
		return fmt.Errorf("sync decrypted database: %w", err)
	}
	committed = true
	return nil
}

func newEncryptedBackupHeader(plaintextSize uint64) (encryptedBackupHeader, error) {
	if plaintextSize == 0 || plaintextSize > maxEncryptedBackupBytes {
		return encryptedBackupHeader{}, errors.New("plaintext backup size is outside the OFB1 limit")
	}
	var header encryptedBackupHeader
	copy(header.raw[:8], encryptedBackupMagic[:])
	header.raw[8] = encryptedBackupVersion
	header.raw[9] = encryptedBackupKDFScrypt
	header.raw[10] = encryptedBackupAEADAESGCM
	header.raw[12] = encryptedBackupScryptLogN
	header.raw[13] = encryptedBackupScryptR
	header.raw[14] = encryptedBackupScryptP
	binary.BigEndian.PutUint32(header.raw[16:20], encryptedBackupChunkSize)
	binary.BigEndian.PutUint64(header.raw[20:28], plaintextSize)
	if _, err := io.ReadFull(rand.Reader, header.raw[28:48]); err != nil {
		return encryptedBackupHeader{}, fmt.Errorf("generate encrypted backup parameters: %w", err)
	}
	header.plaintextSize = plaintextSize
	return header, nil
}

func parseEncryptedBackupHeader(raw [encryptedBackupHeaderSize]byte, artifactSize int64) (encryptedBackupHeader, error) {
	if artifactSize < encryptedBackupHeaderSize || !equalBytes(raw[:8], encryptedBackupMagic[:]) {
		return encryptedBackupHeader{}, errors.New("input is not an OpenField encrypted backup")
	}
	if raw[8] != encryptedBackupVersion || raw[9] != encryptedBackupKDFScrypt || raw[10] != encryptedBackupAEADAESGCM ||
		raw[11] != 0 || raw[12] != encryptedBackupScryptLogN || raw[13] != encryptedBackupScryptR || raw[14] != encryptedBackupScryptP || raw[15] != 0 ||
		binary.BigEndian.Uint32(raw[16:20]) != encryptedBackupChunkSize || !allZero(raw[48:64]) {
		return encryptedBackupHeader{}, errors.New("encrypted backup uses unsupported or non-canonical parameters")
	}
	plaintextSize := binary.BigEndian.Uint64(raw[20:28])
	if plaintextSize == 0 || plaintextSize > maxEncryptedBackupBytes {
		return encryptedBackupHeader{}, errors.New("encrypted backup plaintext size is outside the OFB1 limit")
	}
	chunks := (plaintextSize + encryptedBackupChunkSize - 1) / encryptedBackupChunkSize
	expectedSize := uint64(encryptedBackupHeaderSize) + plaintextSize + chunks*uint64(aes.BlockSize)
	if uint64(artifactSize) != expectedSize {
		return encryptedBackupHeader{}, errors.New("encrypted backup size does not match its authenticated header")
	}
	return encryptedBackupHeader{raw: raw, plaintextSize: plaintextSize}, nil
}

func encryptedBackupAEAD(passphrase, salt []byte) (cipher.AEAD, []byte, error) {
	key, err := scrypt.Key(passphrase, salt, 1<<encryptedBackupScryptLogN, encryptedBackupScryptR, encryptedBackupScryptP, 32)
	if err != nil {
		return nil, nil, fmt.Errorf("derive encrypted backup key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		clear(key)
		return nil, nil, fmt.Errorf("initialize encrypted backup cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		clear(key)
		return nil, nil, fmt.Errorf("initialize encrypted backup AEAD: %w", err)
	}
	return aead, key, nil
}

func validateBackupPassphrase(passphrase []byte) error {
	if len(passphrase) < minBackupPassphraseBytes || len(passphrase) > maxBackupPassphraseBytes {
		return fmt.Errorf("backup passphrase must contain between %d and %d bytes", minBackupPassphraseBytes, maxBackupPassphraseBytes)
	}
	return nil
}

func encryptedBackupChunkLength(remaining uint64) int {
	if remaining > encryptedBackupChunkSize {
		return encryptedBackupChunkSize
	}
	return int(remaining)
}

func encryptedBackupNonce(prefix []byte, index uint64) [12]byte {
	var nonce [12]byte
	copy(nonce[:4], prefix)
	binary.BigEndian.PutUint64(nonce[4:], index)
	return nonce
}

func encryptedBackupAAD(header []byte, index uint64, plaintextLength uint32) []byte {
	aad := make([]byte, encryptedBackupHeaderSize+12)
	copy(aad, header)
	binary.BigEndian.PutUint64(aad[encryptedBackupHeaderSize:encryptedBackupHeaderSize+8], index)
	binary.BigEndian.PutUint32(aad[encryptedBackupHeaderSize+8:], plaintextLength)
	return aad
}

func equalBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var different byte
	for index := range left {
		different |= left[index] ^ right[index]
	}
	return different == 0
}

func allZero(value []byte) bool {
	var combined byte
	for _, item := range value {
		combined |= item
	}
	return combined == 0
}

func encryptedBackupTemporaryWorkspace(directory, pattern string) (string, error) {
	workspace, err := os.MkdirTemp(directory, pattern)
	if err != nil {
		return "", fmt.Errorf("create private encrypted backup workspace: %w", err)
	}
	if err := os.Chmod(workspace, 0o700); err != nil {
		_ = os.RemoveAll(workspace)
		return "", fmt.Errorf("protect encrypted backup workspace: %w", err)
	}
	return workspace, nil
}

func removeEncryptedBackupOutput(path string, resultErr error) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.Join(resultErr, fmt.Errorf("remove incomplete encrypted backup: %w", err))
	}
	return resultErr
}
