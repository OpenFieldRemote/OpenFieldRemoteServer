package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var ErrDatabaseInUse = errors.New("database is in use")

// DatabaseLock coordinates server lifetime, online backups, and destructive
// restore operations. The server lock prevents two Relay processes from using
// one control-plane database. A separate maintenance lock allows backups while
// the server is running, while restore requires exclusive ownership of both.
type DatabaseLock struct {
	files []*os.File
}

func ResolveDatabasePath(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" || path == ":memory:" {
		return path, nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolve database path: %w", err)
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("resolve database path: %w", err)
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("resolve database directory: %w", err)
		}
		parent = filepath.Dir(abs)
	}
	return filepath.Join(parent, filepath.Base(abs)), nil
}

func AcquireServerLock(databasePath string) (*DatabaseLock, error) {
	path, err := ResolveDatabasePath(databasePath)
	if err != nil {
		return nil, err
	}
	if path == "" || path == ":memory:" {
		return nil, errors.New("server database lock requires a file path")
	}
	file, err := acquireLockFile(path+".server.lock", true)
	if err != nil {
		return nil, err
	}
	return &DatabaseLock{files: []*os.File{file}}, nil
}

func AcquireBackupLock(databasePath string) (*DatabaseLock, error) {
	path, err := ResolveDatabasePath(databasePath)
	if err != nil {
		return nil, err
	}
	if path == "" || path == ":memory:" {
		return nil, errors.New("backup database lock requires a file path")
	}
	file, err := acquireLockFile(path+".maintenance.lock", false)
	if err != nil {
		return nil, err
	}
	return &DatabaseLock{files: []*os.File{file}}, nil
}

func AcquireRestoreLock(databasePath string) (*DatabaseLock, error) {
	path, err := ResolveDatabasePath(databasePath)
	if err != nil {
		return nil, err
	}
	if path == "" || path == ":memory:" {
		return nil, errors.New("restore database lock requires a file path")
	}
	maintenance, err := acquireLockFile(path+".maintenance.lock", true)
	if err != nil {
		return nil, err
	}
	server, err := acquireLockFile(path+".server.lock", true)
	if err != nil {
		_ = unlockFile(maintenance)
		_ = maintenance.Close()
		return nil, err
	}
	return &DatabaseLock{files: []*os.File{maintenance, server}}, nil
}

func acquireLockFile(path string, exclusive bool) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create database lock directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open database lock %q: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("protect database lock %q: %w", path, err)
	}
	if err := lockFile(file, exclusive); err != nil {
		_ = file.Close()
		if lockWouldBlock(err) {
			return nil, fmt.Errorf("%w: %s", ErrDatabaseInUse, path)
		}
		return nil, fmt.Errorf("lock database %q: %w", path, err)
	}
	return file, nil
}

func (l *DatabaseLock) Close() error {
	if l == nil {
		return nil
	}
	var result error
	for _, file := range l.files {
		if err := unlockFile(file); err != nil {
			result = errors.Join(result, err)
		}
		if err := file.Close(); err != nil {
			result = errors.Join(result, err)
		}
	}
	l.files = nil
	return result
}
