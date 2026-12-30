//go:build !windows

package serveridentity

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func acquirePinLock(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open Server identity pin lock: %w", err)
	}
	info, statErr := os.Lstat(path)
	opened, openErr := file.Stat()
	if statErr != nil || openErr != nil || !privateFileInfo(info) || !privateFileInfo(opened) || !os.SameFile(info, opened) {
		_ = file.Close()
		return nil, errors.New("Server identity pin lock must be an owner-only regular file")
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("lock Server identity pin: %w", err)
	}
	return file, nil
}

func releasePinLock(file *os.File) {
	if file == nil {
		return
	}
	_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
	_ = file.Close()
}

func replacePinFile(source, destination string) error { return os.Rename(source, destination) }
