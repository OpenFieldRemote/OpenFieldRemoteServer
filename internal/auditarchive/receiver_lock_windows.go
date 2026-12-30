//go:build windows

package auditarchive

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

func acquireCheckpointReceiverLock(path string) (*os.File, error) {
	file, err := openCheckpointReceiverLockFile(path)
	if err != nil {
		return nil, err
	}
	var overlapped windows.Overlapped
	err = windows.LockFileEx(windows.Handle(file.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlapped)
	if err != nil {
		_ = file.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return nil, errors.New("audit checkpoint receiver directory is already in use")
		}
		return nil, fmt.Errorf("lock audit checkpoint receiver directory: %w", err)
	}
	return file, nil
}

func releaseCheckpointReceiverLock(file *os.File) error {
	if file == nil {
		return nil
	}
	var overlapped windows.Overlapped
	err := windows.UnlockFileEx(windows.Handle(file.Fd()), 0, 1, 0, &overlapped)
	return errors.Join(err, file.Close())
}
