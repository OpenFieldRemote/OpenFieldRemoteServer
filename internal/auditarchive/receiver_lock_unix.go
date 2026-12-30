//go:build !windows

package auditarchive

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func acquireCheckpointReceiverLock(path string) (*os.File, error) {
	file, err := openCheckpointReceiverLockFile(path)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = file.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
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
	err := unix.Flock(int(file.Fd()), unix.LOCK_UN)
	return errors.Join(err, file.Close())
}
