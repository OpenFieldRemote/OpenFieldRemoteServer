//go:build darwin || linux

package serveridentity

import (
	"fmt"
	"os"
	"syscall"
)

func privateFileInfo(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0
}

func privateDirectoryInfo(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && info.IsDir() && info.Mode().Perm()&0o022 == 0
}

func syncIdentityDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open Server identity directory: %w", err)
	}
	err = directory.Sync()
	closeErr := directory.Close()
	if err != nil {
		return fmt.Errorf("sync Server identity directory: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("close Server identity directory: %w", closeErr)
	}
	return nil
}
