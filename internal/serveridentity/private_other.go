//go:build !darwin && !linux && !windows

package serveridentity

import (
	"fmt"
	"os"
)

func privateFileInfo(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0
}

func privateDirectoryInfo(info os.FileInfo) bool {
	return info.IsDir() && info.Mode().Perm()&0o022 == 0
}

func syncIdentityDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	err = directory.Sync()
	closeErr := directory.Close()
	if err != nil || closeErr != nil {
		return fmt.Errorf("sync Server identity directory: %v %v", err, closeErr)
	}
	return nil
}
