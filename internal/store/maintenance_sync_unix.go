//go:build !windows

package store

import (
	"fmt"
	"os"
)

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open database directory for sync: %w", err)
	}
	err = directory.Sync()
	closeErr := directory.Close()
	if err != nil {
		return fmt.Errorf("sync database directory: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("close database directory: %w", closeErr)
	}
	return nil
}
