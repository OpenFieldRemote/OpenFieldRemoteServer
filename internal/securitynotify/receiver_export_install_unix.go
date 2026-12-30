//go:build darwin || linux

package securitynotify

import "os"

func syncReceiverExportDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
