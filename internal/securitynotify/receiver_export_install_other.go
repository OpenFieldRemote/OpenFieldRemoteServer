//go:build !darwin && !linux && !windows

package securitynotify

import "errors"

func renameReceiverExportDirectoryNoReplace(_, _ string) error {
	return errors.New("atomic no-replace export installation is unavailable")
}

func syncReceiverExportDirectory(string) error { return nil }
