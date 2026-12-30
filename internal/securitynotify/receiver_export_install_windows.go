//go:build windows

package securitynotify

import "golang.org/x/sys/windows"

func renameReceiverExportDirectoryNoReplace(from, to string) error {
	fromPointer, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	toPointer, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFile(fromPointer, toPointer)
}

func syncReceiverExportDirectory(string) error { return nil }
