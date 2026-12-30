//go:build windows

package securitynotify

import "os"

// Go's portable FileMode does not expose Windows ACLs. Keep rejecting
// non-regular/reparse-point files here; installation-time DACL verification
// remains an explicit Windows release gate.
func privateFileInfo(info os.FileInfo) bool      { return info.Mode().IsRegular() }
func privateDirectoryInfo(info os.FileInfo) bool { return info.IsDir() }
