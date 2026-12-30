//go:build windows

package serveridentity

import "os"

// Go's portable FileMode cannot inspect Windows ACLs. Files are still created
// without replacement under the current token and reparse points are rejected
// by Lstat; deployment DACL verification remains a Windows release gate.
func privateFileInfo(info os.FileInfo) bool      { return info.Mode().IsRegular() }
func privateDirectoryInfo(info os.FileInfo) bool { return info.IsDir() }

// Windows does not support fsync on a directory handle opened through os.Open.
// The complete staging file itself is flushed before the no-replace link.
func syncIdentityDirectory(string) error { return nil }
