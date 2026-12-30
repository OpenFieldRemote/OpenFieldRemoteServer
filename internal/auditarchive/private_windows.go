//go:build windows

package auditarchive

import "os"

// Go's portable FileMode cannot inspect Windows ACLs. The archive still
// rejects reparse-point symlinks through Lstat and creates new files with the
// current token; deployment ACL validation remains a Windows release gate.
func privateDirectoryInfo(info os.FileInfo) bool { return info.IsDir() }
func privateFileInfo(info os.FileInfo) bool      { return info.Mode().IsRegular() }
func syncDirectory(string) error                 { return nil }
