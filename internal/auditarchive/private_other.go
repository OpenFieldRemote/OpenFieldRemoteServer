//go:build !darwin && !linux && !windows

package auditarchive

import "os"

func privateDirectoryInfo(info os.FileInfo) bool {
	return info.IsDir() && info.Mode().Perm()&0o077 == 0
}
func privateFileInfo(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0
}
func syncDirectory(string) error { return nil }
