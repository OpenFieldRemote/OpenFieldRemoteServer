//go:build !darwin && !linux && !windows

package securitynotify

import "os"

func privateFileInfo(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0
}

func privateDirectoryInfo(info os.FileInfo) bool {
	return info.IsDir() && info.Mode().Perm()&0o077 == 0
}
