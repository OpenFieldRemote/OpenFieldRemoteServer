//go:build !darwin && !linux && !windows

package providersidecar

import "os"

func privateFileInfo(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0
}
func executableFileInfo(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o022 == 0 && info.Mode().Perm()&0o111 != 0
}
func protectedFileInfo(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o022 == 0
}
func protectedDirectoryInfo(info os.FileInfo) bool {
	return info.IsDir() && info.Mode().Perm()&0o022 == 0
}
