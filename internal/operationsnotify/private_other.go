//go:build !darwin && !linux && !windows

package operationsnotify

import "os"

func privateFileInfo(info os.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0
}
