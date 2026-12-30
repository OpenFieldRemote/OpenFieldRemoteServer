//go:build darwin || linux

package operationsnotify

import (
	"os"
	"syscall"
)

func privateFileInfo(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0
}
