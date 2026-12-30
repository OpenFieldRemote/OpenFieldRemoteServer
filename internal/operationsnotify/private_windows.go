//go:build windows

package operationsnotify

import "os"

func privateFileInfo(info os.FileInfo) bool { return info.Mode().IsRegular() }
