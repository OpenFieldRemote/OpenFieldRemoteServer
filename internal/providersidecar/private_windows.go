//go:build windows

package providersidecar

import "os"

// Portable Go cannot inspect Windows DACLs or prove every reparse-point class.
// Common code rejects the portable symlink bit; full reparse/DACL inspection
// remains a release and deployment gate.
func privateFileInfo(info os.FileInfo) bool        { return info.Mode().IsRegular() }
func executableFileInfo(info os.FileInfo) bool     { return info.Mode().IsRegular() }
func protectedFileInfo(info os.FileInfo) bool      { return info.Mode().IsRegular() }
func protectedDirectoryInfo(info os.FileInfo) bool { return info.IsDir() }
