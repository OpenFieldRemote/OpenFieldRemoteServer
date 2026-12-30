//go:build windows

package store

// Windows does not support fsync on a directory handle opened through os.Open.
// The database file itself is flushed before its atomic rename.
func syncDirectory(string) error { return nil }
