// Package deploymentsecret resolves bounded process or file-backed deployment
// secrets without placing file contents in errors or logs.
package deploymentsecret

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Resolve accepts either an inline environment value or an absolute file path.
// File-backed values may end in one conventional LF or CRLF, but are otherwise
// exact. Symlinks, non-regular files, replacement races, multiline values and
// oversized inputs fail closed.
func Resolve(name, inline, filePath string, maximumBytes int) (string, error) {
	if name == "" || strings.ContainsAny(name, "\r\n") {
		return "", errors.New("deployment secret name is invalid")
	}
	if maximumBytes < 1 {
		return "", fmt.Errorf("%s maximum size is invalid", name)
	}
	if inline != "" && filePath != "" {
		return "", fmt.Errorf("set only one of %s or %s_FILE", name, name)
	}
	if filePath == "" {
		if len(inline) > maximumBytes {
			return "", fmt.Errorf("%s exceeds %d bytes", name, maximumBytes)
		}
		return inline, nil
	}
	if filePath != strings.TrimSpace(filePath) || strings.ContainsAny(filePath, "\x00\r\n") || filePath != filepath.Clean(filePath) || !filepath.IsAbs(filePath) {
		return "", fmt.Errorf("%s_FILE must be a clean absolute path", name)
	}
	before, err := os.Lstat(filePath)
	if err != nil {
		return "", fmt.Errorf("inspect %s_FILE: %w", name, err)
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return "", fmt.Errorf("%s_FILE must be a non-symlink regular file", name)
	}
	if before.Size() > int64(maximumBytes+2) {
		return "", fmt.Errorf("%s_FILE exceeds %d bytes", name, maximumBytes)
	}
	file, err := os.Open(filePath)
	if err != nil {
		return "", fmt.Errorf("open %s_FILE: %w", name, err)
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil {
		return "", fmt.Errorf("inspect opened %s_FILE: %w", name, err)
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return "", fmt.Errorf("%s_FILE changed while opening", name)
	}
	payload, err := io.ReadAll(io.LimitReader(file, int64(maximumBytes+3)))
	if err != nil {
		return "", fmt.Errorf("read %s_FILE: %w", name, err)
	}
	if len(payload) > maximumBytes+2 {
		return "", fmt.Errorf("%s_FILE exceeds %d bytes", name, maximumBytes)
	}
	payload = trimOneLineEnding(payload)
	if len(payload) == 0 {
		return "", fmt.Errorf("%s_FILE is empty", name)
	}
	if len(payload) > maximumBytes {
		return "", fmt.Errorf("%s_FILE exceeds %d bytes", name, maximumBytes)
	}
	if strings.ContainsAny(string(payload), "\x00\r\n") {
		return "", fmt.Errorf("%s_FILE must contain exactly one non-NUL line", name)
	}
	return string(payload), nil
}

func trimOneLineEnding(payload []byte) []byte {
	if len(payload) >= 2 && payload[len(payload)-2] == '\r' && payload[len(payload)-1] == '\n' {
		return payload[:len(payload)-2]
	}
	if len(payload) >= 1 && payload[len(payload)-1] == '\n' {
		return payload[:len(payload)-1]
	}
	return payload
}
