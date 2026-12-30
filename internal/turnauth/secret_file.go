package turnauth

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// ReadSharedSecretFile reads a deployment secret without accepting multiline
// content. One conventional trailing LF or CRLF is removed so files produced
// by password managers and the admin generator work without weakening the
// Provider's whitespace validation.
func ReadSharedSecretFile(path string) (string, error) {
	if path == "" || path != strings.TrimSpace(path) {
		return "", errors.New("TURN shared secret file path is empty or untrimmed")
	}
	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open TURN shared secret file: %w", err)
	}
	defer file.Close()
	payload, err := io.ReadAll(io.LimitReader(file, 259))
	if err != nil {
		return "", fmt.Errorf("read TURN shared secret file: %w", err)
	}
	if len(payload) > 258 {
		return "", errors.New("TURN shared secret file is too large")
	}
	text := string(payload)
	text = strings.TrimSuffix(text, "\n")
	text = strings.TrimSuffix(text, "\r")
	if strings.ContainsAny(text, "\r\n") {
		return "", errors.New("TURN shared secret file must contain exactly one line")
	}
	if err := validateSecret(text); err != nil {
		return "", err
	}
	return text, nil
}
