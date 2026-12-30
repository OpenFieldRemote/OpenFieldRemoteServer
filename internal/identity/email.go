package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"strings"
)

// EmailCredentialSeed fills the required legacy verifier columns for a
// passwordless account. Neither a password nor a valid password-derived
// verifier is issued. Keep the normal verification cost for any legacy
// checks and use an independent random salt and digest for every account.
func EmailCredentialSeed() (Credential, error) {
	seed := Credential{Iterations: defaultIterations, Salt: make([]byte, 16), Digest: make([]byte, sha256.Size)}
	if _, err := rand.Read(seed.Salt); err != nil {
		return Credential{}, err
	}
	if _, err := rand.Read(seed.Digest); err != nil {
		return Credential{}, err
	}
	return seed, nil
}

// LoginEmail normalizes the supported ASCII subset within the existing
// 64-byte account field. A login identifier does not prove mailbox ownership.
func LoginEmail(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) > 64 || strings.IndexFunc(raw, func(r rune) bool { return r > 127 }) >= 0 {
		return "", false
	}
	value := strings.ToLower(raw)
	local, domain, ok := strings.Cut(value, "@")
	if !ok || local == "" || strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") ||
		strings.Contains(local, "..") || !strings.Contains(domain, ".") {
		return "", false
	}
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	for _, ch := range local {
		if !strings.ContainsRune(letters+"._+-", ch) {
			return "", false
		}
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, ch := range label {
			if !strings.ContainsRune(letters+"-", ch) {
				return "", false
			}
		}
	}
	return value, true
}
