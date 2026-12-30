package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"os"
	"strings"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/entrydial"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/serveridentity"
)

// serverFingerprint returns the lowercase hex SHA-256 that clients pin on
// first connect. When this process serves TLS it is the leaf certificate DER
// clients see in the handshake; only without TLS (behind a terminating proxy)
// does it fall back to the pinned native Server identity key, and otherwise "".
func serverFingerprint(signer *serveridentity.Signer, tlsConfig *tls.Config) string {
	if tlsConfig != nil && len(tlsConfig.Certificates) > 0 && len(tlsConfig.Certificates[0].Certificate) > 0 {
		digest := sha256.Sum256(tlsConfig.Certificates[0].Certificate[0])
		return hex.EncodeToString(digest[:])
	}
	if signer != nil {
		encoded := strings.TrimPrefix(signer.Fingerprint(), "SHA256:")
		if digest, err := base64.RawURLEncoding.DecodeString(encoded); err == nil && len(digest) == sha256.Size {
			return hex.EncodeToString(digest)
		}
	}
	return ""
}

// GET /api/v1/server-info (no authentication).
func serverInfoHandler(auth *emailAuthService, fingerprint string, instanceName func() string) http.HandlerFunc {
	entries := entrydial.Addresses(strings.Split(os.Getenv("OPENFIELD_ENTRY_ADDRESSES"), ","))
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		policy, _ := auth.registrationPolicy(r.Context())
		available, notes := availableClientVersion(), ""
		if available != "" {
			notes = os.Getenv("OPENFIELD_RELEASE_NOTES")
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"entryAddresses":   entries,
			"name":             instanceName(),
			"version":          version,
			"availableVersion": available,
			"releaseNotes":     notes,
			"fingerprint":      fingerprint,
			"registration":     policy,
			"mail":             auth.mailAvailable(r.Context()),
		})
	}
}
