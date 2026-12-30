package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/serveridentity"
)

func TestSelfSignedTLSIsGeneratedOnceAndPersisted(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "srv-data")
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	config, missing, err := loadOrCreateSelfSignedTLS(dataDir, " remote.example.org, 203.0.113.7 ,[2001:db8::1]", now)
	if err != nil || len(missing) != 0 {
		t.Fatalf("create: %v missing=%v", err, missing)
	}
	leaf, err := x509.ParseCertificate(config.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if key, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || key.Curve != elliptic.P256() {
		t.Fatalf("certificate key is not ECDSA P-256: %T", leaf.PublicKey)
	}
	if years := leaf.NotAfter.Sub(now); years < 9*365*24*time.Hour || years > 11*365*24*time.Hour {
		t.Fatalf("validity %v", years)
	}
	for _, host := range []string{"remote.example.org", "localhost", "127.0.0.1", "203.0.113.7", "2001:db8::1"} {
		if err := leaf.VerifyHostname(host); err != nil {
			t.Fatalf("SAN %s: %v", host, err)
		}
	}
	keyInfo, err := os.Stat(filepath.Join(dataDir, "tls", "self-signed.key"))
	if err != nil || keyInfo.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v %v", keyInfo, err)
	}
	if _, err := os.Stat(filepath.Join(dataDir, "tls", "self-signed.crt")); err != nil {
		t.Fatal(err)
	}

	// A restart reuses the same certificate, even when the host list changes;
	// uncovered hosts are reported instead of silently regenerating.
	again, missing, err := loadOrCreateSelfSignedTLS(dataDir, "remote.example.org,new.example.org", now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again.Certificates[0].Certificate[0], config.Certificates[0].Certificate[0]) {
		t.Fatal("certificate was regenerated")
	}
	if len(missing) != 1 || missing[0] != "new.example.org" {
		t.Fatalf("missing hosts %v", missing)
	}

	if err := os.Remove(filepath.Join(dataDir, "tls", "self-signed.crt")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadOrCreateSelfSignedTLS(dataDir, "", now); err == nil {
		t.Fatal("a lone key file must not be silently replaced")
	}
	if _, _, err := loadOrCreateSelfSignedTLS(t.TempDir(), "bad_host!,", now); err == nil {
		t.Fatal("invalid host accepted")
	}
}

func TestSelfSignedTLSServesHTTPSAndServerInfoPinsLeaf(t *testing.T) {
	config, _, err := loadOrCreateSelfSignedTLS(t.TempDir(), "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	leafDER := config.Certificates[0].Certificate[0]
	digest := sha256.Sum256(leafDER)
	want := hex.EncodeToString(digest[:])

	// The identity key is ignored while the server serves TLS itself.
	signer, err := serveridentity.LoadSigner(mustServerIdentityKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := serverFingerprint(signer, config); got != want {
		t.Fatalf("fingerprint %s want leaf %s", got, want)
	}
	if got := serverFingerprint(signer, nil); got == "" || got == want {
		t.Fatalf("without TLS the identity key should be used, got %q", got)
	}

	env := newEmailAuthTestServer(t, "")
	server := httptest.NewUnstartedServer(http.HandlerFunc(serverInfoHandler(env.auth, serverFingerprint(signer, config), func() string { return "家里" })))
	server.TLS = config
	server.StartTLS()
	defer server.Close()

	// A client that pins exactly this leaf (and nothing else) can connect.
	pool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(leafDER)
	pool.AddCert(leaf)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"}}}
	response, err := client.Get(server.URL + "/api/v1/server-info")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var info map[string]any
	if err := json.NewDecoder(response.Body).Decode(&info); err != nil {
		t.Fatal(err)
	}
	if info["fingerprint"] != want || info["name"] != "家里" {
		t.Fatalf("server-info %v", info)
	}
	handshakeDigest := sha256.Sum256(response.TLS.PeerCertificates[0].Raw)
	if hex.EncodeToString(handshakeDigest[:]) != want {
		t.Fatal("handshake leaf does not match the advertised fingerprint")
	}
}

func mustServerIdentityKey(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "srv-identity.json")
	if _, err := serveridentity.GenerateKey(path, time.Now()); err != nil {
		t.Fatal(err)
	}
	return path
}
