package serveridentity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestServerIdentityCardRoundTripAndPin(t *testing.T) {
	signer := cardTestSigner(t, "identity")
	directory := t.TempDir()
	path := filepath.Join(directory, "server.openfield-identity-card")
	origin := "https://work.example"
	lineage := "ofi-" + base64.RawURLEncoding.EncodeToString([]byte("012345678901234567890123"))
	created, err := SaveIdentityCard(path, signer, origin, lineage, 3)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadIdentityCard(path)
	if err != nil || loaded.Origin != origin || loaded.InstanceLineageID != lineage || loaded.Revision != 3 ||
		loaded.Fingerprint != signer.Fingerprint() || loaded.PublicKey != signer.PublicKey() || created != loaded {
		t.Fatalf("created=%+v loaded=%+v err=%v", created, loaded, err)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("identity card mode=%v err=%v", info.Mode(), err)
	}
	payload, err := os.ReadFile(path)
	if err != nil || bytes.Contains(payload, []byte("privateSeed")) || bytes.Contains(payload, []byte("password")) || payload[len(payload)-1] != '\n' {
		t.Fatalf("identity card leaked secret or was not canonical: err=%v payload=%q", err, payload)
	}
	pin, err := loaded.Pin(time.Unix(1_700_000_000, 0))
	if err != nil || pin.Origin != origin || pin.InstanceLineageID != lineage || pin.Revision != 3 || pin.Fingerprint != signer.Fingerprint() {
		t.Fatalf("pin=%+v err=%v", pin, err)
	}
	if _, err := (IdentityCard{Origin: origin, InstanceLineageID: lineage, Revision: 3, PublicKey: signer.PublicKey(), Fingerprint: signer.Fingerprint()}).Pin(time.Now()); err == nil {
		t.Fatal("caller-constructed card became a trust anchor")
	}
	if _, err := SaveIdentityCard(path, signer, origin, lineage, 3); err == nil {
		t.Fatal("identity card output was overwritten")
	}
}

func TestServerIdentityCardV2BindsCanonicalPrivateCA(t *testing.T) {
	signer := cardTestSigner(t, "identity")
	lineage := "ofi-" + base64.RawURLEncoding.EncodeToString([]byte("012345678901234567890123"))
	ca := cardTestCA(t)
	path := filepath.Join(t.TempDir(), "private-ca.openfield-identity-card")
	created, err := SaveIdentityCardWithTLSCA(path, signer, "https://private.example", lineage, 1, ca)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadIdentityCard(path)
	if err != nil || created != loaded || loaded.Version() != IdentityCardTLSCAVersion ||
		!bytes.Equal(loaded.TLSCAPEM(), ca) || loaded.TLSCAFingerprint() == "" {
		t.Fatalf("created=%+v loaded=%+v err=%v", created, loaded, err)
	}
	copyOfCA := loaded.TLSCAPEM()
	copyOfCA[0] ^= 1
	if bytes.Equal(copyOfCA, loaded.TLSCAPEM()) {
		t.Fatal("identity card exposed mutable private CA storage")
	}
	if _, _, err := ParseIdentityCardTLSCA(append([]byte("# comment\n"), ca...)); err == nil {
		t.Fatal("commented private CA bundle was accepted as canonical")
	}
	if _, _, err := ParseIdentityCardTLSCA(append(append([]byte(nil), ca...), ca...)); err == nil {
		t.Fatal("duplicate private CA certificate was accepted")
	}
	encodedCard, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document identityCardFile
	if err := json.Unmarshal(encodedCard, &document); err != nil {
		t.Fatal(err)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(document.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var payload identityCardPayload
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		t.Fatal(err)
	}
	payload.TLSCAFingerprint = "SHA256:" + strings.Repeat("A", 43)
	payloadBytes, err = json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	document.Payload = base64.RawURLEncoding.EncodeToString(payloadBytes)
	document.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer.privateKey, identityCardSigningPayload(payloadBytes)))
	tamperedBinding, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseIdentityCard(append(tamperedBinding, '\n')); err == nil {
		t.Fatal("validly signed identity card with a false private CA digest was accepted")
	}
	leafTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, leafTemplate, leafTemplate, public, private)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParseIdentityCardTLSCA(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err == nil {
		t.Fatal("leaf certificate was accepted as a private CA")
	}
}

func TestServerIdentityCardRejectsTamperingAndAmbiguousDocuments(t *testing.T) {
	signer := cardTestSigner(t, "identity")
	lineage := "ofi-" + base64.RawURLEncoding.EncodeToString([]byte("012345678901234567890123"))
	_, canonical, err := createIdentityCard(signer, "https://work.example", lineage, 2)
	if err != nil {
		t.Fatal(err)
	}
	var document identityCardFile
	if err := json.Unmarshal(canonical, &document); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(identityCardFile) []byte{
		"signature": func(value identityCardFile) []byte {
			value.Signature = strings.Repeat("A", len(value.Signature))
			encoded, _ := json.Marshal(value)
			return append(encoded, '\n')
		},
		"payload": func(value identityCardFile) []byte {
			payload, _ := base64.RawURLEncoding.DecodeString(value.Payload)
			payload = bytes.Replace(payload, []byte("work.example"), []byte("evil.example"), 1)
			value.Payload = base64.RawURLEncoding.EncodeToString(payload)
			encoded, _ := json.Marshal(value)
			return append(encoded, '\n')
		},
		"unknown": func(value identityCardFile) []byte {
			return []byte(`{"format":"openfield-server-identity-card","version":1,"algorithm":"Ed25519","payload":"` + value.Payload + `","signature":"` + value.Signature + `","extra":true}` + "\n")
		},
		"noncanonical": func(value identityCardFile) []byte {
			return append([]byte(" "), canonical...)
		},
		"duplicate": func(value identityCardFile) []byte {
			return []byte(`{"format":"openfield-server-identity-card","format":"openfield-server-identity-card","version":1,"algorithm":"Ed25519","payload":"` + value.Payload + `","signature":"` + value.Signature + `"}` + "\n")
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseIdentityCard(mutate(document)); err == nil {
				t.Fatalf("%s card was accepted", name)
			}
		})
	}
	if _, _, err := createIdentityCard(signer, "https://work.example", lineage, 0); err == nil {
		t.Fatal("zero revision card was created")
	}
	if _, _, err := createIdentityCard(signer, "http://work.example", lineage, 1); err == nil {
		t.Fatal("plaintext remote card was created")
	}
}

func TestServerIdentityCardLoadRejectsUnsafeFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix owner-mode and symlink contract")
	}
	signer := cardTestSigner(t, "identity")
	lineage := "ofi-" + base64.RawURLEncoding.EncodeToString([]byte("012345678901234567890123"))
	_, payload, err := createIdentityCard(signer, "https://work.example", lineage, 1)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	openPath := filepath.Join(directory, "open.card")
	if err := os.WriteFile(openPath, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentityCard(openPath); err == nil {
		t.Fatal("group-readable identity card was accepted")
	}
	privatePath := filepath.Join(directory, "private.card")
	if err := os.WriteFile(privatePath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(directory, "linked.card")
	if err := os.Symlink(privatePath, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentityCard(linkPath); err == nil {
		t.Fatal("symlink identity card was accepted")
	}
	if _, err := LoadIdentityCard(filepath.Join(directory, "missing.card")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing identity card error=%v", err)
	}
}

func cardTestSigner(t *testing.T, name string) *Signer {
	t.Helper()
	path := filepath.Join(t.TempDir(), name+".json")
	if _, err := GenerateKey(path, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(path)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func cardTestCA(t *testing.T) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "OpenField test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
