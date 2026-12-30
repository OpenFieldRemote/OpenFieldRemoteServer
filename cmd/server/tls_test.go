package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLoadServerTLSConfigurationIsPairedBoundedAndOwnerPrivate(t *testing.T) {
	configuration, enabled, err := loadServerTLSConfiguration("", "")
	if err != nil || enabled || configuration != nil {
		t.Fatalf("disabled configuration=%v enabled=%t err=%v", configuration, enabled, err)
	}
	if _, _, err := loadServerTLSConfiguration("/certificate.pem", ""); err == nil || !strings.Contains(err.Error(), "configured together") {
		t.Fatalf("unpaired certificate err=%v", err)
	}

	certificatePath, privateKeyPath := writeServerTestTLSIdentity(t)
	configuration, enabled, err = loadServerTLSConfiguration(certificatePath, privateKeyPath)
	if err != nil || !enabled || configuration == nil || configuration.MinVersion != tls.VersionTLS12 || len(configuration.Certificates) != 1 {
		t.Fatalf("configuration=%v enabled=%t err=%v", configuration, enabled, err)
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(privateKeyPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadServerTLSConfiguration(certificatePath, privateKeyPath); err == nil {
			t.Fatal("group/world-readable Server TLS private key was accepted")
		}
	}
}

func writeServerTestTLSIdentity(t *testing.T) (string, string) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "OpenField Server test"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	certificatePath := filepath.Join(directory, "server-cert.pem")
	privateKeyPath := filepath.Join(directory, "server-key.pem")
	if err := os.WriteFile(certificatePath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privateKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certificatePath, privateKeyPath
}
