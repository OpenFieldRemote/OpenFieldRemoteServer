package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Self-signed TLS for self-hosted servers without a public certificate
// (contract section 4). The certificate is generated once and kept under
// <dataDir>/tls so its fingerprint, which clients pin, stays stable.

const (
	selfSignedCertificateName = "self-signed.crt"
	selfSignedKeyName         = "self-signed.key"
	selfSignedValidity        = 10 * 365 * 24 * time.Hour
)

// parseTLSHosts splits OPENFIELD_TLS_HOSTS and always adds localhost and
// 127.0.0.1.
func parseTLSHosts(raw string) ([]string, []net.IP, error) {
	dnsNames := []string{"localhost"}
	ips := []net.IP{net.ParseIP("127.0.0.1")}
	seenDNS := map[string]bool{"localhost": true}
	seenIP := map[string]bool{"127.0.0.1": true}
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if ip := net.ParseIP(strings.Trim(item, "[]")); ip != nil {
			if key := ip.String(); !seenIP[key] {
				seenIP[key] = true
				ips = append(ips, ip)
			}
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(item, "."))
		if !validTLSHostName(name) {
			return nil, nil, fmt.Errorf("invalid OPENFIELD_TLS_HOSTS entry %q", item)
		}
		if !seenDNS[name] {
			seenDNS[name] = true
			dnsNames = append(dnsNames, name)
		}
	}
	return dnsNames, ips, nil
}

func validTLSHostName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	for index, label := range strings.Split(name, ".") {
		if label == "*" && index == 0 {
			continue
		}
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if !(character >= 'a' && character <= 'z') && !(character >= '0' && character <= '9') && character != '-' {
				return false
			}
		}
	}
	return true
}

// loadOrCreateSelfSignedTLS returns a TLS config backed by the persisted
// self-signed certificate, creating it on first use. It also reports hosts
// requested now that the existing certificate does not cover.
func loadOrCreateSelfSignedTLS(dataDir, hostsRaw string, now time.Time) (*tls.Config, []string, error) {
	dnsNames, ips, err := parseTLSHosts(hostsRaw)
	if err != nil {
		return nil, nil, err
	}
	directory := filepath.Join(dataDir, "tls")
	certificatePath := filepath.Join(directory, selfSignedCertificateName)
	keyPath := filepath.Join(directory, selfSignedKeyName)
	_, certificateErr := os.Stat(certificatePath)
	_, keyErr := os.Stat(keyPath)
	switch {
	case certificateErr == nil && keyErr == nil:
	case errors.Is(certificateErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist):
		if err := createSelfSignedCertificate(directory, certificatePath, keyPath, dnsNames, ips, now); err != nil {
			return nil, nil, err
		}
	default:
		return nil, nil, errors.New("self-signed TLS files are incomplete; remove both " + certificatePath + " and " + keyPath + " to regenerate")
	}
	certificate, err := tls.LoadX509KeyPair(certificatePath, keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("load self-signed TLS certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, nil, fmt.Errorf("parse self-signed TLS certificate: %w", err)
	}
	certificate.Leaf = leaf
	var missing []string
	for _, name := range dnsNames {
		if leaf.VerifyHostname(name) != nil {
			missing = append(missing, name)
		}
	}
	for _, ip := range ips {
		if leaf.VerifyHostname(ip.String()) != nil {
			missing = append(missing, ip.String())
		}
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}, missing, nil
}

func createSelfSignedCertificate(directory, certificatePath, keyPath string, dnsNames []string, ips []net.IP, now time.Time) error {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create TLS directory: %w", err)
	}
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	commonName := "OpenFieldRemote self-signed"
	if len(dnsNames) > 1 {
		commonName = dnsNames[1]
	} else if len(ips) > 1 {
		commonName = ips[1].String()
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"OpenFieldRemote"}},
		NotBefore:             now.Add(-time.Hour).UTC(),
		NotAfter:              now.Add(selfSignedValidity).UTC(),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return fmt.Errorf("create self-signed TLS certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return err
	}
	return writeFileAtomic(certificatePath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name)
	if err := temporary.Chmod(mode); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
