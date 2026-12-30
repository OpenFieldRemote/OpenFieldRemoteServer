// Package entrydial selects the native clients' HTTPS and WSS entry. Address
// sources are routing hints only. They never select the TLS identity.
package entrydial

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
)

// TLSConfig separates verification from the wire-format server name. Use
// tls.Client directly: tls.Dialer infers an SNI name from its dial address.
func TLSConfig(host string, roots *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Go couples automatic hostname checks to SNI. Always do the full
		// server verification below instead, including on resumed sessions.
		InsecureSkipVerify: true, // #nosec G402 -- VerifyConnection verifies the origin
		VerifyConnection: func(s tls.ConnectionState) error {
			if host == "" || len(s.PeerCertificates) == 0 {
				return errors.New("missing TLS identity")
			}
			intermediates := x509.NewCertPool()
			for _, c := range s.PeerCertificates[1:] {
				intermediates.AddCert(c)
			}
			_, err := s.PeerCertificates[0].Verify(x509.VerifyOptions{
				Roots: roots, Intermediates: intermediates, DNSName: host,
			})
			if err != nil {
				return &trustError{err, s.PeerCertificates[0].Raw}
			}
			return nil
		},
	}
}

// LeafPool trusts the exact DER, never a different leaf issued by a
// user-confirmed certificate that happens to have CA capabilities.
func LeafPool(leaf *x509.Certificate) *x509.CertPool {
	pinned := *leaf
	pinned.BasicConstraintsValid, pinned.IsCA = true, false
	pool := x509.NewCertPool()
	pool.AddCert(&pinned)
	return pool
}

type trustError struct {
	error
	leaf []byte
}

func (e *trustError) Unwrap() error { return e.error }

func handshake(ctx context.Context, raw net.Conn, config *tls.Config) (*tls.Conn, error) {
	conn := tls.Client(raw, config)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}
