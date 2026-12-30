package auditarchive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

const (
	ArchiveReplicaMode             = "signed-https-segment-replica"
	archiveReplicaRequestTimeout   = 60 * time.Second
	maxArchiveReplicaResponseBytes = 4096
	archiveReplicaEndpointDomain   = "openfield-audit-archive-replica-endpoint-v1\x00"
)

// ArchiveReplicaPublisher delivers one exact signed archive segment. The
// receiver must durably accept the bytes before Publish returns successfully.
type ArchiveReplicaPublisher interface {
	Publish(context.Context, []byte, string) error
	EndpointID() string
}

// HTTPSArchiveReplicaPublisher posts full signed archive segments to one exact
// HTTPS endpoint. Redirects are never followed, preventing bearer credentials
// and sensitive audit events from being forwarded to an unconfigured host.
type HTTPSArchiveReplicaPublisher struct {
	endpoint   string
	endpointID string
	token      string
	client     *http.Client
}

func NewHTTPSArchiveReplicaPublisher(endpointRaw, tokenFile, caFile string) (*HTTPSArchiveReplicaPublisher, error) {
	endpoint, err := parseArchiveReplicaEndpoint(endpointRaw)
	if err != nil {
		return nil, err
	}
	token, err := readCheckpointToken(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("read audit archive replica token: %w", err)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		certificate, err := readCheckpointRegularFile(caFile, maxCheckpointCABytes, false)
		if err != nil {
			return nil, fmt.Errorf("read audit archive replica CA: %w", err)
		}
		if !roots.AppendCertsFromPEM(certificate) {
			return nil, errors.New("audit archive replica CA file contains no valid PEM certificates")
		}
		transport.TLSClientConfig.RootCAs = roots
	}
	digest := sha256.Sum256([]byte(archiveReplicaEndpointDomain + endpoint.String()))
	return &HTTPSArchiveReplicaPublisher{
		endpoint: endpoint.String(), endpointID: hex.EncodeToString(digest[:]), token: token,
		client: &http.Client{
			Transport: transport, Timeout: archiveReplicaRequestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (p *HTTPSArchiveReplicaPublisher) Publish(ctx context.Context, body []byte, fileSHA256 string) error {
	if p == nil || p.client == nil || p.endpoint == "" || !validDigest(p.endpointID) || p.token == "" {
		return errors.New("audit archive replica publisher is not initialized")
	}
	if len(body) == 0 || len(body) > auditexport.MaxBytes || !validDigest(fileSHA256) {
		return errors.New("audit archive replica publication is invalid")
	}
	digest := sha256.Sum256(body)
	if hex.EncodeToString(digest[:]) != fileSHA256 {
		return errors.New("audit archive replica body digest does not match its idempotency key")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("create audit archive replica request failed")
	}
	request.Header.Set("Authorization", "Bearer "+p.token)
	request.Header.Set("Content-Type", ArchiveReplicaContentType)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Idempotency-Key", fileSHA256)
	request.Header.Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":")
	request.Header.Set("User-Agent", "openfield-audit-archive-replica/1")
	response, err := p.client.Do(request)
	if err != nil {
		// Transport errors can reveal the configured endpoint, certificate
		// names, proxies, and local addresses. Keep them categorical because
		// they can reach startup logs and public operational status.
		return errors.New("audit archive replica request failed")
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxArchiveReplicaResponseBytes+1))
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("audit archive replica endpoint returned HTTP %d", response.StatusCode)
	}
	return nil
}

func (p *HTTPSArchiveReplicaPublisher) EndpointID() string {
	if p == nil {
		return ""
	}
	return p.endpointID
}

func (p *HTTPSArchiveReplicaPublisher) CloseIdleConnections() {
	if p != nil && p.client != nil {
		p.client.CloseIdleConnections()
	}
}

func parseArchiveReplicaEndpoint(raw string) (*url.URL, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return nil, errors.New("audit archive replica endpoint must be an exact HTTPS URL")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Opaque != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("audit archive replica endpoint must be HTTPS without userinfo, query, or fragment")
	}
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	return parsed, nil
}
