package auditarchive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	CheckpointMode             = "signed-https-webhook"
	CheckpointContentType      = "application/vnd.openfield.audit-archive-checkpoint+json;version=1"
	maxCheckpointTokenBytes    = 4096
	minCheckpointTokenBytes    = 32
	maxCheckpointCABytes       = 1 << 20
	maxCheckpointRequestBytes  = 4096
	checkpointRequestTimeout   = 15 * time.Second
	maxCheckpointResponseBytes = 4096
)

// CheckpointPublisher delivers a signed privacy-minimum checkpoint. The
// recipient is responsible for enforcing monotonic sequence/head semantics
// and placing the accepted bytes in its own retention or transparency domain.
type CheckpointPublisher interface {
	Publish(context.Context, []byte, string) error
}

// HTTPSCheckpointPublisher posts checkpoints to one exact HTTPS endpoint.
// Redirects are never followed, so the bearer credential cannot be forwarded
// to a host that was not explicitly configured.
type HTTPSCheckpointPublisher struct {
	endpoint string
	token    string
	client   *http.Client
}

func NewHTTPSCheckpointPublisher(endpointRaw, tokenFile, caFile string) (*HTTPSCheckpointPublisher, error) {
	endpoint, err := parseCheckpointEndpoint(endpointRaw)
	if err != nil {
		return nil, err
	}
	token, err := readCheckpointToken(tokenFile)
	if err != nil {
		return nil, err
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
			return nil, fmt.Errorf("read audit checkpoint CA: %w", err)
		}
		if !roots.AppendCertsFromPEM(certificate) {
			return nil, errors.New("audit checkpoint CA file contains no valid PEM certificates")
		}
		transport.TLSClientConfig.RootCAs = roots
	}
	return &HTTPSCheckpointPublisher{
		endpoint: endpoint.String(), token: token,
		client: &http.Client{
			Transport: transport, Timeout: checkpointRequestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (p *HTTPSCheckpointPublisher) Publish(ctx context.Context, body []byte, headFileSHA256 string) error {
	if p == nil || p.client == nil || p.endpoint == "" || p.token == "" {
		return errors.New("audit checkpoint publisher is not initialized")
	}
	if len(body) == 0 || len(body) > maxCheckpointRequestBytes || !validDigest(headFileSHA256) {
		return errors.New("audit checkpoint publication is invalid")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create audit checkpoint request: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+p.token)
	request.Header.Set("Content-Type", CheckpointContentType)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Idempotency-Key", headFileSHA256)
	digest := sha256.Sum256(body)
	request.Header.Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":")
	request.Header.Set("User-Agent", "openfield-audit-checkpoint/1")
	response, err := p.client.Do(request)
	if err != nil {
		// net/http errors can contain the configured endpoint, proxy details,
		// certificate names, and local addresses. Keep the operational error
		// deliberately categorical because it is propagated to startup logs.
		return errors.New("audit checkpoint request failed")
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxCheckpointResponseBytes+1))
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("audit checkpoint endpoint returned HTTP %d", response.StatusCode)
	}
	return nil
}

func (p *HTTPSCheckpointPublisher) CloseIdleConnections() {
	if p != nil && p.client != nil {
		p.client.CloseIdleConnections()
	}
}

func parseCheckpointEndpoint(raw string) (*url.URL, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return nil, errors.New("audit checkpoint endpoint must be an exact HTTPS URL")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Opaque != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("audit checkpoint endpoint must be HTTPS without userinfo, query, or fragment")
	}
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	return parsed, nil
}

func readCheckpointToken(path string) (string, error) {
	data, err := readCheckpointRegularFile(path, maxCheckpointTokenBytes+1, true)
	if err != nil {
		return "", fmt.Errorf("read audit checkpoint token: %w", err)
	}
	if bytes.HasSuffix(data, []byte{'\n'}) {
		data = data[:len(data)-1]
	}
	if len(data) < minCheckpointTokenBytes || len(data) > maxCheckpointTokenBytes {
		return "", fmt.Errorf("audit checkpoint token must contain %d to %d bytes", minCheckpointTokenBytes, maxCheckpointTokenBytes)
	}
	padding := false
	for _, value := range data {
		if value == '=' {
			padding = true
			continue
		}
		if padding || !checkpointTokenByte(value) {
			return "", errors.New("audit checkpoint token must use the RFC 6750 bearer-token alphabet")
		}
	}
	return string(data), nil
}

func checkpointTokenByte(value byte) bool {
	return value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z' || value >= '0' && value <= '9' ||
		value == '-' || value == '.' || value == '_' || value == '~' || value == '+' || value == '/'
}

func readCheckpointRegularFile(path string, limit int64, private bool) ([]byte, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("path must be a non-empty clean absolute path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("file cannot be inspected")
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit || private && !privateFileInfo(info) {
		return nil, errors.New("file must be a bounded regular file with the required permissions")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("file cannot be opened")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, errors.New("opened file cannot be inspected")
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) || private && !privateFileInfo(opened) {
		return nil, errors.New("file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, errors.New("file cannot be read")
	}
	if int64(len(data)) > limit {
		return nil, errors.New("file exceeds its size limit")
	}
	return data, nil
}
