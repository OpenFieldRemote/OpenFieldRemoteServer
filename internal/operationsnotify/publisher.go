package operationsnotify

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

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

const (
	Mode                = "privacy-minimum-relay-operations-https-webhook"
	ContentType         = provider.OperationsNotificationContentType
	minimumTokenBytes   = 32
	maximumTokenBytes   = 4096
	maximumCABytes      = 1 << 20
	maximumResponseBody = 4096
	requestTimeout      = 15 * time.Second
	defaultPollInterval = 5 * time.Second
)

type Publisher = provider.OperationsNotificationProvider

type HTTPSPublisher struct {
	endpoint   string
	endpointID string
	token      string
	client     *http.Client
}

func NewHTTPSPublisher(endpointRaw, tokenFile, caFile string) (*HTTPSPublisher, error) {
	endpoint, err := parseEndpoint(endpointRaw)
	if err != nil {
		return nil, err
	}
	token, err := readToken(tokenFile)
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
		certificate, err := readRegularFile(caFile, maximumCABytes, false)
		if err != nil {
			return nil, errors.New("Relay operations notification CA file is invalid")
		}
		if !roots.AppendCertsFromPEM(certificate) {
			return nil, errors.New("Relay operations notification CA file contains no valid PEM certificates")
		}
		transport.TLSClientConfig.RootCAs = roots
	}
	digest := sha256.Sum256([]byte(endpoint.String()))
	return &HTTPSPublisher{
		endpoint: endpoint.String(), endpointID: fmt.Sprintf("%x", digest[:]), token: token,
		client: &http.Client{
			Transport: transport, Timeout: requestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (p *HTTPSPublisher) EndpointID() string {
	if p == nil {
		return ""
	}
	return p.endpointID
}

func (p *HTTPSPublisher) ProviderDescriptor() provider.Descriptor {
	return provider.Descriptor{
		SchemaVersion: provider.SchemaVersion, ID: "openfield.relay-operations-webhook", ProtocolVersion: 1,
		Classes: []provider.Class{provider.ClassOperationsNotification},
	}
}

func (p *HTTPSPublisher) DeliverOperations(ctx context.Context, delivery provider.OperationsNotificationDelivery) error {
	if p == nil || p.client == nil || p.endpoint == "" || p.token == "" || provider.ValidateOperationsNotificationDelivery(delivery) != nil {
		return provider.ErrInvalid
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(delivery.Body))
	if err != nil {
		return provider.ErrInvalid
	}
	request.Header.Set("Authorization", "Bearer "+p.token)
	request.Header.Set("Content-Type", ContentType)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Idempotency-Key", delivery.DeliveryID)
	digest := sha256.Sum256(delivery.Body)
	request.Header.Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":")
	request.Header.Set("User-Agent", "openfield-relay-operations-notification/1")
	response, err := p.client.Do(request)
	if err != nil {
		return provider.ErrUnavailable
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maximumResponseBody+1))
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return provider.ErrRejected
	}
	return nil
}

func (p *HTTPSPublisher) CloseIdleConnections() {
	if p != nil && p.client != nil {
		p.client.CloseIdleConnections()
	}
}

func parseEndpoint(raw string) (*url.URL, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return nil, errors.New("Relay operations notification endpoint must be an exact HTTPS URL")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Opaque != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("Relay operations notification endpoint must be HTTPS without userinfo, query, or fragment")
	}
	if parsed.Path == "" {
		parsed.Path = "/"
	}
	return parsed, nil
}

func readToken(path string) (string, error) {
	data, err := readRegularFile(path, maximumTokenBytes+1, true)
	if err != nil {
		return "", errors.New("Relay operations notification token file is invalid")
	}
	if bytes.HasSuffix(data, []byte{'\n'}) {
		data = data[:len(data)-1]
	}
	if len(data) < minimumTokenBytes || len(data) > maximumTokenBytes {
		return "", fmt.Errorf("Relay operations notification token must contain %d to %d bytes", minimumTokenBytes, maximumTokenBytes)
	}
	padding := false
	for _, value := range data {
		if value == '=' {
			padding = true
			continue
		}
		if padding || !tokenByte(value) {
			return "", errors.New("Relay operations notification token must use the RFC 6750 bearer-token alphabet")
		}
	}
	return string(data), nil
}

func tokenByte(value byte) bool {
	return value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z' || value >= '0' && value <= '9' ||
		value == '-' || value == '.' || value == '_' || value == '~' || value == '+' || value == '/'
}

func readRegularFile(path string, limit int64, private bool) ([]byte, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("path must be a non-empty clean absolute path")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit || private && !privateFileInfo(info) {
		return nil, errors.New("file must be a bounded regular file with the required permissions")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("file cannot be opened")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) || private && !privateFileInfo(opened) {
		return nil, errors.New("file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("file cannot be read within its size limit")
	}
	return data, nil
}
