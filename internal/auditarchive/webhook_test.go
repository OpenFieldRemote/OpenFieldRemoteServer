package auditarchive

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

func TestHTTPSCheckpointPublisherSendsExactSignedBodyWithoutRedirects(t *testing.T) {
	root := t.TempDir()
	privatePath, trustPath := filepath.Join(root, "signing.json"), filepath.Join(root, "trust.json")
	now := time.Date(2026, 7, 24, 16, 0, 0, 0, time.UTC)
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, trustPath, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	head := strings.Repeat("a", 64)
	body, err := auditexport.EncodeArchiveCheckpoint("default", 7, head, signer.KeyID(), now, signer)
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("T", 48)
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	received := make(chan []byte, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.Header.Get("Authorization") != "Bearer "+token ||
			request.Header.Get("Content-Type") != CheckpointContentType || request.Header.Get("Idempotency-Key") != head ||
			!strings.HasPrefix(request.Header.Get("Content-Digest"), "sha-256=:") {
			t.Errorf("unexpected checkpoint request method=%s headers=%v", request.Method, request.Header)
			response.WriteHeader(http.StatusBadRequest)
			return
		}
		data, readErr := io.ReadAll(request.Body)
		if readErr != nil {
			t.Error(readErr)
		}
		if _, verifyErr := auditexport.VerifyWithTrust(data, "", []auditexport.TrustKey{trust}); verifyErr != nil {
			t.Errorf("verify posted checkpoint: %v", verifyErr)
		}
		received <- data
		response.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	caPath := writeTLSServerCA(t, root, server)
	publisher, err := NewHTTPSCheckpointPublisher(server.URL+"/v1/checkpoints", tokenPath, caPath)
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.CloseIdleConnections()
	if err := publisher.Publish(context.Background(), body, head); err != nil {
		t.Fatal(err)
	}
	if posted := <-received; string(posted) != string(body) {
		t.Fatal("publisher changed the signed checkpoint bytes")
	}

	var redirected atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Add(1) }))
	defer target.Close()
	redirector := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		http.Redirect(response, &http.Request{}, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()
	redirectCA := writeTLSServerCA(t, root, redirector)
	redirectPublisher, err := NewHTTPSCheckpointPublisher(redirector.URL, tokenPath, redirectCA)
	if err != nil {
		t.Fatal(err)
	}
	defer redirectPublisher.CloseIdleConnections()
	if err := redirectPublisher.Publish(context.Background(), body, head); err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatalf("redirect err=%v", err)
	}
	if redirected.Load() != 0 {
		t.Fatal("checkpoint publisher followed a redirect and exposed its credential")
	}
}

func TestHTTPSCheckpointPublisherRejectsUnsafeConfigurationAndOpaqueFailures(t *testing.T) {
	root := t.TempDir()
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte(strings.Repeat("A", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"", " http://example.test", "http://example.test", "https://user@example.test", "https://example.test/path?q=1", "https://example.test/#fragment"} {
		if _, err := NewHTTPSCheckpointPublisher(endpoint, tokenPath, ""); err == nil {
			t.Fatalf("unsafe endpoint %q passed", endpoint)
		}
	}
	shortPath := filepath.Join(root, "short-token")
	if err := os.WriteFile(shortPath, []byte("too-short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHTTPSCheckpointPublisher("https://example.test", shortPath, ""); err == nil {
		t.Fatal("short token passed")
	}
	badPath := filepath.Join(root, "bad-token")
	if err := os.WriteFile(badPath, []byte(strings.Repeat("A", 32)+"\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHTTPSCheckpointPublisher("https://example.test", badPath, ""); err == nil {
		t.Fatal("multi-line token passed")
	}
	badPaddingPath := filepath.Join(root, "bad-padding-token")
	if err := os.WriteFile(badPaddingPath, []byte(strings.Repeat("A", 32)+"=A"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHTTPSCheckpointPublisher("https://example.test", badPaddingPath, ""); err == nil {
		t.Fatal("non-trailing bearer token padding passed")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tokenPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := NewHTTPSCheckpointPublisher("https://example.test", tokenPath, ""); err == nil {
			t.Fatal("public token file passed")
		}
		if err := os.Chmod(tokenPath, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	secretBody := "must-not-appear-in-error"
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusInternalServerError)
		_, _ = response.Write([]byte(secretBody))
	}))
	defer server.Close()
	caPath := writeTLSServerCA(t, root, server)
	publisher, err := NewHTTPSCheckpointPublisher(server.URL, tokenPath, caPath)
	if err != nil {
		t.Fatal(err)
	}
	err = publisher.Publish(context.Background(), []byte(`{"checkpoint":true}`), strings.Repeat("b", 64))
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") || strings.Contains(err.Error(), secretBody) {
		t.Fatalf("opaque endpoint err=%v", err)
	}

	closed := httptest.NewTLSServer(http.NotFoundHandler())
	privateEndpoint := closed.URL + "/deployment-private-path"
	closed.Close()
	opaquePublisher, err := NewHTTPSCheckpointPublisher(privateEndpoint, tokenPath, "")
	if err != nil {
		t.Fatal(err)
	}
	err = opaquePublisher.Publish(context.Background(), []byte(`{"checkpoint":true}`), strings.Repeat("c", 64))
	if err == nil || err.Error() != "audit checkpoint request failed" || strings.Contains(err.Error(), privateEndpoint) {
		t.Fatalf("network failure exposed endpoint: %v", err)
	}
}

func writeTLSServerCA(t *testing.T, root string, server *httptest.Server) string {
	t.Helper()
	certificate, err := x509.ParseCertificate(server.Certificate().Raw)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "ca-"+strings.ReplaceAll(server.Listener.Addr().String(), ":", "-")+".pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}
