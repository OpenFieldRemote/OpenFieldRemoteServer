package securitynotify

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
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

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

func TestHTTPSPublisherSendsExactBodyAndNeverFollowsRedirects(t *testing.T) {
	root := t.TempDir()
	token := strings.Repeat("T", 48)
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"format":"openfield-security-event-batch","version":1}`)
	batchID := "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(bytesOf(0x7a, sha256.Size))
	received := make(chan []byte, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		data, _ := io.ReadAll(request.Body)
		digest := sha256.Sum256(data)
		if request.Method != http.MethodPost || request.Header.Get("Authorization") != "Bearer "+token ||
			request.Header.Get("Content-Type") != ContentType || request.Header.Get("Idempotency-Key") != batchID ||
			request.Header.Get("Content-Digest") != "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":" {
			t.Errorf("unexpected request method=%s headers=%v", request.Method, request.Header)
			response.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- data
		response.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	publisher, err := NewHTTPSPublisher(server.URL+"/security", tokenPath, writeServerCA(t, root, server))
	if err != nil || len(publisher.EndpointID()) != 64 {
		t.Fatalf("publisher=%+v err=%v", publisher, err)
	}
	defer publisher.CloseIdleConnections()
	if err := deliverTestBatch(publisher, body, batchID); err != nil {
		t.Fatal(err)
	}
	if posted := <-received; string(posted) != string(body) {
		t.Fatalf("posted=%s", posted)
	}

	var redirected atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Add(1) }))
	defer target.Close()
	redirector := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Location", target.URL)
		response.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()
	redirectPublisher, err := NewHTTPSPublisher(redirector.URL, tokenPath, writeServerCA(t, root, redirector))
	if err != nil {
		t.Fatal(err)
	}
	defer redirectPublisher.CloseIdleConnections()
	if err := deliverTestBatch(redirectPublisher, body, batchID); !errorsIs(err, ErrReceiverRejected) {
		t.Fatalf("redirect err=%v", err)
	}
	if redirected.Load() != 0 {
		t.Fatal("publisher followed redirect")
	}
}

func TestHTTPSPublisherRejectsUnsafeConfigurationAndKeepsFailuresOpaque(t *testing.T) {
	root := t.TempDir()
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte(strings.Repeat("A", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"", " http://example.test", "http://example.test", "https://user@example.test", "https://example.test/path?q=1", "https://example.test/#fragment"} {
		if _, err := NewHTTPSPublisher(endpoint, tokenPath, ""); err == nil {
			t.Fatalf("unsafe endpoint %q passed", endpoint)
		}
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tokenPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := NewHTTPSPublisher("https://example.test", tokenPath, ""); err == nil {
			t.Fatal("public token file passed")
		}
		if err := os.Chmod(tokenPath, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusInternalServerError)
		_, _ = response.Write([]byte("receiver-secret-body"))
	}))
	defer server.Close()
	publisher, err := NewHTTPSPublisher(server.URL, tokenPath, writeServerCA(t, root, server))
	if err != nil {
		t.Fatal(err)
	}
	batchID := "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(bytesOf(1, sha256.Size))
	if err := deliverTestBatch(publisher, []byte(`{}`), batchID); err == nil || err.Error() != ErrReceiverRejected.Error() || strings.Contains(err.Error(), "receiver-secret-body") {
		t.Fatalf("receiver failure=%v", err)
	}
	closed := httptest.NewTLSServer(http.NotFoundHandler())
	privateEndpoint := closed.URL + "/private-deployment-path"
	closed.Close()
	opaque, err := NewHTTPSPublisher(privateEndpoint, tokenPath, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := deliverTestBatch(opaque, []byte(`{}`), batchID); err == nil || err.Error() != ErrTransport.Error() || strings.Contains(err.Error(), privateEndpoint) {
		t.Fatalf("transport failure=%v", err)
	}
}

func writeServerCA(t *testing.T, root string, server *httptest.Server) string {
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

func bytesOf(value byte, size int) []byte {
	result := make([]byte, size)
	for index := range result {
		result[index] = value
	}
	return result
}

func errorsIs(err, target error) bool { return err != nil && err.Error() == target.Error() }

func deliverTestBatch(publisher *HTTPSPublisher, body []byte, batchID string) error {
	return publisher.Deliver(context.Background(), provider.NotificationDelivery{
		SchemaVersion: provider.SchemaVersion, DeliveryID: batchID,
		ContentType: provider.NotificationContentType, Body: append([]byte(nil), body...),
	})
}
