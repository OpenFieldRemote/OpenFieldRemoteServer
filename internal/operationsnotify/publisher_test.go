package operationsnotify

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
	"strings"
	"sync/atomic"
	"testing"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

func TestOperationsHTTPSPublisherUsesIndependentWireAndNeverRedirects(t *testing.T) {
	root := t.TempDir()
	token := strings.Repeat("T", 48)
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"format":"openfield-relay-operations-event","version":1}`)
	deliveryID := "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(fixedBytes(7, sha256.Size))
	received := make(chan []byte, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		data, _ := io.ReadAll(request.Body)
		digest := sha256.Sum256(data)
		if request.Method != http.MethodPost || request.Header.Get("Authorization") != "Bearer "+token ||
			request.Header.Get("Content-Type") != provider.OperationsNotificationContentType ||
			request.Header.Get("Content-Type") == provider.NotificationContentType || request.Header.Get("Idempotency-Key") != deliveryID ||
			request.Header.Get("Content-Digest") != "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":" {
			t.Errorf("unexpected request method=%s headers=%v", request.Method, request.Header)
			response.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- data
		response.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	publisher, err := NewHTTPSPublisher(server.URL+"/operations", tokenPath, writeOperationsServerCA(t, root, server))
	if err != nil || len(publisher.EndpointID()) != 64 {
		t.Fatalf("publisher=%+v err=%v", publisher, err)
	}
	defer publisher.CloseIdleConnections()
	delivery := provider.OperationsNotificationDelivery{
		SchemaVersion: 1, DeliveryID: deliveryID, ContentType: provider.OperationsNotificationContentType, Body: body,
	}
	if err := publisher.DeliverOperations(context.Background(), delivery); err != nil {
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
	redirectPublisher, err := NewHTTPSPublisher(redirector.URL, tokenPath, writeOperationsServerCA(t, root, redirector))
	if err != nil {
		t.Fatal(err)
	}
	defer redirectPublisher.CloseIdleConnections()
	if err := redirectPublisher.DeliverOperations(context.Background(), delivery); err != provider.ErrRejected {
		t.Fatalf("redirect err=%v", err)
	}
	if redirected.Load() != 0 {
		t.Fatal("publisher followed redirect")
	}
}

func writeOperationsServerCA(t *testing.T, root string, server *httptest.Server) string {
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

func fixedBytes(value byte, count int) []byte {
	result := make([]byte, count)
	for index := range result {
		result[index] = value
	}
	return result
}
