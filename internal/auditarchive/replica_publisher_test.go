package auditarchive

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestHTTPSArchiveReplicaPublisherSendsExactSegmentWithoutRedirects(t *testing.T) {
	fixture := newCheckpointReceiverFixture(t)
	body, verification, contentDigest := encodeArchiveReplicaSegment(t, fixture.signer, "default", 1, 2, "", "publisher", fixture.now)
	token := strings.Repeat("archive-replica-token-", 2)
	tokenPath := filepath.Join(filepath.Dir(fixture.directory), "replica-publisher-token")
	if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	received := make(chan []byte, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.Header.Get("Authorization") != "Bearer "+token ||
			request.Header.Get("Content-Type") != ArchiveReplicaContentType ||
			request.Header.Get("Idempotency-Key") != verification.FileSHA256 ||
			request.Header.Get("Content-Digest") != contentDigest {
			t.Errorf("unexpected archive replica request method=%s headers=%v", request.Method, request.Header)
			response.WriteHeader(http.StatusBadRequest)
			return
		}
		data, err := io.ReadAll(request.Body)
		if err != nil {
			t.Error(err)
		}
		received <- data
		response.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	caPath := writeTLSServerCA(t, filepath.Dir(fixture.directory), server)
	publisher, err := NewHTTPSArchiveReplicaPublisher(server.URL+ArchiveReplicaReceiverPath, tokenPath, caPath)
	if err != nil {
		t.Fatal(err)
	}
	defer publisher.CloseIdleConnections()
	if !validDigest(publisher.EndpointID()) {
		t.Fatalf("endpoint ID=%q", publisher.EndpointID())
	}
	if err := publisher.Publish(context.Background(), body, verification.FileSHA256); err != nil {
		t.Fatal(err)
	}
	if posted := <-received; string(posted) != string(body) {
		t.Fatal("publisher changed the signed archive segment bytes")
	}

	otherPath, err := NewHTTPSArchiveReplicaPublisher(server.URL+"/other", tokenPath, caPath)
	if err != nil {
		t.Fatal(err)
	}
	defer otherPath.CloseIdleConnections()
	if otherPath.EndpointID() == publisher.EndpointID() {
		t.Fatal("different exact endpoints shared an endpoint ID")
	}

	var redirected atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Add(1) }))
	defer target.Close()
	redirector := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		http.Redirect(response, &http.Request{}, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()
	redirectCA := writeTLSServerCA(t, filepath.Dir(fixture.directory), redirector)
	redirectPublisher, err := NewHTTPSArchiveReplicaPublisher(redirector.URL, tokenPath, redirectCA)
	if err != nil {
		t.Fatal(err)
	}
	defer redirectPublisher.CloseIdleConnections()
	if err := redirectPublisher.Publish(context.Background(), body, verification.FileSHA256); err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatalf("redirect err=%v", err)
	}
	if redirected.Load() != 0 {
		t.Fatal("archive replica publisher followed a redirect")
	}
}

func TestHTTPSArchiveReplicaPublisherRejectsUnsafeInputsAndOpaqueFailures(t *testing.T) {
	fixture := newCheckpointReceiverFixture(t)
	root := filepath.Dir(fixture.directory)
	tokenPath := filepath.Join(root, "replica-publisher-token")
	if err := os.WriteFile(tokenPath, []byte(strings.Repeat("R", 48)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"", " https://example.test", "http://example.test", "https://user@example.test", "https://example.test/path?q=1", "https://example.test/#fragment"} {
		if _, err := NewHTTPSArchiveReplicaPublisher(endpoint, tokenPath, ""); err == nil {
			t.Fatalf("unsafe endpoint %q passed", endpoint)
		}
	}
	body, verification, _ := encodeArchiveReplicaSegment(t, fixture.signer, "default", 1, 1, "", "opaque", fixture.now)
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusOK)
		_, _ = response.Write([]byte("private-response-body"))
	}))
	defer server.Close()
	caPath := writeTLSServerCA(t, root, server)
	publisher, err := NewHTTPSArchiveReplicaPublisher(server.URL, tokenPath, caPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := publisher.Publish(context.Background(), body, verification.FileSHA256); err == nil ||
		!strings.Contains(err.Error(), "HTTP 200") || strings.Contains(err.Error(), "private-response-body") {
		t.Fatalf("non-204 response err=%v", err)
	}
	if err := publisher.Publish(context.Background(), body, strings.Repeat("0", 64)); err == nil || strings.Contains(err.Error(), server.URL) {
		t.Fatalf("mismatched body digest err=%v", err)
	}

	closed := httptest.NewTLSServer(http.NotFoundHandler())
	privateEndpoint := closed.URL + "/private-replica-path"
	closed.Close()
	opaque, err := NewHTTPSArchiveReplicaPublisher(privateEndpoint, tokenPath, "")
	if err != nil {
		t.Fatal(err)
	}
	err = opaque.Publish(context.Background(), body, verification.FileSHA256)
	if err == nil || err.Error() != "audit archive replica request failed" || strings.Contains(err.Error(), privateEndpoint) {
		t.Fatalf("network error exposed endpoint err=%v", err)
	}
}
