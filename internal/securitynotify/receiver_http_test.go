package securitynotify

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHTTPReceiverAuthenticatesValidatesAndDeduplicates(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("R", 48)
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenReceiverStore(filepath.Join(root, "receiver.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	receiver, err := NewHTTPReceiver(store, tokenPath)
	if err != nil {
		t.Fatal(err)
	}
	batch, body := receiverBatchFixture(t, bytesOf(0x44, 32), "owner", 1, time.Date(2032, 7, 27, 10, 0, 0, 0, time.UTC))

	request := func(method, path, authorization string, payload []byte) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewReader(payload))
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		if payload != nil {
			req.Header.Set("Content-Type", ContentType)
			req.Header.Set("Content-Digest", receiverContentDigest(payload))
			req.Header.Set("Idempotency-Key", batch.BatchID)
		}
		response := httptest.NewRecorder()
		receiver.ServeHTTP(response, req)
		return response
	}
	if response := request(http.MethodPost, ReceiverPath, "", body); response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), token) {
		t.Fatalf("unauthorized status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPost, ReceiverPath, "Bearer "+token, body); response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("accepted status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodPost, ReceiverPath, "Bearer "+token, body); response.Code != http.StatusNoContent {
		t.Fatalf("duplicate status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(http.MethodGet, ReceiverHealthPath, "", nil); response.Code != http.StatusOK ||
		strings.Contains(response.Body.String(), batch.BatchID) || strings.Contains(response.Body.String(), batch.InstanceRef) || strings.Contains(response.Body.String(), "acceptedBatches") {
		t.Fatalf("health status=%d body=%s", response.Code, response.Body.String())
	}
	duplicateHeader := httptest.NewRequest(http.MethodPost, ReceiverPath, bytes.NewReader(body))
	duplicateHeader.Header.Set("Authorization", "Bearer "+token)
	duplicateHeader.Header.Set("Content-Type", ContentType)
	duplicateHeader.Header.Add("Content-Digest", receiverContentDigest(body))
	duplicateHeader.Header.Add("Content-Digest", receiverContentDigest(body))
	duplicateHeader.Header.Set("Idempotency-Key", batch.BatchID)
	duplicateResponse := httptest.NewRecorder()
	receiver.ServeHTTP(duplicateResponse, duplicateHeader)
	if duplicateResponse.Code != http.StatusBadRequest {
		t.Fatalf("duplicate digest status=%d", duplicateResponse.Code)
	}
	encoded := httptest.NewRequest(http.MethodPost, ReceiverPath, bytes.NewReader(body))
	encoded.Header.Set("Authorization", "Bearer "+token)
	encoded.Header.Set("Content-Type", ContentType)
	encoded.Header.Set("Content-Digest", receiverContentDigest(body))
	encoded.Header.Set("Idempotency-Key", batch.BatchID)
	encoded.Header.Set("Content-Encoding", "gzip")
	encodedResponse := httptest.NewRecorder()
	receiver.ServeHTTP(encodedResponse, encoded)
	if encodedResponse.Code != http.StatusBadRequest {
		t.Fatalf("content encoding status=%d", encodedResponse.Code)
	}
	for _, path := range []string{ReceiverPath + "?token=x", ReceiverPath + "/extra", "/missing"} {
		if response := request(http.MethodPost, path, "Bearer "+token, body); response.Code == http.StatusNoContent {
			t.Fatalf("invalid path %q passed", path)
		}
	}
	state, err := store.State(context.Background())
	if err != nil || state.AcceptedBatches != 1 || state.AcceptedEvents != 1 {
		t.Fatalf("state=%+v err=%v", state, err)
	}
}

func TestHTTPReceiverConcurrentDuplicateIsStoredOnce(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("S", 48)
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenReceiverStore(filepath.Join(root, "receiver.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	receiver, err := NewHTTPReceiver(store, tokenPath)
	if err != nil {
		t.Fatal(err)
	}
	batch, body := receiverBatchFixture(t, bytesOf(0x45, 32), "owner", 1, time.Date(2032, 7, 27, 10, 0, 0, 0, time.UTC))
	var wait sync.WaitGroup
	statuses := make(chan int, 8)
	for index := 0; index < 8; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			request := httptest.NewRequest(http.MethodPost, ReceiverPath, bytes.NewReader(body))
			request.Header.Set("Authorization", "Bearer "+token)
			request.Header.Set("Content-Type", ContentType)
			request.Header.Set("Content-Digest", receiverContentDigest(body))
			request.Header.Set("Idempotency-Key", batch.BatchID)
			response := httptest.NewRecorder()
			receiver.ServeHTTP(response, request)
			statuses <- response.Code
		}()
	}
	wait.Wait()
	close(statuses)
	for status := range statuses {
		if status != http.StatusNoContent && status != http.StatusServiceUnavailable {
			t.Fatalf("status=%d", status)
		}
	}
	state, err := store.State(context.Background())
	if err != nil || state.AcceptedBatches != 1 || state.AcceptedEvents != 1 {
		t.Fatalf("state=%+v err=%v", state, err)
	}
}
