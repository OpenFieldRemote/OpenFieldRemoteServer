package auditarchive

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

func TestArchiveReplicaHTTPContractUsesSeparateSecretAndFixedFailures(t *testing.T) {
	fixture := newCheckpointReceiverFixture(t)
	checkpointStore, err := OpenCheckpointReceiverStore(fixture.directory, "default", []auditexport.TrustKey{fixture.trust}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer checkpointStore.Close()
	replicaDirectory := filepath.Join(filepath.Dir(fixture.directory), "http-replica")
	replicaStore, err := OpenArchiveReplicaStore(replicaDirectory, "default", []auditexport.TrustKey{fixture.trust}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer replicaStore.Close()
	checkpointToken := strings.Repeat("checkpoint-http-token-", 2)
	replicaToken := strings.Repeat("archive-http-token-", 2)
	checkpointTokenPath := filepath.Join(filepath.Dir(fixture.directory), "checkpoint-http-token")
	replicaTokenPath := filepath.Join(filepath.Dir(fixture.directory), "archive-http-token")
	if err := os.WriteFile(checkpointTokenPath, []byte(checkpointToken), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(replicaTokenPath, []byte(replicaToken), 0o600); err != nil {
		t.Fatal(err)
	}
	receiver, err := NewCheckpointReceiver(checkpointStore, checkpointTokenPath)
	if err != nil {
		t.Fatal(err)
	}
	first, firstVerification, firstDigest := encodeArchiveReplicaSegment(t, fixture.signer, "default", 1, 2, "", "http-first", fixture.now)
	request := func(token, contentType, contentDigest, idempotency string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "https://receiver.test"+ArchiveReplicaReceiverPath, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Content-Digest", contentDigest)
		req.Header.Set("Idempotency-Key", idempotency)
		response := httptest.NewRecorder()
		receiver.ServeHTTP(response, req)
		return response
	}
	if disabled := request(replicaToken, ArchiveReplicaContentType, firstDigest, firstVerification.FileSHA256, first); disabled.Code != http.StatusNotFound {
		t.Fatalf("disabled archive endpoint status=%d body=%s", disabled.Code, disabled.Body.String())
	}
	if err := receiver.EnableArchiveReplica(replicaStore, replicaTokenPath); err != nil {
		t.Fatal(err)
	}
	if err := receiver.EnableArchiveReplica(replicaStore, replicaTokenPath); err == nil {
		t.Fatal("duplicate archive endpoint configuration passed")
	}
	for index := 0; index < cap(receiver.archiveActive); index++ {
		receiver.archiveActive <- struct{}{}
	}
	busy := request(replicaToken, ArchiveReplicaContentType, firstDigest, firstVerification.FileSHA256, first)
	if busy.Code != http.StatusServiceUnavailable || busy.Body.String() != "{\"code\":\"receiver_busy\"}\n" {
		t.Fatalf("busy status=%d body=%q", busy.Code, busy.Body.String())
	}
	for index := 0; index < cap(receiver.archiveActive); index++ {
		<-receiver.archiveActive
	}
	if wrongSecret := request(checkpointToken, ArchiveReplicaContentType, firstDigest, firstVerification.FileSHA256, first); wrongSecret.Code != http.StatusUnauthorized {
		t.Fatalf("checkpoint token reached archive endpoint status=%d", wrongSecret.Code)
	}
	valid := request(replicaToken, ArchiveReplicaContentType, firstDigest, firstVerification.FileSHA256, first)
	if valid.Code != http.StatusNoContent || valid.Body.Len() != 0 || replicaStore.State().SegmentCount != 1 {
		t.Fatalf("valid status=%d body=%q state=%+v", valid.Code, valid.Body.String(), replicaStore.State())
	}
	second, secondVerification, secondDigest := encodeArchiveReplicaSegment(t, fixture.signer, "default", 3, 1, firstVerification.FileSHA256, "http-second", fixture.now.Add(time.Minute))
	if got := request(replicaToken, ArchiveReplicaContentType, secondDigest, secondVerification.FileSHA256, second); got.Code != http.StatusNoContent {
		t.Fatalf("second status=%d body=%s", got.Code, got.Body.String())
	}
	if historical := request(replicaToken, ArchiveReplicaContentType, firstDigest, firstVerification.FileSHA256, first); historical.Code != http.StatusNoContent || replicaStore.State().SegmentCount != 2 {
		t.Fatalf("historical replay status=%d state=%+v", historical.Code, replicaStore.State())
	}

	for _, test := range []struct {
		name, token, contentType, digest, idempotency string
		body                                          []byte
		status                                        int
	}{
		{"missing token", "", ArchiveReplicaContentType, firstDigest, firstVerification.FileSHA256, first, http.StatusUnauthorized},
		{"content type", replicaToken, CheckpointContentType, firstDigest, firstVerification.FileSHA256, first, http.StatusBadRequest},
		{"digest", replicaToken, ArchiveReplicaContentType, "sha-256=:invalid:", firstVerification.FileSHA256, first, http.StatusBadRequest},
		{"idempotency", replicaToken, ArchiveReplicaContentType, firstDigest, strings.Repeat("0", 64), first, http.StatusConflict},
		{"empty", replicaToken, ArchiveReplicaContentType, firstDigest, firstVerification.FileSHA256, nil, http.StatusBadRequest},
	} {
		response := request(test.token, test.contentType, test.digest, test.idempotency, test.body)
		if response.Code != test.status || strings.Contains(response.Body.String(), replicaToken) ||
			strings.Contains(response.Body.String(), replicaDirectory) || strings.Contains(response.Body.String(), "replica-http") {
			t.Errorf("%s status=%d want=%d body=%s", test.name, response.Code, test.status, response.Body.String())
		}
	}
	other, otherVerification, otherDigest := encodeArchiveReplicaSegment(t, fixture.signer, "other", 4, 1, secondVerification.FileSHA256, "http-other", fixture.now.Add(2*time.Minute))
	otherResponse := request(replicaToken, ArchiveReplicaContentType, otherDigest, otherVerification.FileSHA256, other)
	if otherResponse.Code != http.StatusConflict || otherResponse.Body.String() != "{\"code\":\"archive_rejected\"}\n" {
		t.Fatalf("other instance status=%d body=%q", otherResponse.Code, otherResponse.Body.String())
	}
	if err := replicaStore.Close(); err != nil {
		t.Fatal(err)
	}
	third, thirdVerification, thirdDigest := encodeArchiveReplicaSegment(t, fixture.signer, "default", 4, 1, secondVerification.FileSHA256, "http-third", fixture.now.Add(3*time.Minute))
	closed := request(replicaToken, ArchiveReplicaContentType, thirdDigest, thirdVerification.FileSHA256, third)
	if closed.Code != http.StatusServiceUnavailable || closed.Body.String() != "{\"code\":\"storage_unavailable\"}\n" {
		t.Fatalf("closed store status=%d body=%q", closed.Code, closed.Body.String())
	}
}
