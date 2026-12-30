package auditarchive

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

type checkpointReceiverFixture struct {
	directory string
	signer    *auditexport.Signer
	trust     auditexport.TrustKey
	now       time.Time
}

func newCheckpointReceiverFixture(t *testing.T) checkpointReceiverFixture {
	t.Helper()
	root := t.TempDir()
	keyDirectory := filepath.Join(root, "keys")
	if err := os.Mkdir(keyDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 24, 20, 0, 0, 0, time.UTC)
	privatePath, trustPath := filepath.Join(keyDirectory, "signing.json"), filepath.Join(keyDirectory, "trust.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, trustPath, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	return checkpointReceiverFixture{
		directory: filepath.Join(root, "receiver"), signer: signer, trust: trust, now: now,
	}
}

func encodeReceiverCheckpoint(t *testing.T, signer *auditexport.Signer, instance string, sequence int64, headByte byte, at time.Time) ([]byte, string, string) {
	t.Helper()
	head := strings.Repeat(string(headByte), 64)
	body, err := auditexport.EncodeArchiveCheckpoint(instance, sequence, head, signer.KeyID(), at, signer)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	contentDigest := "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
	return body, head, contentDigest
}

func TestCheckpointReceiverStoreIsMonotonicIdempotentAndRestartSafe(t *testing.T) {
	fixture := newCheckpointReceiverFixture(t)
	clock := fixture.now
	store, err := OpenCheckpointReceiverStore(fixture.directory, "default", []auditexport.TrustKey{fixture.trust}, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if state := store.State(); state.AcceptedCount != 0 || state.LastSequence != 0 || state.InstanceID != "default" {
		t.Fatalf("initial state=%+v", state)
	}
	if _, err := OpenCheckpointReceiverStore(fixture.directory, "default", []auditexport.TrustKey{fixture.trust}, nil); err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("second writer lock err=%v", err)
	}

	first, firstHead, firstDigest := encodeReceiverCheckpoint(t, fixture.signer, "default", 7, 'a', clock)
	state, duplicate, err := store.Accept(first, firstDigest, firstHead)
	if err != nil || duplicate || state.AcceptedCount != 1 || state.LastSequence != 7 || state.LastHeadSHA256 != firstHead {
		t.Fatalf("first accept state=%+v duplicate=%t err=%v", state, duplicate, err)
	}
	firstEnvelope, err := os.ReadFile(filepath.Join(fixture.directory, state.LastEnvelopeFile))
	if err != nil || !bytes.Equal(firstEnvelope, first) {
		t.Fatalf("retained first envelope changed err=%v", err)
	}

	clock = clock.Add(time.Minute)
	duplicateBody, _, duplicateDigest := encodeReceiverCheckpoint(t, fixture.signer, "default", 7, 'a', clock)
	if bytes.Equal(duplicateBody, first) {
		t.Fatal("test duplicate did not vary its signed generatedAt")
	}
	state, duplicate, err = store.Accept(duplicateBody, duplicateDigest, firstHead)
	if err != nil || !duplicate || state.AcceptedCount != 1 {
		t.Fatalf("idempotent repeat state=%+v duplicate=%t err=%v", state, duplicate, err)
	}
	retained, err := os.ReadFile(filepath.Join(fixture.directory, state.LastEnvelopeFile))
	if err != nil || !bytes.Equal(retained, first) {
		t.Fatal("idempotent repeat overwrote the first exact envelope")
	}

	clock = clock.Add(time.Minute)
	second, secondHead, secondDigest := encodeReceiverCheckpoint(t, fixture.signer, "default", 12, 'b', clock)
	state, duplicate, err = store.Accept(second, secondDigest, secondHead)
	if err != nil || duplicate || state.AcceptedCount != 2 || state.LastSequence != 12 || state.LastHeadSHA256 != secondHead {
		t.Fatalf("second accept state=%+v duplicate=%t err=%v", state, duplicate, err)
	}
	if _, _, err := store.Accept(first, firstDigest, firstHead); !errors.Is(err, ErrCheckpointReceiverConflict) {
		t.Fatalf("rollback err=%v", err)
	}
	fork, forkHead, forkDigest := encodeReceiverCheckpoint(t, fixture.signer, "default", 12, 'c', clock)
	if _, _, err := store.Accept(fork, forkDigest, forkHead); !errors.Is(err, ErrCheckpointReceiverConflict) {
		t.Fatalf("same-sequence fork err=%v", err)
	}
	reused, _, reusedDigest := encodeReceiverCheckpoint(t, fixture.signer, "default", 13, 'b', clock)
	if _, _, err := store.Accept(reused, reusedDigest, secondHead); !errors.Is(err, ErrCheckpointReceiverConflict) {
		t.Fatalf("reused head err=%v", err)
	}
	otherInstance, otherHead, otherDigest := encodeReceiverCheckpoint(t, fixture.signer, "other", 13, 'd', clock)
	if _, _, err := store.Accept(otherInstance, otherDigest, otherHead); !errors.Is(err, ErrCheckpointReceiverRejected) {
		t.Fatalf("other instance err=%v", err)
	}
	if _, _, err := store.Accept(second, "sha-256=:invalid:", secondHead); !errors.Is(err, ErrCheckpointReceiverInvalid) {
		t.Fatalf("invalid content digest err=%v", err)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenCheckpointReceiverStore(fixture.directory, "default", []auditexport.TrustKey{fixture.trust}, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if got := reopened.State(); got.AcceptedCount != 2 || got.LastSequence != 12 || got.LastHeadSHA256 != secondHead {
		t.Fatalf("restarted state=%+v", got)
	}
}

func TestCheckpointReceiverStoreRecoversDurableOrphanAndDetectsHistoryLoss(t *testing.T) {
	fixture := newCheckpointReceiverFixture(t)
	store, err := OpenCheckpointReceiverStore(fixture.directory, "default", []auditexport.TrustKey{fixture.trust}, func() time.Time { return fixture.now })
	if err != nil {
		t.Fatal(err)
	}
	first, firstHead, firstDigest := encodeReceiverCheckpoint(t, fixture.signer, "default", 3, '1', fixture.now)
	firstState, _, err := store.Accept(first, firstDigest, firstHead)
	if err != nil {
		t.Fatal(err)
	}
	second, secondHead, _ := encodeReceiverCheckpoint(t, fixture.signer, "default", 9, '2', fixture.now.Add(time.Minute))
	secondFilename, err := checkpointReceiverFilename(9, secondHead)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeExclusiveFile(filepath.Join(fixture.directory, secondFilename), second); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixture.directory, ".receiver-state.next"), []byte("stale candidate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	recovered, err := OpenCheckpointReceiverStore(fixture.directory, "default", []auditexport.TrustKey{fixture.trust}, func() time.Time { return fixture.now.Add(2 * time.Minute) })
	if err != nil {
		t.Fatal(err)
	}
	state := recovered.State()
	if state.AcceptedCount != 2 || state.LastSequence != 9 || state.LastHeadSHA256 != secondHead || state.LastEnvelopeFile != secondFilename {
		t.Fatalf("recovered state=%+v", state)
	}
	if _, err := os.Lstat(filepath.Join(fixture.directory, ".receiver-state.next")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale candidate remains err=%v", err)
	}
	if err := recovered.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixture.directory, ".receiver-state.next"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenCheckpointReceiverStore(fixture.directory, "default", []auditexport.TrustKey{fixture.trust}, nil)
	if err != nil {
		t.Fatalf("recover zero-length state candidate: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(fixture.directory, ".receiver-state.next")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("zero-length state candidate remains err=%v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(fixture.directory, firstState.LastEnvelopeFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCheckpointReceiverStore(fixture.directory, "default", []auditexport.TrustKey{fixture.trust}, nil); err == nil || !strings.Contains(err.Error(), "missing a retained envelope") {
		t.Fatalf("history loss err=%v", err)
	}
}

func TestCheckpointReceiverStoreRejectsWrongTrustUnexpectedFilesAndUnsafePermissions(t *testing.T) {
	fixture := newCheckpointReceiverFixture(t)
	if _, err := OpenCheckpointReceiverStore(fixture.directory, "default", []auditexport.TrustKey{{
		Format: auditexport.TrustKeyFormat, Version: auditexport.SigningKeyVersion,
		Algorithm: auditexport.SignatureAlgorithm, KeyID: fixture.trust.KeyID,
		CreatedAt: fixture.trust.CreatedAt, PublicKey: fixture.trust.PublicKey,
	}}, nil); err == nil {
		t.Fatal("unparsed trust key struct passed")
	}
	store, err := OpenCheckpointReceiverStore(fixture.directory, "default", []auditexport.TrustKey{fixture.trust}, nil)
	if err != nil {
		t.Fatal(err)
	}

	otherRoot := t.TempDir()
	otherPrivate, otherTrustPath := filepath.Join(otherRoot, "private.json"), filepath.Join(otherRoot, "trust.json")
	otherTrust, err := auditexport.GenerateSigningKeyPair(otherPrivate, otherTrustPath, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := auditexport.LoadSigner(otherPrivate)
	if err != nil {
		t.Fatal(err)
	}
	body, head, digest := encodeReceiverCheckpoint(t, otherSigner, "default", 1, 'e', fixture.now)
	if _, _, err := store.Accept(body, digest, head); !errors.Is(err, ErrCheckpointReceiverRejected) {
		t.Fatalf("untrusted signer err=%v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(fixture.directory, "unexpected.txt"), []byte("unexpected"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCheckpointReceiverStore(fixture.directory, "default", []auditexport.TrustKey{fixture.trust, otherTrust}, nil); err == nil || !strings.Contains(err.Error(), "unexpected entry") {
		t.Fatalf("unexpected file err=%v", err)
	}
	if err := os.Remove(filepath.Join(fixture.directory, "unexpected.txt")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(fixture.directory, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenCheckpointReceiverStore(fixture.directory, "default", []auditexport.TrustKey{fixture.trust}, nil); err == nil {
			t.Fatal("public receiver directory passed")
		}
	}
}

func TestCheckpointReceiverStoreRejectsSymlinkLock(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic-link creation requires privileges on some Windows hosts")
	}
	fixture := newCheckpointReceiverFixture(t)
	store, err := OpenCheckpointReceiverStore(fixture.directory, "default", []auditexport.TrustKey{fixture.trust}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(fixture.directory, CheckpointReceiverLockFilename)
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	targetPath := filepath.Join(filepath.Dir(fixture.directory), "lock-target")
	if err := os.WriteFile(targetPath, []byte("must-not-change"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetPath, lockPath); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCheckpointReceiverStore(fixture.directory, "default", []auditexport.TrustKey{fixture.trust}, nil); err == nil || !strings.Contains(err.Error(), "private empty regular file") {
		t.Fatalf("symlink lock err=%v", err)
	}
	contents, err := os.ReadFile(targetPath)
	if err != nil || string(contents) != "must-not-change" {
		t.Fatalf("lock target changed contents=%q err=%v", contents, err)
	}
}

func TestCheckpointReceiverHTTPContractIsStrictAndPrivacyMinimum(t *testing.T) {
	fixture := newCheckpointReceiverFixture(t)
	store, err := OpenCheckpointReceiverStore(fixture.directory, "default", []auditexport.TrustKey{fixture.trust}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	token := strings.Repeat("receiver-token-", 3)
	tokenPath := filepath.Join(filepath.Dir(fixture.directory), "receiver-token")
	if err := os.WriteFile(tokenPath, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	receiver, err := NewCheckpointReceiver(store, tokenPath)
	if err != nil {
		t.Fatal(err)
	}
	body, head, digest := encodeReceiverCheckpoint(t, fixture.signer, "default", 5, 'f', fixture.now)
	newRequest := func(method, path string, payload []byte) *http.Request {
		t.Helper()
		req := httptest.NewRequest(method, "https://receiver.test"+path, bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", CheckpointContentType)
		req.Header.Set("Content-Digest", digest)
		req.Header.Set("Idempotency-Key", head)
		return req
	}
	request := func(method, path, authorization, contentType, contentDigest, idempotency string, payload []byte) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "https://receiver.test"+path, bytes.NewReader(payload))
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if contentDigest != "" {
			req.Header.Set("Content-Digest", contentDigest)
		}
		if idempotency != "" {
			req.Header.Set("Idempotency-Key", idempotency)
		}
		response := httptest.NewRecorder()
		receiver.ServeHTTP(response, req)
		return response
	}
	health := request(http.MethodGet, CheckpointReceiverHealthPath, "", "", "", "", nil)
	if health.Code != http.StatusOK || strings.Contains(health.Body.String(), "default") || strings.Contains(health.Body.String(), "head") ||
		strings.Contains(health.Body.String(), fixture.directory) {
		t.Fatalf("health status=%d body=%s", health.Code, health.Body.String())
	}
	for index := 0; index < cap(receiver.active); index++ {
		receiver.active <- struct{}{}
	}
	busy := httptest.NewRecorder()
	receiver.ServeHTTP(busy, newRequest(http.MethodPost, CheckpointReceiverPath, body))
	if busy.Code != http.StatusServiceUnavailable || busy.Body.String() != "{\"code\":\"receiver_busy\"}\n" {
		t.Fatalf("busy status=%d body=%q", busy.Code, busy.Body.String())
	}
	for index := 0; index < cap(receiver.active); index++ {
		<-receiver.active
	}
	valid := request(http.MethodPost, CheckpointReceiverPath, "Bearer "+token, CheckpointContentType, digest, head, body)
	if valid.Code != http.StatusNoContent || valid.Body.Len() != 0 {
		t.Fatalf("valid status=%d body=%s", valid.Code, valid.Body.String())
	}
	duplicate := request(http.MethodPost, CheckpointReceiverPath, "Bearer "+token, CheckpointContentType, digest, head, body)
	if duplicate.Code != http.StatusNoContent || store.State().AcceptedCount != 1 {
		t.Fatalf("duplicate status=%d state=%+v", duplicate.Code, store.State())
	}

	for _, test := range []struct {
		name, method, path, authorization, contentType, contentDigest, idempotency string
		payload                                                                    []byte
		status                                                                     int
	}{
		{"query", http.MethodPost, CheckpointReceiverPath + "?debug=1", "Bearer " + token, CheckpointContentType, digest, head, body, http.StatusBadRequest},
		{"method", http.MethodPut, CheckpointReceiverPath, "Bearer " + token, CheckpointContentType, digest, head, body, http.StatusMethodNotAllowed},
		{"path", http.MethodPost, "/v1/other", "Bearer " + token, CheckpointContentType, digest, head, body, http.StatusNotFound},
		{"missing auth", http.MethodPost, CheckpointReceiverPath, "", CheckpointContentType, digest, head, body, http.StatusUnauthorized},
		{"wrong auth", http.MethodPost, CheckpointReceiverPath, "Bearer " + strings.Repeat("wrong-token-", 4), CheckpointContentType, digest, head, body, http.StatusUnauthorized},
		{"content type", http.MethodPost, CheckpointReceiverPath, "Bearer " + token, "application/json", digest, head, body, http.StatusBadRequest},
		{"digest", http.MethodPost, CheckpointReceiverPath, "Bearer " + token, CheckpointContentType, "sha-256=:invalid:", head, body, http.StatusBadRequest},
		{"idempotency", http.MethodPost, CheckpointReceiverPath, "Bearer " + token, CheckpointContentType, digest, strings.Repeat("0", 64), body, http.StatusConflict},
		{"empty", http.MethodPost, CheckpointReceiverPath, "Bearer " + token, CheckpointContentType, digest, head, nil, http.StatusBadRequest},
		{"oversize", http.MethodPost, CheckpointReceiverPath, "Bearer " + token, CheckpointContentType, digest, head, bytes.Repeat([]byte("x"), maxCheckpointRequestBytes+1), http.StatusBadRequest},
	} {
		got := request(test.method, test.path, test.authorization, test.contentType, test.contentDigest, test.idempotency, test.payload)
		if got.Code != test.status || strings.Contains(got.Body.String(), token) || strings.Contains(got.Body.String(), fixture.directory) {
			t.Errorf("%s status=%d want=%d body=%s", test.name, got.Code, test.status, got.Body.String())
		}
	}
	for _, test := range []struct {
		name   string
		mutate func(*http.Request)
		status int
	}{
		{"duplicate authorization", func(req *http.Request) { req.Header.Add("Authorization", "Bearer "+token) }, http.StatusUnauthorized},
		{"duplicate content type", func(req *http.Request) { req.Header.Add("Content-Type", CheckpointContentType) }, http.StatusBadRequest},
		{"duplicate digest", func(req *http.Request) { req.Header.Add("Content-Digest", digest) }, http.StatusBadRequest},
		{"duplicate idempotency", func(req *http.Request) { req.Header.Add("Idempotency-Key", head) }, http.StatusBadRequest},
		{"empty content encoding", func(req *http.Request) { req.Header["Content-Encoding"] = []string{""} }, http.StatusBadRequest},
		{"encoded raw path", func(req *http.Request) { req.URL.RawPath = "/v1/%63heckpoints" }, http.StatusBadRequest},
	} {
		req := newRequest(http.MethodPost, CheckpointReceiverPath, body)
		test.mutate(req)
		response := httptest.NewRecorder()
		receiver.ServeHTTP(response, req)
		if response.Code != test.status {
			t.Errorf("%s status=%d want=%d body=%s", test.name, response.Code, test.status, response.Body.String())
		}
	}

	second, secondHead, secondDigest := encodeReceiverCheckpoint(t, fixture.signer, "default", 8, '8', fixture.now.Add(time.Minute))
	if got := request(http.MethodPost, CheckpointReceiverPath, "Bearer "+token, CheckpointContentType, secondDigest, secondHead, second); got.Code != http.StatusNoContent {
		t.Fatalf("second status=%d body=%s", got.Code, got.Body.String())
	}
	rollback := request(http.MethodPost, CheckpointReceiverPath, "Bearer "+token, CheckpointContentType, digest, head, body)
	if rollback.Code != http.StatusConflict || rollback.Body.String() != "{\"code\":\"checkpoint_rejected\"}\n" {
		t.Fatalf("rollback status=%d body=%q", rollback.Code, rollback.Body.String())
	}

	encoded, err := json.Marshal(store.State())
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{token, fixture.directory, string(body), "Authorization", "remoteIp"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("receiver state leaked %q: %s", forbidden, encoded)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	third, thirdHead, thirdDigest := encodeReceiverCheckpoint(t, fixture.signer, "default", 9, '9', fixture.now.Add(2*time.Minute))
	closed := request(http.MethodPost, CheckpointReceiverPath, "Bearer "+token, CheckpointContentType, thirdDigest, thirdHead, third)
	if closed.Code != http.StatusServiceUnavailable || closed.Body.String() != "{\"code\":\"storage_unavailable\"}\n" {
		t.Fatalf("closed store status=%d body=%q", closed.Code, closed.Body.String())
	}
}
