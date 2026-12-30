package securitynotify

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestReceiverStorePersistsIdempotencyAndPinsOpaqueInstance(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(root, "security-events.db")
	now := time.Date(2032, 7, 27, 10, 0, 0, 0, time.UTC)
	receiver, err := OpenReceiverStore(databasePath, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	batch, body := receiverBatchFixture(t, bytesOf(0x41, 32), "owner", 1, now)
	digest := receiverContentDigest(body)
	state, duplicate, err := receiver.Accept(context.Background(), body, digest, batch.BatchID)
	if err != nil || duplicate || state.AcceptedBatches != 1 || state.AcceptedEvents != 1 || state.LastAcceptedAt == nil || !state.LastAcceptedAt.Equal(now) {
		t.Fatalf("state=%+v duplicate=%v err=%v", state, duplicate, err)
	}
	state, duplicate, err = receiver.Accept(context.Background(), body, digest, batch.BatchID)
	if err != nil || !duplicate || state.AcceptedBatches != 1 || state.AcceptedEvents != 1 {
		t.Fatalf("duplicate state=%+v duplicate=%v err=%v", state, duplicate, err)
	}
	receiver.maxBatches = 1
	nextBatch, nextBody := receiverBatchFixture(t, bytesOf(0x41, 32), "owner", 2, now.Add(time.Second))
	if _, _, err := receiver.Accept(context.Background(), nextBody, receiverContentDigest(nextBody), nextBatch.BatchID); !errors.Is(err, ErrReceiverStorage) {
		t.Fatalf("capacity err=%v", err)
	}
	receiver.maxBatches = maxReceiverBatches

	mutated := batch
	mutated.Events = append([]Event(nil), batch.Events...)
	mutated.Events[0].OccurredAt = mutated.Events[0].OccurredAt.Add(time.Second)
	mutatedBody, err := json.Marshal(mutated)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := receiver.Accept(context.Background(), mutatedBody, receiverContentDigest(mutatedBody), batch.BatchID); !errors.Is(err, ErrReceiverConflict) {
		t.Fatalf("same-ID conflict err=%v", err)
	}
	otherBatch, otherBody := receiverBatchFixture(t, bytesOf(0x42, 32), "other", 2, now.Add(2*time.Second))
	if _, _, err := receiver.Accept(context.Background(), otherBody, receiverContentDigest(otherBody), otherBatch.BatchID); !errors.Is(err, ErrReceiverConflict) {
		t.Fatalf("cross-instance err=%v", err)
	}
	if err := receiver.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenReceiverStore(databasePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	state, err = reopened.State(context.Background())
	if err != nil || state.AcceptedBatches != 1 || state.AcceptedEvents != 1 {
		t.Fatalf("reopened state=%+v err=%v", state, err)
	}
	if info, err := os.Stat(databasePath); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("database permissions info=%v err=%v", info, err)
	}
}

func TestReceiverRejectsNonCanonicalUnknownAndUnlistedPayloads(t *testing.T) {
	now := time.Date(2032, 7, 27, 10, 0, 0, 0, time.UTC)
	batch, body := receiverBatchFixture(t, bytesOf(0x43, 32), "owner", 1, now)
	for name, mutate := range map[string]func(Batch, []byte) []byte{
		"whitespace": func(_ Batch, body []byte) []byte { return append(body, '\n') },
		"unknown": func(_ Batch, body []byte) []byte {
			return []byte(strings.Replace(string(body), `"version":1`, `"version":1,"token":"secret"`, 1))
		},
		"empty": func(batch Batch, _ []byte) []byte { batch.Events = nil; data, _ := json.Marshal(batch); return data },
		"wrong scope": func(batch Batch, _ []byte) []byte {
			batch.Events[0].Scope = "instance"
			data, _ := json.Marshal(batch)
			return data
		},
		"info success": func(batch Batch, _ []byte) []byte {
			batch.Events[0].Category, batch.Events[0].Code, batch.Events[0].Outcome = "login", "password_login", "success"
			data, _ := json.Marshal(batch)
			return data
		},
		"raw subject": func(batch Batch, _ []byte) []byte {
			batch.Events[0].SubjectRef = "owner"
			data, _ := json.Marshal(batch)
			return data
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidateBatch := batch
			candidateBatch.Events = append([]Event(nil), batch.Events...)
			candidate := mutate(candidateBatch, append([]byte(nil), body...))
			if _, _, err := validateReceivedBatch(candidate, receiverContentDigest(candidate), batch.BatchID); !errors.Is(err, ErrReceiverInvalid) {
				t.Fatalf("err=%v body=%s", err, candidate)
			}
		})
	}
	if _, _, err := validateReceivedBatch(body, "sha-256=:wrong:", batch.BatchID); !errors.Is(err, ErrReceiverInvalid) {
		t.Fatalf("digest err=%v", err)
	}
	if _, _, err := validateReceivedBatch(body, receiverContentDigest(body), strings.Repeat("a", 64)); !errors.Is(err, ErrReceiverInvalid) {
		t.Fatalf("idempotency err=%v", err)
	}
}

func TestReceiverAcceptsPrivacyMinimumAccountErasureAndRejectsSemanticMismatch(t *testing.T) {
	now := time.Date(2032, 7, 30, 10, 0, 0, 0, time.UTC)
	batch, body, err := BuildBatch("default", bytesOf(0x44, 32), []store.AuditArchiveEntry{{
		Sequence: 1,
		Event: store.AuditEvent{
			ID: "private-audit-id", OccurredAt: now, ActorType: "user", ActorID: "private-admin-id",
			Action: "team.user.erasure_apply", TargetType: "user", TargetID: "private-erased-id", Outcome: "success",
			Metadata: map[string]any{"approvalId": "private-approval-id", "stateToken": "private-state-token"},
		},
	}})
	if err != nil || len(batch.Events) != 1 {
		t.Fatalf("batch=%+v err=%v", batch, err)
	}
	event := batch.Events[0]
	if event.Scope != "account" || event.Category != "lifecycle" || event.Code != "account_erasure_applied" || event.Outcome != "success" {
		t.Fatalf("event=%+v", event)
	}
	for _, secret := range []string{"private-audit-id", "private-admin-id", "private-erased-id", "private-approval-id", "private-state-token"} {
		if strings.Contains(string(body), secret) {
			t.Fatalf("receiver payload exposed %q in %s", secret, body)
		}
	}

	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	receiver, err := OpenReceiverStore(filepath.Join(root, "security-events.db"), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	state, duplicate, err := receiver.Accept(context.Background(), body, receiverContentDigest(body), batch.BatchID)
	if err != nil || duplicate || state.AcceptedBatches != 1 || state.AcceptedEvents != 1 {
		t.Fatalf("state=%+v duplicate=%v err=%v", state, duplicate, err)
	}

	for name, mutate := range map[string]func(*Event){
		"category": func(event *Event) { event.Category = "administration" },
		"outcome":  func(event *Event) { event.Outcome = "denied" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := batch
			candidate.Events = append([]Event(nil), batch.Events...)
			mutate(&candidate.Events[0])
			candidateBody, err := json.Marshal(candidate)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := validateReceivedBatch(candidateBody, receiverContentDigest(candidateBody), batch.BatchID); !errors.Is(err, ErrReceiverInvalid) {
				t.Fatalf("err=%v body=%s", err, candidateBody)
			}
		})
	}
}

func TestReceiverRejectsUnsafeDatabaseBoundaryAndStateMismatch(t *testing.T) {
	if _, err := OpenReceiverStore("relative.db", nil); err == nil {
		t.Fatal("relative database passed")
	}
	root := t.TempDir()
	if runtime.GOOS != "windows" {
		if err := os.Chmod(root, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenReceiverStore(filepath.Join(root, "receiver.db"), nil); err == nil {
			t.Fatal("public parent directory passed")
		}
		if err := os.Chmod(root, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(root, "target")
	if err := os.WriteFile(target, []byte("not sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "receiver.db")
	if err := os.Symlink(target, link); err == nil {
		if _, err := OpenReceiverStore(link, nil); err == nil {
			t.Fatal("database symlink passed")
		}
	}
}

func receiverBatchFixture(t *testing.T, key []byte, accountID string, sequence int64, occurredAt time.Time) (Batch, []byte) {
	t.Helper()
	batch, body, err := BuildBatch("default", key, []store.AuditArchiveEntry{{
		Sequence: sequence,
		Event: store.AuditEvent{
			ID: "fixture", OccurredAt: occurredAt, ActorType: "user", ActorID: accountID,
			Action: "auth.recovery_login", TargetType: "user", TargetID: accountID, Outcome: "success",
		},
	}})
	if err != nil || len(batch.Events) != 1 {
		t.Fatalf("batch=%+v err=%v", batch, err)
	}
	return batch, body
}

func receiverContentDigest(body []byte) string {
	digest := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
}
