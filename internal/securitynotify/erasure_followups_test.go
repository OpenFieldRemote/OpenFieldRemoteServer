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

func TestErasureFollowUpLedgerCreatesListsAndRecordsWithoutAccountIdentifiers(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2032, 7, 30, 14, 0, 0, 0, time.UTC)
	receiver, err := OpenReceiverStore(filepath.Join(root, "receiver.db"), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	key := bytesOf(0x51, 32)
	batch, body, err := BuildBatch("default", key, []store.AuditArchiveEntry{
		{Sequence: 1, Event: store.AuditEvent{OccurredAt: now.Add(-2 * time.Minute), ActorType: "user", ActorID: "private-owner", Action: "auth.recovery_login", TargetType: "user", TargetID: "private-owner", Outcome: "success"}},
		{Sequence: 2, Event: store.AuditEvent{OccurredAt: now.Add(-time.Minute), ActorType: "user", ActorID: "private-admin", Action: "team.user.erasure_apply", TargetType: "user", TargetID: "private-erased-account", Outcome: "success", Metadata: map[string]any{"approvalId": "private-approval"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, duplicate, err := receiver.Accept(ctx, body, receiverContentDigest(body), batch.BatchID); err != nil || duplicate {
		t.Fatalf("duplicate=%v err=%v", duplicate, err)
	}
	if _, duplicate, err := receiver.Accept(ctx, body, receiverContentDigest(body), batch.BatchID); err != nil || !duplicate {
		t.Fatalf("duplicate=%v err=%v", duplicate, err)
	}
	list, err := receiver.ListErasureFollowUps(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if list.Format != ErasureFollowUpFormat || list.Version != ErasureFollowUpVersion || list.OpenCount != 1 || list.RecordedCount != 0 ||
		list.AfterSequence != 0 || list.ThroughSequence != 1 || list.HasMore || len(list.Items) != 1 {
		t.Fatalf("list=%+v", list)
	}
	item := list.Items[0]
	if item.Sequence != 1 || item.FollowUpID != erasureFollowUpID(batch.BatchID, 1) || item.State != ErasureFollowUpOpen ||
		item.Disposition != "" || item.EvidenceSHA256 != "" || item.RecordedAt != nil || !item.OccurredAt.Equal(now.Add(-time.Minute)) || !item.ReceivedAt.Equal(now) {
		t.Fatalf("item=%+v", item)
	}
	encoded, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private-owner", "private-admin", "private-erased-account", "private-approval", batch.BatchID, batch.InstanceRef, batch.Events[1].SubjectRef} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("follow-up list exposed %q in %s", secret, encoded)
		}
	}

	evidence := evidenceDigest(0x71)
	now = now.Add(time.Hour)
	recorded, duplicate, err := receiver.RecordErasureFollowUp(ctx, item.FollowUpID, ErasureDispositionDeletedOrAnonymized, evidence)
	if err != nil || duplicate || recorded.State != ErasureFollowUpRecorded || recorded.Disposition != ErasureDispositionDeletedOrAnonymized ||
		recorded.EvidenceSHA256 != evidence || recorded.RecordedAt == nil || !recorded.RecordedAt.Equal(now) {
		t.Fatalf("recorded=%+v duplicate=%v err=%v", recorded, duplicate, err)
	}
	repeated, duplicate, err := receiver.RecordErasureFollowUp(ctx, item.FollowUpID, ErasureDispositionDeletedOrAnonymized, evidence)
	if err != nil || !duplicate || repeated.RecordedAt == nil || !repeated.RecordedAt.Equal(now) {
		t.Fatalf("repeated=%+v duplicate=%v err=%v", repeated, duplicate, err)
	}
	if _, _, err := receiver.RecordErasureFollowUp(ctx, item.FollowUpID, ErasureDispositionNotFound, evidence); !errors.Is(err, ErrErasureFollowUpConflict) {
		t.Fatalf("conflicting disposition err=%v", err)
	}
	if _, _, err := receiver.RecordErasureFollowUp(ctx, item.FollowUpID, ErasureDispositionDeletedOrAnonymized, evidenceDigest(0x72)); !errors.Is(err, ErrErasureFollowUpConflict) {
		t.Fatalf("conflicting evidence err=%v", err)
	}
	list, err = receiver.ListErasureFollowUps(ctx, 0, 100)
	if err != nil || list.OpenCount != 0 || list.RecordedCount != 1 || list.Items[0].State != ErasureFollowUpRecorded {
		t.Fatalf("recorded list=%+v err=%v", list, err)
	}
	if err := receiver.Close(); err != nil {
		t.Fatal(err)
	}

	readOnly, err := OpenReceiverStoreReadOnly(filepath.Join(root, "receiver.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer readOnly.Close()
	list, err = readOnly.ListErasureFollowUps(ctx, 0, 100)
	if err != nil || list.RecordedCount != 1 || list.Items[0].EvidenceSHA256 != evidence {
		t.Fatalf("reopened list=%+v err=%v", list, err)
	}
	if _, _, err := readOnly.RecordErasureFollowUp(ctx, item.FollowUpID, ErasureDispositionDeletedOrAnonymized, evidence); !errors.Is(err, ErrErasureFollowUpInvalid) {
		t.Fatalf("read-only mutation err=%v", err)
	}
}

func TestErasureFollowUpLedgerPaginatesAndFailsClosedOnTampering(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(root, "receiver.db")
	now := time.Date(2032, 7, 30, 16, 0, 0, 0, time.UTC)
	receiver, err := OpenReceiverStore(databasePath, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	key := bytesOf(0x52, 32)
	for sequence := int64(1); sequence <= 2; sequence++ {
		batch, body, err := BuildBatch("default", key, []store.AuditArchiveEntry{{
			Sequence: sequence,
			Event: store.AuditEvent{OccurredAt: now.Add(time.Duration(sequence) * time.Second), ActorType: "user", ActorID: "admin",
				Action: "team.user.erasure_apply", TargetType: "user", TargetID: "erased-" + string(rune('a'+sequence)), Outcome: "success"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := receiver.Accept(ctx, body, receiverContentDigest(body), batch.BatchID); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Second)
	}
	first, err := receiver.ListErasureFollowUps(ctx, 0, 1)
	if err != nil || len(first.Items) != 1 || !first.HasMore || first.ThroughSequence != 1 || first.OpenCount != 2 {
		t.Fatalf("first=%+v err=%v", first, err)
	}
	second, err := receiver.ListErasureFollowUps(ctx, first.ThroughSequence, 1)
	if err != nil || len(second.Items) != 1 || second.HasMore || second.ThroughSequence != 2 || second.Items[0].Sequence != 2 {
		t.Fatalf("second=%+v err=%v", second, err)
	}
	if err := receiver.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenReceiverStore(databasePath, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	list, err := reopened.ListErasureFollowUps(ctx, 0, 100)
	if err != nil || len(list.Items) != 2 || list.OpenCount != 2 || list.Items[0].Sequence != 1 || list.Items[1].Sequence != 2 {
		t.Fatalf("reopened=%+v err=%v", list, err)
	}
	if _, err := reopened.db.ExecContext(ctx, `UPDATE account_erasure_follow_ups SET occurred_at_ns=occurred_at_ns+1 WHERE follow_up_sequence=1`); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	if tampered, err := OpenReceiverStore(databasePath, nil); err == nil {
		tampered.Close()
		t.Fatal("tampered account erasure follow-up ledger passed validation")
	}
}

func TestErasureFollowUpInsertFailureRollsBackAcceptedBatch(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2032, 7, 30, 18, 0, 0, 0, time.UTC)
	receiver, err := OpenReceiverStore(filepath.Join(root, "receiver.db"), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	if _, err := receiver.db.ExecContext(ctx, `CREATE TRIGGER reject_erasure_follow_up BEFORE INSERT ON account_erasure_follow_ups
		BEGIN SELECT RAISE(ABORT, 'test follow-up failure'); END`); err != nil {
		t.Fatal(err)
	}
	batch, body, err := BuildBatch("default", bytesOf(0x54, 32), []store.AuditArchiveEntry{{
		Sequence: 1,
		Event:    store.AuditEvent{OccurredAt: now, ActorType: "user", ActorID: "admin", Action: "team.user.erasure_apply", TargetType: "user", TargetID: "erased", Outcome: "success"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := receiver.Accept(ctx, body, receiverContentDigest(body), batch.BatchID); !errors.Is(err, ErrReceiverStorage) {
		t.Fatalf("accept err=%v", err)
	}
	state, err := receiver.State(ctx)
	if err != nil || state.AcceptedBatches != 0 || state.AcceptedEvents != 0 {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	list, err := receiver.ListErasureFollowUps(ctx, 0, 100)
	if err != nil || len(list.Items) != 0 || list.OpenCount != 0 || list.RecordedCount != 0 {
		t.Fatalf("list=%+v err=%v", list, err)
	}
}

func TestErasureFollowUpRejectsInvalidInputs(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	receiver, err := OpenReceiverStore(filepath.Join(root, "receiver.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	for _, candidate := range []struct {
		id, disposition, evidence string
	}{
		{"raw-account", ErasureDispositionNotFound, evidenceDigest(1)},
		{"followup-sha256-short", ErasureDispositionNotFound, evidenceDigest(1)},
		{erasureFollowUpID(stringsOf("a", 64), 0), "deleted", evidenceDigest(1)},
		{erasureFollowUpID(stringsOf("a", 64), 0), ErasureDispositionNotFound, "sha256-invalid"},
	} {
		if _, _, err := receiver.RecordErasureFollowUp(ctx, candidate.id, candidate.disposition, candidate.evidence); !errors.Is(err, ErrErasureFollowUpInvalid) {
			t.Fatalf("candidate=%+v err=%v", candidate, err)
		}
	}
	if _, _, err := receiver.RecordErasureFollowUp(ctx, erasureFollowUpID(stringsOf("a", 64), 0), ErasureDispositionNotFound, evidenceDigest(1)); !errors.Is(err, ErrErasureFollowUpNotFound) {
		t.Fatalf("missing err=%v", err)
	}
	for _, bounds := range [][2]int64{{-1, 1}, {0, 0}, {0, MaxErasureFollowUpLimit + 1}} {
		if _, err := receiver.ListErasureFollowUps(ctx, bounds[0], int(bounds[1])); !errors.Is(err, ErrErasureFollowUpInvalid) {
			t.Fatalf("bounds=%v err=%v", bounds, err)
		}
	}
}

func TestErasureFollowUpEvidenceFileIsPrivateBoundedAndDigestOnly(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	evidencePath := filepath.Join(root, "external-evidence.json")
	contents := []byte(`{"externalCase":"kept outside receiver"}`)
	if err := os.WriteFile(evidencePath, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	digest, err := DigestErasureFollowUpEvidenceFile(evidencePath)
	if err != nil {
		t.Fatal(err)
	}
	expected := sha256.Sum256(contents)
	if digest != "sha256-"+base64.RawURLEncoding.EncodeToString(expected[:]) || strings.Contains(digest, "externalCase") || strings.Contains(digest, evidencePath) {
		t.Fatalf("digest=%q", digest)
	}
	derived, err := DeriveErasureFollowUpID(pseudonym(bytesOf(0x55, 32), "batch", "default", int64Bytes(1), int64Bytes(1)), 3)
	if err != nil || !validErasureFollowUpID(derived) {
		t.Fatalf("derived=%q err=%v", derived, err)
	}
	if _, err := DeriveErasureFollowUpID("raw-batch", 3); !errors.Is(err, ErrErasureFollowUpInvalid) {
		t.Fatalf("raw batch err=%v", err)
	}
	link := filepath.Join(root, "evidence-link.json")
	if err := os.Symlink(evidencePath, link); err == nil {
		if _, err := DigestErasureFollowUpEvidenceFile(link); !errors.Is(err, ErrErasureFollowUpInvalid) {
			t.Fatalf("symlink err=%v", err)
		}
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(evidencePath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := DigestErasureFollowUpEvidenceFile(evidencePath); !errors.Is(err, ErrErasureFollowUpInvalid) {
			t.Fatalf("public evidence err=%v", err)
		}
	}
}

func evidenceDigest(value byte) string {
	digest := sha256.Sum256([]byte{value})
	return "sha256-" + base64.RawURLEncoding.EncodeToString(digest[:])
}
