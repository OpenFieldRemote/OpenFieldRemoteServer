package securitynotify

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestErasureFollowUpCorrectionsAreAppendOnlyCASAndShowBaseAndEffectiveState(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2032, 7, 31, 10, 0, 0, 0, time.UTC)
	receiver, err := OpenReceiverStore(filepath.Join(root, "receiver.db"), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	batch, body, err := BuildBatch("default", bytesOf(0x61, 32), []store.AuditArchiveEntry{{
		Sequence: 1,
		Event: store.AuditEvent{OccurredAt: now.Add(-time.Minute), ActorType: "user", ActorID: "private-admin",
			Action: "team.user.erasure_apply", TargetType: "user", TargetID: "private-account", Outcome: "success"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := receiver.Accept(ctx, body, receiverContentDigest(body), batch.BatchID); err != nil {
		t.Fatal(err)
	}
	followUpID := erasureFollowUpID(batch.BatchID, 0)
	if _, _, err := receiver.CorrectErasureFollowUp(ctx, followUpID, 0, ErasureCorrectionOperatorError,
		ErasureDispositionNotFound, evidenceDigest(0x11)); !errors.Is(err, ErrErasureFollowUpConflict) {
		t.Fatalf("open correction err=%v", err)
	}
	baseEvidence := evidenceDigest(0x62)
	if _, _, err := receiver.RecordErasureFollowUp(ctx, followUpID, ErasureDispositionNotFound, baseEvidence); err != nil {
		t.Fatal(err)
	}
	empty, err := receiver.ListErasureFollowUpCorrections(ctx, followUpID, 0, 10)
	if err != nil || empty.Format != ErasureFollowUpCorrectionListFormat || empty.Version != 1 || len(empty.Corrections) != 0 ||
		empty.Base.Revision != 0 || empty.Effective.Revision != 0 || empty.Base.Disposition != ErasureDispositionNotFound ||
		empty.Base.EvidenceSHA256 != baseEvidence || empty.ThroughRevision != 0 || empty.HasMore {
		t.Fatalf("empty=%+v err=%v", empty, err)
	}

	now = now.Add(time.Hour)
	firstEvidence := evidenceDigest(0x63)
	first, duplicate, err := receiver.CorrectErasureFollowUp(ctx, followUpID, 0, ErasureCorrectionOperatorError,
		ErasureDispositionDeletedOrAnonymized, firstEvidence)
	if err != nil || duplicate || first.Sequence != 1 || first.Revision != 1 || first.PreviousCorrectionID != "" ||
		first.CorrectionID != erasureFollowUpCorrectionID(followUpID, 1, "", ErasureCorrectionOperatorError,
			ErasureDispositionDeletedOrAnonymized, firstEvidence) || !first.RecordedAt.Equal(now) {
		t.Fatalf("first=%+v duplicate=%v err=%v", first, duplicate, err)
	}
	repeated, duplicate, err := receiver.CorrectErasureFollowUp(ctx, followUpID, 0, ErasureCorrectionOperatorError,
		ErasureDispositionDeletedOrAnonymized, firstEvidence)
	if err != nil || !duplicate || repeated.CorrectionID != first.CorrectionID || !repeated.RecordedAt.Equal(first.RecordedAt) {
		t.Fatalf("repeated=%+v duplicate=%v err=%v", repeated, duplicate, err)
	}
	if _, _, err := receiver.CorrectErasureFollowUp(ctx, followUpID, 0, ErasureCorrectionOperatorError,
		ErasureDispositionRetainedUnderPolicy, firstEvidence); !errors.Is(err, ErrErasureFollowUpConflict) {
		t.Fatalf("stale competing correction err=%v", err)
	}

	now = now.Add(time.Hour)
	secondEvidence := evidenceDigest(0x64)
	second, duplicate, err := receiver.CorrectErasureFollowUp(ctx, followUpID, 1, ErasureCorrectionSupersededEvidence,
		ErasureDispositionRetainedUnderPolicy, secondEvidence)
	if err != nil || duplicate || second.Sequence != 2 || second.Revision != 2 || second.PreviousCorrectionID != first.CorrectionID ||
		!second.RecordedAt.Equal(now) {
		t.Fatalf("second=%+v duplicate=%v err=%v", second, duplicate, err)
	}
	if _, _, err := receiver.CorrectErasureFollowUp(ctx, followUpID, 0, ErasureCorrectionOperatorError,
		ErasureDispositionDeletedOrAnonymized, firstEvidence); !errors.Is(err, ErrErasureFollowUpConflict) {
		t.Fatalf("old exact retry after later revision err=%v", err)
	}
	page, err := receiver.ListErasureFollowUpCorrections(ctx, followUpID, 0, 1)
	if err != nil || len(page.Corrections) != 1 || !page.HasMore || page.ThroughRevision != 1 ||
		page.Base.Disposition != ErasureDispositionNotFound || page.Base.EvidenceSHA256 != baseEvidence ||
		page.Effective.Revision != 2 || page.Effective.CorrectionID != second.CorrectionID ||
		page.Effective.Disposition != ErasureDispositionRetainedUnderPolicy || page.Effective.EvidenceSHA256 != secondEvidence {
		t.Fatalf("page=%+v err=%v", page, err)
	}
	last, err := receiver.ListErasureFollowUpCorrections(ctx, followUpID, page.ThroughRevision, 1)
	if err != nil || len(last.Corrections) != 1 || last.HasMore || last.ThroughRevision != 2 || last.Corrections[0].CorrectionID != second.CorrectionID {
		t.Fatalf("last=%+v err=%v", last, err)
	}
	encoded, err := json.Marshal(last)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private-admin", "private-account", batch.BatchID, batch.InstanceRef, batch.Events[0].SubjectRef} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("correction list exposed %q in %s", secret, encoded)
		}
	}
	competitor, err := OpenReceiverStore(filepath.Join(root, "receiver.db"), func() time.Time { return now.Add(time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, candidate := range []struct {
		store       *ReceiverStore
		disposition string
		evidence    string
	}{
		{receiver, ErasureDispositionNotFound, evidenceDigest(0x70)},
		{competitor, ErasureDispositionDeletedOrAnonymized, evidenceDigest(0x71)},
	} {
		go func(candidate struct {
			store       *ReceiverStore
			disposition string
			evidence    string
		}) {
			<-start
			_, _, err := candidate.store.CorrectErasureFollowUp(ctx, followUpID, 2,
				ErasureCorrectionPolicyReclassification, candidate.disposition, candidate.evidence)
			results <- err
		}(candidate)
	}
	close(start)
	var successes, conflicts int
	for index := 0; index < 2; index++ {
		err := <-results
		if err == nil {
			successes++
		} else if errors.Is(err, ErrErasureFollowUpConflict) {
			conflicts++
		} else {
			t.Fatalf("concurrent correction err=%v", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("concurrent successes=%d conflicts=%d", successes, conflicts)
	}
	if err := competitor.Close(); err != nil {
		t.Fatal(err)
	}
	concurrent, err := receiver.ListErasureFollowUpCorrections(ctx, followUpID, 0, 10)
	if err != nil || concurrent.Effective.Revision != 3 || len(concurrent.Corrections) != 3 {
		t.Fatalf("concurrent=%+v err=%v", concurrent, err)
	}
	if err := receiver.Close(); err != nil {
		t.Fatal(err)
	}

	readOnly, err := OpenReceiverStoreReadOnly(filepath.Join(root, "receiver.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer readOnly.Close()
	if _, _, err := readOnly.CorrectErasureFollowUp(ctx, followUpID, 2, ErasureCorrectionPolicyReclassification,
		ErasureDispositionNotFound, evidenceDigest(0x65)); !errors.Is(err, ErrErasureFollowUpInvalid) {
		t.Fatalf("read-only correction err=%v", err)
	}
	listed, err := readOnly.ListErasureFollowUpCorrections(ctx, followUpID, 0, 10)
	if err != nil || listed.Effective.Revision != 3 || len(listed.Corrections) != 3 {
		t.Fatalf("listed=%+v err=%v", listed, err)
	}
}

func TestErasureFollowUpCorrectionsValidateAndRejectInvalidInput(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(root, "receiver.db")
	migrated, err := OpenReceiverStore(database, nil)
	if err != nil || !migrated.hasErasureFollowUpCorrections {
		t.Fatalf("receiver=%v err=%v", migrated != nil, err)
	}
	defer migrated.Close()
	id := erasureFollowUpID(stringsOf("a", 64), 0)
	for _, candidate := range []struct {
		revision int64
		reason   string
		disp     string
		evidence string
	}{
		{-1, ErasureCorrectionOperatorError, ErasureDispositionNotFound, evidenceDigest(1)},
		{0, "free-form", ErasureDispositionNotFound, evidenceDigest(1)},
		{0, ErasureCorrectionOperatorError, "deleted", evidenceDigest(1)},
		{0, ErasureCorrectionOperatorError, ErasureDispositionNotFound, "raw"},
	} {
		if _, _, err := migrated.CorrectErasureFollowUp(ctx, id, candidate.revision, candidate.reason, candidate.disp, candidate.evidence); !errors.Is(err, ErrErasureFollowUpInvalid) {
			t.Fatalf("candidate=%+v err=%v", candidate, err)
		}
	}
	if _, err := migrated.ListErasureFollowUpCorrections(ctx, id, -1, 1); !errors.Is(err, ErrErasureFollowUpInvalid) {
		t.Fatalf("negative after err=%v", err)
	}
	if _, err := migrated.ListErasureFollowUpCorrections(ctx, id, 0, 0); !errors.Is(err, ErrErasureFollowUpInvalid) {
		t.Fatalf("zero limit err=%v", err)
	}
}

func TestErasureFollowUpCorrectionTamperingFailsClosed(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(root, "receiver.db")
	now := time.Date(2032, 7, 31, 12, 0, 0, 0, time.UTC)
	receiver, err := OpenReceiverStore(database, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	batch, body, err := BuildBatch("default", bytesOf(0x66, 32), []store.AuditArchiveEntry{{
		Sequence: 1, Event: store.AuditEvent{OccurredAt: now, ActorType: "user", ActorID: "admin",
			Action: "team.user.erasure_apply", TargetType: "user", TargetID: "account", Outcome: "success"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := receiver.Accept(ctx, body, receiverContentDigest(body), batch.BatchID); err != nil {
		t.Fatal(err)
	}
	id := erasureFollowUpID(batch.BatchID, 0)
	if _, _, err := receiver.RecordErasureFollowUp(ctx, id, ErasureDispositionNotFound, evidenceDigest(1)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if _, _, err := receiver.CorrectErasureFollowUp(ctx, id, 0, ErasureCorrectionOperatorError,
		ErasureDispositionDeletedOrAnonymized, evidenceDigest(2)); err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.db.ExecContext(ctx, `UPDATE account_erasure_follow_up_corrections SET correction_id=?`,
		"correction-sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.ListErasureFollowUpCorrections(ctx, id, 0, 10); !errors.Is(err, ErrReceiverStorage) {
		t.Fatalf("tampered list err=%v", err)
	}
	if err := receiver.Close(); err != nil {
		t.Fatal(err)
	}
	if reopened, err := OpenReceiverStore(database, nil); err == nil {
		reopened.Close()
		t.Fatal("tampered correction ledger passed migration validation")
	}
}
