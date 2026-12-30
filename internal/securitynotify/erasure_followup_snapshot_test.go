package securitynotify

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestErasureFollowUpSignedSnapshotIsDeterministicPrivateAndOfflineVerifiable(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(root, "receiver.db")
	now := time.Date(2032, 7, 30, 22, 0, 0, 0, time.UTC)
	writer, err := OpenReceiverStore(databasePath, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	batch, body, err := BuildBatch("default", bytesOf(0x64, 32), []store.AuditArchiveEntry{{
		Sequence: 1,
		Event: store.AuditEvent{
			ID: "private-audit", OccurredAt: now.Add(-time.Minute), ActorType: "user", ActorID: "private-admin",
			Action: "team.user.erasure_apply", TargetType: "user", TargetID: "private-erased-account", Outcome: "success",
			Metadata: map[string]any{"approvalId": "private-approval"},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := writer.Accept(ctx, body, receiverContentDigest(body), batch.BatchID); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	privatePath, trustPath := filepath.Join(root, "snapshot-private.json"), filepath.Join(root, "snapshot-trust.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, trustPath, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReceiverStoreReadOnly(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	first, created, err := reader.CreateErasureFollowUpSnapshot(ctx, signer)
	if err != nil {
		t.Fatal(err)
	}
	second, repeated, err := reader.CreateErasureFollowUpSnapshot(ctx, signer)
	if err != nil || !bytes.Equal(first, second) || created != repeated {
		t.Fatalf("deterministic=%v created=%+v repeated=%+v err=%v", bytes.Equal(first, second), created, repeated, err)
	}
	if created.Format != ErasureFollowUpSnapshotFormat || created.Version != ErasureFollowUpSnapshotVersion ||
		created.SnapshotSequence != 1 || created.ItemCount != 1 || created.OpenCount != 1 || created.RecordedCount != 0 ||
		created.SigningKeyID != trust.KeyID || !created.SignatureVerified || created.SignatureTrusted {
		t.Fatalf("created=%+v", created)
	}
	verified, err := VerifyErasureFollowUpSnapshot(first, []auditexport.TrustKey{trust})
	if err != nil || !verified.SignatureTrusted {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	created.SignatureTrusted = true
	if verified != created {
		t.Fatalf("verified=%+v created=%+v", verified, created)
	}
	for _, secret := range []string{"private-audit", "private-admin", "private-erased-account", "private-approval", batch.BatchID, batch.InstanceRef, batch.Events[0].SubjectRef} {
		if strings.Contains(string(first), secret) {
			t.Fatalf("snapshot exposed %q in %s", secret, first)
		}
	}
	path := filepath.Join(root, "follow-ups.signed.json")
	if err := WriteReceiverExportExclusive(path, first); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(path, first); err == nil {
		t.Fatal("snapshot overwrote an existing file")
	}
	readBack, err := ReadReceiverExportFile(path)
	if err != nil || !bytes.Equal(readBack, first) {
		t.Fatalf("readBack equal=%v err=%v", bytes.Equal(readBack, first), err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}

	now = now.Add(time.Hour)
	writable, err := OpenReceiverStore(databasePath, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	list, err := writable.ListErasureFollowUps(ctx, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := writable.RecordErasureFollowUp(ctx, list.Items[0].FollowUpID, ErasureDispositionNotFound, evidenceDigest(0x65)); err != nil {
		t.Fatal(err)
	}
	if err := writable.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err = OpenReceiverStoreReadOnly(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	updated, updatedSummary, err := reader.CreateErasureFollowUpSnapshot(ctx, signer)
	if err != nil || bytes.Equal(updated, first) || updatedSummary.OpenCount != 0 || updatedSummary.RecordedCount != 1 {
		t.Fatalf("updated equal=%v summary=%+v err=%v", bytes.Equal(updated, first), updatedSummary, err)
	}
	if _, err := VerifyErasureFollowUpSnapshot(first, []auditexport.TrustKey{trust}); err != nil {
		t.Fatalf("historical snapshot no longer verifies: %v", err)
	}
}

func TestErasureFollowUpSignedSnapshotRejectsWrongTrustMutationAndAmbiguousPayloads(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(root, "receiver.db")
	writer, err := OpenReceiverStore(databasePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	privatePath, trustPath := filepath.Join(root, "private.json"), filepath.Join(root, "trust.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, trustPath, time.Date(2032, 7, 30, 23, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReceiverStoreReadOnly(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	envelope, summary, err := reader.CreateErasureFollowUpSnapshot(ctx, signer)
	if err != nil || summary.ItemCount != 0 || summary.ItemsSHA256 == "" {
		t.Fatalf("summary=%+v err=%v", summary, err)
	}
	otherPrivate, otherTrustPath := filepath.Join(root, "other-private.json"), filepath.Join(root, "other-trust.json")
	otherTrust, err := auditexport.GenerateSigningKeyPair(otherPrivate, otherTrustPath, time.Date(2032, 7, 30, 23, 1, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpSnapshot(envelope, []auditexport.TrustKey{otherTrust}); err == nil {
		t.Fatal("snapshot passed with wrong trust")
	}
	tampered := bytes.Replace(envelope, []byte(ErasureFollowUpSnapshotFormat), []byte("openfield-account-erasure-follow-up-snapshou"), 1)
	if _, err := VerifyErasureFollowUpSnapshot(tampered, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("mutated snapshot passed")
	}
	unknownPayload := []byte(`{"format":"openfield-account-erasure-follow-up-snapshot","version":1,"snapshotSequence":0,"openCount":0,"recordedCount":0,"itemCount":0,"itemsSha256":"sha256-e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","items":[],"unknown":true}`)
	unknownEnvelope, err := signer.Wrap(unknownPayload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpSnapshot(unknownEnvelope, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("unknown snapshot field passed")
	}
	var payload erasureFollowUpSnapshotPayload
	signed, err := auditexport.VerifySignedPayload(envelope, []auditexport.TrustKey{trust})
	if err != nil || json.Unmarshal(signed.Payload, &payload) != nil {
		t.Fatal(err)
	}
	canonical, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	nonCanonicalEnvelope, err := signer.Wrap(append([]byte(" "), canonical...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpSnapshot(nonCanonicalEnvelope, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("non-canonical snapshot passed")
	}
	occurredAt := time.Date(2032, 7, 30, 23, 2, 0, 0, time.UTC)
	validItem := ErasureFollowUp{
		Sequence: 1, FollowUpID: erasureFollowUpID("snapshot-test-batch", 0), OccurredAt: occurredAt,
		ReceivedAt: occurredAt.Add(time.Minute), State: ErasureFollowUpOpen,
	}
	_, validItemsSHA256 := erasureFollowUpSnapshotItemsDigest([]ErasureFollowUp{validItem})
	validPayload := erasureFollowUpSnapshotPayload{
		Format: ErasureFollowUpSnapshotFormat, Version: ErasureFollowUpSnapshotVersion,
		SnapshotSequence: 1, OpenCount: 1, ItemCount: 1, ItemsSHA256: validItemsSHA256,
		Items: []ErasureFollowUp{validItem},
	}
	mutations := map[string]func(*erasureFollowUpSnapshotPayload){
		"snapshot high water": func(payload *erasureFollowUpSnapshotPayload) { payload.SnapshotSequence = 0 },
		"state counts": func(payload *erasureFollowUpSnapshotPayload) {
			payload.OpenCount, payload.RecordedCount = 0, 1
		},
		"items digest": func(payload *erasureFollowUpSnapshotPayload) {
			payload.ItemsSHA256 = "sha256-" + strings.Repeat("0", 64)
		},
		"item sequence": func(payload *erasureFollowUpSnapshotPayload) {
			payload.Items[0].Sequence = 2
			_, payload.ItemsSHA256 = erasureFollowUpSnapshotItemsDigest(payload.Items)
		},
		"item state": func(payload *erasureFollowUpSnapshotPayload) {
			payload.Items[0].State = "closed"
			_, payload.ItemsSHA256 = erasureFollowUpSnapshotItemsDigest(payload.Items)
		},
		"recorded terminal fields": func(payload *erasureFollowUpSnapshotPayload) {
			payload.OpenCount, payload.RecordedCount = 0, 1
			payload.Items[0].State = ErasureFollowUpRecorded
			_, payload.ItemsSHA256 = erasureFollowUpSnapshotItemsDigest(payload.Items)
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := validPayload
			candidate.Items = append([]ErasureFollowUp(nil), validPayload.Items...)
			mutate(&candidate)
			payloadJSON, err := json.Marshal(candidate)
			if err != nil {
				t.Fatal(err)
			}
			candidateEnvelope, err := signer.Wrap(payloadJSON)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyErasureFollowUpSnapshot(candidateEnvelope, []auditexport.TrustKey{trust}); err == nil {
				t.Fatal("structurally invalid re-signed snapshot passed")
			}
		})
	}
	if _, _, err := writer.CreateErasureFollowUpSnapshot(ctx, signer); err == nil {
		t.Fatal("closed writable store created a snapshot")
	}
}

func TestErasureFollowUpSignedSnapshotRejectsTamperedRetainedSource(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	databasePath := filepath.Join(root, "receiver.db")
	now := time.Date(2032, 7, 30, 23, 10, 0, 0, time.UTC)
	writer, err := OpenReceiverStore(databasePath, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	batch, body, err := BuildBatch("default", bytesOf(0x66, 32), []store.AuditArchiveEntry{{
		Sequence: 1,
		Event: store.AuditEvent{
			ID: "source-audit", OccurredAt: now.Add(-time.Minute), ActorType: "user", ActorID: "source-admin",
			Action: "team.user.erasure_apply", TargetType: "user", TargetID: "source-account", Outcome: "success",
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := writer.Accept(ctx, body, receiverContentDigest(body), batch.BatchID); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.db.ExecContext(ctx, `UPDATE received_batches SET body = ? WHERE batch_id = ?`, []byte(`{"tampered":true}`), batch.BatchID); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(root, "private.json")
	trustPath := filepath.Join(root, "trust.json")
	if _, err := auditexport.GenerateSigningKeyPair(privatePath, trustPath, now); err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReceiverStoreReadOnly(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if _, _, err := reader.CreateErasureFollowUpSnapshot(ctx, signer); err == nil {
		t.Fatal("tampered retained source produced a signed follow-up snapshot")
	}
}
