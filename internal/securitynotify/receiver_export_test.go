package securitynotify

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestReceiverExportPagesAreDeterministicAndStrictlyVerifiable(t *testing.T) {
	root := privateReceiverTestDirectory(t)
	databasePath := filepath.Join(root, "security-events.db")
	clock := time.Date(2032, 7, 27, 11, 0, 0, 0, time.UTC)
	store, err := OpenReceiverStore(databasePath, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	key := bytesOf(0x51, 32)
	for sequence := int64(1); sequence <= 3; sequence++ {
		batch, body := receiverBatchFixture(t, key, "owner", sequence, clock.Add(time.Duration(sequence)*time.Second))
		if _, duplicate, err := store.Accept(context.Background(), body, receiverContentDigest(body), batch.BatchID); err != nil || duplicate {
			t.Fatalf("accept sequence=%d duplicate=%v err=%v", sequence, duplicate, err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reader, err := OpenReceiverStoreReadOnly(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	first, firstSummary, err := reader.ExportPage(context.Background(), 0, -1, 2)
	if err != nil {
		t.Fatal(err)
	}
	firstAgain, _, err := reader.ExportPage(context.Background(), 0, firstSummary.SnapshotHighWater, 2)
	if err != nil || string(firstAgain) != string(first) {
		t.Fatalf("deterministic err=%v equal=%v", err, string(firstAgain) == string(first))
	}
	if !firstSummary.Truncated || firstSummary.AfterSequence != 0 || firstSummary.SnapshotHighWater != 3 || firstSummary.ThroughSequence != 2 || firstSummary.BatchCount != 2 || firstSummary.EventCount != 2 {
		t.Fatalf("first summary=%+v", firstSummary)
	}
	verified, err := VerifyReceiverExport(first)
	if err != nil || verified != firstSummary {
		t.Fatalf("verified=%+v summary=%+v err=%v", verified, firstSummary, err)
	}
	if strings.Contains(string(first), "owner") {
		t.Fatalf("export leaked raw account identifier: %s", first)
	}

	writer, err := OpenReceiverStore(databasePath, func() time.Time { return clock.Add(10 * time.Second) })
	if err != nil {
		t.Fatal(err)
	}
	fourthBatch, fourthBody := receiverBatchFixture(t, key, "owner", 4, clock.Add(4*time.Second))
	if _, _, err := writer.Accept(context.Background(), fourthBody, receiverContentDigest(fourthBody), fourthBatch.BatchID); err != nil {
		t.Fatal(err)
	}
	writer.Close()

	second, secondSummary, err := reader.ExportPage(context.Background(), firstSummary.ThroughSequence, firstSummary.SnapshotHighWater, 2)
	if err != nil {
		t.Fatal(err)
	}
	if secondSummary.Truncated || secondSummary.AfterSequence != 2 || secondSummary.ThroughSequence != 3 || secondSummary.BatchCount != 1 || secondSummary.EventCount != 1 {
		t.Fatalf("second summary=%+v", secondSummary)
	}
	if _, err := VerifyReceiverExport(second); err != nil {
		t.Fatal(err)
	}
	empty, emptySummary, err := reader.ExportPage(context.Background(), 3, firstSummary.SnapshotHighWater, 2)
	if err != nil || emptySummary.Truncated || emptySummary.BatchCount != 0 || emptySummary.ThroughSequence != 3 {
		t.Fatalf("empty=%s summary=%+v err=%v", empty, emptySummary, err)
	}
	latest, latestSummary, err := reader.ExportPage(context.Background(), 3, -1, 2)
	if err != nil || latestSummary.SnapshotHighWater != 4 || latestSummary.ThroughSequence != 4 || latestSummary.BatchCount != 1 {
		t.Fatalf("latest=%s summary=%+v err=%v", latest, latestSummary, err)
	}
	if _, _, err := reader.ExportPage(context.Background(), 5, -1, 2); !errors.Is(err, ErrReceiverInvalid) {
		t.Fatalf("future cursor err=%v", err)
	}
	for _, limit := range []int{0, MaxReceiverExportLimit + 1} {
		if _, _, err := reader.ExportPage(context.Background(), 0, -1, limit); !errors.Is(err, ErrReceiverInvalid) {
			t.Fatalf("limit=%d err=%v", limit, err)
		}
	}
}

func TestReceiverExportVerifierRejectsMutationAndNonCanonicalInput(t *testing.T) {
	root := privateReceiverTestDirectory(t)
	databasePath := filepath.Join(root, "security-events.db")
	clock := time.Date(2032, 7, 27, 12, 0, 0, 0, time.UTC)
	store, err := OpenReceiverStore(databasePath, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	batch, body := receiverBatchFixture(t, bytesOf(0x52, 32), "member", 1, clock)
	if _, _, err := store.Accept(context.Background(), body, receiverContentDigest(body), batch.BatchID); err != nil {
		t.Fatal(err)
	}
	store.Close()
	reader, err := OpenReceiverStoreReadOnly(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := reader.ExportPage(context.Background(), 0, -1, 1)
	reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	var original ReceiverExport
	if err := json.Unmarshal(data, &original); err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(ReceiverExport) []byte{
		"whitespace": func(_ ReceiverExport) []byte { return append(append([]byte(nil), data...), '\n') },
		"unknown": func(_ ReceiverExport) []byte {
			return []byte(strings.Replace(string(data), `{"format":`, `{"unknown":true,"format":`, 1))
		},
		"wrong count": func(export ReceiverExport) []byte {
			export.EventCount++
			encoded, _ := json.Marshal(export)
			return encoded
		},
		"wrong sequence": func(export ReceiverExport) []byte {
			export.Batches[0].ReceiverSequence++
			encoded, _ := json.Marshal(export)
			return encoded
		},
		"wrong digest": func(export ReceiverExport) []byte {
			export.BatchesSHA256 = "sha256-" + strings.Repeat("0", 64)
			encoded, _ := json.Marshal(export)
			return encoded
		},
		"mutated event": func(export ReceiverExport) []byte {
			var retained Batch
			_ = json.Unmarshal(export.Batches[0].Batch, &retained)
			retained.Events[0].Outcome = "error"
			export.Batches[0].Batch, _ = json.Marshal(retained)
			encoded, _ := json.Marshal(export)
			return encoded
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := original
			candidate.Batches = append([]ReceiverExportRecord(nil), original.Batches...)
			candidate.Batches[0].Batch = append(json.RawMessage(nil), original.Batches[0].Batch...)
			if _, err := VerifyReceiverExport(mutate(candidate)); !errors.Is(err, ErrReceiverInvalid) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestReceiverExportUsesPrivateFiles(t *testing.T) {
	root := privateReceiverTestDirectory(t)
	databasePath := filepath.Join(root, "receiver.db")
	clock := time.Date(2032, 7, 27, 13, 0, 0, 0, time.UTC)
	batch, body := receiverBatchFixture(t, bytesOf(0x53, 32), "owner", 1, clock)
	receiver, err := OpenReceiverStore(databasePath, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := receiver.Accept(context.Background(), body, receiverContentDigest(body), batch.BatchID); err != nil {
		t.Fatal(err)
	}
	if err := receiver.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := OpenReceiverStoreReadOnly(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	data, _, err := reader.ExportPage(context.Background(), 0, -1, 1)
	reader.Close()
	if err != nil {
		t.Fatal(err)
	}

	exportPath := filepath.Join(root, "page.json")
	if err := WriteReceiverExportExclusive(exportPath, data); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(exportPath, data); err == nil {
		t.Fatal("export overwrote existing file")
	}
	readBack, err := ReadReceiverExportFile(exportPath)
	if err != nil || string(readBack) != string(data) {
		t.Fatalf("read err=%v equal=%v", err, string(readBack) == string(data))
	}
	if info, err := os.Stat(exportPath); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("export permissions info=%v err=%v", info, err)
	}
	if runtime.GOOS != "windows" {
		public := filepath.Join(root, "public")
		if err := os.Mkdir(public, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := WriteReceiverExportExclusive(filepath.Join(public, "page.json"), data); err == nil {
			t.Fatal("public export directory passed")
		}
	}
	link := filepath.Join(root, "page-link.json")
	if err := os.Symlink(exportPath, link); err == nil {
		if _, err := ReadReceiverExportFile(link); err == nil {
			t.Fatal("export symlink passed")
		}
	}
}

func privateReceiverTestDirectory(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return root
}
