package securitynotify

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestReceiverExportsCompleteDirectoryAtomicallyAndDeterministically(t *testing.T) {
	root := privateReceiverTestDirectory(t)
	databasePath := filepath.Join(root, "security-events.db")
	clock := time.Date(2032, 7, 27, 17, 0, 0, 0, time.UTC)
	writer, err := OpenReceiverStore(databasePath, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	key := bytesOf(0x81, 32)
	for sequence := int64(1); sequence <= 5; sequence++ {
		batch, body := receiverBatchFixture(t, key, "owner", sequence, clock.Add(time.Duration(sequence)*time.Second))
		if _, _, err := writer.Accept(context.Background(), body, receiverContentDigest(body), batch.BatchID); err != nil {
			t.Fatal(err)
		}
	}
	writer.Close()
	reader, err := OpenReceiverStoreReadOnly(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()

	target := filepath.Join(root, "snapshot-one")
	summary, err := reader.ExportCompleteDirectory(context.Background(), target, 2)
	if err != nil {
		t.Fatal(err)
	}
	if summary.SnapshotHighWater != 5 || summary.ThroughSequence != 5 || summary.PageCount != 3 || summary.BatchCount != 5 || summary.EventCount != 5 {
		t.Fatalf("summary=%+v", summary)
	}
	verified, err := VerifyReceiverExportDirectory(target)
	if err != nil || verified != summary {
		t.Fatalf("verified=%+v summary=%+v err=%v", verified, summary, err)
	}
	assertReceiverExportPageNames(t, target, []string{"page-000001.json", "page-000002.json", "page-000003.json"})
	assertNoReceiverExportStaging(t, root)

	secondTarget := filepath.Join(root, "snapshot-two")
	second, err := reader.ExportCompleteDirectory(context.Background(), secondTarget, 2)
	if err != nil || second != summary {
		t.Fatalf("second=%+v summary=%+v err=%v", second, summary, err)
	}
	for _, name := range []string{"page-000001.json", "page-000002.json", "page-000003.json"} {
		firstData, err := os.ReadFile(filepath.Join(target, name))
		if err != nil {
			t.Fatal(err)
		}
		secondData, err := os.ReadFile(filepath.Join(secondTarget, name))
		if err != nil || !bytes.Equal(firstData, secondData) {
			t.Fatalf("page=%s err=%v equal=%v", name, err, bytes.Equal(firstData, secondData))
		}
	}

	existing := filepath.Join(root, "existing")
	if err := os.Mkdir(existing, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(existing, "sentinel")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ExportCompleteDirectory(context.Background(), existing, 2); !errors.Is(err, ErrReceiverConflict) {
		t.Fatalf("existing target err=%v", err)
	}
	if data, err := os.ReadFile(sentinel); err != nil || string(data) != "keep" {
		t.Fatalf("sentinel=%q err=%v", data, err)
	}
	assertNoReceiverExportStaging(t, root)
}

func TestReceiverCompleteDirectoryHandlesEmptyCancellationAndUnsafeTargets(t *testing.T) {
	root := privateReceiverTestDirectory(t)
	databasePath := filepath.Join(root, "empty.db")
	writer, err := OpenReceiverStore(databasePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.ExportCompleteDirectory(context.Background(), filepath.Join(root, "writable"), 10); !errors.Is(err, ErrReceiverInvalid) {
		t.Fatalf("writable export err=%v", err)
	}
	writer.Close()
	reader, err := OpenReceiverStoreReadOnly(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	target := filepath.Join(root, "empty-snapshot")
	summary, err := reader.ExportCompleteDirectory(context.Background(), target, 10)
	if err != nil || summary.PageCount != 1 || summary.BatchCount != 0 || summary.SnapshotHighWater != 0 {
		t.Fatalf("summary=%+v err=%v", summary, err)
	}
	assertReceiverExportPageNames(t, target, []string{"page-000001.json"})

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	cancelledTarget := filepath.Join(root, "cancelled")
	if _, err := reader.ExportCompleteDirectory(cancelled, cancelledTarget, 10); !errors.Is(err, ErrReceiverStorage) {
		t.Fatalf("cancelled err=%v", err)
	}
	if _, err := os.Lstat(cancelledTarget); !os.IsNotExist(err) {
		t.Fatalf("cancelled target exists: %v", err)
	}
	assertNoReceiverExportStaging(t, root)
	if _, err := reader.ExportCompleteDirectory(context.Background(), "relative", 10); err == nil {
		t.Fatal("relative target passed")
	}
	for _, limit := range []int{0, MaxReceiverExportLimit + 1} {
		if _, err := reader.ExportCompleteDirectory(context.Background(), filepath.Join(root, "limit"), limit); !errors.Is(err, ErrReceiverInvalid) {
			t.Fatalf("limit=%d err=%v", limit, err)
		}
	}
	if runtime.GOOS != "windows" {
		publicParent := filepath.Join(root, "public")
		if err := os.Mkdir(publicParent, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := reader.ExportCompleteDirectory(context.Background(), filepath.Join(publicParent, "snapshot"), 10); err == nil {
			t.Fatal("public target parent passed")
		}
	}
}

func assertReceiverExportPageNames(t *testing.T, directory string, expected []string) {
	t.Helper()
	directoryInfo, err := os.Lstat(directory)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode().Perm()&0o077 != 0 {
		t.Fatalf("directory info=%v err=%v", directoryInfo, err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != len(expected) {
		t.Fatalf("entries=%v err=%v", entries, err)
	}
	for index, entry := range entries {
		if entry.Name() != expected[index] || entry.IsDir() {
			t.Fatalf("entry[%d]=%s", index, entry.Name())
		}
		info, err := entry.Info()
		if err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("entry info=%v err=%v", info, err)
		}
	}
}

func assertNoReceiverExportStaging(t *testing.T, parent string) {
	t.Helper()
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".openfield-security-export-") {
			t.Fatalf("staging directory remains: %s", entry.Name())
		}
	}
}
