package securitynotify

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestReceiverExportDirectoryVerifiesCompleteSnapshotChain(t *testing.T) {
	root := privateReceiverTestDirectory(t)
	databasePath := filepath.Join(root, "security-events.db")
	clock := time.Date(2032, 7, 27, 15, 0, 0, 0, time.UTC)
	store, err := OpenReceiverStore(databasePath, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	key := bytesOf(0x71, 32)
	for sequence := int64(1); sequence <= 5; sequence++ {
		batch, body := receiverBatchFixture(t, key, "owner", sequence, clock.Add(time.Duration(sequence)*time.Second))
		if _, duplicate, err := store.Accept(context.Background(), body, receiverContentDigest(body), batch.BatchID); err != nil || duplicate {
			t.Fatalf("sequence=%d duplicate=%v err=%v", sequence, duplicate, err)
		}
	}
	store.Close()
	reader, err := OpenReceiverStoreReadOnly(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	page1, summary1, err := reader.ExportPage(context.Background(), 0, -1, 2)
	if err != nil {
		t.Fatal(err)
	}
	page2, summary2, err := reader.ExportPage(context.Background(), summary1.ThroughSequence, summary1.SnapshotHighWater, 2)
	if err != nil {
		t.Fatal(err)
	}
	page3, summary3, err := reader.ExportPage(context.Background(), summary2.ThroughSequence, summary1.SnapshotHighWater, 2)
	if err != nil || summary3.Truncated {
		t.Fatalf("summary3=%+v err=%v", summary3, err)
	}

	chainDirectory := privateExportChainDirectory(t, root, "chain")
	writeExportChainPage(t, chainDirectory, "z-last.json", page3)
	writeExportChainPage(t, chainDirectory, "a-first.json", page1)
	writeExportChainPage(t, chainDirectory, "m-middle.json", page2)
	chain, err := VerifyReceiverExportDirectory(chainDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if chain.Format != ReceiverExportChainFormat || chain.Version != ReceiverExportChainVersion || chain.SnapshotHighWater != 5 ||
		chain.ThroughSequence != 5 || chain.PageCount != 3 || chain.BatchCount != 5 || chain.EventCount != 5 || chain.PagesSHA256 == "" {
		t.Fatalf("chain=%+v", chain)
	}

	renamedDirectory := privateExportChainDirectory(t, root, "renamed")
	writeExportChainPage(t, renamedDirectory, "003.json", page3)
	writeExportChainPage(t, renamedDirectory, "002.json", page2)
	writeExportChainPage(t, renamedDirectory, "001.json", page1)
	renamed, err := VerifyReceiverExportDirectory(renamedDirectory)
	if err != nil || renamed != chain {
		t.Fatalf("renamed=%+v chain=%+v err=%v", renamed, chain, err)
	}

	emptyDatabase := filepath.Join(root, "empty.db")
	emptyStore, err := OpenReceiverStore(emptyDatabase, nil)
	if err != nil {
		t.Fatal(err)
	}
	emptyStore.Close()
	emptyReader, err := OpenReceiverStoreReadOnly(emptyDatabase)
	if err != nil {
		t.Fatal(err)
	}
	emptyPage, _, err := emptyReader.ExportPage(context.Background(), 0, -1, 2)
	emptyReader.Close()
	if err != nil {
		t.Fatal(err)
	}
	emptyChainDirectory := privateExportChainDirectory(t, root, "empty-chain")
	writeExportChainPage(t, emptyChainDirectory, "empty.json", emptyPage)
	emptyChain, err := VerifyReceiverExportDirectory(emptyChainDirectory)
	if err != nil || emptyChain.PageCount != 1 || emptyChain.BatchCount != 0 || emptyChain.SnapshotHighWater != 0 {
		t.Fatalf("empty chain=%+v err=%v", emptyChain, err)
	}
}

func TestReceiverExportDirectoryRejectsMissingDuplicateMixedAndUnsafePages(t *testing.T) {
	root := privateReceiverTestDirectory(t)
	databasePath := filepath.Join(root, "security-events.db")
	clock := time.Date(2032, 7, 27, 16, 0, 0, 0, time.UTC)
	store, err := OpenReceiverStore(databasePath, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	key := bytesOf(0x72, 32)
	for sequence := int64(1); sequence <= 5; sequence++ {
		batch, body := receiverBatchFixture(t, key, "owner", sequence, clock.Add(time.Duration(sequence)*time.Second))
		if _, _, err := store.Accept(context.Background(), body, receiverContentDigest(body), batch.BatchID); err != nil {
			t.Fatal(err)
		}
	}
	store.Close()
	reader, err := OpenReceiverStoreReadOnly(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	page1, first, _ := reader.ExportPage(context.Background(), 0, -1, 2)
	page2, second, _ := reader.ExportPage(context.Background(), first.ThroughSequence, first.SnapshotHighWater, 2)
	page3, _, _ := reader.ExportPage(context.Background(), second.ThroughSequence, first.SnapshotHighWater, 2)
	mixedPage, _, err := reader.ExportPage(context.Background(), first.ThroughSequence, 4, 2)
	if err != nil {
		t.Fatal(err)
	}

	for name, pages := range map[string][][]byte{
		"missing middle": {page1, page3},
		"duplicate":      {page1, page1, page2, page3},
		"mixed snapshot": {page1, mixedPage},
		"incomplete":     {page1, page2},
		"nonzero start":  {page2, page3},
	} {
		t.Run(name, func(t *testing.T) {
			directory := privateExportChainDirectory(t, root, filepath.Base(t.Name()))
			for index, page := range pages {
				writeExportChainPage(t, directory, time.Unix(int64(index+1), 0).UTC().Format("150405")+".json", page)
			}
			if _, err := VerifyReceiverExportDirectory(directory); err == nil {
				t.Fatal("invalid export chain passed")
			}
		})
	}

	emptyDirectory := privateExportChainDirectory(t, root, "no-pages")
	if _, err := VerifyReceiverExportDirectory(emptyDirectory); err == nil {
		t.Fatal("empty export chain passed")
	}
	extraDirectory := privateExportChainDirectory(t, root, "extra")
	writeExportChainPage(t, extraDirectory, "page.json", page1)
	if err := os.WriteFile(filepath.Join(extraDirectory, "notes.txt"), []byte("not an export"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReceiverExportDirectory(extraDirectory); err == nil {
		t.Fatal("unrelated file passed")
	}
	linkDirectory := privateExportChainDirectory(t, root, "link")
	target := filepath.Join(root, "target.json")
	if err := os.WriteFile(target, page1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(linkDirectory, "page.json")); err == nil {
		if _, err := VerifyReceiverExportDirectory(linkDirectory); err == nil {
			t.Fatal("symlink export page passed")
		}
	}
	if runtime.GOOS != "windows" {
		publicDirectory := filepath.Join(root, "public-chain")
		if err := os.Mkdir(publicDirectory, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyReceiverExportDirectory(publicDirectory); err == nil {
			t.Fatal("public export chain directory passed")
		}
	}
	if _, err := VerifyReceiverExportDirectory("relative-chain"); err == nil {
		t.Fatal("relative export chain directory passed")
	}
}

func privateExportChainDirectory(t *testing.T, parent, name string) string {
	t.Helper()
	directory := filepath.Join(parent, name)
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	return directory
}

func writeExportChainPage(t *testing.T, directory, name string, page []byte) {
	t.Helper()
	if err := WriteReceiverExportExclusive(filepath.Join(directory, name), page); err != nil {
		t.Fatal(err)
	}
}
