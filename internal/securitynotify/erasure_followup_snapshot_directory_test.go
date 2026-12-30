package securitynotify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestErasureFollowUpSnapshotDirectoryIsDeterministicCompleteAndPrivate(t *testing.T) {
	ctx := context.Background()
	root := privateReceiverTestDirectory(t)
	databasePath := filepath.Join(root, "receiver.db")
	now := time.Date(2032, 7, 31, 1, 0, 0, 0, time.UTC)
	writer, err := OpenReceiverStore(databasePath, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	appendErasureFollowUpFixtures(t, writer, bytesOf(0x91, 32), now, 5)
	list, err := writer.ListErasureFollowUps(ctx, 0, 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := writer.RecordErasureFollowUp(ctx, list.Items[0].FollowUpID, ErasureDispositionNotFound, evidenceDigest(0x92)); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.CreateErasureFollowUpSnapshotDirectory(ctx, filepath.Join(root, "writable"), 2, nil); !errors.Is(err, ErrErasureFollowUpInvalid) {
		t.Fatalf("writable chain err=%v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	privatePath, trustPath := filepath.Join(root, "private.json"), filepath.Join(root, "trust.json")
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
	defer reader.Close()
	firstPath := filepath.Join(root, "snapshot-one")
	first, err := reader.CreateErasureFollowUpSnapshotDirectory(ctx, firstPath, 2, signer)
	if err != nil {
		t.Fatal(err)
	}
	if first.Format != ErasureFollowUpSnapshotChainFormat || first.Version != ErasureFollowUpSnapshotChainVersion ||
		first.SnapshotHighWater != 5 || first.ItemCount != 5 || first.PageCount != 3 || first.OpenCount != 4 || first.RecordedCount != 1 ||
		first.SigningKeyID != trust.KeyID || !first.SignatureVerified || first.SignatureTrusted ||
		first.ItemsSHA256 == "" || first.PagesSHA256 == "" {
		t.Fatalf("first=%+v", first)
	}
	_, legacy, err := reader.CreateErasureFollowUpSnapshot(ctx, signer)
	if err != nil || legacy.ItemsSHA256 != first.ItemsSHA256 {
		t.Fatalf("legacy=%+v chain=%+v err=%v", legacy, first, err)
	}
	verified, err := VerifyErasureFollowUpSnapshotDirectory(firstPath, []auditexport.TrustKey{trust})
	if err != nil || !verified.SignatureTrusted {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	first.SignatureTrusted = true
	if verified != first {
		t.Fatalf("verified=%+v first=%+v", verified, first)
	}
	assertErasureFollowUpSnapshotPageNames(t, firstPath, []string{
		"page-000001.signed.json", "page-000002.signed.json", "page-000003.signed.json",
	})
	var previous string
	for index := 1; index <= 3; index++ {
		data, err := ReadReceiverExportFile(filepath.Join(firstPath, fmt.Sprintf("page-%06d.signed.json", index)))
		if err != nil {
			t.Fatal(err)
		}
		page, err := VerifyErasureFollowUpSnapshotPage(data, []auditexport.TrustKey{trust})
		if err != nil || page.PageIndex != index || page.PreviousPageFileSHA256 != previous {
			t.Fatalf("page=%+v err=%v", page, err)
		}
		previous = page.FileSHA256
		for _, secret := range []string{"private-admin", "private-account", privatePath, trustPath, firstPath} {
			if strings.Contains(mustJSON(t, page), secret) {
				t.Fatalf("page summary exposed %q", secret)
			}
		}
	}
	secondPath := filepath.Join(root, "snapshot-two")
	second, err := reader.CreateErasureFollowUpSnapshotDirectory(ctx, secondPath, 2, signer)
	if err != nil {
		t.Fatal(err)
	}
	if second.PagesSHA256 != first.PagesSHA256 {
		t.Fatalf("second=%+v first=%+v", second, first)
	}
	for index := 1; index <= 3; index++ {
		name := fmt.Sprintf("page-%06d.signed.json", index)
		left, _ := os.ReadFile(filepath.Join(firstPath, name))
		right, err := os.ReadFile(filepath.Join(secondPath, name))
		if err != nil || !bytes.Equal(left, right) {
			t.Fatalf("page=%s equal=%v err=%v", name, bytes.Equal(left, right), err)
		}
	}
	if _, err := reader.CreateErasureFollowUpSnapshotDirectory(ctx, firstPath, 2, signer); !errors.Is(err, ErrReceiverConflict) {
		t.Fatalf("existing target err=%v", err)
	}
	otherPrivate, otherTrustPath := filepath.Join(root, "other-private.json"), filepath.Join(root, "other-trust.json")
	otherTrust, err := auditexport.GenerateSigningKeyPair(otherPrivate, otherTrustPath, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpSnapshotDirectory(firstPath, []auditexport.TrustKey{otherTrust}); err == nil {
		t.Fatal("snapshot chain passed with wrong trust")
	}
}

func TestErasureFollowUpSnapshotDirectorySupportsMoreThanLegacySnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("large signed snapshot chain")
	}
	ctx := context.Background()
	root := privateReceiverTestDirectory(t)
	databasePath := filepath.Join(root, "large.db")
	now := time.Date(2032, 7, 31, 2, 0, 0, 0, time.UTC)
	writer, err := OpenReceiverStore(databasePath, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	const total = MaxErasureFollowUpSnapshotItems + 1
	appendErasureFollowUpFixtures(t, writer, bytesOf(0x93, 32), now, total)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	privatePath, trustPath := filepath.Join(root, "large-private.json"), filepath.Join(root, "large-trust.json")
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
	defer reader.Close()
	if _, _, err := reader.CreateErasureFollowUpSnapshot(ctx, signer); !errors.Is(err, ErrErasureFollowUpInvalid) {
		t.Fatalf("legacy snapshot err=%v", err)
	}
	target := filepath.Join(root, "large-chain")
	chain, err := reader.CreateErasureFollowUpSnapshotDirectory(ctx, target, 1000, signer)
	if err != nil {
		t.Fatal(err)
	}
	if chain.SnapshotHighWater != total || chain.ItemCount != total || chain.OpenCount != total || chain.RecordedCount != 0 || chain.PageCount != 33 {
		t.Fatalf("chain=%+v", chain)
	}
	verified, err := VerifyErasureFollowUpSnapshotDirectory(target, []auditexport.TrustKey{trust})
	if err != nil || verified.ItemCount != total || verified.PageCount != 33 {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
}

func TestErasureFollowUpSnapshotDirectoryRejectsMissingDuplicateMixedAndUnsafePages(t *testing.T) {
	ctx := context.Background()
	root := privateReceiverTestDirectory(t)
	databasePath := filepath.Join(root, "receiver.db")
	now := time.Date(2032, 7, 31, 3, 0, 0, 0, time.UTC)
	writer, err := OpenReceiverStore(databasePath, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	appendErasureFollowUpFixtures(t, writer, bytesOf(0x94, 32), now, 5)
	writer.Close()
	privatePath, trustPath := filepath.Join(root, "private.json"), filepath.Join(root, "trust.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, trustPath, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := auditexport.LoadSigner(privatePath)
	reader, err := OpenReceiverStoreReadOnly(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	source := filepath.Join(root, "source")
	if _, err := reader.CreateErasureFollowUpSnapshotDirectory(ctx, source, 2, signer); err != nil {
		t.Fatal(err)
	}
	page1, _ := os.ReadFile(filepath.Join(source, "page-000001.signed.json"))
	page2, _ := os.ReadFile(filepath.Join(source, "page-000002.signed.json"))
	page3, _ := os.ReadFile(filepath.Join(source, "page-000003.signed.json"))
	for name, pages := range map[string][][]byte{
		"missing-middle": {page1, page3},
		"duplicate":      {page1, page1, page2, page3},
		"incomplete":     {page1, page2},
		"nonzero-start":  {page2, page3},
	} {
		t.Run(name, func(t *testing.T) {
			directory := filepath.Join(root, name)
			if err := os.Mkdir(directory, 0o700); err != nil {
				t.Fatal(err)
			}
			for index, page := range pages {
				if err := WriteReceiverExportExclusive(filepath.Join(directory, fmt.Sprintf("%d.json", index)), page); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := VerifyErasureFollowUpSnapshotDirectory(directory, []auditexport.TrustKey{trust}); err == nil {
				t.Fatal("invalid snapshot chain passed")
			}
		})
	}
	renamed := filepath.Join(root, "renamed")
	if err := os.Mkdir(renamed, 0o700); err != nil {
		t.Fatal(err)
	}
	for index, page := range [][]byte{page3, page1, page2} {
		if err := WriteReceiverExportExclusive(filepath.Join(renamed, fmt.Sprintf("renamed-%d.json", index)), page); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := VerifyErasureFollowUpSnapshotDirectory(renamed, []auditexport.TrustKey{trust}); err != nil {
		t.Fatalf("renamed valid chain failed: %v", err)
	}
	extra := filepath.Join(root, "extra")
	if err := os.Mkdir(extra, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(extra, "page.json"), page1); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extra, "notes.txt"), []byte("not a snapshot page"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpSnapshotDirectory(extra, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("unrelated file passed")
	}
	tampered := filepath.Join(root, "tampered")
	if err := os.Mkdir(tampered, 0o700); err != nil {
		t.Fatal(err)
	}
	page1[len(page1)/2] ^= 1
	if err := WriteReceiverExportExclusive(filepath.Join(tampered, "page.json"), page1); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpSnapshotDirectory(tampered, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("tampered page passed")
	}
	if runtime.GOOS != "windows" {
		public := filepath.Join(root, "public")
		if err := os.Mkdir(public, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyErasureFollowUpSnapshotDirectory(public, []auditexport.TrustKey{trust}); err == nil {
			t.Fatal("public directory passed")
		}
		linkDirectory := filepath.Join(root, "link")
		if err := os.Mkdir(linkDirectory, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(source, "page-000001.signed.json"), filepath.Join(linkDirectory, "page.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyErasureFollowUpSnapshotDirectory(linkDirectory, []auditexport.TrustKey{trust}); err == nil {
			t.Fatal("symlink page passed")
		}
	}
	if _, err := VerifyErasureFollowUpSnapshotDirectory("relative", []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("relative directory passed")
	}
}

func TestErasureFollowUpSnapshotPageRejectsResignedStructuralMutationAndCrossPageDuplicate(t *testing.T) {
	ctx := context.Background()
	root := privateReceiverTestDirectory(t)
	databasePath := filepath.Join(root, "receiver.db")
	now := time.Date(2032, 7, 31, 4, 0, 0, 0, time.UTC)
	writer, err := OpenReceiverStore(databasePath, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	appendErasureFollowUpFixtures(t, writer, bytesOf(0x95, 32), now, 2)
	writer.Close()
	privatePath, trustPath := filepath.Join(root, "private.json"), filepath.Join(root, "trust.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, trustPath, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := auditexport.LoadSigner(privatePath)
	reader, _ := OpenReceiverStoreReadOnly(databasePath)
	defer reader.Close()
	source := filepath.Join(root, "source")
	if _, err := reader.CreateErasureFollowUpSnapshotDirectory(ctx, source, 1, signer); err != nil {
		t.Fatal(err)
	}
	firstData, _ := os.ReadFile(filepath.Join(source, "page-000001.signed.json"))
	secondData, _ := os.ReadFile(filepath.Join(source, "page-000002.signed.json"))
	firstPayload := decodeErasureFollowUpSnapshotPageForTest(t, firstData, trust)
	validPayload := decodeErasureFollowUpSnapshotPageForTest(t, secondData, trust)
	mutations := map[string]func(*erasureFollowUpSnapshotPagePayload){
		"page index":   func(payload *erasureFollowUpSnapshotPagePayload) { payload.PageIndex = 1 },
		"high water":   func(payload *erasureFollowUpSnapshotPagePayload) { payload.SnapshotHighWater = 3 },
		"total counts": func(payload *erasureFollowUpSnapshotPagePayload) { payload.OpenCount = 1 },
		"through":      func(payload *erasureFollowUpSnapshotPagePayload) { payload.ThroughSequence = payload.AfterSequence },
		"items digest": func(payload *erasureFollowUpSnapshotPagePayload) {
			payload.ItemsSHA256 = "sha256-" + strings.Repeat("0", 64)
		},
		"item sequence": func(payload *erasureFollowUpSnapshotPagePayload) {
			payload.Items[0].Sequence++
			_, payload.ItemsSHA256 = erasureFollowUpSnapshotItemsDigest(payload.Items)
		},
		"item state": func(payload *erasureFollowUpSnapshotPagePayload) {
			payload.Items[0].State = "closed"
			_, payload.ItemsSHA256 = erasureFollowUpSnapshotItemsDigest(payload.Items)
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := validPayload
			candidate.Items = append([]ErasureFollowUp(nil), validPayload.Items...)
			mutate(&candidate)
			data := signErasureFollowUpSnapshotPageForTest(t, signer, candidate)
			if _, err := VerifyErasureFollowUpSnapshotPage(data, []auditexport.TrustKey{trust}); err == nil {
				t.Fatal("invalid re-signed snapshot page passed")
			}
		})
	}
	validJSON, err := json.Marshal(validPayload)
	if err != nil {
		t.Fatal(err)
	}
	unknownJSON := append(append([]byte(nil), validJSON[:len(validJSON)-1]...), []byte(`,"unknown":true}`)...)
	unknownData, err := signer.Wrap(unknownJSON)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpSnapshotPage(unknownData, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("unknown snapshot page field passed")
	}
	nonCanonicalData, err := signer.Wrap(append([]byte(" "), validJSON...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpSnapshotPage(nonCanonicalData, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("non-canonical snapshot page passed")
	}
	wrongLinkPayload := validPayload
	wrongLinkPayload.Items = append([]ErasureFollowUp(nil), validPayload.Items...)
	wrongLinkPayload.PreviousPageFileSHA256 = "sha256-" + strings.Repeat("0", 64)
	wrongLinkData := signErasureFollowUpSnapshotPageForTest(t, signer, wrongLinkPayload)
	if _, err := VerifyErasureFollowUpSnapshotPage(wrongLinkData, []auditexport.TrustKey{trust}); err != nil {
		t.Fatalf("individually valid page with external predecessor failed: %v", err)
	}
	wrongLinkDirectory := filepath.Join(root, "wrong-link")
	if err := os.Mkdir(wrongLinkDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(wrongLinkDirectory, "first.json"), firstData); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(wrongLinkDirectory, "second.json"), wrongLinkData); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpSnapshotDirectory(wrongLinkDirectory, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("wrong previous page digest passed complete-chain verification")
	}
	otherPrivatePath := filepath.Join(root, "other-private.json")
	otherTrustPath := filepath.Join(root, "other-trust.json")
	otherTrust, err := auditexport.GenerateSigningKeyPair(otherPrivatePath, otherTrustPath, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := auditexport.LoadSigner(otherPrivatePath)
	if err != nil {
		t.Fatal(err)
	}
	mixedKeyData := signErasureFollowUpSnapshotPageForTest(t, otherSigner, validPayload)
	mixedKeyDirectory := filepath.Join(root, "mixed-key")
	if err := os.Mkdir(mixedKeyDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(mixedKeyDirectory, "first.json"), firstData); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(mixedKeyDirectory, "second.json"), mixedKeyData); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpSnapshotDirectory(mixedKeyDirectory, []auditexport.TrustKey{trust, otherTrust}); err == nil {
		t.Fatal("mixed signing keys passed complete-chain verification")
	}
	duplicatePayload := validPayload
	duplicatePayload.Items = append([]ErasureFollowUp(nil), validPayload.Items...)
	duplicatePayload.Items[0].FollowUpID = firstPayload.Items[0].FollowUpID
	_, duplicatePayload.ItemsSHA256 = erasureFollowUpSnapshotItemsDigest(duplicatePayload.Items)
	duplicateData := signErasureFollowUpSnapshotPageForTest(t, signer, duplicatePayload)
	duplicateDirectory := filepath.Join(root, "cross-page-duplicate")
	if err := os.Mkdir(duplicateDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(duplicateDirectory, "first.json"), firstData); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(duplicateDirectory, "second.json"), duplicateData); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpSnapshotDirectory(duplicateDirectory, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("cross-page duplicate follow-up ID passed")
	}
}

func appendErasureFollowUpFixtures(t *testing.T, receiver *ReceiverStore, key []byte, now time.Time, count int) {
	t.Helper()
	ctx := context.Background()
	for offset := 0; offset < count; {
		batchSize := 100
		if remaining := count - offset; remaining < batchSize {
			batchSize = remaining
		}
		entries := make([]store.AuditArchiveEntry, 0, batchSize)
		for index := 0; index < batchSize; index++ {
			sequence := int64(offset + index + 1)
			entries = append(entries, store.AuditArchiveEntry{
				Sequence: sequence,
				Event: store.AuditEvent{
					ID: fmt.Sprintf("private-audit-%d", sequence), OccurredAt: now.Add(time.Duration(sequence) * time.Nanosecond),
					ActorType: "user", ActorID: "private-admin", Action: "team.user.erasure_apply",
					TargetType: "user", TargetID: fmt.Sprintf("private-account-%d", sequence), Outcome: "success",
				},
			})
		}
		batch, body, err := BuildBatch("default", key, entries)
		if err != nil {
			t.Fatal(err)
		}
		if _, duplicate, err := receiver.Accept(ctx, body, receiverContentDigest(body), batch.BatchID); err != nil || duplicate {
			t.Fatalf("offset=%d duplicate=%v err=%v", offset, duplicate, err)
		}
		offset += batchSize
	}
}

func assertErasureFollowUpSnapshotPageNames(t *testing.T, directory string, expected []string) {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != len(expected) {
		t.Fatalf("entries=%v err=%v", entries, err)
	}
	for index, entry := range entries {
		info, infoErr := entry.Info()
		if entry.Name() != expected[index] || entry.IsDir() || infoErr != nil || info.Mode().Perm()&0o077 != 0 {
			t.Fatalf("entry=%s info=%v err=%v", entry.Name(), info, infoErr)
		}
	}
}

func decodeErasureFollowUpSnapshotPageForTest(t *testing.T, data []byte, trust auditexport.TrustKey) erasureFollowUpSnapshotPagePayload {
	t.Helper()
	signed, err := auditexport.VerifySignedPayload(data, []auditexport.TrustKey{trust})
	if err != nil {
		t.Fatal(err)
	}
	var payload erasureFollowUpSnapshotPagePayload
	if err := json.Unmarshal(signed.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func signErasureFollowUpSnapshotPageForTest(t *testing.T, signer *auditexport.Signer, payload erasureFollowUpSnapshotPagePayload) []byte {
	t.Helper()
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	data, err := signer.Wrap(payloadJSON)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
