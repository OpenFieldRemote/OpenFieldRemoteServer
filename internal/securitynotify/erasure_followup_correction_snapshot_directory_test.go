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
)

func TestErasureFollowUpCorrectionSnapshotDirectoryBindsBaseIsDeterministicAndPrivate(t *testing.T) {
	ctx := context.Background()
	root := privateReceiverTestDirectory(t)
	database := filepath.Join(root, "receiver.db")
	now := time.Date(2032, 8, 1, 1, 0, 0, 0, time.UTC)
	writer, err := OpenReceiverStore(database, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	appendErasureFollowUpFixtures(t, writer, bytesOf(0xa1, 32), now, 3)
	list, err := writer.ListErasureFollowUps(ctx, 0, 3)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 2; index++ {
		if _, _, err := writer.RecordErasureFollowUp(ctx, list.Items[index].FollowUpID, ErasureDispositionNotFound, evidenceDigest(byte(0xa2+index))); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(time.Hour)
	first, _, err := writer.CorrectErasureFollowUp(ctx, list.Items[0].FollowUpID, 0, ErasureCorrectionOperatorError,
		ErasureDispositionDeletedOrAnonymized, evidenceDigest(0xa4))
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	second, _, err := writer.CorrectErasureFollowUp(ctx, list.Items[1].FollowUpID, 0, ErasureCorrectionPolicyReclassification,
		ErasureDispositionRetainedUnderPolicy, evidenceDigest(0xa5))
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	third, _, err := writer.CorrectErasureFollowUp(ctx, list.Items[0].FollowUpID, 1, ErasureCorrectionSupersededEvidence,
		ErasureDispositionNotFound, evidenceDigest(0xa6))
	if err != nil {
		t.Fatal(err)
	}
	if first.Sequence != 1 || second.Sequence != 2 || third.Sequence != 3 || third.PreviousCorrectionID != first.CorrectionID {
		t.Fatalf("first=%+v second=%+v third=%+v", first, second, third)
	}
	if _, err := writer.CreateErasureFollowUpCorrectionSnapshotDirectory(ctx, filepath.Join(root, "writable"), 2, nil); !errors.Is(err, ErrErasureFollowUpInvalid) {
		t.Fatalf("writable snapshot err=%v", err)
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
	reader, err := OpenReceiverStoreReadOnly(database)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	_, baseSummary, err := reader.CreateErasureFollowUpSnapshot(ctx, signer)
	if err != nil {
		t.Fatal(err)
	}
	firstPath := filepath.Join(root, "correction-one")
	chain, err := reader.CreateErasureFollowUpCorrectionSnapshotDirectory(ctx, firstPath, 2, signer)
	if err != nil {
		t.Fatal(err)
	}
	if chain.Format != ErasureFollowUpCorrectionSnapshotChainFormat || chain.Version != 1 ||
		chain.CorrectionHighWater != 3 || chain.ItemCount != 3 || chain.PageCount != 2 ||
		chain.BaseSnapshotHighWater != 3 || chain.BaseOpenCount != 1 || chain.BaseRecordedCount != 2 ||
		chain.BaseItemsSHA256 != baseSummary.ItemsSHA256 || chain.SigningKeyID != trust.KeyID ||
		!chain.SignatureVerified || chain.SignatureTrusted || chain.PagesSHA256 == "" {
		t.Fatalf("chain=%+v base=%+v", chain, baseSummary)
	}
	verified, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(firstPath, []auditexport.TrustKey{trust})
	if err != nil || !verified.SignatureTrusted {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	chain.SignatureTrusted = true
	if verified != chain {
		t.Fatalf("verified=%+v chain=%+v", verified, chain)
	}
	assertErasureFollowUpSnapshotPageNames(t, firstPath, []string{"page-000001.signed.json", "page-000002.signed.json"})
	previous := ""
	for index := 1; index <= 2; index++ {
		data, err := ReadReceiverExportFile(filepath.Join(firstPath, fmt.Sprintf("page-%06d.signed.json", index)))
		if err != nil {
			t.Fatal(err)
		}
		page, err := VerifyErasureFollowUpCorrectionSnapshotPage(data, []auditexport.TrustKey{trust})
		if err != nil || page.PageIndex != index || page.PreviousPageFileSHA256 != previous || page.BaseItemsSHA256 != baseSummary.ItemsSHA256 {
			t.Fatalf("page=%+v err=%v", page, err)
		}
		previous = page.FileSHA256
		for _, secret := range []string{list.Items[0].FollowUpID, first.CorrectionID, privatePath, trustPath, firstPath} {
			if strings.Contains(mustJSON(t, page), secret) {
				t.Fatalf("page summary exposed %q", secret)
			}
		}
	}
	secondPath := filepath.Join(root, "correction-two")
	secondChain, err := reader.CreateErasureFollowUpCorrectionSnapshotDirectory(ctx, secondPath, 2, signer)
	if err != nil || secondChain.PagesSHA256 != chain.PagesSHA256 {
		t.Fatalf("second=%+v err=%v", secondChain, err)
	}
	for index := 1; index <= 2; index++ {
		name := fmt.Sprintf("page-%06d.signed.json", index)
		left, _ := os.ReadFile(filepath.Join(firstPath, name))
		right, err := os.ReadFile(filepath.Join(secondPath, name))
		if err != nil || !bytes.Equal(left, right) {
			t.Fatalf("page=%s equal=%v err=%v", name, bytes.Equal(left, right), err)
		}
	}
	if _, err := reader.CreateErasureFollowUpCorrectionSnapshotDirectory(ctx, firstPath, 2, signer); !errors.Is(err, ErrReceiverConflict) {
		t.Fatalf("existing target err=%v", err)
	}
	otherPrivate, otherTrustPath := filepath.Join(root, "other-private.json"), filepath.Join(root, "other-trust.json")
	otherTrust, err := auditexport.GenerateSigningKeyPair(otherPrivate, otherTrustPath, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(firstPath, []auditexport.TrustKey{otherTrust}); err == nil {
		t.Fatal("correction snapshot passed with wrong trust")
	}
}

func TestErasureFollowUpCorrectionSnapshotDirectorySupportsMoreThanSingleFileBound(t *testing.T) {
	if testing.Short() {
		t.Skip("large correction snapshot chain")
	}
	ctx := context.Background()
	root := privateReceiverTestDirectory(t)
	database := filepath.Join(root, "large.db")
	now := time.Date(2032, 8, 1, 2, 0, 0, 0, time.UTC)
	writer, err := OpenReceiverStore(database, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	appendErasureFollowUpFixtures(t, writer, bytesOf(0xa7, 32), now, 1)
	list, err := writer.ListErasureFollowUps(ctx, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := writer.RecordErasureFollowUp(ctx, list.Items[0].FollowUpID, ErasureDispositionNotFound, evidenceDigest(0xa8)); err != nil {
		t.Fatal(err)
	}
	const total = MaxErasureFollowUpSnapshotItems + 1
	tx, err := writer.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	previous := ""
	for sequence := int64(1); sequence <= total; sequence++ {
		correctionID := erasureFollowUpCorrectionID(list.Items[0].FollowUpID, sequence, previous,
			ErasureCorrectionSupersededEvidence, ErasureDispositionNotFound, evidenceDigest(0xa9))
		var predecessor any
		if previous != "" {
			predecessor = previous
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO account_erasure_follow_up_corrections(
			correction_id, correction_sequence, follow_up_id, revision, previous_correction_id, reason, disposition, evidence_sha256, recorded_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`, correctionID, sequence, list.Items[0].FollowUpID, sequence, predecessor,
			ErasureCorrectionSupersededEvidence, ErasureDispositionNotFound, evidenceDigest(0xa9), now.Unix()); err != nil {
			t.Fatalf("sequence=%d err=%v", sequence, err)
		}
		previous = correctionID
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	privatePath, trustPath := filepath.Join(root, "private.json"), filepath.Join(root, "trust.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, trustPath, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := auditexport.LoadSigner(privatePath)
	reader, err := OpenReceiverStoreReadOnly(database)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	baseTarget := filepath.Join(root, "large-base-chain")
	if _, err := reader.CreateErasureFollowUpSnapshotDirectory(ctx, baseTarget, 1000, signer); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "large-correction-chain")
	chain, err := reader.CreateErasureFollowUpCorrectionSnapshotDirectory(ctx, target, 1000, signer)
	if err != nil {
		t.Fatal(err)
	}
	if chain.CorrectionHighWater != total || chain.ItemCount != total || chain.PageCount != 33 ||
		chain.BaseSnapshotHighWater != 1 || chain.BaseRecordedCount != 1 {
		t.Fatalf("chain=%+v", chain)
	}
	verified, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(target, []auditexport.TrustKey{trust})
	if err != nil || verified.ItemCount != total || verified.PageCount != 33 {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	combined, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseTarget, target,
		[]auditexport.TrustKey{trust}, []auditexport.TrustKey{trust})
	if err != nil || combined.CorrectionHighWater != total || combined.CorrectedFollowUpCount != 1 ||
		!combined.BaseBindingVerified || !combined.CorrectionReferencesVerified {
		t.Fatalf("combined=%+v err=%v", combined, err)
	}
}

func TestErasureFollowUpCorrectionSnapshotDirectoryRepresentsEmptyCorrectionLedger(t *testing.T) {
	ctx := context.Background()
	root := privateReceiverTestDirectory(t)
	database := filepath.Join(root, "empty.db")
	now := time.Date(2032, 8, 1, 2, 30, 0, 0, time.UTC)
	writer, err := OpenReceiverStore(database, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	appendErasureFollowUpFixtures(t, writer, bytesOf(0xab, 32), now, 1)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	privatePath, trustPath := filepath.Join(root, "private"), filepath.Join(root, "trust")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, trustPath, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := auditexport.LoadSigner(privatePath)
	reader, err := OpenReceiverStoreReadOnly(database)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	baseTarget := filepath.Join(root, "empty-base")
	if _, err := reader.CreateErasureFollowUpSnapshotDirectory(ctx, baseTarget, 1000, signer); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "empty-chain")
	chain, err := reader.CreateErasureFollowUpCorrectionSnapshotDirectory(ctx, target, 1000, signer)
	if err != nil || chain.CorrectionHighWater != 0 || chain.ItemCount != 0 || chain.PageCount != 1 ||
		chain.BaseSnapshotHighWater != 1 || chain.BaseOpenCount != 1 || chain.BaseRecordedCount != 0 {
		t.Fatalf("chain=%+v err=%v", chain, err)
	}
	verified, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(target, []auditexport.TrustKey{trust})
	if err != nil || verified.CorrectionHighWater != 0 || !verified.SignatureTrusted {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	combined, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseTarget, target,
		[]auditexport.TrustKey{trust}, []auditexport.TrustKey{trust})
	if err != nil || combined.CorrectionHighWater != 0 || combined.CorrectedFollowUpCount != 0 ||
		!combined.BaseBindingVerified || !combined.CorrectionReferencesVerified {
		t.Fatalf("combined=%+v err=%v", combined, err)
	}
}

func TestErasureFollowUpCorrectionSnapshotDirectoryRejectsMissingTamperedMixedAndUnsafePages(t *testing.T) {
	root, source, trust, _ := correctionSnapshotFixture(t, 3, 1)
	page1, _ := os.ReadFile(filepath.Join(source, "page-000001.signed.json"))
	page2, _ := os.ReadFile(filepath.Join(source, "page-000002.signed.json"))
	page3, _ := os.ReadFile(filepath.Join(source, "page-000003.signed.json"))
	for name, pages := range map[string][][]byte{
		"missing": {page1, page3}, "duplicate": {page1, page1, page2, page3}, "incomplete": {page1, page2}, "nonzero": {page2, page3},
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
			if _, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(directory, []auditexport.TrustKey{trust}); err == nil {
				t.Fatal("invalid correction snapshot chain passed")
			}
		})
	}
	renamed := filepath.Join(root, "renamed")
	if err := os.Mkdir(renamed, 0o700); err != nil {
		t.Fatal(err)
	}
	for index, page := range [][]byte{page3, page1, page2} {
		if err := WriteReceiverExportExclusive(filepath.Join(renamed, fmt.Sprintf("renamed-%d", index)), page); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(renamed, []auditexport.TrustKey{trust}); err != nil {
		t.Fatalf("renamed chain failed: %v", err)
	}
	tampered := filepath.Join(root, "tampered")
	if err := os.Mkdir(tampered, 0o700); err != nil {
		t.Fatal(err)
	}
	page1[len(page1)/2] ^= 1
	if err := WriteReceiverExportExclusive(filepath.Join(tampered, "page"), page1); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(tampered, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("tampered page passed")
	}
	extra := filepath.Join(root, "extra")
	if err := os.Mkdir(extra, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(extra, "page"), page2); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extra, "notes"), []byte("not signed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(extra, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("extra file passed")
	}
	if runtime.GOOS != "windows" {
		public := filepath.Join(root, "public")
		if err := os.Mkdir(public, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(public, []auditexport.TrustKey{trust}); err == nil {
			t.Fatal("public directory passed")
		}
		link := filepath.Join(root, "link")
		if err := os.Mkdir(link, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(source, "page-000001.signed.json"), filepath.Join(link, "page")); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(link, []auditexport.TrustKey{trust}); err == nil {
			t.Fatal("symlink passed")
		}
	}
	if _, err := VerifyErasureFollowUpCorrectionSnapshotDirectory("relative", []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("relative path passed")
	}
}

func TestErasureFollowUpCorrectionSnapshotRejectsResignedStructuralAndChainMutations(t *testing.T) {
	root, source, trust, signer := correctionSnapshotFixture(t, 2, 1)
	firstData, _ := os.ReadFile(filepath.Join(source, "page-000001.signed.json"))
	secondData, _ := os.ReadFile(filepath.Join(source, "page-000002.signed.json"))
	valid := decodeErasureFollowUpCorrectionSnapshotPageForTest(t, secondData, trust)
	mutations := map[string]func(*erasureFollowUpCorrectionSnapshotPagePayload){
		"page":       func(p *erasureFollowUpCorrectionSnapshotPagePayload) { p.PageIndex = 1 },
		"high water": func(p *erasureFollowUpCorrectionSnapshotPagePayload) { p.CorrectionHighWater++ },
		"base count": func(p *erasureFollowUpCorrectionSnapshotPagePayload) { p.BaseOpenCount++ },
		"through":    func(p *erasureFollowUpCorrectionSnapshotPagePayload) { p.ThroughSequence = p.AfterSequence },
		"digest": func(p *erasureFollowUpCorrectionSnapshotPagePayload) {
			p.ItemsSHA256 = "sha256-" + strings.Repeat("0", 64)
		},
		"sequence": func(p *erasureFollowUpCorrectionSnapshotPagePayload) {
			p.Items[0].Sequence++
			_, p.ItemsSHA256 = erasureFollowUpCorrectionSnapshotItemsDigest(p.Items)
		},
		"identity": func(p *erasureFollowUpCorrectionSnapshotPagePayload) {
			p.Items[0].Reason = ErasureCorrectionSupersededEvidence
			_, p.ItemsSHA256 = erasureFollowUpCorrectionSnapshotItemsDigest(p.Items)
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := valid
			candidate.Items = append([]ErasureFollowUpCorrection(nil), valid.Items...)
			mutate(&candidate)
			data := signErasureFollowUpCorrectionSnapshotPageForTest(t, signer, candidate)
			if _, err := VerifyErasureFollowUpCorrectionSnapshotPage(data, []auditexport.TrustKey{trust}); err == nil {
				t.Fatal("invalid re-signed page passed")
			}
		})
	}
	validJSON, _ := json.Marshal(valid)
	unknownJSON := append(append([]byte(nil), validJSON[:len(validJSON)-1]...), []byte(`,"unknown":true}`)...)
	unknown, _ := signer.Wrap(unknownJSON)
	if _, err := VerifyErasureFollowUpCorrectionSnapshotPage(unknown, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("unknown field passed")
	}
	nonCanonical, _ := signer.Wrap(append([]byte(" "), validJSON...))
	if _, err := VerifyErasureFollowUpCorrectionSnapshotPage(nonCanonical, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("noncanonical page passed")
	}
	wrongLink := valid
	wrongLink.Items = append([]ErasureFollowUpCorrection(nil), valid.Items...)
	wrongLink.PreviousPageFileSHA256 = "sha256-" + strings.Repeat("0", 64)
	wrongLinkData := signErasureFollowUpCorrectionSnapshotPageForTest(t, signer, wrongLink)
	if _, err := VerifyErasureFollowUpCorrectionSnapshotPage(wrongLinkData, []auditexport.TrustKey{trust}); err != nil {
		t.Fatalf("individually valid external predecessor failed: %v", err)
	}
	wrongLinkDirectory := filepath.Join(root, "wrong-link")
	if err := os.Mkdir(wrongLinkDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(wrongLinkDirectory, "first"), firstData); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(wrongLinkDirectory, "second"), wrongLinkData); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(wrongLinkDirectory, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("wrong predecessor passed chain")
	}
	wrongBase := valid
	wrongBase.Items = append([]ErasureFollowUpCorrection(nil), valid.Items...)
	wrongBase.BaseItemsSHA256 = "sha256-" + strings.Repeat("0", 64)
	wrongBaseData := signErasureFollowUpCorrectionSnapshotPageForTest(t, signer, wrongBase)
	if _, err := VerifyErasureFollowUpCorrectionSnapshotPage(wrongBaseData, []auditexport.TrustKey{trust}); err != nil {
		t.Fatalf("individually valid external base binding failed: %v", err)
	}
	wrongBaseDirectory := filepath.Join(root, "wrong-base")
	if err := os.Mkdir(wrongBaseDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(wrongBaseDirectory, "first"), firstData); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(wrongBaseDirectory, "second"), wrongBaseData); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(wrongBaseDirectory, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("inconsistent base ledger binding passed chain")
	}
	chainBreak := valid
	chainBreak.Items = append([]ErasureFollowUpCorrection(nil), valid.Items...)
	chainBreak.Items[0].Revision = 2
	chainBreak.Items[0].PreviousCorrectionID = chainBreak.Items[0].CorrectionID
	chainBreak.Items[0].CorrectionID = erasureFollowUpCorrectionID(chainBreak.Items[0].FollowUpID, 2,
		chainBreak.Items[0].PreviousCorrectionID, chainBreak.Items[0].Reason, chainBreak.Items[0].Disposition, chainBreak.Items[0].EvidenceSHA256)
	_, chainBreak.ItemsSHA256 = erasureFollowUpCorrectionSnapshotItemsDigest(chainBreak.Items)
	chainBreakData := signErasureFollowUpCorrectionSnapshotPageForTest(t, signer, chainBreak)
	chainBreakDirectory := filepath.Join(root, "chain-break")
	if err := os.Mkdir(chainBreakDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(chainBreakDirectory, "first"), firstData); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(chainBreakDirectory, "second"), chainBreakData); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(chainBreakDirectory, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("broken per-follow-up chain passed")
	}
	otherPrivate, otherTrustPath := filepath.Join(root, "other-private"), filepath.Join(root, "other-trust")
	otherTrust, err := auditexport.GenerateSigningKeyPair(otherPrivate, otherTrustPath, time.Date(2032, 8, 1, 5, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, _ := auditexport.LoadSigner(otherPrivate)
	mixed := signErasureFollowUpCorrectionSnapshotPageForTest(t, otherSigner, valid)
	mixedDirectory := filepath.Join(root, "mixed")
	if err := os.Mkdir(mixedDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(mixedDirectory, "first"), firstData); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(mixedDirectory, "second"), mixed); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(mixedDirectory, []auditexport.TrustKey{trust, otherTrust}); err == nil {
		t.Fatal("mixed signing keys passed")
	}
}

func correctionSnapshotFixture(t *testing.T, corrections, pageLimit int) (string, string, auditexport.TrustKey, *auditexport.Signer) {
	t.Helper()
	ctx := context.Background()
	root := privateReceiverTestDirectory(t)
	database := filepath.Join(root, "receiver.db")
	now := time.Date(2032, 8, 1, 3, 0, 0, 0, time.UTC)
	writer, err := OpenReceiverStore(database, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	appendErasureFollowUpFixtures(t, writer, bytesOf(0xaa, 32), now, corrections)
	list, err := writer.ListErasureFollowUps(ctx, 0, corrections)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < corrections; index++ {
		if _, _, err := writer.RecordErasureFollowUp(ctx, list.Items[index].FollowUpID, ErasureDispositionNotFound, evidenceDigest(byte(0xb0+index))); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Second)
		if _, _, err := writer.CorrectErasureFollowUp(ctx, list.Items[index].FollowUpID, 0, ErasureCorrectionOperatorError,
			ErasureDispositionDeletedOrAnonymized, evidenceDigest(byte(0xc0+index))); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	privatePath, trustPath := filepath.Join(root, "private"), filepath.Join(root, "trust")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, trustPath, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := auditexport.LoadSigner(privatePath)
	reader, err := OpenReceiverStoreReadOnly(database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	source := filepath.Join(root, "source")
	if _, err := reader.CreateErasureFollowUpCorrectionSnapshotDirectory(ctx, source, pageLimit, signer); err != nil {
		t.Fatal(err)
	}
	return root, source, trust, signer
}

func decodeErasureFollowUpCorrectionSnapshotPageForTest(t *testing.T, data []byte,
	trust auditexport.TrustKey) erasureFollowUpCorrectionSnapshotPagePayload {
	t.Helper()
	signed, err := auditexport.VerifySignedPayload(data, []auditexport.TrustKey{trust})
	if err != nil {
		t.Fatal(err)
	}
	var payload erasureFollowUpCorrectionSnapshotPagePayload
	if err := json.Unmarshal(signed.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func signErasureFollowUpCorrectionSnapshotPageForTest(t *testing.T, signer *auditexport.Signer,
	payload erasureFollowUpCorrectionSnapshotPagePayload) []byte {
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
