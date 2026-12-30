package securitynotify

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

func TestVerifyErasureFollowUpEffectiveSnapshotDirectoriesSupportsIndependentKeysAndReferences(t *testing.T) {
	ctx := context.Background()
	root := privateReceiverTestDirectory(t)
	database := filepath.Join(root, "receiver.db")
	now := time.Date(2032, 8, 2, 1, 0, 0, 0, time.UTC)
	writer, err := OpenReceiverStore(database, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	appendErasureFollowUpFixtures(t, writer, bytesOf(0xd1, 32), now, 3)
	list, err := writer.ListErasureFollowUps(ctx, 0, 3)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 2; index++ {
		if _, _, err := writer.RecordErasureFollowUp(ctx, list.Items[index].FollowUpID,
			ErasureDispositionNotFound, evidenceDigest(byte(0xd2+index))); err != nil {
			t.Fatal(err)
		}
	}
	baseRecordedAt := now
	now = now.Add(time.Hour)
	for index := 0; index < 2; index++ {
		if _, _, err := writer.CorrectErasureFollowUp(ctx, list.Items[index].FollowUpID, 0,
			ErasureCorrectionOperatorError, ErasureDispositionDeletedOrAnonymized,
			evidenceDigest(byte(0xd4+index))); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	baseSigner, baseTrust := effectiveSnapshotTestSigner(t, root, "base", now)
	correctionSigner, correctionTrust := effectiveSnapshotTestSigner(t, root, "correction", now.Add(time.Second))
	reader, err := OpenReceiverStoreReadOnly(database)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	baseDirectory := filepath.Join(root, "base-snapshot")
	baseSummary, err := reader.CreateErasureFollowUpSnapshotDirectory(ctx, baseDirectory, 2, baseSigner)
	if err != nil {
		t.Fatal(err)
	}
	correctionDirectory := filepath.Join(root, "correction-snapshot")
	correctionSummary, err := reader.CreateErasureFollowUpCorrectionSnapshotDirectory(ctx, correctionDirectory, 1, correctionSigner)
	if err != nil {
		t.Fatal(err)
	}
	combined, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseDirectory, correctionDirectory,
		[]auditexport.TrustKey{baseTrust}, []auditexport.TrustKey{correctionTrust})
	if err != nil {
		t.Fatal(err)
	}
	baseSingle, err := auditexport.NewTrustBundle([]auditexport.TrustKey{baseTrust})
	if err != nil {
		t.Fatal(err)
	}
	correctionSingle, err := auditexport.NewTrustBundle([]auditexport.TrustKey{correctionTrust})
	if err != nil {
		t.Fatal(err)
	}
	if combined.Format != ErasureFollowUpEffectiveSnapshotFormat || combined.Version != 2 ||
		combined.BaseSnapshotHighWater != 3 || combined.BaseOpenCount != 1 || combined.BaseRecordedCount != 2 ||
		combined.BaseItemsSHA256 != baseSummary.ItemsSHA256 || combined.BasePageCount != 2 ||
		combined.BasePagesSHA256 != baseSummary.PagesSHA256 || combined.BaseSigningKeyID != baseTrust.KeyID ||
		combined.BaseTrustKeySetID != baseSingle.KeySetID || combined.BaseTrustedKeyCount != 1 ||
		combined.CorrectionHighWater != 2 || combined.CorrectedFollowUpCount != 2 || combined.CorrectionPageCount != 2 ||
		combined.CorrectionPagesSHA256 != correctionSummary.PagesSHA256 || combined.CorrectionSigningKeyID != correctionTrust.KeyID ||
		combined.CorrectionTrustKeySetID != correctionSingle.KeySetID || combined.CorrectionTrustedKeyCount != 1 ||
		combined.CombinationSHA256 == "" || !combined.BaseSignatureTrusted || !combined.CorrectionSignatureTrusted ||
		!combined.BaseBindingVerified || !combined.CorrectionReferencesVerified {
		t.Fatalf("combined=%+v", combined)
	}
	again, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseDirectory, correctionDirectory,
		[]auditexport.TrustKey{baseTrust}, []auditexport.TrustKey{correctionTrust})
	if err != nil || again != combined {
		t.Fatalf("again=%+v combined=%+v err=%v", again, combined, err)
	}
	baseNextSigner, baseNextTrust := effectiveSnapshotTestSigner(t, root, "base-next", now.Add(2*time.Second))
	correctionNextSigner, correctionNextTrust := effectiveSnapshotTestSigner(t, root, "correction-next", now.Add(3*time.Second))
	baseOverlap, err := auditexport.NewTrustBundle([]auditexport.TrustKey{baseTrust, baseNextTrust})
	if err != nil {
		t.Fatal(err)
	}
	correctionOverlap, err := auditexport.NewTrustBundle([]auditexport.TrustKey{correctionTrust, correctionNextTrust})
	if err != nil {
		t.Fatal(err)
	}
	overlap, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseDirectory, correctionDirectory,
		baseOverlap.Keys, correctionOverlap.Keys)
	if err != nil {
		t.Fatal(err)
	}
	if overlap.BaseTrustKeySetID != baseOverlap.KeySetID || overlap.BaseTrustedKeyCount != 2 ||
		overlap.CorrectionTrustKeySetID != correctionOverlap.KeySetID || overlap.CorrectionTrustedKeyCount != 2 ||
		overlap.CombinationSHA256 == combined.CombinationSHA256 {
		t.Fatalf("overlap=%+v combined=%+v", overlap, combined)
	}
	baseNextDirectory := filepath.Join(root, "base-next-snapshot")
	if _, err := reader.CreateErasureFollowUpSnapshotDirectory(ctx, baseNextDirectory, 2, baseNextSigner); err != nil {
		t.Fatal(err)
	}
	correctionNextDirectory := filepath.Join(root, "correction-next-snapshot")
	if _, err := reader.CreateErasureFollowUpCorrectionSnapshotDirectory(ctx, correctionNextDirectory, 1, correctionNextSigner); err != nil {
		t.Fatal(err)
	}
	nextOverlap, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseNextDirectory, correctionNextDirectory,
		baseOverlap.Keys, correctionOverlap.Keys)
	if err != nil || nextOverlap.BaseSigningKeyID != baseNextTrust.KeyID ||
		nextOverlap.CorrectionSigningKeyID != correctionNextTrust.KeyID {
		t.Fatalf("nextOverlap=%+v err=%v", nextOverlap, err)
	}
	if _, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseDirectory, correctionDirectory,
		[]auditexport.TrustKey{baseNextTrust}, correctionOverlap.Keys); err == nil {
		t.Fatal("retired base signing key remained accepted after removal from its trust set")
	}
	if _, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseDirectory, correctionDirectory,
		baseOverlap.Keys, []auditexport.TrustKey{correctionNextTrust}); err == nil {
		t.Fatal("retired correction signing key remained accepted after removal from its trust set")
	}
	if _, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseDirectory, correctionDirectory,
		[]auditexport.TrustKey{baseNextTrust}, []auditexport.TrustKey{correctionNextTrust}); err == nil {
		t.Fatal("retired signing keys remained accepted after removal from both trust sets")
	}
	retired, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseNextDirectory, correctionNextDirectory,
		[]auditexport.TrustKey{baseNextTrust}, []auditexport.TrustKey{correctionNextTrust})
	if err != nil || retired.BaseTrustedKeyCount != 1 || retired.CorrectionTrustedKeyCount != 1 {
		t.Fatalf("retired=%+v err=%v", retired, err)
	}
	encoded, _ := json.Marshal(combined)
	for _, secret := range []string{list.Items[0].FollowUpID, baseDirectory, correctionDirectory, database} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("combined summary exposed %q", secret)
		}
	}
	if _, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseDirectory, correctionDirectory,
		[]auditexport.TrustKey{correctionTrust}, []auditexport.TrustKey{correctionTrust}); err == nil {
		t.Fatal("wrong base trust passed")
	}
	if _, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseDirectory, correctionDirectory,
		[]auditexport.TrustKey{baseTrust}, []auditexport.TrustKey{baseTrust}); err == nil {
		t.Fatal("wrong correction trust passed")
	}
	if _, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseDirectory, correctionDirectory,
		nil, []auditexport.TrustKey{correctionTrust}); err == nil {
		t.Fatal("empty base trust set passed")
	}
	if _, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseDirectory, correctionDirectory,
		[]auditexport.TrustKey{baseTrust, baseTrust}, []auditexport.TrustKey{correctionTrust}); err == nil {
		t.Fatal("duplicate base trust key passed")
	}

	otherDatabase := filepath.Join(root, "other.db")
	otherWriter, err := OpenReceiverStore(otherDatabase, func() time.Time { return baseRecordedAt })
	if err != nil {
		t.Fatal(err)
	}
	appendErasureFollowUpFixtures(t, otherWriter, bytesOf(0xe1, 32), baseRecordedAt, 3)
	otherList, err := otherWriter.ListErasureFollowUps(ctx, 0, 3)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 2; index++ {
		if _, _, err := otherWriter.RecordErasureFollowUp(ctx, otherList.Items[index].FollowUpID,
			ErasureDispositionNotFound, evidenceDigest(byte(0xe2+index))); err != nil {
			t.Fatal(err)
		}
	}
	if err := otherWriter.Close(); err != nil {
		t.Fatal(err)
	}
	otherReader, err := OpenReceiverStoreReadOnly(otherDatabase)
	if err != nil {
		t.Fatal(err)
	}
	defer otherReader.Close()
	otherBaseDirectory := filepath.Join(root, "other-base")
	if _, err := otherReader.CreateErasureFollowUpSnapshotDirectory(ctx, otherBaseDirectory, 2, baseSigner); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(otherBaseDirectory, correctionDirectory,
		[]auditexport.TrustKey{baseTrust}, []auditexport.TrustKey{correctionTrust}); err == nil {
		t.Fatal("different signed base ledger passed binding")
	}

	pageData, err := os.ReadFile(filepath.Join(correctionDirectory, "page-000001.signed.json"))
	if err != nil {
		t.Fatal(err)
	}
	page := decodeErasureFollowUpCorrectionSnapshotPageForTest(t, pageData, correctionTrust)
	page.Items = append([]ErasureFollowUpCorrection(nil), page.Items...)
	page.CorrectionHighWater = 1
	page.HasMore = false
	page.Items[0].FollowUpID = otherList.Items[0].FollowUpID
	page.Items[0].CorrectionID = erasureFollowUpCorrectionID(page.Items[0].FollowUpID, page.Items[0].Revision,
		page.Items[0].PreviousCorrectionID, page.Items[0].Reason, page.Items[0].Disposition, page.Items[0].EvidenceSHA256)
	_, page.ItemsSHA256 = erasureFollowUpCorrectionSnapshotItemsDigest(page.Items)
	unknownReference := filepath.Join(root, "unknown-reference")
	effectiveSnapshotWriteSingleCorrectionPage(t, unknownReference,
		signErasureFollowUpCorrectionSnapshotPageForTest(t, correctionSigner, page))
	if _, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(unknownReference,
		[]auditexport.TrustKey{correctionTrust}); err != nil {
		t.Fatalf("standalone correction chain should accept external reference: %v", err)
	}
	if _, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseDirectory, unknownReference,
		[]auditexport.TrustKey{baseTrust}, []auditexport.TrustKey{correctionTrust}); err == nil {
		t.Fatal("correction for a follow-up outside the bound base passed")
	}

	page = decodeErasureFollowUpCorrectionSnapshotPageForTest(t, pageData, correctionTrust)
	page.Items = append([]ErasureFollowUpCorrection(nil), page.Items...)
	page.CorrectionHighWater = 1
	page.HasMore = false
	page.Items[0].FollowUpID = list.Items[2].FollowUpID
	page.Items[0].CorrectionID = erasureFollowUpCorrectionID(page.Items[0].FollowUpID, page.Items[0].Revision,
		page.Items[0].PreviousCorrectionID, page.Items[0].Reason, page.Items[0].Disposition, page.Items[0].EvidenceSHA256)
	_, page.ItemsSHA256 = erasureFollowUpCorrectionSnapshotItemsDigest(page.Items)
	openReference := filepath.Join(root, "open-reference")
	effectiveSnapshotWriteSingleCorrectionPage(t, openReference,
		signErasureFollowUpCorrectionSnapshotPageForTest(t, correctionSigner, page))
	if _, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(openReference,
		[]auditexport.TrustKey{correctionTrust}); err != nil {
		t.Fatalf("standalone correction chain should accept external open reference: %v", err)
	}
	if _, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseDirectory, openReference,
		[]auditexport.TrustKey{baseTrust}, []auditexport.TrustKey{correctionTrust}); err == nil {
		t.Fatal("correction for an open follow-up passed")
	}

	page = decodeErasureFollowUpCorrectionSnapshotPageForTest(t, pageData, correctionTrust)
	page.Items = append([]ErasureFollowUpCorrection(nil), page.Items...)
	page.CorrectionHighWater = 1
	page.HasMore = false
	page.Items[0].RecordedAt = baseRecordedAt.Add(-time.Second)
	_, page.ItemsSHA256 = erasureFollowUpCorrectionSnapshotItemsDigest(page.Items)
	beforeBase := filepath.Join(root, "before-base")
	effectiveSnapshotWriteSingleCorrectionPage(t, beforeBase,
		signErasureFollowUpCorrectionSnapshotPageForTest(t, correctionSigner, page))
	if _, err := VerifyErasureFollowUpCorrectionSnapshotDirectory(beforeBase,
		[]auditexport.TrustKey{correctionTrust}); err != nil {
		t.Fatalf("standalone correction chain should not know base time: %v", err)
	}
	if _, err := VerifyErasureFollowUpEffectiveSnapshotDirectories(baseDirectory, beforeBase,
		[]auditexport.TrustKey{baseTrust}, []auditexport.TrustKey{correctionTrust}); err == nil {
		t.Fatal("correction before its base record passed")
	}
}

func effectiveSnapshotTestSigner(t *testing.T, root, name string,
	createdAt time.Time) (*auditexport.Signer, auditexport.TrustKey) {
	t.Helper()
	privatePath := filepath.Join(root, name+"-private.json")
	trustPath := filepath.Join(root, name+"-trust.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, trustPath, createdAt)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	return signer, trust
}

func effectiveSnapshotWriteSingleCorrectionPage(t *testing.T, directory string, data []byte) {
	t.Helper()
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportExclusive(filepath.Join(directory, "page.signed.json"), data); err != nil {
		t.Fatal(err)
	}
}
