package securitynotify

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

func TestReceiverExportAttestationBindsCompleteDirectoryToPinnedTrust(t *testing.T) {
	root := privateReceiverTestDirectory(t)
	databasePath := filepath.Join(root, "security-events.db")
	clock := time.Date(2032, 7, 27, 19, 0, 0, 0, time.UTC)
	writer, err := OpenReceiverStore(databasePath, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	key := bytesOf(0x91, 32)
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
	directory := filepath.Join(root, "snapshot")
	if _, err := reader.ExportCompleteDirectory(context.Background(), directory, 2); err != nil {
		t.Fatal(err)
	}
	otherDirectory := filepath.Join(root, "other-pagination")
	if _, err := reader.ExportCompleteDirectory(context.Background(), otherDirectory, 3); err != nil {
		t.Fatal(err)
	}
	reader.Close()

	privatePath := filepath.Join(root, "attestation-private.json")
	publicPath := filepath.Join(root, "attestation-trust.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, clock)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	envelope, signed, err := CreateReceiverExportAttestation(directory, signer)
	if err != nil {
		t.Fatal(err)
	}
	if signed.Format != ReceiverExportAttestationFormat || signed.Version != ReceiverExportAttestationVersion ||
		signed.SnapshotHighWater != 5 || signed.PageCount != 3 || signed.BatchCount != 5 || signed.EventCount != 5 ||
		signed.SigningKeyID != trust.KeyID || !signed.SignatureVerified || signed.SignatureTrusted ||
		signed.PagesSHA256 == "" || signed.AttestationFileSHA256 == "" || signed.AttestationPayloadSHA256 == "" {
		t.Fatalf("signed=%+v", signed)
	}
	secondEnvelope, secondSigned, err := CreateReceiverExportAttestation(directory, signer)
	if err != nil || !bytes.Equal(secondEnvelope, envelope) || secondSigned != signed {
		t.Fatalf("deterministic attestation equal=%v second=%+v signed=%+v err=%v", bytes.Equal(secondEnvelope, envelope), secondSigned, signed, err)
	}
	verified, err := VerifyReceiverExportAttestation(directory, envelope, []auditexport.TrustKey{trust})
	if err != nil || !verified.SignatureTrusted {
		t.Fatalf("verified=%+v signed=%+v err=%v", verified, signed, err)
	}
	signed.SignatureTrusted = true
	if verified != signed {
		t.Fatalf("verified=%+v signed=%+v", verified, signed)
	}

	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for index, entry := range entries {
		if err := os.Rename(filepath.Join(directory, entry.Name()), filepath.Join(directory, time.Unix(int64(index+1), 0).UTC().Format("150405")+".page")); err != nil {
			t.Fatal(err)
		}
	}
	renamed, err := VerifyReceiverExportAttestation(directory, envelope, []auditexport.TrustKey{trust})
	if err != nil || renamed != signed {
		t.Fatalf("renamed=%+v signed=%+v err=%v", renamed, signed, err)
	}
	if _, err := VerifyReceiverExportAttestation(otherDirectory, envelope, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("attestation passed for different valid pagination")
	}

	otherPrivate := filepath.Join(root, "other-private.json")
	otherPublic := filepath.Join(root, "other-public.json")
	otherTrust, err := auditexport.GenerateSigningKeyPair(otherPrivate, otherPublic, clock.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReceiverExportAttestation(directory, envelope, []auditexport.TrustKey{otherTrust}); err == nil {
		t.Fatal("attestation passed with wrong trust")
	}
	tampered := bytes.Replace(envelope, []byte(ReceiverExportAttestationFormat), []byte("openfield-security-event-export-attestatioo"), 1)
	if _, err := VerifyReceiverExportAttestation(directory, tampered, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("tampered attestation passed")
	}
}

func TestReceiverExportAttestationRejectsUnknownNonCanonicalAndInvalidInputs(t *testing.T) {
	root := privateReceiverTestDirectory(t)
	databasePath := filepath.Join(root, "empty.db")
	writer, err := OpenReceiverStore(databasePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	writer.Close()
	reader, err := OpenReceiverStoreReadOnly(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(root, "snapshot")
	if _, err := reader.ExportCompleteDirectory(context.Background(), directory, 10); err != nil {
		t.Fatal(err)
	}
	reader.Close()
	privatePath := filepath.Join(root, "private.json")
	publicPath := filepath.Join(root, "public.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, time.Date(2032, 7, 27, 20, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := CreateReceiverExportAttestation(directory, nil); err == nil {
		t.Fatal("nil signer passed")
	}
	envelope, _, err := CreateReceiverExportAttestation(directory, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteReceiverExportAttestationExclusive(directory, filepath.Join(directory, "attestation.json"), envelope); err == nil {
		t.Fatal("attestation was written inside the page directory")
	}
	if _, err := VerifyReceiverExportDirectory(directory); err != nil {
		t.Fatalf("rejected detached write changed page directory: %v", err)
	}
	chain, err := VerifyReceiverExportDirectory(directory)
	if err != nil {
		t.Fatal(err)
	}
	unknownPayload, err := json.Marshal(struct {
		Format  string                     `json:"format"`
		Version int                        `json:"version"`
		Chain   ReceiverExportChainSummary `json:"chain"`
		Unknown bool                       `json:"unknown"`
	}{ReceiverExportAttestationFormat, ReceiverExportAttestationVersion, chain, true})
	if err != nil {
		t.Fatal(err)
	}
	unknownEnvelope, err := signer.Wrap(unknownPayload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReceiverExportAttestation(directory, unknownEnvelope, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("unknown attestation field passed")
	}
	payload, err := json.Marshal(receiverExportAttestationPayload{ReceiverExportAttestationFormat, ReceiverExportAttestationVersion, chain})
	if err != nil {
		t.Fatal(err)
	}
	nonCanonicalEnvelope, err := signer.Wrap(append([]byte(" "), payload...))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyReceiverExportAttestation(directory, nonCanonicalEnvelope, []auditexport.TrustKey{trust}); err == nil {
		t.Fatal("non-canonical attestation payload passed")
	}
}
