package auditarchive

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func encodeArchiveReplicaSegment(t *testing.T, signer *auditexport.Signer, instance string, first, count int64, previous, tag string, at time.Time) ([]byte, auditexport.Verification, string) {
	t.Helper()
	entries := make([]auditexport.ArchiveEntry, count)
	for index := int64(0); index < count; index++ {
		sequence := first + index
		entries[index] = auditexport.ArchiveEntry{
			Sequence: sequence,
			Event: store.AuditEvent{
				ID: "replica-" + tag + "-" + strings.Repeat("x", int(sequence%7)+1), OccurredAt: at.Add(time.Duration(index) * time.Second),
				ActorType: "system", Action: "archive.replica.test", Outcome: "success",
			},
		}
	}
	body, err := auditexport.EncodeArchiveSegment(auditexport.Instance{ID: instance, Name: "Replica Test"}, at, previous, entries, signer)
	if err != nil {
		t.Fatal(err)
	}
	verification, err := auditexport.InspectArchive(body)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(body)
	contentDigest := "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
	return body, verification, contentDigest
}

func TestArchiveReplicaStoreRetainsContinuousChainAndHistoricalDuplicates(t *testing.T) {
	fixture := newCheckpointReceiverFixture(t)
	directory := filepath.Join(filepath.Dir(fixture.directory), "replica")
	clock := fixture.now
	replica, err := OpenArchiveReplicaStore(directory, "default", []auditexport.TrustKey{fixture.trust}, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	defer replica.Close()
	if state := replica.State(); state.SegmentCount != 0 || state.LastSequence != 0 || state.InstanceID != "default" {
		t.Fatalf("initial state=%+v", state)
	}
	if _, err := OpenArchiveReplicaStore(directory, "default", []auditexport.TrustKey{fixture.trust}, nil); err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("second writer lock err=%v", err)
	}

	first, firstVerification, firstDigest := encodeArchiveReplicaSegment(t, fixture.signer, "default", 1, 2, "", "first", clock)
	state, duplicate, err := replica.Accept(first, firstDigest, firstVerification.FileSHA256)
	if err != nil || duplicate || state.SegmentCount != 1 || state.EventCount != 2 || state.FirstSequence != 1 ||
		state.LastSequence != 2 || state.HeadFileSHA256 != firstVerification.FileSHA256 {
		t.Fatalf("first state=%+v duplicate=%t err=%v", state, duplicate, err)
	}
	clock = clock.Add(time.Minute)
	second, secondVerification, secondDigest := encodeArchiveReplicaSegment(t, fixture.signer, "default", 3, 1, firstVerification.FileSHA256, "second", clock)
	state, duplicate, err = replica.Accept(second, secondDigest, secondVerification.FileSHA256)
	if err != nil || duplicate || state.SegmentCount != 2 || state.EventCount != 3 || state.LastSequence != 3 {
		t.Fatalf("second state=%+v duplicate=%t err=%v", state, duplicate, err)
	}
	state, duplicate, err = replica.Accept(first, firstDigest, firstVerification.FileSHA256)
	if err != nil || !duplicate || state.SegmentCount != 2 || state.LastSequence != 3 {
		t.Fatalf("historical duplicate state=%+v duplicate=%t err=%v", state, duplicate, err)
	}
	altered, alteredVerification, alteredDigest := encodeArchiveReplicaSegment(t, fixture.signer, "default", 1, 2, "", "altered", clock)
	if _, _, err := replica.Accept(altered, alteredDigest, alteredVerification.FileSHA256); !errors.Is(err, ErrArchiveReplicaConflict) {
		t.Fatalf("historical substitution err=%v", err)
	}
	gap, gapVerification, gapDigest := encodeArchiveReplicaSegment(t, fixture.signer, "default", 5, 1, secondVerification.FileSHA256, "gap", clock)
	if _, _, err := replica.Accept(gap, gapDigest, gapVerification.FileSHA256); !errors.Is(err, ErrArchiveReplicaConflict) {
		t.Fatalf("sequence gap err=%v", err)
	}
	wrongPrevious, wrongPreviousVerification, wrongPreviousDigest := encodeArchiveReplicaSegment(t, fixture.signer, "default", 4, 1, strings.Repeat("0", 64), "wrong-prev", clock)
	if _, _, err := replica.Accept(wrongPrevious, wrongPreviousDigest, wrongPreviousVerification.FileSHA256); !errors.Is(err, ErrArchiveReplicaConflict) {
		t.Fatalf("wrong previous err=%v", err)
	}
	other, otherVerification, otherDigest := encodeArchiveReplicaSegment(t, fixture.signer, "other", 4, 1, secondVerification.FileSHA256, "other", clock)
	if _, _, err := replica.Accept(other, otherDigest, otherVerification.FileSHA256); !errors.Is(err, ErrArchiveReplicaRejected) {
		t.Fatalf("other instance err=%v", err)
	}
	if _, _, err := replica.Accept(second, "sha-256=:invalid:", secondVerification.FileSHA256); !errors.Is(err, ErrArchiveReplicaInvalid) {
		t.Fatalf("invalid digest err=%v", err)
	}

	verified, err := VerifyDirectory(filepath.Join(directory, ArchiveReplicaSegmentsDirectory), []auditexport.TrustKey{fixture.trust}, secondVerification.FileSHA256)
	if err != nil || verified.SegmentCount != 2 || verified.EventCount != 3 || verified.LastSequence != 3 {
		t.Fatalf("replica verification=%+v err=%v", verified, err)
	}
	if err := replica.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenArchiveReplicaStore(directory, "default", []auditexport.TrustKey{fixture.trust}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if got := reopened.State(); got.SegmentCount != 2 || got.EventCount != 3 || got.LastSequence != 3 || got.HeadFileSHA256 != secondVerification.FileSHA256 {
		t.Fatalf("restarted state=%+v", got)
	}
}

func TestArchiveReplicaStoreRecoversOrphanAndDetectsHistoryDrift(t *testing.T) {
	fixture := newCheckpointReceiverFixture(t)
	directory := filepath.Join(filepath.Dir(fixture.directory), "replica-recovery")
	replica, err := OpenArchiveReplicaStore(directory, "default", []auditexport.TrustKey{fixture.trust}, nil)
	if err != nil {
		t.Fatal(err)
	}
	first, firstVerification, firstDigest := encodeArchiveReplicaSegment(t, fixture.signer, "default", 1, 1, "", "one", fixture.now)
	firstState, _, err := replica.Accept(first, firstDigest, firstVerification.FileSHA256)
	if err != nil {
		t.Fatal(err)
	}
	second, secondVerification, _ := encodeArchiveReplicaSegment(t, fixture.signer, "default", 2, 2, firstVerification.FileSHA256, "two", fixture.now.Add(time.Minute))
	secondFilename, err := segmentFilename(2, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeExclusiveFile(filepath.Join(directory, ArchiveReplicaSegmentsDirectory, secondFilename), second); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, ".replica-state.next"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := replica.Close(); err != nil {
		t.Fatal(err)
	}

	recovered, err := OpenArchiveReplicaStore(directory, "default", []auditexport.TrustKey{fixture.trust}, func() time.Time { return fixture.now.Add(2 * time.Minute) })
	if err != nil {
		t.Fatal(err)
	}
	state := recovered.State()
	if state.SegmentCount != 2 || state.EventCount != 3 || state.LastSequence != 3 || state.HeadFileSHA256 != secondVerification.FileSHA256 {
		t.Fatalf("recovered state=%+v", state)
	}
	if _, err := os.Lstat(filepath.Join(directory, ".replica-state.next")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state candidate remains err=%v", err)
	}
	if err := recovered.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(directory, ArchiveReplicaSegmentsDirectory, firstState.HeadFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenArchiveReplicaStore(directory, "default", []auditexport.TrustKey{fixture.trust}, nil); err == nil {
		t.Fatal("missing retained segment passed")
	}
}

func TestArchiveReplicaStoreRejectsWrongTrustUnexpectedFilesAndPermissions(t *testing.T) {
	fixture := newCheckpointReceiverFixture(t)
	directory := filepath.Join(filepath.Dir(fixture.directory), "replica-safety")
	if _, err := OpenArchiveReplicaStore(directory, "default", []auditexport.TrustKey{{
		Format: auditexport.TrustKeyFormat, Version: auditexport.SigningKeyVersion, Algorithm: auditexport.SignatureAlgorithm,
		KeyID: fixture.trust.KeyID, CreatedAt: fixture.trust.CreatedAt, PublicKey: fixture.trust.PublicKey,
	}}, nil); err == nil {
		t.Fatal("unparsed trust key passed")
	}
	replica, err := OpenArchiveReplicaStore(directory, "default", []auditexport.TrustKey{fixture.trust}, nil)
	if err != nil {
		t.Fatal(err)
	}
	otherRoot := t.TempDir()
	otherPrivate, otherTrustPath := filepath.Join(otherRoot, "private.json"), filepath.Join(otherRoot, "trust.json")
	_, err = auditexport.GenerateSigningKeyPair(otherPrivate, otherTrustPath, fixture.now)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := auditexport.LoadSigner(otherPrivate)
	if err != nil {
		t.Fatal(err)
	}
	body, verification, digest := encodeArchiveReplicaSegment(t, otherSigner, "default", 1, 1, "", "untrusted", fixture.now)
	if _, _, err := replica.Accept(body, digest, verification.FileSHA256); !errors.Is(err, ErrArchiveReplicaRejected) {
		t.Fatalf("untrusted signer err=%v", err)
	}
	if err := replica.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "unexpected.txt"), []byte("unexpected"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenArchiveReplicaStore(directory, "default", []auditexport.TrustKey{fixture.trust}, nil); err == nil || !strings.Contains(err.Error(), "unexpected") {
		t.Fatalf("unexpected root file err=%v", err)
	}
	if err := os.Remove(filepath.Join(directory, "unexpected.txt")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(directory, ArchiveReplicaSegmentsDirectory), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenArchiveReplicaStore(directory, "default", []auditexport.TrustKey{fixture.trust}, nil); err == nil {
			t.Fatal("public replica segments directory passed")
		}
	}
}
