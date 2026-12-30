package auditarchive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

type recordingCheckpointPublisher struct {
	bodies [][]byte
	heads  []string
	err    error
}

type recordingArchiveReplicaPublisher struct {
	endpointID string
	bodies     [][]byte
	heads      []string
	attempts   int
	failAt     int
	order      *[]string
}

func (publisher *recordingArchiveReplicaPublisher) Publish(_ context.Context, body []byte, head string) error {
	publisher.attempts++
	if publisher.order != nil {
		*publisher.order = append(*publisher.order, "replica")
	}
	if publisher.failAt > 0 && publisher.attempts == publisher.failAt {
		return errors.New("archive replica receiver unavailable")
	}
	publisher.bodies = append(publisher.bodies, append([]byte(nil), body...))
	publisher.heads = append(publisher.heads, head)
	return nil
}

func (publisher *recordingArchiveReplicaPublisher) EndpointID() string { return publisher.endpointID }

type storeArchiveReplicaPublisher struct {
	endpointID string
	store      *ArchiveReplicaStore
	attempts   int
}

func (publisher *storeArchiveReplicaPublisher) Publish(_ context.Context, body []byte, head string) error {
	publisher.attempts++
	digest := sha256.Sum256(body)
	contentDigest := "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
	_, _, err := publisher.store.Accept(body, contentDigest, head)
	return err
}

func (publisher *storeArchiveReplicaPublisher) EndpointID() string { return publisher.endpointID }

type orderedCheckpointPublisher struct {
	order *[]string
	count int
}

func (publisher *orderedCheckpointPublisher) Publish(_ context.Context, _ []byte, _ string) error {
	*publisher.order = append(*publisher.order, "checkpoint")
	publisher.count++
	return nil
}

func TestArchiverReplicatesEverySegmentBeforePublishingCheckpointAndResumes(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	database, signer, _ := archiveFixture(t, filepath.Join(root, "openfield.db"))
	defer database.Close()
	now := time.Date(2026, 7, 24, 18, 0, 0, 0, time.UTC)
	for index := 0; index < store.MaxAuditArchiveEvents+2; index++ {
		if err := database.RecordAudit(ctx, store.AuditEvent{
			ID: eventID(index), OccurredAt: now.Add(time.Duration(index) * time.Second),
			ActorType: "system", Action: "archive.replica.order", Outcome: "success",
		}); err != nil {
			t.Fatal(err)
		}
	}
	archiver, err := Open(filepath.Join(root, "archive"), database, signer, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	endpointID := strings.Repeat("d", 64)
	cursorPath := filepath.Join(root, "replica-cursor", "cursor.json")
	cursor, err := OpenArchiveReplicaCursor(cursorPath, endpointID, "default", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	order := []string{}
	replica := &recordingArchiveReplicaPublisher{endpointID: endpointID, failAt: 2, order: &order}
	checkpoint := &orderedCheckpointPublisher{order: &order}
	if err := archiver.SetArchiveReplicaPublisher(replica, cursor); err != nil {
		t.Fatal(err)
	}
	if err := archiver.SetArchiveReplicaPublisher(replica, cursor); err == nil {
		t.Fatal("duplicate archive replica publisher passed")
	}
	if err := archiver.SetCheckpointPublisher(checkpoint); err != nil {
		t.Fatal(err)
	}
	if err := archiver.CatchUp(ctx); err == nil || !strings.Contains(err.Error(), "receiver unavailable") {
		t.Fatalf("replica failure err=%v", err)
	}
	status := archiver.Status()
	if checkpoint.count != 0 || status.State != "degraded" || status.LastErrorCode != "replica_publish_failed" ||
		status.Replica.State != "degraded" || status.Replica.LastErrorCode != "replica_publish_failed" ||
		status.Replica.LastSequence != int64(store.MaxAuditArchiveEvents) || status.Checkpoint.State != "starting" {
		t.Fatalf("failed order=%v checkpoint=%d status=%+v", order, checkpoint.count, status)
	}

	replica.failAt = 0
	if err := archiver.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	status = archiver.Status()
	if len(replica.bodies) != 2 || replica.attempts != 3 || checkpoint.count != 1 ||
		status.Replica.State != "ready" || status.Replica.LastSequence != int64(store.MaxAuditArchiveEvents+2) ||
		status.Replica.LastHeadSHA256 != status.LastFileSHA256 || status.Checkpoint.LastSequence != status.LastSequence ||
		len(order) != 4 || order[len(order)-1] != "checkpoint" {
		t.Fatalf("recovered order=%v attempts=%d bodies=%d checkpoint=%d status=%+v", order, replica.attempts, len(replica.bodies), checkpoint.count, status)
	}
	if err := archiver.CatchUp(ctx); err != nil || replica.attempts != 3 || checkpoint.count != 1 {
		t.Fatalf("unchanged head replicated attempts=%d checkpoint=%d err=%v", replica.attempts, checkpoint.count, err)
	}
	if err := cursor.Close(); err != nil {
		t.Fatal(err)
	}

	restarted, err := Open(filepath.Join(root, "archive"), database, signer, func() time.Time { return now.Add(time.Minute) })
	if err != nil {
		t.Fatal(err)
	}
	reopenedCursor, err := OpenArchiveReplicaCursor(cursorPath, endpointID, "default", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reopenedCursor.Close()
	restartedReplica := &recordingArchiveReplicaPublisher{endpointID: endpointID}
	if err := restarted.SetArchiveReplicaPublisher(restartedReplica, reopenedCursor); err != nil {
		t.Fatal(err)
	}
	if err := restarted.CatchUp(ctx); err != nil || restartedReplica.attempts != 0 || restarted.Status().Replica.State != "ready" {
		t.Fatalf("restart attempts=%d status=%+v err=%v", restartedReplica.attempts, restarted.Status(), err)
	}
}

func TestArchiverLostReplicaCursorReplaysExactRetainedHistory(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	database, signer, trust := archiveFixture(t, filepath.Join(root, "openfield.db"))
	defer database.Close()
	now := time.Date(2026, 7, 24, 19, 0, 0, 0, time.UTC)
	for index := 0; index < store.MaxAuditArchiveEvents+1; index++ {
		if err := database.RecordAudit(ctx, store.AuditEvent{
			ID: eventID(index), OccurredAt: now.Add(time.Duration(index) * time.Second),
			ActorType: "system", Action: "archive.replica.replay", Outcome: "success",
		}); err != nil {
			t.Fatal(err)
		}
	}
	receiver, err := OpenArchiveReplicaStore(filepath.Join(root, "receiver"), "default", []auditexport.TrustKey{trust}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	endpointID := strings.Repeat("e", 64)
	cursorPath := filepath.Join(root, "cursor", "state.json")
	cursor, err := OpenArchiveReplicaCursor(cursorPath, endpointID, "default", nil)
	if err != nil {
		t.Fatal(err)
	}
	archiver, err := Open(filepath.Join(root, "archive"), database, signer, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	publisher := &storeArchiveReplicaPublisher{endpointID: endpointID, store: receiver}
	if err := archiver.SetArchiveReplicaPublisher(publisher, cursor); err != nil {
		t.Fatal(err)
	}
	if err := archiver.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	retained := receiver.State()
	if retained.SegmentCount != 2 || publisher.attempts != 2 {
		t.Fatalf("initial retained=%+v attempts=%d", retained, publisher.attempts)
	}
	if err := cursor.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cursorPath); err != nil {
		t.Fatal(err)
	}

	rebuiltCursor, err := OpenArchiveReplicaCursor(cursorPath, endpointID, "default", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rebuiltCursor.Close()
	reopened, err := Open(filepath.Join(root, "archive"), database, signer, func() time.Time { return now.Add(time.Minute) })
	if err != nil {
		t.Fatal(err)
	}
	replayPublisher := &storeArchiveReplicaPublisher{endpointID: endpointID, store: receiver}
	if err := reopened.SetArchiveReplicaPublisher(replayPublisher, rebuiltCursor); err != nil {
		t.Fatal(err)
	}
	if err := reopened.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	afterReplay := receiver.State()
	if replayPublisher.attempts != 2 || afterReplay.SegmentCount != retained.SegmentCount ||
		afterReplay.LastSequence != retained.LastSequence || afterReplay.HeadFileSHA256 != retained.HeadFileSHA256 ||
		reopened.Status().Replica.State != "ready" {
		t.Fatalf("replay retained=%+v after=%+v attempts=%d status=%+v", retained, afterReplay, replayPublisher.attempts, reopened.Status())
	}
}

func (publisher *recordingCheckpointPublisher) Publish(_ context.Context, body []byte, head string) error {
	if publisher.err != nil {
		return publisher.err
	}
	publisher.bodies = append(publisher.bodies, append([]byte(nil), body...))
	publisher.heads = append(publisher.heads, head)
	return nil
}

func TestArchiverPublishesEveryNewHeadAndMakesFailureVisible(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	database, signer, trust := archiveFixture(t, filepath.Join(root, "openfield.db"))
	defer database.Close()
	now := time.Date(2026, 7, 24, 17, 0, 0, 0, time.UTC)
	if err := database.RecordAudit(ctx, store.AuditEvent{ID: "checkpoint-one", OccurredAt: now, ActorType: "system", Action: "checkpoint.test", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	archiver, err := Open(filepath.Join(root, "archive"), database, signer, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	publisher := &recordingCheckpointPublisher{}
	if err := archiver.SetCheckpointPublisher(publisher); err != nil {
		t.Fatal(err)
	}
	if err := archiver.SetCheckpointPublisher(publisher); err == nil {
		t.Fatal("duplicate checkpoint publisher passed")
	}
	if err := archiver.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	status := archiver.Status()
	if len(publisher.bodies) != 1 || status.State != "ready" || !status.Checkpoint.Configured ||
		status.Checkpoint.State != "ready" || status.Checkpoint.LastSequence != 1 ||
		status.Checkpoint.LastHeadSHA256 != status.LastFileSHA256 || status.Checkpoint.LastErrorCode != "" {
		t.Fatalf("publisher=%d status=%+v", len(publisher.bodies), status)
	}
	verified, err := auditexport.VerifyWithTrust(publisher.bodies[0], "", []auditexport.TrustKey{trust})
	if err != nil || !verified.Checkpoint || verified.LastSequence != 1 || verified.HeadFileSHA256 != publisher.heads[0] {
		t.Fatalf("checkpoint=%+v err=%v", verified, err)
	}
	if err := archiver.CatchUp(ctx); err != nil || len(publisher.bodies) != 1 {
		t.Fatalf("unchanged head republished count=%d err=%v", len(publisher.bodies), err)
	}

	now = now.Add(time.Minute)
	if err := database.RecordAudit(ctx, store.AuditEvent{ID: "checkpoint-two", OccurredAt: now, ActorType: "system", Action: "checkpoint.test", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	publisher.err = errors.New("checkpoint receiver unavailable")
	if err := archiver.CatchUp(ctx); err == nil || !strings.Contains(err.Error(), "receiver unavailable") {
		t.Fatalf("publish failure err=%v", err)
	}
	status = archiver.Status()
	if status.State != "degraded" || status.LastErrorCode != "checkpoint_publish_failed" || status.LastSequence != 2 ||
		status.Checkpoint.State != "degraded" || status.Checkpoint.LastSequence != 1 || status.Checkpoint.LastErrorCode != "checkpoint_publish_failed" {
		t.Fatalf("degraded status=%+v", status)
	}
	publisher.err = nil
	if err := archiver.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	status = archiver.Status()
	if len(publisher.bodies) != 2 || status.State != "ready" || status.Checkpoint.LastSequence != 2 ||
		status.Checkpoint.LastHeadSHA256 != status.LastFileSHA256 {
		t.Fatalf("recovered publisher=%d status=%+v", len(publisher.bodies), status)
	}
}

func TestArchiverWritesContinuousSignedSegmentsAndResumes(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	database, signer, trust := archiveFixture(t, filepath.Join(root, "openfield.db"))
	defer database.Close()
	base := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	for index := 0; index < store.MaxAuditArchiveEvents+2; index++ {
		occurred := base.Add(time.Duration(index) * time.Second)
		if index == 1 {
			occurred = base.Add(-time.Hour)
		}
		if err := database.RecordAudit(ctx, store.AuditEvent{
			ID: eventID(index), OccurredAt: occurred, ActorType: "system", Action: "archive.fixture", Outcome: "success",
		}); err != nil {
			t.Fatal(err)
		}
	}
	archiveDirectory := filepath.Join(root, "archive")
	now := base.Add(2 * time.Hour)
	archiver, err := Open(archiveDirectory, database, signer, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := archiver.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	status := archiver.Status()
	if status.State != "ready" || status.LastSequence != int64(store.MaxAuditArchiveEvents+2) || status.LastFileSHA256 == "" ||
		status.LastSigningKeyID != signer.KeyID() || !status.LastSuccessAt.Equal(now) {
		t.Fatalf("status=%+v", status)
	}
	verified, err := VerifyDirectory(archiveDirectory, []auditexport.TrustKey{trust}, status.LastFileSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if verified.SegmentCount != 2 || verified.EventCount != store.MaxAuditArchiveEvents+2 || verified.FirstSequence != 1 ||
		verified.LastSequence != int64(store.MaxAuditArchiveEvents+2) || verified.HeadFileSHA256 != status.LastFileSHA256 ||
		verified.ExpectedHeadSHA256 != status.LastFileSHA256 {
		t.Fatalf("verification=%+v", verified)
	}
	if err := database.RecordAudit(ctx, store.AuditEvent{
		ID: "archive-after-restart", OccurredAt: base.Add(-2 * time.Hour), ActorType: "system", Action: "archive.resume", Outcome: "success",
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	reopened, err := Open(archiveDirectory, database, signer, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	verified, err = VerifyDirectory(archiveDirectory, []auditexport.TrustKey{trust}, reopened.Status().LastFileSHA256)
	if err != nil {
		t.Fatal(err)
	}
	if verified.SegmentCount != 3 || verified.LastSequence != int64(store.MaxAuditArchiveEvents+3) || verified.EventCount != store.MaxAuditArchiveEvents+3 {
		t.Fatalf("resumed verification=%+v", verified)
	}
}

func TestArchiverAdoptsCompleteCrashOrphanButRejectsRollbackAndUnexpectedFiles(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	database, signer, _ := archiveFixture(t, filepath.Join(root, "openfield.db"))
	base := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	if err := database.RecordAudit(ctx, store.AuditEvent{ID: "crash-event", OccurredAt: base, ActorType: "system", Action: "archive.crash", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	archiveDirectory := filepath.Join(root, "archive")
	archiver, err := Open(archiveDirectory, database, signer, func() time.Time { return base })
	if err != nil {
		t.Fatal(err)
	}
	page, err := database.ExportAuditArchive(ctx, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	body, err := auditexport.EncodeArchiveSegment(auditexport.Instance{ID: "default", Name: "Archive Fixture"}, base, "", []auditexport.ArchiveEntry{{
		Sequence: page.Entries[0].Sequence, Event: page.Entries[0].Event,
	}}, signer)
	if err != nil {
		t.Fatal(err)
	}
	name, _ := segmentFilename(1, 1)
	if err := writeExclusiveFile(filepath.Join(archiveDirectory, name), body); err != nil {
		t.Fatal(err)
	}
	// State still says sequence zero. Reopen must adopt the complete exact file.
	archiver, err = Open(archiveDirectory, database, signer, func() time.Time { return base.Add(time.Minute) })
	if err != nil {
		t.Fatal(err)
	}
	if archiver.Status().LastSequence != 1 {
		t.Fatalf("recovered status=%+v", archiver.Status())
	}
	if err := archiver.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	rolledBack, _, _ := archiveFixture(t, filepath.Join(root, "rolled-back.db"))
	defer rolledBack.Close()
	if _, err := Open(archiveDirectory, rolledBack, signer, func() time.Time { return base }); err == nil || !strings.Contains(err.Error(), "older than") {
		t.Fatalf("rollback err=%v", err)
	}
	if err := os.WriteFile(filepath.Join(archiveDirectory, "notes.txt"), []byte("unexpected"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDirectory(archiveDirectory, nil, ""); err == nil || !strings.Contains(err.Error(), "unexpected entry") {
		t.Fatalf("unexpected file err=%v", err)
	}
}

func TestArchiveRejectsAnOrphanWithAnInvalidSignature(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	database, signer, _ := archiveFixture(t, filepath.Join(root, "openfield.db"))
	defer database.Close()
	base := time.Date(2026, 7, 24, 12, 5, 0, 0, time.UTC)
	if err := database.RecordAudit(ctx, store.AuditEvent{ID: "invalid-orphan", OccurredAt: base, ActorType: "system", Action: "archive.orphan", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(root, "archive")
	if _, err := Open(directory, database, signer, func() time.Time { return base }); err != nil {
		t.Fatal(err)
	}
	page, err := database.ExportAuditArchive(ctx, 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	body, err := auditexport.EncodeArchiveSegment(auditexport.Instance{ID: "default", Name: "Archive Fixture"}, base, "", []auditexport.ArchiveEntry{{
		Sequence: 1, Event: page.Entries[0].Event,
	}}, signer)
	if err != nil {
		t.Fatal(err)
	}
	marker := []byte(`"value":"`)
	index := bytes.Index(body, marker)
	if index < 0 {
		t.Fatal("signed archive fixture has no signature value")
	}
	index += len(marker)
	if body[index] == 'A' {
		body[index] = 'B'
	} else {
		body[index] = 'A'
	}
	name, _ := segmentFilename(1, 1)
	if err := writeExclusiveFile(filepath.Join(directory, name), body); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(directory, database, signer, func() time.Time { return base }); err == nil || !strings.Contains(err.Error(), "verify recovered") {
		t.Fatalf("invalid-signature orphan err=%v", err)
	}
}

func TestArchiveRejectsTamperingWrongTrustAndPublicDirectory(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	database, signer, trust := archiveFixture(t, filepath.Join(root, "openfield.db"))
	defer database.Close()
	now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	if err := database.RecordAudit(ctx, store.AuditEvent{ID: "tamper-event", OccurredAt: now, ActorType: "system", Action: "archive.tamper", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}
	directory := filepath.Join(root, "archive")
	archiver, err := Open(directory, database, signer, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := archiver.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	otherRoot := t.TempDir()
	wrongDatabase, _, wrongTrust := archiveFixture(t, filepath.Join(otherRoot, "wrong.db"))
	defer wrongDatabase.Close()
	if _, err := VerifyDirectory(directory, []auditexport.TrustKey{wrongTrust}, ""); err == nil {
		t.Fatal("archive verified with an unrelated trust key")
	}
	if _, err := VerifyDirectory(directory, []auditexport.TrustKey{trust}, strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "head") {
		t.Fatalf("wrong head err=%v", err)
	}
	segment, _ := segmentFilename(1, 1)
	path := filepath.Join(directory, segment)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for index := range data {
		if index+len("tamper-event") <= len(data) && string(data[index:index+len("tamper-event")]) == "tamper-event" {
			data[index] = 'x'
			break
		}
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDirectory(directory, []auditexport.TrustKey{trust}, ""); err == nil {
		t.Fatal("tampered archive chain verified")
	}
	if runtime.GOOS != "windows" {
		publicDirectory := filepath.Join(root, "public")
		if err := os.Mkdir(publicDirectory, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(publicDirectory, database, signer, func() time.Time { return now }); err == nil {
			t.Fatal("public archive directory was accepted")
		}
	}
}

func TestParseArchiveIntervalBounds(t *testing.T) {
	if value, err := ParseInterval(""); err != nil || value != DefaultInterval {
		t.Fatalf("default=%v err=%v", value, err)
	}
	if value, err := ParseInterval("1m"); err != nil || value != time.Minute {
		t.Fatalf("minimum=%v err=%v", value, err)
	}
	for _, raw := range []string{"59s", "25h", "bad"} {
		if _, err := ParseInterval(raw); err == nil {
			t.Fatalf("accepted interval %q", raw)
		}
	}
}

func TestVerifyDirectoryRejectsAnEmptyArchive(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "empty-archive")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDirectory(directory, []auditexport.TrustKey{{}}, ""); err == nil || !strings.Contains(err.Error(), "no signed segments") {
		t.Fatalf("empty archive err=%v", err)
	}
}

func TestArchiveStateRejectsMalformedSigningKeyIDAndHeadMetadata(t *testing.T) {
	base := time.Date(2026, 7, 24, 12, 30, 0, 0, time.UTC)
	state := archiveState{
		Format: StateFormat, Version: StateVersion, InstanceID: "default", LastSequence: 1,
		LastEventID: "event-1", LastEventSHA256: strings.Repeat("1", 64),
		LastFile:       "openfield-audit-00000000000000000001-00000000000000000001.signed.json",
		LastFileSHA256: strings.Repeat("2", 64), LastSigningKeyID: "not-a-key", UpdatedAt: base,
	}
	if err := validateState(state); err == nil {
		t.Fatal("archive state accepted a malformed signing key ID")
	}
	state.LastSigningKeyID = "ed25519-" + strings.Repeat("A", 43)
	chain := DirectoryVerification{
		InstanceID: "default", SegmentCount: 1, FirstSequence: 1, LastSequence: 1,
		HeadFileSHA256: state.LastFileSHA256, headFile: state.LastFile,
		lastEventID: state.LastEventID, lastEventSHA256: state.LastEventSHA256,
		lastSigningKeyID: "ed25519-" + strings.Repeat("B", 43),
	}
	if _, _, err := reconcileState(state, chain); err == nil || !strings.Contains(err.Error(), "head") {
		t.Fatalf("mismatched state head err=%v", err)
	}
}

func archiveFixture(t *testing.T, databasePath string) (*store.Store, *auditexport.Signer, auditexport.TrustKey) {
	t.Helper()
	database, err := store.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.EnsureInstance(context.Background(), "Archive Fixture"); err != nil {
		database.Close()
		t.Fatal(err)
	}
	keyDirectory := databasePath + ".keys"
	if err := os.Mkdir(keyDirectory, 0o700); err != nil {
		database.Close()
		t.Fatal(err)
	}
	privatePath, publicPath := filepath.Join(keyDirectory, "signing.json"), filepath.Join(keyDirectory, "trust.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, time.Date(2026, 7, 24, 11, 0, 0, 0, time.UTC))
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		database.Close()
		t.Fatal(err)
	}
	return database, signer, trust
}

func eventID(index int) string {
	return "archive-event-" + strconv.Itoa(index)
}
