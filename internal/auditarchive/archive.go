// Package auditarchive writes and verifies an insertion-ordered chain of
// signed audit segments in an operator-owned local directory. The directory is
// a transport/staging boundary, not WORM storage or a trusted clock.
package auditarchive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

const (
	StateFormat        = "openfield-audit-archive-state"
	StateVersion       = 1
	StateFilename      = "archive-state.json"
	MaxStateBytes      = 16 << 10
	DefaultInterval    = 15 * time.Minute
	MinInterval        = time.Minute
	MaxInterval        = 24 * time.Hour
	Mode               = "signed-local-chain"
	maxSegmentDigits   = 20
	maxCatchUpSegments = 100000
)

var segmentNamePattern = regexp.MustCompile(`^openfield-audit-([0-9]{20})-([0-9]{20})\.signed\.json$`)

type archiveState struct {
	Format           string    `json:"format"`
	Version          int       `json:"version"`
	InstanceID       string    `json:"instanceId"`
	LastSequence     int64     `json:"lastSequence"`
	LastEventID      string    `json:"lastEventId,omitempty"`
	LastEventSHA256  string    `json:"lastEventSha256,omitempty"`
	LastFile         string    `json:"lastFile,omitempty"`
	LastFileSHA256   string    `json:"lastFileSha256,omitempty"`
	LastSigningKeyID string    `json:"lastSigningKeyId,omitempty"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

type Status struct {
	Configured       bool                 `json:"configured"`
	Mode             string               `json:"mode,omitempty"`
	State            string               `json:"state"`
	LastSequence     int64                `json:"lastSequence"`
	LastFileSHA256   string               `json:"lastFileSha256,omitempty"`
	LastSigningKeyID string               `json:"lastSigningKeyId,omitempty"`
	LastSuccessAt    time.Time            `json:"lastSuccessAt,omitempty"`
	LastErrorCode    string               `json:"lastErrorCode,omitempty"`
	Replica          ArchiveReplicaStatus `json:"replica"`
	Checkpoint       CheckpointStatus     `json:"checkpoint"`
}

type ArchiveReplicaStatus struct {
	Configured     bool      `json:"configured"`
	Mode           string    `json:"mode,omitempty"`
	State          string    `json:"state"`
	LastSequence   int64     `json:"lastSequence"`
	LastHeadSHA256 string    `json:"lastHeadSha256,omitempty"`
	LastSuccessAt  time.Time `json:"lastSuccessAt,omitempty"`
	LastErrorCode  string    `json:"lastErrorCode,omitempty"`
}

type CheckpointStatus struct {
	Configured     bool      `json:"configured"`
	Mode           string    `json:"mode,omitempty"`
	State          string    `json:"state"`
	LastSequence   int64     `json:"lastSequence"`
	LastHeadSHA256 string    `json:"lastHeadSha256,omitempty"`
	LastSuccessAt  time.Time `json:"lastSuccessAt,omitempty"`
	LastErrorCode  string    `json:"lastErrorCode,omitempty"`
}

type DirectoryVerification struct {
	Format             string `json:"format"`
	Version            int    `json:"version"`
	InstanceID         string `json:"instanceId"`
	SegmentCount       int    `json:"segmentCount"`
	EventCount         int    `json:"eventCount"`
	FirstSequence      int64  `json:"firstSequence,omitempty"`
	LastSequence       int64  `json:"lastSequence,omitempty"`
	HeadFileSHA256     string `json:"headFileSha256,omitempty"`
	ExpectedHeadSHA256 string `json:"expectedHeadSha256,omitempty"`

	headFile         string
	lastEventID      string
	lastEventSHA256  string
	lastSigningKeyID string
}

type Archiver struct {
	mu               sync.Mutex
	directory        string
	database         *store.Store
	signer           *auditexport.Signer
	publisher        CheckpointPublisher
	replicaPublisher ArchiveReplicaPublisher
	replicaCursor    *ArchiveReplicaCursor
	now              func() time.Time
	state            archiveState
	status           Status
}

func ParseInterval(raw string) (time.Duration, error) {
	if strings.TrimSpace(raw) == "" {
		return DefaultInterval, nil
	}
	value, err := time.ParseDuration(raw)
	if err != nil || value < MinInterval || value > MaxInterval {
		return 0, fmt.Errorf("audit archive interval must be between %s and %s", MinInterval, MaxInterval)
	}
	return value, nil
}

func Open(directory string, database *store.Store, signer *auditexport.Signer, now func() time.Time) (*Archiver, error) {
	if database == nil || signer == nil {
		return nil, errors.New("audit archive requires a database and signing key")
	}
	resolved, err := prepareDirectory(directory)
	if err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	instance, err := database.Instance(context.Background())
	if err != nil {
		return nil, fmt.Errorf("load audit archive instance: %w", err)
	}
	state, exists, err := readState(resolved)
	if err != nil {
		return nil, err
	}
	if !exists {
		entries, err := os.ReadDir(resolved)
		if err != nil {
			return nil, fmt.Errorf("read new audit archive directory: %w", err)
		}
		if len(entries) != 0 {
			return nil, errors.New("audit archive directory is non-empty but has no state file")
		}
		state = archiveState{Format: StateFormat, Version: StateVersion, InstanceID: instance.ID, UpdatedAt: now().UTC()}
		if _, err := writeState(resolved, state); err != nil {
			return nil, err
		}
	}
	if state.InstanceID != instance.ID {
		return nil, errors.New("audit archive state belongs to a different instance")
	}
	chain, err := inspectDirectory(resolved, nil, "", false)
	if err != nil {
		return nil, err
	}
	state, changed, err := reconcileState(state, chain)
	if err != nil {
		return nil, err
	}
	if changed {
		if err := verifyRecoveredHead(resolved, chain, signer); err != nil {
			return nil, err
		}
		state.UpdatedAt = now().UTC()
		if _, err := writeState(resolved, state); err != nil {
			return nil, err
		}
	}
	if err := verifyDatabaseCursor(context.Background(), database, state); err != nil {
		return nil, err
	}
	return &Archiver{
		directory: resolved, database: database, signer: signer, now: now, state: state,
		status: Status{Configured: true, Mode: Mode, State: "starting", LastSequence: state.LastSequence,
			LastFileSHA256: state.LastFileSHA256, LastSigningKeyID: state.LastSigningKeyID,
			Replica:    ArchiveReplicaStatus{State: "disabled"},
			Checkpoint: CheckpointStatus{State: "disabled"}},
	}, nil
}

func (a *Archiver) SetArchiveReplicaPublisher(publisher ArchiveReplicaPublisher, cursor *ArchiveReplicaCursor) error {
	if a == nil || publisher == nil || cursor == nil || !validDigest(publisher.EndpointID()) {
		return errors.New("audit archive replica publisher and cursor are required")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.replicaPublisher != nil || a.replicaCursor != nil {
		return errors.New("audit archive replica publisher is already configured")
	}
	cursorState := cursor.State()
	if cursorState.EndpointID != publisher.EndpointID() || cursorState.InstanceID != a.state.InstanceID {
		return errors.New("audit archive replica cursor identity does not match the publisher")
	}
	a.replicaPublisher = publisher
	a.replicaCursor = cursor
	a.status.Replica = ArchiveReplicaStatus{
		Configured: true, Mode: ArchiveReplicaMode, State: "starting",
		LastSequence: cursorState.LastSequence, LastHeadSHA256: cursorState.LastFileSHA256,
	}
	if cursorState.LastSequence > 0 {
		a.status.Replica.LastSuccessAt = cursorState.UpdatedAt
	}
	return nil
}

func (a *Archiver) SetCheckpointPublisher(publisher CheckpointPublisher) error {
	if a == nil || publisher == nil {
		return errors.New("audit checkpoint publisher is required")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.publisher != nil {
		return errors.New("audit checkpoint publisher is already configured")
	}
	a.publisher = publisher
	a.status.Checkpoint = CheckpointStatus{Configured: true, Mode: CheckpointMode, State: "starting"}
	return nil
}

func (a *Archiver) Status() Status {
	if a == nil {
		return Status{State: "disabled"}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.status
}

func (a *Archiver) CatchUp(ctx context.Context) error {
	if a == nil {
		return errors.New("audit archive is not configured")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	err := a.catchUpLocked(ctx)
	if err != nil {
		a.status.State = "degraded"
		a.status.LastErrorCode = "archive_write_failed"
		return err
	}
	a.status.LastSequence = a.state.LastSequence
	a.status.LastFileSHA256 = a.state.LastFileSHA256
	a.status.LastSigningKeyID = a.state.LastSigningKeyID
	if err := a.replicateArchiveLocked(ctx); err != nil {
		a.status.State = "degraded"
		a.status.LastErrorCode = "replica_publish_failed"
		a.status.Replica.State = "degraded"
		a.status.Replica.LastErrorCode = "replica_publish_failed"
		return err
	}
	if err := a.publishCheckpointLocked(ctx); err != nil {
		a.status.State = "degraded"
		a.status.LastErrorCode = "checkpoint_publish_failed"
		a.status.Checkpoint.State = "degraded"
		a.status.Checkpoint.LastErrorCode = "checkpoint_publish_failed"
		return err
	}
	a.status.State = "ready"
	a.status.LastErrorCode = ""
	a.status.LastSuccessAt = a.now().UTC()
	return nil
}

func (a *Archiver) replicateArchiveLocked(ctx context.Context) error {
	if a.replicaPublisher == nil || a.replicaCursor == nil {
		return nil
	}
	cursor := a.replicaCursor.State()
	if cursor.EndpointID != a.replicaPublisher.EndpointID() || cursor.InstanceID != a.state.InstanceID {
		return errors.New("audit archive replica cursor identity changed")
	}
	entries, err := os.ReadDir(a.directory)
	if err != nil {
		return errors.New("read audit archive for replication failed")
	}
	segmentNames := make([]string, 0, len(entries))
	for _, entry := range entries {
		if segmentNamePattern.MatchString(entry.Name()) {
			if entry.IsDir() {
				return errors.New("audit archive replica source contains an invalid segment")
			}
			segmentNames = append(segmentNames, entry.Name())
		}
	}
	sort.Strings(segmentNames)
	cursorFound := cursor.LastSequence == 0
	var previousSequence int64
	var previousDigest string
	for _, name := range segmentNames {
		body, err := readPrivateFile(filepath.Join(a.directory, name), auditexport.MaxBytes)
		if err != nil {
			return errors.New("read audit archive segment for replication failed")
		}
		verification, err := auditexport.InspectArchive(body)
		if err != nil || !verification.Archive || verification.Checkpoint || verification.InstanceID != a.state.InstanceID ||
			verification.FirstSequence != previousSequence+1 || verification.PreviousFileSHA256 != previousDigest {
			return errors.New("audit archive replica source chain is invalid")
		}
		expectedName, err := segmentFilename(verification.FirstSequence, verification.LastSequence)
		if err != nil || expectedName != name {
			return errors.New("audit archive replica source filename is invalid")
		}
		if verification.LastSequence <= cursor.LastSequence {
			if verification.LastSequence == cursor.LastSequence {
				if cursor.LastFile != name || cursor.LastFileSHA256 != verification.FileSHA256 {
					return errors.New("audit archive replica cursor does not match retained source history")
				}
				cursorFound = true
			}
		} else {
			if !cursorFound || verification.FirstSequence != cursor.LastSequence+1 ||
				verification.PreviousFileSHA256 != cursor.LastFileSHA256 {
				return errors.New("audit archive replica cursor is not a source segment boundary")
			}
			if err := a.replicaPublisher.Publish(ctx, body, verification.FileSHA256); err != nil {
				return err
			}
			if err := a.replicaCursor.Advance(verification, name); err != nil {
				return err
			}
			cursor = a.replicaCursor.State()
			a.status.Replica.LastSequence = cursor.LastSequence
			a.status.Replica.LastHeadSHA256 = cursor.LastFileSHA256
			a.status.Replica.LastSuccessAt = a.now().UTC()
		}
		previousSequence = verification.LastSequence
		previousDigest = verification.FileSHA256
	}
	if !cursorFound || cursor.LastSequence != a.state.LastSequence || cursor.LastFileSHA256 != a.state.LastFileSHA256 ||
		previousSequence != a.state.LastSequence || previousDigest != a.state.LastFileSHA256 {
		if a.state.LastSequence == 0 && cursor.LastSequence == 0 && len(segmentNames) == 0 {
			a.status.Replica.State = "waiting"
			a.status.Replica.LastErrorCode = ""
			return nil
		}
		return errors.New("audit archive replica source head does not match archive state")
	}
	a.status.Replica.State = "ready"
	a.status.Replica.LastSequence = cursor.LastSequence
	a.status.Replica.LastHeadSHA256 = cursor.LastFileSHA256
	a.status.Replica.LastErrorCode = ""
	return nil
}

func (a *Archiver) publishCheckpointLocked(ctx context.Context) error {
	if a.publisher == nil {
		return nil
	}
	if a.state.LastSequence == 0 {
		a.status.Checkpoint.State = "waiting"
		a.status.Checkpoint.LastErrorCode = ""
		return nil
	}
	if a.status.Checkpoint.LastHeadSHA256 == a.state.LastFileSHA256 &&
		a.status.Checkpoint.LastSequence == a.state.LastSequence && a.status.Checkpoint.State == "ready" {
		return nil
	}
	body, err := auditexport.EncodeArchiveCheckpoint(a.state.InstanceID, a.state.LastSequence, a.state.LastFileSHA256,
		a.state.LastSigningKeyID, a.now().UTC(), a.signer)
	if err != nil {
		return fmt.Errorf("encode audit archive checkpoint: %w", err)
	}
	if err := a.publisher.Publish(ctx, body, a.state.LastFileSHA256); err != nil {
		return err
	}
	a.status.Checkpoint.State = "ready"
	a.status.Checkpoint.LastSequence = a.state.LastSequence
	a.status.Checkpoint.LastHeadSHA256 = a.state.LastFileSHA256
	a.status.Checkpoint.LastSuccessAt = a.now().UTC()
	a.status.Checkpoint.LastErrorCode = ""
	return nil
}

func (a *Archiver) Run(ctx context.Context, interval time.Duration, report func(error)) {
	if a == nil {
		return
	}
	if interval < MinInterval || interval > MaxInterval {
		if report != nil {
			report(errors.New("audit archive interval is out of range"))
		}
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := a.CatchUp(ctx); err != nil && report != nil {
				report(err)
			}
		}
	}
}

func (a *Archiver) catchUpLocked(ctx context.Context) error {
	if err := verifyDatabaseCursor(ctx, a.database, a.state); err != nil {
		return err
	}
	for segment := 0; segment < maxCatchUpSegments; segment++ {
		page, err := a.database.ExportAuditArchive(ctx, a.state.LastSequence, store.MaxAuditArchiveEvents)
		if err != nil {
			return err
		}
		if len(page.Entries) == 0 {
			return nil
		}
		entries := make([]auditexport.ArchiveEntry, len(page.Entries))
		for index, entry := range page.Entries {
			entries[index] = auditexport.ArchiveEntry{Sequence: entry.Sequence, Event: entry.Event}
		}
		instance, err := a.database.Instance(ctx)
		if err != nil {
			return fmt.Errorf("load audit archive instance: %w", err)
		}
		var body []byte
		for len(entries) > 0 {
			body, err = auditexport.EncodeArchiveSegment(auditexport.Instance{ID: instance.ID, Name: instance.Name},
				a.now().UTC(), a.state.LastFileSHA256, entries, a.signer)
			if err == nil {
				break
			}
			if len(entries) == 1 {
				return err
			}
			entries = entries[:len(entries)/2]
		}
		if err := a.commitSegment(body); err != nil {
			return err
		}
	}
	return errors.New("audit archive catch-up exceeded its bounded segment count")
}

func (a *Archiver) commitSegment(body []byte) error {
	generated, err := auditexport.InspectArchive(body)
	if err != nil {
		return fmt.Errorf("inspect generated audit archive segment: %w", err)
	}
	if generated.InstanceID != a.state.InstanceID || generated.FirstSequence != a.state.LastSequence+1 ||
		generated.PreviousFileSHA256 != a.state.LastFileSHA256 {
		return errors.New("generated audit archive segment does not continue current state")
	}
	filename, err := segmentFilename(generated.FirstSequence, generated.LastSequence)
	if err != nil {
		return err
	}
	path := filepath.Join(a.directory, filename)
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || !privateFileInfo(info) {
			return errors.New("existing audit archive segment is not a private regular file")
		}
		existing, err := readPrivateFile(path, auditexport.MaxBytes)
		if err != nil {
			return err
		}
		verification, err := auditexport.VerifyWithTrust(existing, "", []auditexport.TrustKey{a.signer.TrustKey()})
		if err != nil {
			return fmt.Errorf("verify crash-recovery audit archive segment: %w", err)
		}
		if verification.InstanceID != a.state.InstanceID || verification.FirstSequence != a.state.LastSequence+1 ||
			verification.LastSequence != generated.LastSequence || verification.PreviousFileSHA256 != a.state.LastFileSHA256 ||
			verification.EntriesSHA256 != generated.EntriesSHA256 {
			return errors.New("existing audit archive segment forks the current state")
		}
		generated = verification
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect audit archive segment destination: %w", err)
	} else if err := writeExclusiveFile(path, body); err != nil {
		return err
	}
	next := archiveState{
		Format: StateFormat, Version: StateVersion, InstanceID: a.state.InstanceID,
		LastSequence: generated.LastSequence, LastEventID: generated.LastEventID,
		LastEventSHA256: generated.LastEventSHA256, LastFile: filename,
		LastFileSHA256: generated.FileSHA256, LastSigningKeyID: generated.SignatureKeyID,
		UpdatedAt: a.now().UTC(),
	}
	if err := verifyDatabaseCursor(context.Background(), a.database, next); err != nil {
		return err
	}
	renamed, err := writeState(a.directory, next)
	if renamed {
		a.state = next
	}
	return err
}

func verifyRecoveredHead(directory string, chain DirectoryVerification, signer *auditexport.Signer) error {
	if chain.headFile == "" || signer == nil || chain.lastSigningKeyID != signer.KeyID() {
		return errors.New("audit archive orphan head is not signed by the active key")
	}
	data, err := readPrivateFile(filepath.Join(directory, chain.headFile), auditexport.MaxBytes)
	if err != nil {
		return err
	}
	verified, err := auditexport.VerifyWithTrust(data, "", []auditexport.TrustKey{signer.TrustKey()})
	if err != nil || !verified.Archive || !verified.SignatureTrusted || verified.FileSHA256 != chain.HeadFileSHA256 {
		if err == nil {
			err = errors.New("recovered audit archive head did not pass active-key verification")
		}
		return fmt.Errorf("verify recovered audit archive head: %w", err)
	}
	return nil
}

func VerifyDirectory(directory string, trusted []auditexport.TrustKey, expectedHead string) (DirectoryVerification, error) {
	resolved, err := inspectDirectoryPath(directory)
	if err != nil {
		return DirectoryVerification{}, err
	}
	verified, err := inspectDirectory(resolved, trusted, expectedHead, true)
	if err != nil {
		return DirectoryVerification{}, err
	}
	if verified.SegmentCount == 0 {
		return DirectoryVerification{}, errors.New("audit archive directory contains no signed segments")
	}
	return verified, nil
}

func inspectDirectory(directory string, trusted []auditexport.TrustKey, expectedHead string, verifySignatures bool) (DirectoryVerification, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return DirectoryVerification{}, fmt.Errorf("read audit archive directory: %w", err)
	}
	segmentNames := make([]string, 0)
	stateSeen := false
	for _, entry := range entries {
		name := entry.Name()
		switch {
		case name == StateFilename:
			if stateSeen || entry.IsDir() {
				return DirectoryVerification{}, errors.New("audit archive state entry is invalid")
			}
			stateSeen = true
		case segmentNamePattern.MatchString(name):
			if entry.IsDir() {
				return DirectoryVerification{}, errors.New("audit archive segment entry is not a file")
			}
			segmentNames = append(segmentNames, name)
		default:
			return DirectoryVerification{}, fmt.Errorf("audit archive directory contains unexpected entry %q", name)
		}
	}
	sort.Strings(segmentNames)
	result := DirectoryVerification{Format: auditexport.ArchiveFormat, Version: auditexport.ArchiveVersion}
	var previousDigest string
	var previousLast int64
	for _, name := range segmentNames {
		firstName, lastName, err := parseSegmentFilename(name)
		if err != nil {
			return DirectoryVerification{}, err
		}
		data, err := readPrivateFile(filepath.Join(directory, name), auditexport.MaxBytes)
		if err != nil {
			return DirectoryVerification{}, err
		}
		var verified auditexport.Verification
		if verifySignatures {
			verified, err = auditexport.VerifyWithTrust(data, "", trusted)
		} else {
			verified, err = auditexport.InspectArchive(data)
		}
		if err != nil {
			return DirectoryVerification{}, fmt.Errorf("verify audit archive segment %s: %w", name, err)
		}
		if !verified.Archive || verified.FirstSequence != firstName || verified.LastSequence != lastName ||
			verified.FirstSequence != previousLast+1 || verified.PreviousFileSHA256 != previousDigest {
			return DirectoryVerification{}, fmt.Errorf("audit archive segment %s breaks chain continuity", name)
		}
		if result.InstanceID == "" {
			result.InstanceID = verified.InstanceID
			result.FirstSequence = verified.FirstSequence
		} else if result.InstanceID != verified.InstanceID {
			return DirectoryVerification{}, errors.New("audit archive chain mixes instance IDs")
		}
		result.SegmentCount++
		result.EventCount += verified.EventCount
		result.LastSequence = verified.LastSequence
		result.HeadFileSHA256 = verified.FileSHA256
		result.headFile = name
		result.lastEventID = verified.LastEventID
		result.lastEventSHA256 = verified.LastEventSHA256
		result.lastSigningKeyID = verified.SignatureKeyID
		previousLast, previousDigest = verified.LastSequence, verified.FileSHA256
	}
	if strings.TrimSpace(expectedHead) != "" {
		expected, normalized, err := auditexport.ParseArchiveExpectedDigest(expectedHead)
		if err != nil {
			return DirectoryVerification{}, err
		}
		actual, err := hex.DecodeString(result.HeadFileSHA256)
		if err != nil || subtle.ConstantTimeCompare(expected, actual) != 1 {
			return DirectoryVerification{}, errors.New("audit archive head does not match independently fixed digest")
		}
		result.ExpectedHeadSHA256 = normalized
	}
	return result, nil
}

func reconcileState(state archiveState, chain DirectoryVerification) (archiveState, bool, error) {
	if err := validateState(state); err != nil {
		return archiveState{}, false, err
	}
	if chain.SegmentCount == 0 {
		if state.LastSequence != 0 {
			return archiveState{}, false, errors.New("audit archive state references a missing segment chain")
		}
		return state, false, nil
	}
	if chain.InstanceID != state.InstanceID || state.LastSequence > chain.LastSequence {
		return archiveState{}, false, errors.New("audit archive state and segment chain disagree")
	}
	if state.LastSequence == chain.LastSequence {
		if state.LastFile != chain.headFile || state.LastFileSHA256 != chain.HeadFileSHA256 ||
			state.LastEventID != chain.lastEventID || state.LastEventSHA256 != chain.lastEventSHA256 ||
			state.LastSigningKeyID != chain.lastSigningKeyID {
			return archiveState{}, false, errors.New("audit archive state head does not match segment chain")
		}
		return state, false, nil
	}
	// A complete segment may have reached disk before its state replacement.
	// Re-read the head to adopt only a structurally valid continuation.
	return archiveState{
		Format: StateFormat, Version: StateVersion, InstanceID: state.InstanceID,
		LastSequence: chain.LastSequence, LastEventID: chain.lastEventID, LastEventSHA256: chain.lastEventSHA256,
		LastFile: chain.headFile, LastFileSHA256: chain.HeadFileSHA256, LastSigningKeyID: chain.lastSigningKeyID,
	}, true, nil
}

func verifyDatabaseCursor(ctx context.Context, database *store.Store, state archiveState) error {
	head, err := database.AuditArchiveHead(ctx)
	if err != nil {
		return err
	}
	if head < state.LastSequence {
		return errors.New("database audit sequence is older than the archive state")
	}
	if state.LastSequence == 0 {
		return nil
	}
	entry, err := database.AuditArchiveEntry(ctx, state.LastSequence)
	if err != nil {
		return fmt.Errorf("read database event at audit archive cursor: %w", err)
	}
	digest, err := eventDigest(entry.Event)
	if err != nil {
		return err
	}
	if entry.Event.ID != state.LastEventID || digest != state.LastEventSHA256 {
		return errors.New("database audit event at archive cursor differs from archived state")
	}
	return nil
}

func validateState(state archiveState) error {
	if state.Format != StateFormat || state.Version != StateVersion || state.InstanceID == "" || state.UpdatedAt.IsZero() || state.LastSequence < 0 {
		return errors.New("audit archive state metadata is invalid")
	}
	if state.LastSequence == 0 {
		if state.LastEventID != "" || state.LastEventSHA256 != "" || state.LastFile != "" || state.LastFileSHA256 != "" || state.LastSigningKeyID != "" {
			return errors.New("empty audit archive state contains a chain head")
		}
		return nil
	}
	if state.LastEventID == "" || state.LastFile == "" || state.LastSigningKeyID == "" ||
		!validSigningKeyID(state.LastSigningKeyID) || !segmentNamePattern.MatchString(state.LastFile) ||
		!validDigest(state.LastEventSHA256) || !validDigest(state.LastFileSHA256) {
		return errors.New("audit archive state chain head is invalid")
	}
	_, last, err := parseSegmentFilename(state.LastFile)
	if err != nil || last != state.LastSequence {
		return errors.New("audit archive state filename does not match its cursor")
	}
	return nil
}

func validSigningKeyID(value string) bool {
	if len(value) != len("ed25519-")+43 || !strings.HasPrefix(value, "ed25519-") {
		return false
	}
	for _, character := range value[len("ed25519-"):] {
		if !(character >= 'A' && character <= 'Z') && !(character >= 'a' && character <= 'z') &&
			!(character >= '0' && character <= '9') && character != '-' && character != '_' {
			return false
		}
	}
	return true
}

func prepareDirectory(path string) (string, error) {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("audit archive directory must be a non-empty clean absolute path")
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(path, 0o700); err != nil {
			return "", fmt.Errorf("create audit archive directory: %w", err)
		}
		if err := syncDirectory(filepath.Dir(path)); err != nil {
			return "", err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return "", fmt.Errorf("inspect audit archive directory: %w", err)
	}
	if !info.IsDir() || !privateDirectoryInfo(info) {
		return "", errors.New("audit archive directory must be an owner-private directory, not a symlink")
	}
	return path, nil
}

func inspectDirectoryPath(path string) (string, error) {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("audit archive directory must be a non-empty clean absolute path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("inspect audit archive directory: %w", err)
	}
	if !info.IsDir() || !privateDirectoryInfo(info) {
		return "", errors.New("audit archive directory must be an owner-private directory, not a symlink")
	}
	return path, nil
}

func readState(directory string) (archiveState, bool, error) {
	path := filepath.Join(directory, StateFilename)
	data, err := readPrivateFile(path, MaxStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return archiveState{}, false, nil
	}
	if err != nil {
		return archiveState{}, false, err
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return archiveState{}, false, err
	}
	var state archiveState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return archiveState{}, false, fmt.Errorf("decode audit archive state: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return archiveState{}, false, errors.New("audit archive state must contain exactly one JSON document")
	}
	if err := validateState(state); err != nil {
		return archiveState{}, false, err
	}
	return state, true, nil
}

func writeState(directory string, state archiveState) (bool, error) {
	if err := validateState(state); err != nil {
		return false, err
	}
	data, err := json.Marshal(state)
	if err != nil {
		return false, fmt.Errorf("encode audit archive state: %w", err)
	}
	data = append(data, '\n')
	if len(data) > MaxStateBytes {
		return false, errors.New("audit archive state exceeds its size limit")
	}
	temporary := filepath.Join(directory, ".archive-state.next")
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, fmt.Errorf("create audit archive state candidate: %w", err)
	}
	renamed := false
	defer func() {
		_ = file.Close()
		if !renamed {
			_ = os.Remove(temporary)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return false, fmt.Errorf("write audit archive state candidate: %w", err)
	}
	if err := file.Sync(); err != nil {
		return false, fmt.Errorf("sync audit archive state candidate: %w", err)
	}
	if err := file.Close(); err != nil {
		return false, fmt.Errorf("close audit archive state candidate: %w", err)
	}
	if err := os.Rename(temporary, filepath.Join(directory, StateFilename)); err != nil {
		return false, fmt.Errorf("replace audit archive state: %w", err)
	}
	renamed = true
	if err := syncDirectory(directory); err != nil {
		return true, err
	}
	return true, nil
}

func writeExclusiveFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create audit archive segment: %w", err)
	}
	complete := false
	defer func() {
		_ = file.Close()
		if !complete {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return fmt.Errorf("write audit archive segment: %w", err)
	}
	if err := file.Sync(); err != nil {
		return fmt.Errorf("sync audit archive segment: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close audit archive segment: %w", err)
	}
	// From this point the complete file is durable enough to be adopted on a
	// retry. Preserve it if only the parent-directory sync reports an error.
	complete = true
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	return nil
}

func readPrivateFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !privateFileInfo(info) || info.Size() <= 0 || info.Size() > limit {
		return nil, errors.New("audit archive file is not a bounded private regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open audit archive file: %w", err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("inspect opened audit archive file: %w", err)
	}
	if !opened.Mode().IsRegular() || !privateFileInfo(opened) || !os.SameFile(info, opened) {
		return nil, errors.New("audit archive file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read audit archive file: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, errors.New("audit archive file exceeds its size limit")
	}
	return data, nil
}

func segmentFilename(first, last int64) (string, error) {
	if first < 1 || last < first || len(strconv.FormatInt(last, 10)) > maxSegmentDigits {
		return "", errors.New("audit archive segment sequence is invalid")
	}
	return fmt.Sprintf("openfield-audit-%020d-%020d.signed.json", first, last), nil
}

func parseSegmentFilename(name string) (int64, int64, error) {
	matches := segmentNamePattern.FindStringSubmatch(name)
	if len(matches) != 3 {
		return 0, 0, errors.New("invalid audit archive segment filename")
	}
	first, err := strconv.ParseInt(matches[1], 10, 64)
	if err != nil {
		return 0, 0, errors.New("invalid audit archive first sequence")
	}
	last, err := strconv.ParseInt(matches[2], 10, 64)
	if err != nil || first < 1 || last < first {
		return 0, 0, errors.New("invalid audit archive last sequence")
	}
	return first, last, nil
}

func eventDigest(event store.AuditEvent) (string, error) {
	data, err := json.Marshal(event)
	if err != nil {
		return "", fmt.Errorf("encode audit archive cursor event: %w", err)
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]), nil
}

func validDigest(value string) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == value
}

func rejectAmbiguousJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := consumeJSONValue(decoder, 0); err != nil {
		return fmt.Errorf("decode audit archive JSON: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("audit archive JSON must contain exactly one document")
	}
	return nil
}

func consumeJSONValue(decoder *json.Decoder, depth int) error {
	if depth > 64 {
		return errors.New("JSON nesting exceeds 64 levels")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("JSON object key is not a string")
			}
			if _, duplicate := seen[key]; duplicate {
				return fmt.Errorf("duplicate JSON field %q", key)
			}
			seen[key] = struct{}{}
			if err := consumeJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim('}') {
			return errors.New("JSON object is not closed")
		}
	case '[':
		for decoder.More() {
			if err := consumeJSONValue(decoder, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil || closing != json.Delim(']') {
			return errors.New("JSON array is not closed")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}
