package auditarchive

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

const (
	ArchiveReplicaStateFormat       = "openfield-audit-archive-replica-state"
	ArchiveReplicaStateVersion      = 1
	ArchiveReplicaStateFilename     = "replica-state.json"
	ArchiveReplicaLockFilename      = ".replica.lock"
	ArchiveReplicaSegmentsDirectory = "segments"
	maxArchiveReplicaStateBytes     = 16 << 10
)

var (
	ErrArchiveReplicaInvalid  = errors.New("audit archive replica request is invalid")
	ErrArchiveReplicaRejected = errors.New("audit archive replica was rejected")
	ErrArchiveReplicaConflict = errors.New("audit archive replica conflicts with retained history")
	ErrArchiveReplicaStorage  = errors.New("audit archive replica storage failed")
)

// ArchiveReplicaState is the durable cursor for full signed archive segments.
// Unlike a privacy-minimum checkpoint, the retained segment files contain the
// audit events themselves and must be handled as sensitive data.
type ArchiveReplicaState struct {
	Format           string    `json:"format"`
	Version          int       `json:"version"`
	InstanceID       string    `json:"instanceId"`
	SegmentCount     int64     `json:"segmentCount"`
	EventCount       int64     `json:"eventCount"`
	FirstSequence    int64     `json:"firstSequence,omitempty"`
	LastSequence     int64     `json:"lastSequence"`
	HeadFile         string    `json:"headFile,omitempty"`
	HeadFileSHA256   string    `json:"headFileSha256,omitempty"`
	LastSigningKeyID string    `json:"lastSigningKeyId,omitempty"`
	UpdatedAt        time.Time `json:"updatedAt"`
}

type archiveReplicaRecord struct {
	filename           string
	fileSHA256         string
	firstSequence      int64
	lastSequence       int64
	previousFileSHA256 string
	eventCount         int
	signingKeyID       string
}

// ArchiveReplicaStore retains a verified exact copy of every archive segment
// in chain order. Its ordinary filesystem is a staging/transport boundary,
// not WORM storage or a trusted clock.
type ArchiveReplicaStore struct {
	mu         sync.Mutex
	directory  string
	segments   string
	instanceID string
	trusted    []auditexport.TrustKey
	now        func() time.Time
	state      ArchiveReplicaState
	lock       *os.File
	closed     bool
}

func OpenArchiveReplicaStore(directory, instanceID string, trusted []auditexport.TrustKey, now func() time.Time) (*ArchiveReplicaStore, error) {
	if !validCheckpointReceiverInstance(instanceID) {
		return nil, errors.New("audit archive replica instance ID is invalid")
	}
	if err := validateArchiveReplicaTrustKeys(trusted); err != nil {
		return nil, err
	}
	resolved, err := prepareArchiveReplicaDirectory(directory)
	if err != nil {
		return nil, err
	}
	lock, err := acquireCheckpointReceiverLock(filepath.Join(resolved, ArchiveReplicaLockFilename))
	if err != nil {
		return nil, err
	}
	store := &ArchiveReplicaStore{
		directory: resolved, segments: filepath.Join(resolved, ArchiveReplicaSegmentsDirectory), instanceID: instanceID,
		trusted: append([]auditexport.TrustKey(nil), trusted...), now: now, lock: lock,
	}
	if store.now == nil {
		store.now = time.Now
	}
	if err := store.openLocked(); err != nil {
		_ = releaseCheckpointReceiverLock(lock)
		return nil, err
	}
	return store, nil
}

func validateArchiveReplicaTrustKeys(trusted []auditexport.TrustKey) error {
	if len(trusted) == 0 || len(trusted) > 32 {
		return errors.New("audit archive replica requires 1 to 32 trust keys")
	}
	seen := make(map[string]struct{}, len(trusted))
	for _, key := range trusted {
		if !key.Valid() || !validSigningKeyID(key.KeyID) {
			return errors.New("audit archive replica trust key is invalid")
		}
		if _, exists := seen[key.KeyID]; exists {
			return errors.New("audit archive replica trust keys contain a duplicate key ID")
		}
		seen[key.KeyID] = struct{}{}
	}
	return nil
}

func (s *ArchiveReplicaStore) openLocked() error {
	if err := removeArchiveReplicaStateCandidate(s.directory); err != nil {
		return err
	}
	if err := ensureArchiveReplicaSegmentsDirectory(s.segments); err != nil {
		return err
	}
	state, exists, err := readArchiveReplicaState(s.directory)
	if err != nil {
		return err
	}
	if !exists {
		entries, err := os.ReadDir(s.directory)
		if err != nil {
			return fmt.Errorf("read new audit archive replica directory: %w", err)
		}
		for _, entry := range entries {
			if entry.Name() != ArchiveReplicaLockFilename && entry.Name() != ArchiveReplicaSegmentsDirectory {
				return errors.New("audit archive replica directory is non-empty but has no state file")
			}
		}
		segmentEntries, err := os.ReadDir(s.segments)
		if err != nil {
			return fmt.Errorf("read new audit archive replica segments: %w", err)
		}
		if len(segmentEntries) != 0 {
			return errors.New("audit archive replica segment directory is non-empty but has no state file")
		}
		state = ArchiveReplicaState{
			Format: ArchiveReplicaStateFormat, Version: ArchiveReplicaStateVersion,
			InstanceID: s.instanceID, UpdatedAt: s.now().UTC(),
		}
		if _, err := writeArchiveReplicaState(s.directory, state); err != nil {
			return err
		}
	}
	if state.InstanceID != s.instanceID {
		return errors.New("audit archive replica state belongs to a different instance")
	}
	s.state = state
	_, err = s.reconcileLocked()
	return err
}

// Accept verifies and durably retains one exact signed archive segment.
// Already retained exact historical files are idempotent so a sender can
// safely reconstruct a lost delivery cursor; any historical substitution,
// gap, fork, or instance mismatch fails closed.
func (s *ArchiveReplicaStore) Accept(body []byte, contentDigest, idempotencyKey string) (ArchiveReplicaState, bool, error) {
	if len(body) == 0 || len(body) > auditexport.MaxBytes || !validDigest(idempotencyKey) {
		return ArchiveReplicaState{}, false, ErrArchiveReplicaInvalid
	}
	digest := sha256.Sum256(body)
	fileDigest := fmt.Sprintf("%x", digest[:])
	expectedContentDigest := "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
	if contentDigest != expectedContentDigest {
		return ArchiveReplicaState{}, false, ErrArchiveReplicaInvalid
	}
	verification, err := auditexport.VerifyWithTrust(body, fileDigest, s.trusted)
	if err != nil || !verification.Archive || verification.Checkpoint || verification.InstanceID != s.instanceID ||
		verification.FirstSequence < 1 || verification.LastSequence < verification.FirstSequence ||
		verification.FileSHA256 != idempotencyKey || verification.SignatureKeyID == "" {
		return ArchiveReplicaState{}, false, ErrArchiveReplicaRejected
	}
	filename, err := segmentFilename(verification.FirstSequence, verification.LastSequence)
	if err != nil {
		return ArchiveReplicaState{}, false, ErrArchiveReplicaInvalid
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ArchiveReplicaState{}, false, fmt.Errorf("%w: replica is closed", ErrArchiveReplicaStorage)
	}
	records, err := s.reconcileLocked()
	if err != nil {
		return ArchiveReplicaState{}, false, fmt.Errorf("%w: %v", ErrArchiveReplicaStorage, err)
	}
	if verification.LastSequence <= s.state.LastSequence {
		for _, record := range records {
			if record.firstSequence != verification.FirstSequence || record.lastSequence != verification.LastSequence {
				continue
			}
			if record.filename == filename && record.fileSHA256 == verification.FileSHA256 &&
				record.previousFileSHA256 == verification.PreviousFileSHA256 {
				return s.state, true, nil
			}
			return ArchiveReplicaState{}, false, fmt.Errorf("%w: retained sequence range has different bytes", ErrArchiveReplicaConflict)
		}
		return ArchiveReplicaState{}, false, fmt.Errorf("%w: sequence rollback", ErrArchiveReplicaConflict)
	}
	expectedFirst := s.state.LastSequence + 1
	if verification.FirstSequence != expectedFirst || verification.PreviousFileSHA256 != s.state.HeadFileSHA256 {
		return ArchiveReplicaState{}, false, fmt.Errorf("%w: segment does not continue the retained chain", ErrArchiveReplicaConflict)
	}
	if err := writeExclusiveFile(filepath.Join(s.segments, filename), body); err != nil {
		return ArchiveReplicaState{}, false, fmt.Errorf("%w: %v", ErrArchiveReplicaStorage, err)
	}
	next := ArchiveReplicaState{
		Format: ArchiveReplicaStateFormat, Version: ArchiveReplicaStateVersion, InstanceID: s.instanceID,
		SegmentCount: s.state.SegmentCount + 1, EventCount: s.state.EventCount + int64(verification.EventCount),
		FirstSequence: s.state.FirstSequence, LastSequence: verification.LastSequence,
		HeadFile: filename, HeadFileSHA256: verification.FileSHA256,
		LastSigningKeyID: verification.SignatureKeyID, UpdatedAt: s.now().UTC(),
	}
	if next.FirstSequence == 0 {
		next.FirstSequence = verification.FirstSequence
	}
	renamed, err := writeArchiveReplicaState(s.directory, next)
	if renamed {
		s.state = next
	}
	if err != nil {
		return ArchiveReplicaState{}, false, fmt.Errorf("%w: %v", ErrArchiveReplicaStorage, err)
	}
	return next, false, nil
}

func (s *ArchiveReplicaStore) State() ArchiveReplicaState {
	if s == nil {
		return ArchiveReplicaState{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *ArchiveReplicaStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	err := releaseCheckpointReceiverLock(s.lock)
	s.lock = nil
	return err
}

func (s *ArchiveReplicaStore) reconcileLocked() ([]archiveReplicaRecord, error) {
	if err := inspectArchiveReplicaRoot(s.directory); err != nil {
		return nil, err
	}
	records, err := inspectArchiveReplicaSegments(s.segments, s.instanceID, s.trusted)
	if err != nil {
		return nil, err
	}
	if int64(len(records)) < s.state.SegmentCount {
		return nil, errors.New("audit archive replica history is missing a retained segment")
	}
	if s.state.SegmentCount > 0 {
		cursor := records[s.state.SegmentCount-1]
		if cursor.lastSequence != s.state.LastSequence || cursor.filename != s.state.HeadFile ||
			cursor.fileSHA256 != s.state.HeadFileSHA256 || cursor.signingKeyID != s.state.LastSigningKeyID {
			return nil, errors.New("audit archive replica state does not match its retained cursor")
		}
	}
	if int64(len(records)) == s.state.SegmentCount {
		return records, nil
	}
	latest := records[len(records)-1]
	eventCount := int64(0)
	for _, record := range records {
		eventCount += int64(record.eventCount)
	}
	next := ArchiveReplicaState{
		Format: ArchiveReplicaStateFormat, Version: ArchiveReplicaStateVersion, InstanceID: s.instanceID,
		SegmentCount: int64(len(records)), EventCount: eventCount, FirstSequence: records[0].firstSequence,
		LastSequence: latest.lastSequence, HeadFile: latest.filename, HeadFileSHA256: latest.fileSHA256,
		LastSigningKeyID: latest.signingKeyID, UpdatedAt: s.now().UTC(),
	}
	renamed, err := writeArchiveReplicaState(s.directory, next)
	if renamed {
		s.state = next
	}
	return records, err
}

func inspectArchiveReplicaSegments(directory, instanceID string, trusted []auditexport.TrustKey) ([]archiveReplicaRecord, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, fmt.Errorf("read audit archive replica segments: %w", err)
	}
	records := make([]archiveReplicaRecord, 0, len(entries))
	for _, entry := range entries {
		first, last, err := parseSegmentFilename(entry.Name())
		if err != nil {
			return nil, errors.New("audit archive replica segment directory contains an unexpected entry")
		}
		body, err := readPrivateFile(filepath.Join(directory, entry.Name()), auditexport.MaxBytes)
		if err != nil {
			return nil, err
		}
		verification, err := auditexport.VerifyWithTrust(body, "", trusted)
		if err != nil || !verification.Archive || verification.Checkpoint || verification.InstanceID != instanceID ||
			verification.FirstSequence != first || verification.LastSequence != last {
			return nil, errors.New("audit archive replica segment verification failed")
		}
		records = append(records, archiveReplicaRecord{
			filename: entry.Name(), fileSHA256: verification.FileSHA256,
			firstSequence: first, lastSequence: last, previousFileSHA256: verification.PreviousFileSHA256,
			eventCount: verification.EventCount, signingKeyID: verification.SignatureKeyID,
		})
	}
	sort.Slice(records, func(i, j int) bool { return records[i].firstSequence < records[j].firstSequence })
	previousLast := int64(0)
	previousDigest := ""
	for _, record := range records {
		if record.firstSequence != previousLast+1 || record.previousFileSHA256 != previousDigest {
			return nil, errors.New("audit archive replica segment history is not continuous")
		}
		previousLast = record.lastSequence
		previousDigest = record.fileSHA256
	}
	return records, nil
}

func inspectArchiveReplicaRoot(directory string) error {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return fmt.Errorf("read audit archive replica directory: %w", err)
	}
	for _, entry := range entries {
		switch entry.Name() {
		case ArchiveReplicaStateFilename, ArchiveReplicaLockFilename:
			if entry.IsDir() {
				return errors.New("audit archive replica root contains an invalid file entry")
			}
		case ArchiveReplicaSegmentsDirectory:
			if !entry.IsDir() {
				return errors.New("audit archive replica segments entry is not a directory")
			}
		default:
			return errors.New("audit archive replica root contains an unexpected entry")
		}
	}
	return nil
}

func prepareArchiveReplicaDirectory(path string) (string, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("audit archive replica directory must be a non-empty clean absolute path")
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(path, 0o700); err != nil {
			return "", fmt.Errorf("create audit archive replica directory: %w", err)
		}
		if err := syncDirectory(filepath.Dir(path)); err != nil {
			return "", err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return "", fmt.Errorf("inspect audit archive replica directory: %w", err)
	}
	if !info.IsDir() || !privateDirectoryInfo(info) {
		return "", errors.New("audit archive replica directory must be an owner-private directory, not a symlink")
	}
	return path, nil
}

func ensureArchiveReplicaSegmentsDirectory(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(path, 0o700); err != nil {
			return fmt.Errorf("create audit archive replica segments directory: %w", err)
		}
		if err := syncDirectory(filepath.Dir(path)); err != nil {
			return err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return fmt.Errorf("inspect audit archive replica segments directory: %w", err)
	}
	if !info.IsDir() || !privateDirectoryInfo(info) {
		return errors.New("audit archive replica segments must be an owner-private directory, not a symlink")
	}
	return nil
}

func readArchiveReplicaState(directory string) (ArchiveReplicaState, bool, error) {
	data, err := readPrivateFile(filepath.Join(directory, ArchiveReplicaStateFilename), maxArchiveReplicaStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return ArchiveReplicaState{}, false, nil
	}
	if err != nil {
		return ArchiveReplicaState{}, false, err
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return ArchiveReplicaState{}, false, err
	}
	var state ArchiveReplicaState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return ArchiveReplicaState{}, false, fmt.Errorf("decode audit archive replica state: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ArchiveReplicaState{}, false, errors.New("audit archive replica state must contain exactly one JSON document")
	}
	if err := validateArchiveReplicaState(state); err != nil {
		return ArchiveReplicaState{}, false, err
	}
	return state, true, nil
}

func writeArchiveReplicaState(directory string, state ArchiveReplicaState) (bool, error) {
	if err := validateArchiveReplicaState(state); err != nil {
		return false, err
	}
	data, err := json.Marshal(state)
	if err != nil {
		return false, fmt.Errorf("encode audit archive replica state: %w", err)
	}
	data = append(data, '\n')
	if len(data) > maxArchiveReplicaStateBytes {
		return false, errors.New("audit archive replica state exceeds its size limit")
	}
	temporary := filepath.Join(directory, ".replica-state.next")
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, fmt.Errorf("create audit archive replica state candidate: %w", err)
	}
	renamed := false
	defer func() {
		_ = file.Close()
		if !renamed {
			_ = os.Remove(temporary)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return false, fmt.Errorf("write audit archive replica state candidate: %w", err)
	}
	if err := file.Sync(); err != nil {
		return false, fmt.Errorf("sync audit archive replica state candidate: %w", err)
	}
	if err := file.Close(); err != nil {
		return false, fmt.Errorf("close audit archive replica state candidate: %w", err)
	}
	if err := os.Rename(temporary, filepath.Join(directory, ArchiveReplicaStateFilename)); err != nil {
		return false, fmt.Errorf("replace audit archive replica state: %w", err)
	}
	renamed = true
	if err := syncDirectory(directory); err != nil {
		return true, err
	}
	return true, nil
}

func removeArchiveReplicaStateCandidate(directory string) error {
	path := filepath.Join(directory, ".replica-state.next")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect audit archive replica state candidate: %w", err)
	}
	if !info.Mode().IsRegular() || !privateFileInfo(info) || info.Size() > maxArchiveReplicaStateBytes {
		return errors.New("audit archive replica state candidate is unsafe")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove audit archive replica state candidate: %w", err)
	}
	return syncDirectory(directory)
}

func validateArchiveReplicaState(state ArchiveReplicaState) error {
	if state.Format != ArchiveReplicaStateFormat || state.Version != ArchiveReplicaStateVersion ||
		!validCheckpointReceiverInstance(state.InstanceID) || state.SegmentCount < 0 || state.EventCount < 0 || state.UpdatedAt.IsZero() {
		return errors.New("audit archive replica state identity or version is invalid")
	}
	if state.SegmentCount == 0 {
		if state.EventCount != 0 || state.FirstSequence != 0 || state.LastSequence != 0 || state.HeadFile != "" ||
			state.HeadFileSHA256 != "" || state.LastSigningKeyID != "" {
			return errors.New("empty audit archive replica state contains a cursor")
		}
		return nil
	}
	if state.EventCount < state.SegmentCount || state.FirstSequence != 1 || state.LastSequence < state.FirstSequence ||
		!validDigest(state.HeadFileSHA256) || !validSigningKeyID(state.LastSigningKeyID) {
		return errors.New("audit archive replica cursor is invalid")
	}
	first, last, err := parseSegmentFilename(state.HeadFile)
	if err != nil || first < state.FirstSequence || last != state.LastSequence {
		return errors.New("audit archive replica head filename does not match its cursor")
	}
	return nil
}
