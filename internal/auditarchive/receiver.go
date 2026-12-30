package auditarchive

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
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
)

const (
	CheckpointReceiverStateFormat   = "openfield-audit-checkpoint-receiver-state"
	CheckpointReceiverStateVersion  = 1
	CheckpointReceiverStateFilename = "receiver-state.json"
	CheckpointReceiverLockFilename  = ".receiver.lock"
	maxCheckpointReceiverStateBytes = 16 << 10
	maxCheckpointSequenceDigits     = 20
)

var (
	ErrCheckpointReceiverInvalid  = errors.New("audit checkpoint request is invalid")
	ErrCheckpointReceiverRejected = errors.New("audit checkpoint was rejected")
	ErrCheckpointReceiverConflict = errors.New("audit checkpoint conflicts with receiver state")
	ErrCheckpointReceiverStorage  = errors.New("audit checkpoint receiver storage failed")

	checkpointReceiverFilePattern = regexp.MustCompile(`^openfield-checkpoint-([0-9]{20})-([0-9a-f]{64})\.signed\.json$`)
)

// CheckpointReceiverState is the latest durable receiver cursor. It contains
// no event bodies, account identifiers, device identifiers, network addresses,
// endpoint credentials, or request metadata.
type CheckpointReceiverState struct {
	Format                  string    `json:"format"`
	Version                 int       `json:"version"`
	InstanceID              string    `json:"instanceId"`
	AcceptedCount           int64     `json:"acceptedCount"`
	LastSequence            int64     `json:"lastSequence"`
	LastHeadSHA256          string    `json:"lastHeadSha256,omitempty"`
	LastEnvelopeFile        string    `json:"lastEnvelopeFile,omitempty"`
	LastEnvelopeSHA256      string    `json:"lastEnvelopeSha256,omitempty"`
	LastArchiveSigningKeyID string    `json:"lastArchiveSigningKeyId,omitempty"`
	UpdatedAt               time.Time `json:"updatedAt"`
}

type checkpointReceiverRecord struct {
	filename     string
	fileSHA256   string
	sequence     int64
	headSHA256   string
	signingKeyID string
}

// CheckpointReceiverStore durably retains the first valid envelope for every
// increasing sequence/head pair. Its local directory is an append-only
// staging boundary, not a WORM store or trusted clock.
type CheckpointReceiverStore struct {
	mu         sync.Mutex
	directory  string
	instanceID string
	trusted    []auditexport.TrustKey
	now        func() time.Time
	state      CheckpointReceiverState
	lock       *os.File
	closed     bool
}

func OpenCheckpointReceiverStore(directory, instanceID string, trusted []auditexport.TrustKey, now func() time.Time) (*CheckpointReceiverStore, error) {
	if !validCheckpointReceiverInstance(instanceID) {
		return nil, errors.New("audit checkpoint receiver instance ID is invalid")
	}
	if len(trusted) == 0 || len(trusted) > 32 {
		return nil, errors.New("audit checkpoint receiver requires 1 to 32 trust keys")
	}
	seenKeys := make(map[string]struct{}, len(trusted))
	for _, key := range trusted {
		if !key.Valid() || !validSigningKeyID(key.KeyID) {
			return nil, errors.New("audit checkpoint receiver trust key is invalid")
		}
		if _, exists := seenKeys[key.KeyID]; exists {
			return nil, errors.New("audit checkpoint receiver trust keys contain a duplicate key ID")
		}
		seenKeys[key.KeyID] = struct{}{}
	}
	resolved, err := prepareCheckpointReceiverDirectory(directory)
	if err != nil {
		return nil, err
	}
	lock, err := acquireCheckpointReceiverLock(filepath.Join(resolved, CheckpointReceiverLockFilename))
	if err != nil {
		return nil, err
	}
	store := &CheckpointReceiverStore{
		directory: resolved, instanceID: instanceID, trusted: append([]auditexport.TrustKey(nil), trusted...),
		now: now, lock: lock,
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

func (s *CheckpointReceiverStore) openLocked() error {
	if err := removeCheckpointReceiverStateCandidate(s.directory); err != nil {
		return err
	}
	state, exists, err := readCheckpointReceiverState(s.directory)
	if err != nil {
		return err
	}
	if !exists {
		entries, err := os.ReadDir(s.directory)
		if err != nil {
			return fmt.Errorf("read new audit checkpoint receiver directory: %w", err)
		}
		for _, entry := range entries {
			if entry.Name() != CheckpointReceiverLockFilename {
				return errors.New("audit checkpoint receiver directory is non-empty but has no state file")
			}
		}
		state = CheckpointReceiverState{
			Format: CheckpointReceiverStateFormat, Version: CheckpointReceiverStateVersion,
			InstanceID: s.instanceID, UpdatedAt: s.now().UTC(),
		}
		if _, err := writeCheckpointReceiverState(s.directory, state); err != nil {
			return err
		}
	}
	if state.InstanceID != s.instanceID {
		return errors.New("audit checkpoint receiver state belongs to a different instance")
	}
	s.state = state
	return s.reconcileLocked()
}

// Accept verifies and durably retains one signed privacy-minimum checkpoint.
// Repeats of the current durable sequence/head are idempotent even if the newly
// signed envelope has a different generatedAt value. Older cursors, rollback,
// and same-sequence forks fail.
func (s *CheckpointReceiverStore) Accept(body []byte, contentDigest, idempotencyKey string) (CheckpointReceiverState, bool, error) {
	if len(body) == 0 || len(body) > maxCheckpointRequestBytes || !validDigest(idempotencyKey) {
		return CheckpointReceiverState{}, false, ErrCheckpointReceiverInvalid
	}
	digest := sha256.Sum256(body)
	expectedContentDigest := "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
	if contentDigest != expectedContentDigest {
		return CheckpointReceiverState{}, false, ErrCheckpointReceiverInvalid
	}
	verification, err := auditexport.VerifyWithTrust(body, contentDigest, s.trusted)
	if err != nil || !verification.Checkpoint || verification.Archive || verification.InstanceID != s.instanceID ||
		verification.LastSequence < 1 || verification.HeadFileSHA256 != idempotencyKey ||
		verification.ArchiveSigningKeyID != verification.SignatureKeyID {
		return CheckpointReceiverState{}, false, ErrCheckpointReceiverRejected
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return CheckpointReceiverState{}, false, fmt.Errorf("%w: receiver is closed", ErrCheckpointReceiverStorage)
	}
	if err := s.reconcileLocked(); err != nil {
		return CheckpointReceiverState{}, false, fmt.Errorf("%w: %v", ErrCheckpointReceiverStorage, err)
	}
	switch {
	case verification.LastSequence < s.state.LastSequence:
		return CheckpointReceiverState{}, false, fmt.Errorf("%w: sequence rollback", ErrCheckpointReceiverConflict)
	case verification.LastSequence == s.state.LastSequence:
		if verification.HeadFileSHA256 != s.state.LastHeadSHA256 {
			return CheckpointReceiverState{}, false, fmt.Errorf("%w: same-sequence fork", ErrCheckpointReceiverConflict)
		}
		return s.state, true, nil
	case verification.HeadFileSHA256 == s.state.LastHeadSHA256:
		return CheckpointReceiverState{}, false, fmt.Errorf("%w: head did not advance", ErrCheckpointReceiverConflict)
	}

	filename, err := checkpointReceiverFilename(verification.LastSequence, verification.HeadFileSHA256)
	if err != nil {
		return CheckpointReceiverState{}, false, ErrCheckpointReceiverInvalid
	}
	if err := writeExclusiveFile(filepath.Join(s.directory, filename), body); err != nil {
		return CheckpointReceiverState{}, false, fmt.Errorf("%w: %v", ErrCheckpointReceiverStorage, err)
	}
	next := CheckpointReceiverState{
		Format: CheckpointReceiverStateFormat, Version: CheckpointReceiverStateVersion,
		InstanceID: s.instanceID, AcceptedCount: s.state.AcceptedCount + 1,
		LastSequence: verification.LastSequence, LastHeadSHA256: verification.HeadFileSHA256,
		LastEnvelopeFile: filename, LastEnvelopeSHA256: hex.EncodeToString(digest[:]),
		LastArchiveSigningKeyID: verification.ArchiveSigningKeyID, UpdatedAt: s.now().UTC(),
	}
	renamed, err := writeCheckpointReceiverState(s.directory, next)
	if renamed {
		s.state = next
	}
	if err != nil {
		return CheckpointReceiverState{}, false, fmt.Errorf("%w: %v", ErrCheckpointReceiverStorage, err)
	}
	return next, false, nil
}

func (s *CheckpointReceiverStore) State() CheckpointReceiverState {
	if s == nil {
		return CheckpointReceiverState{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *CheckpointReceiverStore) Close() error {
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

func (s *CheckpointReceiverStore) reconcileLocked() error {
	records, err := inspectCheckpointReceiverDirectory(s.directory, s.instanceID, s.trusted)
	if err != nil {
		return err
	}
	if int64(len(records)) < s.state.AcceptedCount {
		return errors.New("audit checkpoint receiver history is missing a retained envelope")
	}
	if s.state.AcceptedCount > 0 {
		cursor := records[s.state.AcceptedCount-1]
		if cursor.sequence != s.state.LastSequence || cursor.headSHA256 != s.state.LastHeadSHA256 ||
			cursor.filename != s.state.LastEnvelopeFile || cursor.fileSHA256 != s.state.LastEnvelopeSHA256 ||
			cursor.signingKeyID != s.state.LastArchiveSigningKeyID {
			return errors.New("audit checkpoint receiver state does not match its retained cursor")
		}
	}
	if int64(len(records)) == s.state.AcceptedCount {
		return nil
	}
	latest := records[len(records)-1]
	next := CheckpointReceiverState{
		Format: CheckpointReceiverStateFormat, Version: CheckpointReceiverStateVersion,
		InstanceID: s.instanceID, AcceptedCount: int64(len(records)), LastSequence: latest.sequence,
		LastHeadSHA256: latest.headSHA256, LastEnvelopeFile: latest.filename,
		LastEnvelopeSHA256: latest.fileSHA256, LastArchiveSigningKeyID: latest.signingKeyID,
		UpdatedAt: s.now().UTC(),
	}
	renamed, err := writeCheckpointReceiverState(s.directory, next)
	if renamed {
		s.state = next
	}
	return err
}

func inspectCheckpointReceiverDirectory(directory, instanceID string, trusted []auditexport.TrustKey) ([]checkpointReceiverRecord, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, fmt.Errorf("read audit checkpoint receiver directory: %w", err)
	}
	records := make([]checkpointReceiverRecord, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if name == CheckpointReceiverStateFilename || name == CheckpointReceiverLockFilename {
			continue
		}
		sequence, head, err := parseCheckpointReceiverFilename(name)
		if err != nil {
			return nil, errors.New("audit checkpoint receiver directory contains an unexpected entry")
		}
		body, err := readPrivateFile(filepath.Join(directory, name), maxCheckpointRequestBytes)
		if err != nil {
			return nil, err
		}
		verification, err := auditexport.VerifyWithTrust(body, "", trusted)
		if err != nil || !verification.Checkpoint || verification.Archive || verification.InstanceID != instanceID ||
			verification.LastSequence != sequence || verification.HeadFileSHA256 != head ||
			verification.ArchiveSigningKeyID != verification.SignatureKeyID {
			return nil, errors.New("audit checkpoint receiver envelope verification failed")
		}
		records = append(records, checkpointReceiverRecord{
			filename: name, fileSHA256: verification.FileSHA256, sequence: sequence,
			headSHA256: head, signingKeyID: verification.ArchiveSigningKeyID,
		})
	}
	sort.Slice(records, func(i, j int) bool { return records[i].sequence < records[j].sequence })
	seenHeads := make(map[string]struct{}, len(records))
	for index, record := range records {
		if index > 0 && record.sequence <= records[index-1].sequence {
			return nil, errors.New("audit checkpoint receiver history contains a sequence fork")
		}
		if _, exists := seenHeads[record.headSHA256]; exists {
			return nil, errors.New("audit checkpoint receiver history reuses an archive head")
		}
		seenHeads[record.headSHA256] = struct{}{}
	}
	return records, nil
}

func prepareCheckpointReceiverDirectory(path string) (string, error) {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("audit checkpoint receiver directory must be a non-empty clean absolute path")
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(path, 0o700); err != nil {
			return "", fmt.Errorf("create audit checkpoint receiver directory: %w", err)
		}
		if err := syncDirectory(filepath.Dir(path)); err != nil {
			return "", err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return "", fmt.Errorf("inspect audit checkpoint receiver directory: %w", err)
	}
	if !info.IsDir() || !privateDirectoryInfo(info) {
		return "", errors.New("audit checkpoint receiver directory must be an owner-private directory, not a symlink")
	}
	return path, nil
}

func openCheckpointReceiverLockFile(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	created := false
	var file *os.File
	if errors.Is(err, os.ErrNotExist) {
		file, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		created = err == nil
	} else if err == nil {
		if !info.Mode().IsRegular() || !privateFileInfo(info) || info.Size() != 0 {
			return nil, errors.New("audit checkpoint receiver lock must be a private empty regular file")
		}
		file, err = os.OpenFile(path, os.O_RDWR, 0o600)
	}
	if err != nil {
		return nil, fmt.Errorf("open audit checkpoint receiver lock: %w", err)
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !privateFileInfo(opened) || opened.Size() != 0 ||
		(!created && !os.SameFile(info, opened)) {
		_ = file.Close()
		if created {
			_ = os.Remove(path)
		}
		return nil, errors.New("audit checkpoint receiver lock changed while opening")
	}
	if created {
		if err := syncDirectory(filepath.Dir(path)); err != nil {
			_ = file.Close()
			_ = os.Remove(path)
			return nil, err
		}
	}
	return file, nil
}

func readCheckpointReceiverState(directory string) (CheckpointReceiverState, bool, error) {
	data, err := readPrivateFile(filepath.Join(directory, CheckpointReceiverStateFilename), maxCheckpointReceiverStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return CheckpointReceiverState{}, false, nil
	}
	if err != nil {
		return CheckpointReceiverState{}, false, err
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return CheckpointReceiverState{}, false, err
	}
	var state CheckpointReceiverState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return CheckpointReceiverState{}, false, fmt.Errorf("decode audit checkpoint receiver state: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return CheckpointReceiverState{}, false, errors.New("audit checkpoint receiver state must contain exactly one JSON document")
	}
	if err := validateCheckpointReceiverState(state); err != nil {
		return CheckpointReceiverState{}, false, err
	}
	return state, true, nil
}

func writeCheckpointReceiverState(directory string, state CheckpointReceiverState) (bool, error) {
	if err := validateCheckpointReceiverState(state); err != nil {
		return false, err
	}
	data, err := json.Marshal(state)
	if err != nil {
		return false, fmt.Errorf("encode audit checkpoint receiver state: %w", err)
	}
	data = append(data, '\n')
	if len(data) > maxCheckpointReceiverStateBytes {
		return false, errors.New("audit checkpoint receiver state exceeds its size limit")
	}
	temporary := filepath.Join(directory, ".receiver-state.next")
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, fmt.Errorf("create audit checkpoint receiver state candidate: %w", err)
	}
	renamed := false
	defer func() {
		_ = file.Close()
		if !renamed {
			_ = os.Remove(temporary)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return false, fmt.Errorf("write audit checkpoint receiver state candidate: %w", err)
	}
	if err := file.Sync(); err != nil {
		return false, fmt.Errorf("sync audit checkpoint receiver state candidate: %w", err)
	}
	if err := file.Close(); err != nil {
		return false, fmt.Errorf("close audit checkpoint receiver state candidate: %w", err)
	}
	if err := os.Rename(temporary, filepath.Join(directory, CheckpointReceiverStateFilename)); err != nil {
		return false, fmt.Errorf("replace audit checkpoint receiver state: %w", err)
	}
	renamed = true
	if err := syncDirectory(directory); err != nil {
		return true, err
	}
	return true, nil
}

func removeCheckpointReceiverStateCandidate(directory string) error {
	path := filepath.Join(directory, ".receiver-state.next")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect audit checkpoint receiver state candidate: %w", err)
	}
	if !info.Mode().IsRegular() || !privateFileInfo(info) || info.Size() > maxCheckpointReceiverStateBytes {
		return errors.New("audit checkpoint receiver state candidate is unsafe")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove audit checkpoint receiver state candidate: %w", err)
	}
	return syncDirectory(directory)
}

func validateCheckpointReceiverState(state CheckpointReceiverState) error {
	if state.Format != CheckpointReceiverStateFormat || state.Version != CheckpointReceiverStateVersion ||
		!validCheckpointReceiverInstance(state.InstanceID) || state.AcceptedCount < 0 || state.UpdatedAt.IsZero() {
		return errors.New("audit checkpoint receiver state identity or version is invalid")
	}
	if state.AcceptedCount == 0 {
		if state.LastSequence != 0 || state.LastHeadSHA256 != "" || state.LastEnvelopeFile != "" ||
			state.LastEnvelopeSHA256 != "" || state.LastArchiveSigningKeyID != "" {
			return errors.New("empty audit checkpoint receiver state contains a cursor")
		}
		return nil
	}
	if state.LastSequence < 1 || !validDigest(state.LastHeadSHA256) || !validDigest(state.LastEnvelopeSHA256) ||
		!validSigningKeyID(state.LastArchiveSigningKeyID) {
		return errors.New("audit checkpoint receiver cursor is invalid")
	}
	sequence, head, err := parseCheckpointReceiverFilename(state.LastEnvelopeFile)
	if err != nil || sequence != state.LastSequence || head != state.LastHeadSHA256 {
		return errors.New("audit checkpoint receiver filename does not match its cursor")
	}
	return nil
}

func validCheckpointReceiverInstance(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 256 {
		return false
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func checkpointReceiverFilename(sequence int64, head string) (string, error) {
	if sequence < 1 || len(strconv.FormatInt(sequence, 10)) > maxCheckpointSequenceDigits || !validDigest(head) {
		return "", errors.New("audit checkpoint receiver filename values are invalid")
	}
	return fmt.Sprintf("openfield-checkpoint-%020d-%s.signed.json", sequence, head), nil
}

func parseCheckpointReceiverFilename(name string) (int64, string, error) {
	matches := checkpointReceiverFilePattern.FindStringSubmatch(name)
	if len(matches) != 3 {
		return 0, "", errors.New("invalid audit checkpoint receiver filename")
	}
	sequence, err := strconv.ParseInt(matches[1], 10, 64)
	if err != nil || sequence < 1 {
		return 0, "", errors.New("invalid audit checkpoint receiver sequence")
	}
	return sequence, matches[2], nil
}
