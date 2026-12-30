package auditarchive

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

const (
	ArchiveReplicaCursorFormat   = "openfield-audit-archive-replica-cursor"
	ArchiveReplicaCursorVersion  = 1
	maxArchiveReplicaCursorBytes = 16 << 10
)

type ArchiveReplicaCursorState struct {
	Format         string    `json:"format"`
	Version        int       `json:"version"`
	EndpointID     string    `json:"endpointId"`
	InstanceID     string    `json:"instanceId"`
	LastSequence   int64     `json:"lastSequence"`
	LastFile       string    `json:"lastFile,omitempty"`
	LastFileSHA256 string    `json:"lastFileSha256,omitempty"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// ArchiveReplicaCursor durably records the last remotely acknowledged full
// archive segment. It stores only a domain-separated endpoint digest, never
// the receiver URL, bearer token, CA path, or source archive path.
type ArchiveReplicaCursor struct {
	mu     sync.Mutex
	path   string
	lock   *os.File
	now    func() time.Time
	state  ArchiveReplicaCursorState
	closed bool
}

func OpenArchiveReplicaCursor(path, endpointID, instanceID string, now func() time.Time) (*ArchiveReplicaCursor, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("audit archive replica cursor path must be a non-empty clean absolute path")
	}
	if !validDigest(endpointID) || !validCheckpointReceiverInstance(instanceID) {
		return nil, errors.New("audit archive replica cursor identity is invalid")
	}
	if now == nil {
		now = time.Now
	}
	if err := prepareArchiveReplicaCursorParent(filepath.Dir(path)); err != nil {
		return nil, err
	}
	lock, err := acquireCheckpointReceiverLock(path + ".lock")
	if err != nil {
		return nil, fmt.Errorf("lock audit archive replica cursor: %w", err)
	}
	cursor := &ArchiveReplicaCursor{path: path, lock: lock, now: now}
	if err := cursor.open(endpointID, instanceID); err != nil {
		_ = releaseCheckpointReceiverLock(lock)
		return nil, err
	}
	return cursor, nil
}

func (c *ArchiveReplicaCursor) open(endpointID, instanceID string) error {
	candidate := c.path + ".next"
	if info, err := os.Lstat(candidate); err == nil {
		if !info.Mode().IsRegular() || !privateFileInfo(info) {
			return errors.New("audit archive replica cursor candidate is unsafe")
		}
		if err := os.Remove(candidate); err != nil {
			return errors.New("remove audit archive replica cursor candidate failed")
		}
		if err := syncDirectory(filepath.Dir(candidate)); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("inspect audit archive replica cursor candidate failed")
	}
	state, exists, err := readArchiveReplicaCursor(c.path)
	if err != nil {
		return err
	}
	if !exists {
		state = ArchiveReplicaCursorState{
			Format: ArchiveReplicaCursorFormat, Version: ArchiveReplicaCursorVersion,
			EndpointID: endpointID, InstanceID: instanceID, UpdatedAt: c.now().UTC(),
		}
		if _, err := writeArchiveReplicaCursor(c.path, state); err != nil {
			return err
		}
	}
	if state.EndpointID != endpointID {
		return errors.New("audit archive replica cursor belongs to a different endpoint")
	}
	if state.InstanceID != instanceID {
		return errors.New("audit archive replica cursor belongs to a different instance")
	}
	c.state = state
	return nil
}

func (c *ArchiveReplicaCursor) State() ArchiveReplicaCursorState {
	if c == nil {
		return ArchiveReplicaCursorState{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

func (c *ArchiveReplicaCursor) Advance(verification auditexport.Verification, filename string) error {
	if c == nil {
		return errors.New("audit archive replica cursor is closed")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errors.New("audit archive replica cursor is closed")
	}
	if !verification.Archive || verification.Checkpoint || verification.InstanceID != c.state.InstanceID ||
		verification.FirstSequence != c.state.LastSequence+1 || verification.LastSequence < verification.FirstSequence ||
		verification.PreviousFileSHA256 != c.state.LastFileSHA256 || !validDigest(verification.FileSHA256) {
		return errors.New("audit archive replica cursor advance does not continue its chain")
	}
	expectedFilename, err := segmentFilename(verification.FirstSequence, verification.LastSequence)
	if err != nil || filename != expectedFilename {
		return errors.New("audit archive replica cursor filename is invalid")
	}
	next := ArchiveReplicaCursorState{
		Format: ArchiveReplicaCursorFormat, Version: ArchiveReplicaCursorVersion,
		EndpointID: c.state.EndpointID, InstanceID: c.state.InstanceID,
		LastSequence: verification.LastSequence, LastFile: filename,
		LastFileSHA256: verification.FileSHA256, UpdatedAt: c.now().UTC(),
	}
	renamed, err := writeArchiveReplicaCursor(c.path, next)
	if renamed {
		c.state = next
	}
	return err
}

func (c *ArchiveReplicaCursor) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	err := releaseCheckpointReceiverLock(c.lock)
	c.lock = nil
	return err
}

func readArchiveReplicaCursor(path string) (ArchiveReplicaCursorState, bool, error) {
	data, err := readPrivateFile(path, maxArchiveReplicaCursorBytes)
	if errors.Is(err, os.ErrNotExist) {
		return ArchiveReplicaCursorState{}, false, nil
	}
	if err != nil {
		return ArchiveReplicaCursorState{}, false, fmt.Errorf("read audit archive replica cursor: %w", err)
	}
	if err := rejectAmbiguousJSON(data); err != nil {
		return ArchiveReplicaCursorState{}, false, err
	}
	var state ArchiveReplicaCursorState
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil {
		return ArchiveReplicaCursorState{}, false, errors.New("decode audit archive replica cursor failed")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ArchiveReplicaCursorState{}, false, errors.New("audit archive replica cursor must contain one JSON document")
	}
	if err := validateArchiveReplicaCursor(state); err != nil {
		return ArchiveReplicaCursorState{}, false, err
	}
	return state, true, nil
}

func writeArchiveReplicaCursor(path string, state ArchiveReplicaCursorState) (bool, error) {
	if err := validateArchiveReplicaCursor(state); err != nil {
		return false, err
	}
	data, err := json.Marshal(state)
	if err != nil {
		return false, errors.New("encode audit archive replica cursor failed")
	}
	data = append(data, '\n')
	if len(data) > maxArchiveReplicaCursorBytes {
		return false, errors.New("audit archive replica cursor exceeds its size limit")
	}
	temporary := path + ".next"
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, errors.New("create audit archive replica cursor candidate failed")
	}
	renamed := false
	defer func() {
		_ = file.Close()
		if !renamed {
			_ = os.Remove(temporary)
		}
	}()
	if _, err := file.Write(data); err != nil {
		return false, errors.New("write audit archive replica cursor candidate failed")
	}
	if err := file.Sync(); err != nil {
		return false, errors.New("sync audit archive replica cursor candidate failed")
	}
	if err := file.Close(); err != nil {
		return false, errors.New("close audit archive replica cursor candidate failed")
	}
	if err := os.Rename(temporary, path); err != nil {
		return false, errors.New("replace audit archive replica cursor failed")
	}
	renamed = true
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return true, err
	}
	return true, nil
}

func validateArchiveReplicaCursor(state ArchiveReplicaCursorState) error {
	if state.Format != ArchiveReplicaCursorFormat || state.Version != ArchiveReplicaCursorVersion ||
		!validDigest(state.EndpointID) || !validCheckpointReceiverInstance(state.InstanceID) ||
		state.LastSequence < 0 || state.UpdatedAt.IsZero() {
		return errors.New("audit archive replica cursor metadata is invalid")
	}
	if state.LastSequence == 0 {
		if state.LastFile != "" || state.LastFileSHA256 != "" {
			return errors.New("empty audit archive replica cursor contains a chain head")
		}
		return nil
	}
	if !segmentNamePattern.MatchString(state.LastFile) || !validDigest(state.LastFileSHA256) {
		return errors.New("audit archive replica cursor chain head is invalid")
	}
	_, last, err := parseSegmentFilename(state.LastFile)
	if err != nil || last != state.LastSequence {
		return errors.New("audit archive replica cursor filename does not match its sequence")
	}
	return nil
}

func prepareArchiveReplicaCursorParent(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(path, 0o700); err != nil {
			return errors.New("create audit archive replica cursor directory failed")
		}
		if err := syncDirectory(filepath.Dir(path)); err != nil {
			return err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return errors.New("inspect audit archive replica cursor directory failed")
	}
	if !info.IsDir() || !privateDirectoryInfo(info) {
		return errors.New("audit archive replica cursor directory must be owner-private and not a symlink")
	}
	return nil
}
