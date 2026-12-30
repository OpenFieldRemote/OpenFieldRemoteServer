package auditarchive

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestArchiveReplicaCursorAdvancesRestartsAndPinsIdentity(t *testing.T) {
	fixture := newCheckpointReceiverFixture(t)
	root := filepath.Join(filepath.Dir(fixture.directory), "cursor-root")
	path := filepath.Join(root, "cursor.json")
	endpointID := strings.Repeat("a", 64)
	clock := fixture.now
	cursor, err := OpenArchiveReplicaCursor(path, endpointID, "default", func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	if state := cursor.State(); state.LastSequence != 0 || state.EndpointID != endpointID || state.InstanceID != "default" {
		t.Fatalf("initial state=%+v", state)
	}
	if _, err := OpenArchiveReplicaCursor(path, endpointID, "default", nil); err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("duplicate cursor lock err=%v", err)
	}
	_, first, _ := encodeArchiveReplicaSegment(t, fixture.signer, "default", 1, 2, "", "cursor-one", clock)
	firstName, _ := segmentFilename(1, 2)
	clock = clock.Add(time.Minute)
	if err := cursor.Advance(first, firstName); err != nil {
		t.Fatal(err)
	}
	_, second, _ := encodeArchiveReplicaSegment(t, fixture.signer, "default", 3, 1, first.FileSHA256, "cursor-two", clock)
	secondName, _ := segmentFilename(3, 3)
	if err := cursor.Advance(second, secondName); err != nil {
		t.Fatal(err)
	}
	if state := cursor.State(); state.LastSequence != 3 || state.LastFile != secondName || state.LastFileSHA256 != second.FileSHA256 {
		t.Fatalf("advanced state=%+v", state)
	}
	if err := cursor.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".next", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenArchiveReplicaCursor(path, endpointID, "default", nil)
	if err != nil {
		t.Fatal(err)
	}
	if state := reopened.State(); state.LastSequence != 3 || state.LastFileSHA256 != second.FileSHA256 {
		t.Fatalf("reopened state=%+v", state)
	}
	if _, err := os.Lstat(path + ".next"); !os.IsNotExist(err) {
		t.Fatalf("candidate remains err=%v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenArchiveReplicaCursor(path, strings.Repeat("b", 64), "default", nil); err == nil || !strings.Contains(err.Error(), "different endpoint") {
		t.Fatalf("endpoint mismatch err=%v", err)
	}
	if _, err := OpenArchiveReplicaCursor(path, endpointID, "other", nil); err == nil || !strings.Contains(err.Error(), "different instance") {
		t.Fatalf("instance mismatch err=%v", err)
	}
}

func TestArchiveReplicaCursorRejectsUnsafePathsAndState(t *testing.T) {
	root := t.TempDir()
	endpointID := strings.Repeat("c", 64)
	for _, path := range []string{"", "relative/cursor.json", filepath.Join(root, "cursor.json") + string(os.PathSeparator) + ".."} {
		if _, err := OpenArchiveReplicaCursor(path, endpointID, "default", nil); err == nil {
			t.Fatalf("unsafe path %q passed", path)
		}
	}
	parent := filepath.Join(root, "parent")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "cursor.json")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenArchiveReplicaCursor(path, endpointID, "default", nil); err == nil {
		t.Fatal("invalid cursor state passed")
	}
	if runtime.GOOS != "windows" {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(parent, 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenArchiveReplicaCursor(path, endpointID, "default", nil); err == nil {
			t.Fatal("public cursor directory passed")
		}
	}
}
