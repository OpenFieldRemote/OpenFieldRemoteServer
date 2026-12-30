//go:build darwin || linux

package providersidecar

import (
	"os"
	"path/filepath"
	"testing"
)

func TestManifestResourceRequiresProtectedFileAndDirectory(t *testing.T) {
	directory := t.TempDir()
	resource := filepath.Join(directory, "config.json")
	if err := os.WriteFile(resource, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manifestResourceDigest(resource); err != nil {
		t.Fatalf("protected resource rejected: %v", err)
	}
	if err := os.Chmod(resource, 0o622); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manifestResourceDigest(resource); err == nil {
		t.Fatal("group-writable resource passed")
	}
	if err := os.Chmod(resource, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o722); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manifestResourceDigest(resource); err == nil {
		t.Fatal("group-writable resource directory passed")
	}
}

func TestManifestResourceRejectsSymlinkFileAndParent(t *testing.T) {
	directory := t.TempDir()
	realDirectory := filepath.Join(directory, "real")
	if err := os.Mkdir(realDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	realResource := filepath.Join(realDirectory, "config.json")
	if err := os.WriteFile(realResource, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkedResource := filepath.Join(directory, "linked-config.json")
	if err := os.Symlink(realResource, linkedResource); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manifestResourceDigest(linkedResource); err == nil {
		t.Fatal("symlink resource passed")
	}
	linkedDirectory := filepath.Join(directory, "linked")
	if err := os.Symlink(realDirectory, linkedDirectory); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manifestResourceDigest(filepath.Join(linkedDirectory, "config.json")); err == nil {
		t.Fatal("resource below symlink directory passed")
	}
}
