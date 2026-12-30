package deploymentsecret

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveDeploymentSecretSources(t *testing.T) {
	if got, err := Resolve("OPENFIELD_TEST_SECRET", "inline secret", "", 32); err != nil || got != "inline secret" {
		t.Fatalf("inline got=%q err=%v", got, err)
	}
	if got, err := Resolve("OPENFIELD_TEST_SECRET", "", "", 32); err != nil || got != "" {
		t.Fatalf("disabled got=%q err=%v", got, err)
	}
	for name, ending := range map[string]string{"none": "", "lf": "\n", "crlf": "\r\n"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "secret")
			if err := os.WriteFile(path, []byte("file secret"+ending), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := Resolve("OPENFIELD_TEST_SECRET", "", path, 32)
			if err != nil || got != "file secret" {
				t.Fatalf("file got=%q err=%v", got, err)
			}
		})
	}
}

func TestResolveDeploymentSecretRejectsAmbiguityAndFileAttacks(t *testing.T) {
	directory := t.TempDir()
	good := filepath.Join(directory, "good")
	if err := os.WriteFile(good, []byte("private secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(directory, "link")
	if err := os.Symlink(good, symlink); err != nil {
		t.Fatal(err)
	}
	directoryPath := filepath.Join(directory, "nested")
	if err := os.Mkdir(directoryPath, 0o700); err != nil {
		t.Fatal(err)
	}
	attacks := []struct {
		name, inline, path string
		maximum            int
		contains           string
	}{
		{"both", "inline", good, 64, "only one"},
		{"relative", "", "relative-secret", 64, "absolute"},
		{"newline path", "", directory + string(os.PathSeparator) + "bad\npath", 64, "clean absolute"},
		{"unclean", "", directory + string(os.PathSeparator) + "nested" + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "good", 64, "clean absolute"},
		{"symlink", "", symlink, 64, "non-symlink regular"},
		{"directory", "", directoryPath, 64, "non-symlink regular"},
		{"missing", "", filepath.Join(directory, "missing"), 64, "inspect"},
		{"too small", "", good, 4, "exceeds"},
	}
	for _, attack := range attacks {
		t.Run(attack.name, func(t *testing.T) {
			if _, err := Resolve("OPENFIELD_TEST_SECRET", attack.inline, attack.path, attack.maximum); err == nil || !strings.Contains(err.Error(), attack.contains) {
				t.Fatalf("err=%v want substring %q", err, attack.contains)
			}
		})
	}
	for name, payload := range map[string][]byte{
		"empty": {}, "only newline": {'\n'}, "multiline": []byte("first\nsecond"),
		"double newline": []byte("first\n\n"), "nul": []byte{'a', 0, 'b'},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "secret")
			if err := os.WriteFile(path, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			if value, err := Resolve("OPENFIELD_TEST_SECRET", "", path, 64); err == nil || value != "" || strings.Contains(err.Error(), "first") {
				t.Fatalf("value=%q err=%v", value, err)
			}
		})
	}
}

func TestResolveDeploymentSecretErrorsNeverContainSecret(t *testing.T) {
	secret := "must-not-appear-private-secret"
	if _, err := Resolve("OPENFIELD_TEST_SECRET", secret, "/also/configured", 128); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("ambiguous source leaked secret: %v", err)
	}
	if _, err := Resolve("OPENFIELD_TEST_SECRET", secret, "", 4); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("oversized inline source leaked secret: %v", err)
	}
}
