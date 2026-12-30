package serveridentity

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAttestationAndPinBindOriginLineageChallengeAndKey(t *testing.T) {
	now := time.Date(2026, time.July, 28, 8, 0, 0, 0, time.UTC)
	keyPath := filepath.Join(t.TempDir(), "server-identity.json")
	fingerprint, err := GenerateKey(keyPath, now)
	if err != nil || !ValidFingerprint(fingerprint) {
		t.Fatalf("fingerprint=%q err=%v", fingerprint, err)
	}
	signer, err := LoadSigner(keyPath)
	if err != nil || signer.Fingerprint() != fingerprint {
		t.Fatalf("signer=%+v err=%v", signer, err)
	}
	challenge := strings.Repeat("A", 43)
	lineage := "ofi-" + strings.Repeat("B", 32)
	origin := "https://remote.example:8443"
	attestation, err := signer.Sign(origin, lineage, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := Verify(attestation, origin, challenge, now.Add(time.Second))
	if err != nil || verified.Fingerprint != fingerprint || verified.InstanceLineageID != lineage {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	pinPath := filepath.Join(t.TempDir(), "server-pin.json")
	pin, err := SavePin(pinPath, verified, fingerprint, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadPin(pinPath)
	if err != nil || loaded != pin || VerifyPin(loaded, verified) != nil {
		t.Fatalf("loaded=%+v pin=%+v err=%v", loaded, pin, err)
	}
	for _, attack := range []struct {
		origin, challenge string
		now               time.Time
	}{
		{"https://other.example:8443", challenge, now.Add(time.Second)},
		{origin, strings.Repeat("C", 43), now.Add(time.Second)},
		{origin, challenge, now.Add(31 * time.Second)},
	} {
		if _, err := Verify(attestation, attack.origin, attack.challenge, attack.now); err == nil {
			t.Fatalf("attack accepted: %+v", attack)
		}
	}
	changed := verified
	changed.InstanceLineageID = "ofi-" + strings.Repeat("C", 32)
	if err := VerifyPin(loaded, changed); err == nil {
		t.Fatal("pin accepted a different database lineage")
	}
}

func TestAttestationRejectsTamperingAmbiguousJSONAndWrongPin(t *testing.T) {
	now := time.Date(2026, time.July, 28, 9, 0, 0, 0, time.UTC)
	keyPath := filepath.Join(t.TempDir(), "key.json")
	_, err := GenerateKey(keyPath, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := LoadSigner(keyPath)
	challenge, err := NewChallenge()
	if err != nil {
		t.Fatal(err)
	}
	attestation, err := signer.Sign("http://127.0.0.1:8787", "ofi-"+strings.Repeat("E", 32), challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range [][]byte{
		append([]byte(nil), attestation[:len(attestation)-1]...),
		bytes.Replace(attestation, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		bytes.Replace(attestation, []byte(`"algorithm":"Ed25519"`), []byte(`"algorithm":"unknown"`), 1),
	} {
		if _, err := Verify(candidate, "http://127.0.0.1:8787", challenge, now); err == nil {
			t.Fatalf("tampered attestation accepted: %s", candidate)
		}
	}
	verified, _ := Verify(attestation, "http://127.0.0.1:8787", challenge, now)
	wrong := Fingerprint(bytes.Repeat([]byte{9}, 32))
	if _, err := SavePin(filepath.Join(t.TempDir(), "pin.json"), verified, wrong, now); err == nil {
		t.Fatal("pin adoption accepted the wrong out-of-band fingerprint")
	}
	if _, err := GenerateKey(keyPath, now); err == nil {
		t.Fatal("key generation overwrote an existing key")
	}
}

func TestKeyAndPinFilesRejectLoosePermissionsSymlinksAndUnknownFields(t *testing.T) {
	now := time.Date(2026, time.July, 28, 10, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	keyPath := filepath.Join(directory, "key.json")
	if _, err := GenerateKey(keyPath, now); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(keyPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSigner(keyPath); err == nil {
			t.Fatal("loose private key permissions were accepted")
		}
		if err := os.Chmod(keyPath, 0o600); err != nil {
			t.Fatal(err)
		}
		symlink := filepath.Join(directory, "key-link.json")
		if err := os.Symlink(keyPath, symlink); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSigner(symlink); err == nil {
			t.Fatal("private key symlink was accepted")
		}
	}
	payload, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(payload, &document); err != nil {
		t.Fatal(err)
	}
	document["unexpected"] = true
	unknown, _ := json.Marshal(document)
	unknownPath := filepath.Join(directory, "unknown.json")
	if err := os.WriteFile(unknownPath, unknown, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigner(unknownPath); err == nil {
		t.Fatal("unknown private key field was accepted")
	}
}

func TestOutputRejectsGroupWritableParentDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("portable Windows mode bits do not expose the directory DACL")
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o770); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(directory, 0o700)
	if _, err := GenerateKey(filepath.Join(directory, "key.json"), time.Now().UTC()); err == nil {
		t.Fatal("group-writable output directory was accepted")
	}
}

func TestConcurrentPinAdoptionPublishesOnlyOneCompleteFile(t *testing.T) {
	now := time.Date(2026, time.July, 28, 10, 30, 0, 0, time.UTC)
	directory := t.TempDir()
	keyPath := filepath.Join(directory, "key.json")
	fingerprint, err := GenerateKey(keyPath, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := LoadSigner(keyPath)
	challenge, _ := NewChallenge()
	attestation, _ := signer.Sign("https://remote.example", "ofi-"+strings.Repeat("A", 32), challenge, now)
	verification, _ := Verify(attestation, "https://remote.example", challenge, now)
	pinPath := filepath.Join(directory, "pin.json")
	const workers = 16
	errorsOut := make(chan error, workers)
	var group sync.WaitGroup
	for index := 0; index < workers; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			_, err := SavePin(pinPath, verification, fingerprint, now)
			errorsOut <- err
		}()
	}
	group.Wait()
	close(errorsOut)
	successes, exists := 0, 0
	for err := range errorsOut {
		if err == nil {
			successes++
		} else if errors.Is(err, os.ErrExist) {
			exists++
		} else {
			t.Fatalf("unexpected concurrent adoption error: %v", err)
		}
	}
	if successes != 1 || exists != workers-1 {
		t.Fatalf("successes=%d exists=%d", successes, exists)
	}
	pin, err := LoadPin(pinPath)
	if err != nil || VerifyPin(pin, verification) != nil {
		t.Fatalf("pin=%+v err=%v", pin, err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("staging file remained: %s", entry.Name())
		}
	}
}

func TestOriginChallengeFingerprintAndLineageValidation(t *testing.T) {
	for _, valid := range []string{"https://remote.example", "https://remote.example:8443", "http://127.0.0.1:8787", "http://[::1]:8787"} {
		if _, err := ValidateOrigin(valid); err != nil {
			t.Errorf("valid origin %q: %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "http://remote.example", "https://remote.example/", "https://user@remote.example", "https://remote.example?q=1", "HTTPS://remote.example"} {
		if _, err := ValidateOrigin(invalid); err == nil {
			t.Errorf("invalid origin accepted: %q", invalid)
		}
	}
	if !ValidChallenge(strings.Repeat("A", 43)) || ValidChallenge(strings.Repeat("A", 42)) ||
		!ValidLineageID("ofi-"+strings.Repeat("A", 32)) || ValidLineageID("ofi-"+strings.Repeat("A", 31)) ||
		!ValidFingerprint("SHA256:"+strings.Repeat("A", 43)) || ValidFingerprint("SHA256:"+strings.Repeat("A", 42)) {
		t.Fatal("canonical identifier validation mismatch")
	}
}
