package auditexport

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestAuditTrustBundleIsCanonicalDeterministicAndReadable(t *testing.T) {
	directory := t.TempDir()
	keys := make([]TrustKey, 0, 2)
	for index := 0; index < 2; index++ {
		privatePath := filepath.Join(directory, "private-"+string(rune('a'+index))+".json")
		publicPath := filepath.Join(directory, "public-"+string(rune('a'+index))+".json")
		key, err := GenerateSigningKeyPair(privatePath, publicPath, time.Date(2026, time.July, 27+index, 1, 2, 3, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	first, err := NewTrustBundle(keys)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewTrustBundle([]TrustKey{keys[1], keys[0]})
	if err != nil {
		t.Fatal(err)
	}
	firstJSON, err := first.PublicJSON()
	if err != nil {
		t.Fatal(err)
	}
	secondJSON, err := second.PublicJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(firstJSON, secondJSON) || first.KeySetID != second.KeySetID || !strings.HasPrefix(first.KeySetID, "sha256-") || len(first.KeySetID) != 50 {
		t.Fatalf("non-deterministic bundle: first=%s second=%s", firstJSON, secondJSON)
	}
	parsed, err := ParseTrustBundle(firstJSON)
	if err != nil || !parsed.Valid() || parsed.KeySetID != first.KeySetID || len(parsed.Keys) != 2 {
		t.Fatalf("parsed=%+v err=%v", parsed, err)
	}
	for index := range parsed.Keys {
		if !parsed.Keys[index].Valid() || index > 0 && parsed.Keys[index-1].KeyID >= parsed.Keys[index].KeyID {
			t.Fatalf("bundle keys are not valid and sorted: %+v", parsed.Keys)
		}
	}

	bundlePath := filepath.Join(directory, "audit-trust-bundle.json")
	written, err := WriteTrustBundle(bundlePath, []TrustKey{keys[1], keys[0]})
	if err != nil || written.KeySetID != first.KeySetID {
		t.Fatalf("written=%+v err=%v", written, err)
	}
	stored, err := os.ReadFile(bundlePath)
	if err != nil || !bytes.Equal(stored, firstJSON) {
		t.Fatalf("stored bundle differs: err=%v", err)
	}
	set, err := ReadTrustSet(bundlePath)
	if err != nil || set.SourceFormat != TrustBundleFormat || set.KeySetID != first.KeySetID || len(set.Keys) != 2 {
		t.Fatalf("bundle set=%+v err=%v", set, err)
	}
	if _, err := WriteTrustBundle(bundlePath, keys); err == nil {
		t.Fatal("existing trust bundle was overwritten")
	}

	singleSet, err := ReadTrustSet(filepath.Join(directory, "public-a.json"))
	if err != nil || singleSet.SourceFormat != TrustKeyFormat || len(singleSet.Keys) != 1 || !strings.HasPrefix(singleSet.KeySetID, "sha256-") {
		t.Fatalf("single set=%+v err=%v", singleSet, err)
	}
}

func TestAuditTrustBundleRejectsAmbiguityAndTampering(t *testing.T) {
	directory := t.TempDir()
	keys := make([]TrustKey, 0, MaxTrustBundleKeys+1)
	for index := 0; index < MaxTrustBundleKeys+1; index++ {
		privatePath := filepath.Join(directory, "private-"+string(rune('a'+index))+".json")
		publicPath := filepath.Join(directory, "public-"+string(rune('a'+index))+".json")
		key, err := GenerateSigningKeyPair(privatePath, publicPath, time.Date(2026, time.July, 27, index, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	if _, err := NewTrustBundle(nil); err == nil {
		t.Fatal("empty bundle was accepted")
	}
	if _, err := NewTrustBundle(keys); err == nil {
		t.Fatal("nine-key bundle was accepted")
	}
	if _, err := NewTrustBundle([]TrustKey{keys[0], keys[0]}); err == nil {
		t.Fatal("duplicate bundle key was accepted")
	}
	if _, err := NewTrustBundle([]TrustKey{{Format: TrustKeyFormat}}); err == nil {
		t.Fatal("hand-assembled trust key was accepted")
	}
	nonUTCKey := keys[0]
	nonUTCKey.CreatedAt = nonUTCKey.CreatedAt.In(time.FixedZone("UTC+1", 60*60))
	if _, err := NewTrustBundle([]TrustKey{nonUTCKey}); err == nil {
		t.Fatal("non-UTC trust key timestamp was accepted")
	}

	bundle, err := NewTrustBundle(keys[:2])
	if err != nil {
		t.Fatal(err)
	}
	valid, err := bundle.PublicJSON()
	if err != nil {
		t.Fatal(err)
	}
	attacks := make([][]byte, 0, 6)
	attacks = append(attacks, valid[:len(valid)-1])
	attacks = append(attacks, bytes.Replace(valid, []byte(`"keys":[{`), []byte(`"keys":[{"privateSeed":"AAAA",`), 1))
	tamperedID := append([]byte(nil), valid...)
	position := bytes.Index(tamperedID, []byte(bundle.KeySetID))
	if position < 0 {
		t.Fatal("key-set ID missing from bundle")
	}
	last := position + len(bundle.KeySetID) - 1
	if tamperedID[last] == 'A' {
		tamperedID[last] = 'B'
	} else {
		tamperedID[last] = 'A'
	}
	attacks = append(attacks, tamperedID)

	var reordered TrustBundle
	if err := json.Unmarshal(valid, &reordered); err != nil {
		t.Fatal(err)
	}
	reordered.Keys[0], reordered.Keys[1] = reordered.Keys[1], reordered.Keys[0]
	reorderedJSON, _ := json.Marshal(reordered)
	attacks = append(attacks, append(reorderedJSON, '\n'))
	reordered.Keys[1] = reordered.Keys[0]
	duplicateJSON, _ := json.Marshal(reordered)
	attacks = append(attacks, append(duplicateJSON, '\n'))
	attacks = append(attacks, bytes.Repeat([]byte{'A'}, MaxTrustBundleBytes+1))

	for index, attack := range attacks {
		if _, err := ParseTrustBundle(attack); err == nil {
			t.Fatalf("attack %d was accepted", index)
		}
	}

	bundlePath := filepath.Join(directory, "bundle.json")
	if err := os.WriteFile(bundlePath, valid, 0o644); err != nil {
		t.Fatal(err)
	}
	symlinkPath := filepath.Join(directory, "bundle-link.json")
	if err := os.Symlink(bundlePath, symlinkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTrustSet(symlinkPath); err == nil || !strings.Contains(err.Error(), "not a symlink") {
		t.Fatalf("symlink err=%v", err)
	}
}

func TestAuditTrustSetDiffIsDeterministicAndRevalidatesBothSets(t *testing.T) {
	directory := t.TempDir()
	keys := make([]TrustKey, 0, 3)
	for index := 0; index < 3; index++ {
		privatePath := filepath.Join(directory, "diff-private-"+string(rune('a'+index))+".json")
		publicPath := filepath.Join(directory, "diff-public-"+string(rune('a'+index))+".json")
		key, err := GenerateSigningKeyPair(privatePath, publicPath, time.Date(2026, time.July, 28, index, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	diff, err := DiffTrustKeys([]TrustKey{keys[1], keys[0]}, []TrustKey{keys[2], keys[1]})
	if err != nil {
		t.Fatal(err)
	}
	if !diff.Changed || diff.CurrentKeySetID == "" || diff.CandidateKeySetID == "" || diff.CurrentKeySetID == diff.CandidateKeySetID ||
		len(diff.AddedKeyIDs) != 1 || diff.AddedKeyIDs[0] != keys[2].KeyID ||
		len(diff.RetainedKeyIDs) != 1 || diff.RetainedKeyIDs[0] != keys[1].KeyID ||
		len(diff.RemovedKeyIDs) != 1 || diff.RemovedKeyIDs[0] != keys[0].KeyID {
		t.Fatalf("unexpected transition diff: %+v", diff)
	}
	reversed, err := DiffTrustKeys([]TrustKey{keys[0], keys[1]}, []TrustKey{keys[1], keys[2]})
	if err != nil || !reflect.DeepEqual(diff, reversed) {
		t.Fatalf("diff changed with input order: %+v err=%v", reversed, err)
	}
	initial, err := DiffTrustKeys(nil, []TrustKey{keys[0]})
	if err != nil || initial.CurrentKeySetID != "" || !initial.Changed || len(initial.AddedKeyIDs) != 1 || len(initial.RemovedKeyIDs) != 0 {
		t.Fatalf("initial diff=%+v err=%v", initial, err)
	}
	unchanged, err := DiffTrustKeys([]TrustKey{keys[0]}, []TrustKey{keys[0]})
	if err != nil || unchanged.Changed || len(unchanged.RetainedKeyIDs) != 1 || len(unchanged.AddedKeyIDs) != 0 || len(unchanged.RemovedKeyIDs) != 0 {
		t.Fatalf("unchanged diff=%+v err=%v", unchanged, err)
	}
	if _, err := DiffTrustKeys([]TrustKey{keys[0], keys[0]}, []TrustKey{keys[1]}); err == nil {
		t.Fatal("duplicate current set was accepted")
	}
	if _, err := DiffTrustKeys([]TrustKey{keys[0]}, nil); err == nil {
		t.Fatal("empty candidate set was accepted")
	}
	if _, err := DiffTrustKeys([]TrustKey{{Format: TrustKeyFormat}}, []TrustKey{keys[0]}); err == nil {
		t.Fatal("hand-assembled current key was accepted")
	}
}
