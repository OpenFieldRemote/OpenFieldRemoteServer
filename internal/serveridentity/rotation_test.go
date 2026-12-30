package serveridentity

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRotationResponseAdvancesPinAndRejectsRollback(t *testing.T) {
	now := time.Date(2026, time.July, 29, 4, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	oldSigner := testRotationSigner(t, filepath.Join(directory, "old.json"), now.Add(-time.Hour))
	newSigner := testRotationSigner(t, filepath.Join(directory, "new.json"), now)
	origin := "https://remote.example"
	lineage := testRotationLineage(1)
	challenge := testRotationChallenge(2)
	oldAttestation, err := oldSigner.Sign(origin, lineage, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	oldVerification, err := Verify(oldAttestation, origin, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	pinPath := filepath.Join(directory, "pin.json")
	pin, err := SavePinAtRevision(pinPath, oldVerification, 1, oldSigner.Fingerprint(), now)
	if err != nil {
		t.Fatal(err)
	}
	transition, err := CreateRotation(oldSigner, newSigner, origin, lineage, 2, now.Add(-time.Hour), now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	chain, err := SaveRotationChain(filepath.Join(directory, "chain.json"), "", transition, oldSigner, newSigner)
	if err != nil || chain.Revision() != 2 {
		t.Fatalf("chain=%+v err=%v", chain, err)
	}
	response, err := newSigner.SignResponse(chain, origin, lineage, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	verified, revision, err := VerifyResponse(response, origin, challenge, now, &pin)
	if err != nil || revision != 2 || verified.Fingerprint != newSigner.Fingerprint() {
		t.Fatalf("verified=%+v revision=%d err=%v", verified, revision, err)
	}
	advanced, changed, err := AdvancePin(pinPath, pin, verified, revision, now.Add(time.Second))
	if err != nil || !changed || PinRevision(advanced) != 2 || advanced.Fingerprint != newSigner.Fingerprint() {
		t.Fatalf("advanced=%+v changed=%t err=%v", advanced, changed, err)
	}
	oldResponse, err := oldSigner.SignResponse(nil, origin, lineage, challenge, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyResponse(oldResponse, origin, challenge, now.Add(time.Second), &advanced); err == nil {
		t.Fatal("accepted a revision-1 Server after pinning revision 2")
	}
	loaded, err := LoadPin(pinPath)
	if err != nil || loaded != advanced {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
}

func TestRotationUsesOnlyUnexpiredSuffixFromPinnedRevision(t *testing.T) {
	now := time.Date(2026, time.July, 29, 6, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	first := testRotationSigner(t, filepath.Join(directory, "first.json"), now.Add(-48*time.Hour))
	second := testRotationSigner(t, filepath.Join(directory, "second.json"), now.Add(-24*time.Hour))
	third := testRotationSigner(t, filepath.Join(directory, "third.json"), now)
	origin := "https://remote.example:8443"
	lineage := testRotationLineage(5)
	challenge := testRotationChallenge(6)
	toSecond, _ := CreateRotation(first, second, origin, lineage, 2, now.Add(-48*time.Hour), now.Add(-time.Hour))
	chainTwoPath := filepath.Join(directory, "chain-2.json")
	chainTwo, err := SaveRotationChain(chainTwoPath, "", toSecond, first, second)
	if err != nil {
		t.Fatal(err)
	}
	toThird, _ := CreateRotation(second, third, origin, lineage, 3, now.Add(-time.Hour), now.Add(24*time.Hour))
	chainThree, err := SaveRotationChain(filepath.Join(directory, "chain-3.json"), chainTwoPath, toThird, second, third)
	if err != nil {
		t.Fatal(err)
	}
	secondAttestation, _ := second.Sign(origin, lineage, challenge, now.Add(-2*time.Hour))
	secondVerification, _ := Verify(secondAttestation, origin, challenge, now.Add(-2*time.Hour))
	pinTwo := Pin{
		Format: PinFormat, Version: PinVersion, Algorithm: Algorithm, Origin: origin, InstanceLineageID: lineage,
		Fingerprint: secondVerification.Fingerprint, PublicKey: secondVerification.PublicKey, Revision: 2,
		PinnedAt: now.Add(-2 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour),
	}
	response, _ := third.SignResponse(chainThree, origin, lineage, challenge, now)
	if _, revision, err := VerifyResponse(response, origin, challenge, now, &pinTwo); err != nil || revision != 3 {
		t.Fatalf("revision=%d err=%v", revision, err)
	}
	firstAttestation, _ := first.Sign(origin, lineage, challenge, now.Add(-48*time.Hour))
	firstVerification, _ := Verify(firstAttestation, origin, challenge, now.Add(-48*time.Hour))
	pinOne := Pin{
		Format: PinFormat, Version: PinVersion, Algorithm: Algorithm, Origin: origin, InstanceLineageID: lineage,
		Fingerprint: firstVerification.Fingerprint, PublicKey: firstVerification.PublicKey, Revision: 1,
		PinnedAt: now.Add(-48 * time.Hour), UpdatedAt: now.Add(-48 * time.Hour),
	}
	if _, _, err := VerifyResponse(response, origin, challenge, now, &pinOne); err == nil {
		t.Fatal("an expired revision-1 to revision-2 authorization was accepted")
	}
	if chainTwo.Revision() != 2 {
		t.Fatal("unexpected intermediate chain revision")
	}
}

func TestRotationRejectsTamperForkGapAndWrongActiveKey(t *testing.T) {
	now := time.Date(2026, time.July, 29, 7, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	first := testRotationSigner(t, filepath.Join(directory, "first.json"), now)
	second := testRotationSigner(t, filepath.Join(directory, "second.json"), now)
	wrong := testRotationSigner(t, filepath.Join(directory, "wrong.json"), now)
	origin := "https://remote.example"
	lineage := testRotationLineage(7)
	challenge := testRotationChallenge(8)
	transition, _ := CreateRotation(first, second, origin, lineage, 2, now.Add(-time.Hour), now.Add(time.Hour))
	var envelope RotationEnvelope
	if err := json.Unmarshal(transition, &envelope); err != nil {
		t.Fatal(err)
	}
	tampered := envelope
	tampered.Signature = encode(bytes.Repeat([]byte{9}, 64))
	tamperedBytes, _ := json.Marshal(tampered)
	if _, err := SaveRotationChain(filepath.Join(directory, "tampered.json"), "", tamperedBytes, first, second); err == nil {
		t.Fatal("tampered rotation signature was accepted")
	}
	if _, err := SaveRotationChain(filepath.Join(directory, "wrong-active.json"), "", transition, first, wrong); err == nil {
		t.Fatal("rotation chain ending at the wrong active key was accepted")
	}
	chain, err := SaveRotationChain(filepath.Join(directory, "chain.json"), "", transition, first, second)
	if err != nil {
		t.Fatal(err)
	}
	response, _ := second.SignResponse(chain, origin, lineage, challenge, now)
	var decoded Response
	if err := json.Unmarshal(response, &decoded); err != nil {
		t.Fatal(err)
	}
	decoded.Revision = 3
	gap, _ := json.Marshal(decoded)
	if _, _, err := VerifyResponse(gap, origin, challenge, now, nil); err == nil {
		t.Fatal("rotation response with a revision gap was accepted")
	}
	duplicate := bytes.Replace(response, []byte(`"version":2`), []byte(`"version":2,"version":2`), 1)
	if _, _, err := VerifyResponse(duplicate, origin, challenge, now, nil); err == nil {
		t.Fatal("ambiguous rotation response was accepted")
	}
}

func TestConcurrentPinAdvancePublishesOneMonotonicRevision(t *testing.T) {
	now := time.Date(2026, time.July, 29, 8, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	oldSigner := testRotationSigner(t, filepath.Join(directory, "old.json"), now)
	newSigner := testRotationSigner(t, filepath.Join(directory, "new.json"), now)
	origin := "https://remote.example"
	lineage := testRotationLineage(9)
	challenge := testRotationChallenge(10)
	oldAttestation, _ := oldSigner.Sign(origin, lineage, challenge, now)
	oldVerification, _ := Verify(oldAttestation, origin, challenge, now)
	pinPath := filepath.Join(directory, "pin.json")
	pin, err := SavePinAtRevision(pinPath, oldVerification, 1, oldSigner.Fingerprint(), now)
	if err != nil {
		t.Fatal(err)
	}
	transition, _ := CreateRotation(oldSigner, newSigner, origin, lineage, 2, now.Add(-time.Hour), now.Add(time.Hour))
	chain, _ := SaveRotationChain(filepath.Join(directory, "chain.json"), "", transition, oldSigner, newSigner)
	response, _ := newSigner.SignResponse(chain, origin, lineage, challenge, now)
	verification, revision, err := VerifyResponse(response, origin, challenge, now, &pin)
	if err != nil {
		t.Fatal(err)
	}
	const workers = 16
	results := make(chan struct {
		changed bool
		err     error
	}, workers)
	var group sync.WaitGroup
	for index := 0; index < workers; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			_, changed, err := AdvancePin(pinPath, pin, verification, revision, now.Add(time.Second))
			results <- struct {
				changed bool
				err     error
			}{changed: changed, err: err}
		}()
	}
	group.Wait()
	close(results)
	changedCount := 0
	for result := range results {
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.changed {
			changedCount++
		}
	}
	if changedCount != 1 {
		t.Fatalf("changed=%d, want exactly one writer", changedCount)
	}
	loaded, err := LoadPin(pinPath)
	if err != nil || PinRevision(loaded) != 2 || loaded.Fingerprint != newSigner.Fingerprint() {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
	entries, _ := os.ReadDir(directory)
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".replace-") {
			t.Fatalf("replacement staging file remained: %s", entry.Name())
		}
	}
}

func TestRotationChainIsExclusiveAndStrict(t *testing.T) {
	now := time.Date(2026, time.July, 29, 9, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	oldSigner := testRotationSigner(t, filepath.Join(directory, "old.json"), now)
	newSigner := testRotationSigner(t, filepath.Join(directory, "new.json"), now)
	transition, _ := CreateRotation(oldSigner, newSigner, "https://remote.example", testRotationLineage(11), 2, now, now.Add(time.Hour))
	path := filepath.Join(directory, "chain.json")
	if _, err := SaveRotationChain(path, "", transition, oldSigner, newSigner); err != nil {
		t.Fatal(err)
	}
	if _, err := SaveRotationChain(path, "", transition, oldSigner, newSigner); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrite error=%v", err)
	}
	payload, _ := os.ReadFile(path)
	unknown := bytes.Replace(payload, []byte(`"algorithm":"Ed25519"`), []byte(`"algorithm":"Ed25519","unexpected":true`), 1)
	unknownPath := filepath.Join(directory, "unknown.json")
	if err := os.WriteFile(unknownPath, unknown, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRotationChain(unknownPath, newSigner); err == nil {
		t.Fatal("unknown rotation-chain field was accepted")
	}
}

func testRotationSigner(t *testing.T, path string, createdAt time.Time) *Signer {
	t.Helper()
	if _, err := GenerateKey(path, createdAt); err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(path)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func testRotationLineage(seed byte) string {
	return "ofi-" + encode(bytes.Repeat([]byte{seed}, 24))
}

func testRotationChallenge(seed byte) string {
	return encode(bytes.Repeat([]byte{seed}, 32))
}
