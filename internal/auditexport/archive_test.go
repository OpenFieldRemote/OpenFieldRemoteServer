package auditexport

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestSignedArchiveSegmentPreservesInsertionOrderAcrossClockChanges(t *testing.T) {
	directory := t.TempDir()
	privatePath, publicPath := directory+"/signing.json", directory+"/trust.json"
	createdAt := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	trust, err := GenerateSigningKeyPair(privatePath, publicPath, createdAt)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	entries := []ArchiveEntry{
		{Sequence: 1, Event: store.AuditEvent{ID: "audit-one", OccurredAt: createdAt, ActorType: "system", Action: "instance.initialize", Outcome: "success"}},
		{Sequence: 2, Event: store.AuditEvent{ID: "audit-two", OccurredAt: createdAt.Add(-time.Hour), ActorType: "user", ActorID: "owner", Action: "auth.login", TargetType: "instance", TargetID: "default", Outcome: "success"}},
	}
	encoded, err := EncodeArchiveSegment(Instance{ID: "default", Name: "Archive Test"}, createdAt.Add(time.Minute), "", entries, signer)
	if err != nil {
		t.Fatal(err)
	}
	inspected, err := InspectArchive(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !inspected.Archive || !inspected.Signed || inspected.SignatureVerified || inspected.FirstSequence != 1 || inspected.LastSequence != 2 ||
		inspected.LastEventID != "audit-two" || inspected.LastEventSHA256 == "" || inspected.FileSHA256 == "" {
		t.Fatalf("unexpected untrusted inspection: %+v", inspected)
	}
	verified, err := VerifyWithTrust(encoded, inspected.FileSHA256, []TrustKey{trust})
	if err != nil {
		t.Fatal(err)
	}
	if !verified.Archive || !verified.SignatureVerified || !verified.SignatureTrusted || verified.SignatureKeyID != signer.KeyID() ||
		verified.FirstSequence != 1 || verified.LastSequence != 2 || verified.EventCount != 2 || verified.PreviousFileSHA256 != "" {
		t.Fatalf("unexpected trusted verification: %+v", verified)
	}
}

func TestArchiveSegmentRequiresContinuityAndPreviousDigest(t *testing.T) {
	directory := t.TempDir()
	privatePath, publicPath := directory+"/signing.json", directory+"/trust.json"
	now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	if _, err := GenerateSigningKeyPair(privatePath, publicPath, now); err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	event := func(id string) store.AuditEvent {
		return store.AuditEvent{ID: id, OccurredAt: now, ActorType: "system", Action: "archive.test", Outcome: "success"}
	}
	for name, test := range map[string]struct {
		previous string
		entries  []ArchiveEntry
	}{
		"genesis previous": {previous: strings.Repeat("0", 64), entries: []ArchiveEntry{{Sequence: 1, Event: event("one")}}},
		"missing previous": {entries: []ArchiveEntry{{Sequence: 2, Event: event("two")}}},
		"invalid previous": {previous: "ABC", entries: []ArchiveEntry{{Sequence: 2, Event: event("two")}}},
		"gap":              {previous: strings.Repeat("1", 64), entries: []ArchiveEntry{{Sequence: 2, Event: event("two")}, {Sequence: 4, Event: event("four")}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := EncodeArchiveSegment(Instance{ID: "default", Name: "Archive"}, now, test.previous, test.entries, signer); err == nil {
				t.Fatal("expected archive contract error")
			}
		})
	}
}

func TestArchiveTamperingAndUnsignedPayloadFailClosed(t *testing.T) {
	directory := t.TempDir()
	privatePath, publicPath := directory+"/signing.json", directory+"/trust.json"
	now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	trust, err := GenerateSigningKeyPair(privatePath, publicPath, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := LoadSigner(privatePath)
	encoded, err := EncodeArchiveSegment(Instance{ID: "default", Name: "Archive"}, now, "", []ArchiveEntry{{
		Sequence: 1, Event: store.AuditEvent{ID: "audit-one", OccurredAt: now, ActorType: "system", Action: "archive.test", Outcome: "success"},
	}}, signer)
	if err != nil {
		t.Fatal(err)
	}
	var envelope signedEnvelope
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyWithTrust(envelope.Payload, "", []TrustKey{trust}); err == nil || !strings.Contains(err.Error(), "signed envelope") {
		t.Fatalf("unsigned archive should fail, got %v", err)
	}
	tampered := append([]byte(nil), encoded...)
	needle := []byte("audit-one")
	for index := range tampered {
		if index+len(needle) <= len(tampered) && string(tampered[index:index+len(needle)]) == string(needle) {
			tampered[index+len(needle)-1] = 'x'
			break
		}
	}
	if _, err := InspectArchive(tampered); err == nil {
		t.Fatal("tampered archive passed structural inspection")
	}
	if _, err := VerifyWithTrust(encoded, "", nil); err == nil {
		t.Fatal("archive passed without an independently trusted key")
	}
}
