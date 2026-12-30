package auditexport

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestVerifyAcceptsStrictGlobalExportAndExpectedDigests(t *testing.T) {
	document := testDocument("global")
	body := encodeTestDocument(t, &document)
	fileDigest := sha256.Sum256(body)
	for _, expected := range []string{
		hex.EncodeToString(fileDigest[:]),
		"sha-256=:" + base64.StdEncoding.EncodeToString(fileDigest[:]) + ":",
	} {
		verified, err := Verify(body, expected)
		if err != nil {
			t.Fatal(err)
		}
		if verified.Format != Format || verified.Version != Version || verified.Scope != "global" || verified.Redacted ||
			verified.EventCount != 2 || verified.FileSHA256 != hex.EncodeToString(fileDigest[:]) || verified.ExpectedFileSHA256 != verified.FileSHA256 {
			t.Fatalf("verification=%+v", verified)
		}
	}
}

func TestVerifyRejectsTamperingOrderRangeAndScopedLeaks(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Document)
		match  string
	}{
		{name: "event tamper", mutate: func(document *Document) { document.Events[0].Action = "tampered" }, match: "event digest"},
		{name: "order", mutate: func(document *Document) {
			document.Events[0], document.Events[1] = document.Events[1], document.Events[0]
		}, match: "chronological"},
		{name: "range", mutate: func(document *Document) { document.Events[1].OccurredAt = document.Filter.Until }, match: "exclusive filter"},
		{name: "scoped source", mutate: func(document *Document) {
			document.Scope = Scope{Mode: "scoped", Redacted: true}
			document.Events[0].RemoteIP = "192.0.2.9"
		}, match: "redacted fields"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			document := testDocument("global")
			body := encodeTestDocument(t, &document)
			test.mutate(&document)
			if test.name != "event tamper" {
				body = encodeTestDocument(t, &document)
			} else {
				body, _ = json.Marshal(document)
			}
			if _, err := Verify(body, ""); err == nil || !strings.Contains(err.Error(), test.match) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestVerifyRejectsUnknownFieldsAndWrongFileDigest(t *testing.T) {
	document := testDocument("scoped")
	body := encodeTestDocument(t, &document)
	body = append(body[:len(body)-2], []byte(`,"unknown":true}`)...)
	if _, err := Verify(body, ""); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown field err=%v", err)
	}
	body = encodeTestDocument(t, &document)
	if _, err := Verify(body, strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "file digest") {
		t.Fatalf("digest err=%v", err)
	}
	duplicate := append(body[:len(body)-2], []byte(`,"eventCount":2}`)...)
	if _, err := Verify(duplicate, ""); err == nil || !strings.Contains(err.Error(), "duplicate JSON field") {
		t.Fatalf("duplicate err=%v", err)
	}
	invalidUTF8 := append([]byte(nil), body...)
	invalidUTF8[5] = 0xff
	if _, err := Verify(invalidUTF8, ""); err == nil || !strings.Contains(err.Error(), "valid UTF-8") {
		t.Fatalf("UTF-8 err=%v", err)
	}
}

func testDocument(scope string) Document {
	from := time.Date(2026, 7, 20, 1, 0, 0, 0, time.UTC)
	until := from.Add(time.Hour)
	document := Document{
		Format: Format, Version: Version, GeneratedAt: until,
		Instance: Instance{ID: "default", Name: "Audit Verify"},
		Scope:    Scope{Mode: scope, Redacted: scope == "scoped"},
		Filter:   Filter{From: &from, Until: until, Limit: 100}, Order: "occurredAtAscending",
		Events: []store.AuditEvent{
			{ID: "audit-a", OccurredAt: from, ActorType: "user", ActorID: "owner", Action: "auth.login", TargetType: "instance", TargetID: "default", Outcome: "success"},
			{ID: "audit-b", OccurredAt: from.Add(time.Minute), ActorType: "user", ActorID: "owner", Action: "audit.export", TargetType: "instance", TargetID: "default", Outcome: "success"},
		},
	}
	document.EventCount = len(document.Events)
	return document
}

func encodeTestDocument(t *testing.T, document *Document) []byte {
	t.Helper()
	events, err := json.Marshal(document.Events)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(events)
	document.Integrity = Integrity{Algorithm: IntegrityAlgorithm, Canonical: IntegrityCanonical, EventsSHA256: hex.EncodeToString(digest[:])}
	document.EventCount = len(document.Events)
	body, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return append(body, '\n')
}
