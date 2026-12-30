package securitynotify

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestBuildBatchProjectsOnlyAllowlistedPrivacyMinimumEvents(t *testing.T) {
	base := time.Date(2026, 7, 27, 10, 0, 0, 0, time.UTC)
	key := bytes.Repeat([]byte{0x42}, 32)
	entries := []store.AuditArchiveEntry{
		{Sequence: 10, Event: store.AuditEvent{OccurredAt: base, ActorType: "user", ActorID: "owner-secret-id", Action: "auth.recovery_login", TargetType: "user", TargetID: "owner-secret-id", Outcome: "success", RemoteIP: "203.0.113.9", Metadata: map[string]any{"sessionId": "secret-session"}}},
		{Sequence: 11, Event: store.AuditEvent{OccurredAt: base.Add(time.Second), ActorType: "user", ActorID: "admin-secret-id", Action: "team.user.update", TargetType: "user", TargetID: "member-secret-id", Outcome: "success"}},
		{Sequence: 12, Event: store.AuditEvent{OccurredAt: base.Add(2 * time.Second), ActorType: "viewer", ActorID: "viewer-secret-id", Action: "session.authorize", TargetType: "device", TargetID: "device-secret-id", Outcome: "denied"}},
		{Sequence: 13, Event: store.AuditEvent{OccurredAt: base.Add(3 * time.Second), ActorType: "user", ActorID: "owner-secret-id", Action: "auth.security_activity_review", TargetType: "user", TargetID: "owner-secret-id", Outcome: "success"}},
		{Sequence: 14, Event: store.AuditEvent{OccurredAt: base.Add(4 * time.Second), ActorType: "viewer", ActorID: "viewer-secret-id", Action: "session.start", TargetType: "device", TargetID: "device-secret-id", Outcome: "success"}},
		{Sequence: 15, Event: store.AuditEvent{OccurredAt: base.Add(5 * time.Second), ActorType: "system", ActorID: "wrong-scope", Action: "auth.totp_disable", TargetType: "user", TargetID: "owner-secret-id", Outcome: "success"}},
		{Sequence: 16, Event: store.AuditEvent{OccurredAt: base.Add(6 * time.Second), ActorType: "user", ActorID: "admin-secret-id", Action: "team.user.erasure_apply", TargetType: "user", TargetID: "erased-secret-id", Outcome: "success", Metadata: map[string]any{"approvalId": "private-approval", "stateToken": "private-state"}}},
		{Sequence: 17, Event: store.AuditEvent{OccurredAt: base.Add(7 * time.Second), ActorType: "user", ActorID: "admin-secret-id", Action: "team.user.erasure_apply", TargetType: "user", TargetID: "failed-erasure-id", Outcome: "denied"}},
	}
	batch, body, err := BuildBatch("default-instance", key, entries)
	if err != nil {
		t.Fatal(err)
	}
	if batch.Format != Format || batch.Version != Version || len(batch.Events) != 4 {
		t.Fatalf("batch=%+v", batch)
	}
	if first := batch.Events[0]; first.Scope != "account" || first.Category != "login" || first.Code != "recovery_login" || first.Outcome != "success" {
		t.Fatalf("first=%+v", first)
	}
	if second := batch.Events[1]; second.Scope != "account" || second.Category != "administration" || second.Code != "account_administration_changed" {
		t.Fatalf("second=%+v", second)
	}
	if third := batch.Events[2]; third.Scope != "device" || third.Category != "remote_access" || third.Code != "authorization_denied" {
		t.Fatalf("third=%+v", third)
	}
	if fourth := batch.Events[3]; fourth.Scope != "account" || fourth.Category != "lifecycle" || fourth.Code != "account_erasure_applied" || fourth.Outcome != "success" {
		t.Fatalf("fourth=%+v", fourth)
	}
	text := string(body)
	for _, secret := range []string{"owner-secret-id", "admin-secret-id", "member-secret-id", "viewer-secret-id", "device-secret-id", "erased-secret-id", "failed-erasure-id", "private-approval", "private-state", "203.0.113.9", "secret-session", "sessionId", "actor", "target", "metadata", "audit", "sequence"} {
		if strings.Contains(text, secret) {
			t.Fatalf("notification exposed %q in %s", secret, text)
		}
	}
	if !strings.HasPrefix(batch.BatchID, "hmac-sha256-") || !strings.HasPrefix(batch.InstanceRef, "hmac-sha256-") || batch.Events[0].SubjectRef == batch.Events[1].SubjectRef {
		t.Fatalf("pseudonyms=%+v", batch)
	}
	retry, retryBody, err := BuildBatch("default-instance", key, entries)
	if err != nil || retry.BatchID != batch.BatchID || !bytes.Equal(retryBody, body) {
		t.Fatalf("retry batch=%+v err=%v equal=%v", retry, err, bytes.Equal(retryBody, body))
	}
	other, _, err := BuildBatch("default-instance", bytes.Repeat([]byte{0x43}, 32), entries)
	if err != nil || other.InstanceRef == batch.InstanceRef || other.Events[0].SubjectRef == batch.Events[0].SubjectRef {
		t.Fatalf("cross-endpoint refs first=%+v other=%+v err=%v", batch, other, err)
	}
}

func TestBuildBatchRejectsNonContinuousArchivePage(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	entries := []store.AuditArchiveEntry{{Sequence: 1}, {Sequence: 3}}
	if _, _, err := BuildBatch("default", key, entries); err == nil {
		t.Fatal("non-continuous page passed")
	}
}
