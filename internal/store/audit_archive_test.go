package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditArchiveSequenceIsInsertionOrderedPaginatedAndAppendOnly(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	base := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	for _, event := range []AuditEvent{
		{ID: "archive-a", OccurredAt: base, ActorType: "system", Action: "archive.first", Outcome: "success"},
		{ID: "archive-b", OccurredAt: base.Add(-time.Hour), ActorType: "user", ActorID: "owner", Action: "archive.clock_back", Outcome: "success"},
		{ID: "archive-c", OccurredAt: base.Add(time.Hour), ActorType: "device", ActorID: "host", Action: "archive.third", Outcome: "success"},
	} {
		if err := database.RecordAudit(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	first, err := database.ExportAuditArchive(ctx, 0, 2)
	if err != nil || !first.HasMore || len(first.Entries) != 2 || first.Entries[0].Event.ID != "archive-a" ||
		first.Entries[1].Event.ID != "archive-b" || first.Entries[0].Sequence != 1 || first.Entries[1].Sequence != 2 {
		t.Fatalf("first page=%+v err=%v", first, err)
	}
	second, err := database.ExportAuditArchive(ctx, 2, 2)
	if err != nil || second.HasMore || len(second.Entries) != 1 || second.Entries[0].Sequence != 3 || second.Entries[0].Event.ID != "archive-c" {
		t.Fatalf("second page=%+v err=%v", second, err)
	}
	if head, err := database.AuditArchiveHead(ctx); err != nil || head != 3 {
		t.Fatalf("head=%d err=%v", head, err)
	}
	if entry, err := database.AuditArchiveEntry(ctx, 2); err != nil || entry.Event.ID != "archive-b" {
		t.Fatalf("entry=%+v err=%v", entry, err)
	}
	if _, err := database.db.ExecContext(ctx, `UPDATE audit_events SET outcome='denied' WHERE id='archive-a'`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("audit update err=%v", err)
	}
	if _, err := database.db.ExecContext(ctx, `DELETE FROM audit_events WHERE id='archive-a'`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("audit delete err=%v", err)
	}
	if _, err := database.db.ExecContext(ctx, `DELETE FROM audit_event_archive_sequences WHERE sequence=1`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("sequence delete err=%v", err)
	}
	if _, err := database.ExportAuditArchive(ctx, -1, 1); !errors.Is(err, ErrAuditArchiveSequence) {
		t.Fatalf("negative cursor err=%v", err)
	}
}
