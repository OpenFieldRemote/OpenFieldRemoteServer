package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const MaxAuditArchiveEvents = 1000

var ErrAuditArchiveSequence = errors.New("audit archive insertion sequence is not continuous")

type AuditArchiveEntry struct {
	Sequence int64
	Event    AuditEvent
}

type AuditArchiveResult struct {
	Entries []AuditArchiveEntry
	HasMore bool
}

// ExportAuditArchive returns the next insertion-ordered page. The sequence is
// independent of OccurredAt, so a wall-clock correction cannot make a newly
// inserted event fall behind an already persisted archive cursor.
func (s *Store) ExportAuditArchive(ctx context.Context, after int64, limit int) (AuditArchiveResult, error) {
	if after < 0 || limit < 1 || limit > MaxAuditArchiveEvents {
		return AuditArchiveResult{}, ErrAuditArchiveSequence
	}
	rows, err := s.db.QueryContext(ctx, `SELECT sequence, id, occurred_at, actor_type, actor_id, action, target_type, target_id, outcome, remote_ip, metadata_json
		FROM audit_event_archive_sequences JOIN audit_events ON audit_events.id=audit_event_archive_sequences.audit_id
		WHERE sequence>? ORDER BY sequence LIMIT ?`, after, limit+1)
	if err != nil {
		return AuditArchiveResult{}, fmt.Errorf("export audit archive events: %w", err)
	}
	defer rows.Close()
	entries := make([]AuditArchiveEntry, 0, limit+1)
	for rows.Next() {
		entry, err := scanAuditArchiveEntry(rows)
		if err != nil {
			return AuditArchiveResult{}, err
		}
		if entry.Sequence != after+int64(len(entries))+1 {
			return AuditArchiveResult{}, ErrAuditArchiveSequence
		}
		entries = append(entries, entry)
	}
	if err := rows.Err(); err != nil {
		return AuditArchiveResult{}, err
	}
	hasMore := len(entries) > limit
	if hasMore {
		entries = entries[:limit]
	}
	return AuditArchiveResult{Entries: entries, HasMore: hasMore}, nil
}

// AuditArchiveHead returns the durable insertion cursor. It is used to reject
// restoring a database older than the archive state rather than silently
// creating a fork with reused sequence numbers.
func (s *Store) AuditArchiveHead(ctx context.Context) (int64, error) {
	var sequence int64
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(sequence), 0) FROM audit_event_archive_sequences`).Scan(&sequence); err != nil {
		return 0, fmt.Errorf("read audit archive head: %w", err)
	}
	return sequence, nil
}

func (s *Store) AuditArchiveEntry(ctx context.Context, sequence int64) (AuditArchiveEntry, error) {
	if sequence < 1 {
		return AuditArchiveEntry{}, ErrAuditArchiveSequence
	}
	row := s.db.QueryRowContext(ctx, `SELECT sequence, id, occurred_at, actor_type, actor_id, action, target_type, target_id, outcome, remote_ip, metadata_json
		FROM audit_event_archive_sequences JOIN audit_events ON audit_events.id=audit_event_archive_sequences.audit_id
		WHERE sequence=?`, sequence)
	entry, err := scanAuditArchiveEntry(row)
	if errors.Is(err, sql.ErrNoRows) {
		return AuditArchiveEntry{}, ErrNotFound
	}
	return entry, err
}

type auditArchiveScanner interface {
	Scan(...any) error
}

func scanAuditArchiveEntry(scanner auditArchiveScanner) (AuditArchiveEntry, error) {
	var entry AuditArchiveEntry
	var occurred int64
	var metadata string
	if err := scanner.Scan(&entry.Sequence, &entry.Event.ID, &occurred, &entry.Event.ActorType, &entry.Event.ActorID,
		&entry.Event.Action, &entry.Event.TargetType, &entry.Event.TargetID, &entry.Event.Outcome,
		&entry.Event.RemoteIP, &metadata); err != nil {
		return AuditArchiveEntry{}, err
	}
	entry.Event.OccurredAt = timeFromUnix(occurred)
	if metadata != "" && metadata != "null" {
		if err := json.Unmarshal([]byte(metadata), &entry.Event.Metadata); err != nil {
			return AuditArchiveEntry{}, fmt.Errorf("decode audit archive metadata for %s: %w", entry.Event.ID, err)
		}
	}
	return entry, nil
}

func timeFromUnix(value int64) time.Time {
	return time.Unix(value, 0).UTC()
}

func auditArchiveTriggerNames() []string {
	return []string{
		"audit_events_archive_sequence_insert",
		"audit_events_append_only_update",
		"audit_events_append_only_delete",
		"audit_event_archive_sequences_append_only_update",
		"audit_event_archive_sequences_append_only_delete",
	}
}

func auditArchiveTriggerStatements() []string {
	return []string{
		`CREATE TRIGGER IF NOT EXISTS audit_events_archive_sequence_insert AFTER INSERT ON audit_events BEGIN
			INSERT INTO audit_event_archive_sequences(audit_id) VALUES(NEW.id);
		END`,
		`CREATE TRIGGER IF NOT EXISTS audit_events_append_only_update BEFORE UPDATE ON audit_events BEGIN
			SELECT RAISE(ABORT, 'audit events are append-only');
		END`,
		`CREATE TRIGGER IF NOT EXISTS audit_events_append_only_delete BEFORE DELETE ON audit_events BEGIN
			SELECT RAISE(ABORT, 'audit events are append-only');
		END`,
		`CREATE TRIGGER IF NOT EXISTS audit_event_archive_sequences_append_only_update BEFORE UPDATE ON audit_event_archive_sequences BEGIN
			SELECT RAISE(ABORT, 'audit archive sequences are append-only');
		END`,
		`CREATE TRIGGER IF NOT EXISTS audit_event_archive_sequences_append_only_delete BEFORE DELETE ON audit_event_archive_sequences BEGIN
			SELECT RAISE(ABORT, 'audit archive sequences are append-only');
		END`,
	}
}
