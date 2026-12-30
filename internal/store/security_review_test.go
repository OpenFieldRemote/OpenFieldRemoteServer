package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestAccountSecurityReviewCursorIsServerSelectedMonotonicAndNonDestructive(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	credential, err := identity.DeriveOwnerCredential("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateOwner(ctx, credential); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 7, 27, 16, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return base }
	record := func(id, action string) {
		t.Helper()
		if err := database.RecordAudit(ctx, AuditEvent{
			ID: id, OccurredAt: base, ActorType: "user", ActorID: credential.UserID,
			Action: action, TargetType: "account", TargetID: credential.UserID, Outcome: "success",
		}); err != nil {
			t.Fatal(err)
		}
	}
	record("review-before", "auth.recovery_login")
	items, err := database.ListAccountAuditActions(ctx, credential.UserID, []string{"auth.recovery_login"}, []string{"team.user.update"}, 10)
	if err != nil || len(items) != 1 || !items[0].NewSinceReview {
		t.Fatalf("before=%+v err=%v", items, err)
	}
	checkpoint, err := database.LatestAuditSequence(ctx)
	if err != nil || checkpoint != 1 {
		t.Fatalf("checkpoint=%d err=%v", checkpoint, err)
	}
	reviewedAt, err := database.MarkAccountSecurityReviewed(ctx, credential.UserID, checkpoint)
	if err != nil || !reviewedAt.Equal(base) {
		t.Fatalf("reviewedAt=%v err=%v", reviewedAt, err)
	}
	items, err = database.ListAccountAuditActions(ctx, credential.UserID, []string{"auth.recovery_login"}, []string{"team.user.update"}, 10)
	if err != nil || len(items) != 1 || items[0].NewSinceReview {
		t.Fatalf("reviewed=%+v err=%v", items, err)
	}

	base = base.Add(time.Minute)
	record("review-after", "auth.recovery_login")
	items, err = database.ListAccountAuditActions(ctx, credential.UserID, []string{"auth.recovery_login"}, []string{"team.user.update"}, 10)
	if err != nil || len(items) != 2 || !items[0].NewSinceReview || items[1].NewSinceReview {
		t.Fatalf("after=%+v err=%v", items, err)
	}
	if events, err := database.ListAudit(ctx, 10); err != nil || len(events) != 2 {
		t.Fatalf("audit rows changed: len=%d err=%v", len(events), err)
	}
	if _, err := database.MarkAccountSecurityReviewed(ctx, credential.UserID, checkpoint+100); !errors.Is(err, ErrSecurityReviewCheckpoint) {
		t.Fatalf("future checkpoint error=%v", err)
	}
	if _, err := database.MarkAccountSecurityReviewed(ctx, "missing-user", checkpoint); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("missing user error=%v", err)
	}
}

func TestSchema22RequiresAccountSecurityReviewCursorTable(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	var version int
	if err := database.db.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != CurrentSchemaVersion {
		t.Fatalf("version=%d err=%v", version, err)
	}
	columns, err := databaseColumns(context.Background(), database.db, "account_security_review_cursors")
	if err != nil || !columns["user_id"] || !columns["audit_sequence"] || !columns["reviewed_at"] {
		t.Fatalf("columns=%v err=%v", columns, err)
	}
}
