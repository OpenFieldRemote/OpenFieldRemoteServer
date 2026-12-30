package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func resumeTestMember(t *testing.T, database *Store) string {
	t.Helper()
	ctx := context.Background()
	if _, _, err := database.CreateEmailAccount(ctx, "owner@example.org", "", testEmailCredential(t)); err != nil {
		t.Fatal(err)
	}
	member, created, err := database.CreateEmailAccount(ctx, "member@example.org", "", testEmailCredential(t))
	if err != nil || !created || member.Role == "owner" {
		t.Fatalf("member %+v %v %v", member, created, err)
	}
	return member.UserID
}

func TestResumeTokenRotationGraceAndExpiry(t *testing.T) {
	database, now := emailAuthTestStore(t)
	ctx := context.Background()
	userID := resumeTestMember(t, database)

	first, err := database.IssueResumeToken(ctx, userID, "OpenFieldRemote macOS")
	if err != nil || len(first) < 43 {
		t.Fatalf("issue %q %v", first, err)
	}
	second, user, err := database.ResumeWithToken(ctx, first, "")
	if err != nil || second == first || user.ID != userID {
		t.Fatalf("resume %q %+v %v", second, user, err)
	}
	// The previous token is accepted once inside the grace window.
	*now = now.Add(30 * time.Second)
	third, _, err := database.ResumeWithToken(ctx, first, "")
	if err != nil || third == second {
		t.Fatalf("grace resume %q %v", third, err)
	}
	if _, _, err := database.ResumeWithToken(ctx, first, ""); !errors.Is(err, ErrResumeTokenInvalid) {
		t.Fatalf("second grace use: %v", err)
	}
	// The token replaced by the grace resume is dead as well.
	if _, _, err := database.ResumeWithToken(ctx, second, ""); !errors.Is(err, ErrResumeTokenInvalid) {
		t.Fatalf("superseded token: %v", err)
	}
	// Grace expires after 60 s.
	fourth, _, err := database.ResumeWithToken(ctx, third, "")
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(ResumeTokenGrace + time.Second)
	if _, _, err := database.ResumeWithToken(ctx, third, ""); !errors.Is(err, ErrResumeTokenInvalid) {
		t.Fatalf("expired grace: %v", err)
	}
	// Sliding expiry: each resume extends the lifetime.
	*now = now.Add(ResumeTokenLifetime - time.Hour)
	fifth, _, err := database.ResumeWithToken(ctx, fourth, "")
	if err != nil {
		t.Fatalf("sliding resume: %v", err)
	}
	*now = now.Add(ResumeTokenLifetime + time.Second)
	if _, _, err := database.ResumeWithToken(ctx, fifth, ""); !errors.Is(err, ErrResumeTokenInvalid) {
		t.Fatalf("expired token: %v", err)
	}
	if count, err := database.ResumeTokenCount(ctx, userID); err != nil || count != 0 {
		t.Fatalf("expired rows remain: %d %v", count, err)
	}
}

func TestResumeTokenForgetDisableAndEviction(t *testing.T) {
	database, now := emailAuthTestStore(t)
	ctx := context.Background()
	userID := resumeTestMember(t, database)

	token, err := database.IssueResumeToken(ctx, userID, "a")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.ForgetResumeToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.ResumeWithToken(ctx, token, ""); !errors.Is(err, ErrResumeTokenInvalid) {
		t.Fatalf("forgotten token: %v", err)
	}
	if err := database.ForgetResumeToken(ctx, "unknown"); err != nil {
		t.Fatal(err)
	}

	tokens := make([]string, 0, MaxResumeTokensPerUser+2)
	for i := 0; i < MaxResumeTokensPerUser+2; i++ {
		*now = now.Add(time.Second)
		issued, err := database.IssueResumeToken(ctx, userID, fmt.Sprintf("device %d", i))
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, issued)
	}
	if count, _ := database.ResumeTokenCount(ctx, userID); count != MaxResumeTokensPerUser {
		t.Fatalf("count %d", count)
	}
	for _, evicted := range tokens[:2] {
		if _, _, err := database.ResumeWithToken(ctx, evicted, ""); !errors.Is(err, ErrResumeTokenInvalid) {
			t.Fatalf("evicted token still valid: %v", err)
		}
	}

	user, err := database.User(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.UpdateUserCAS(ctx, userID, user.DisplayName, user.Role, true, user.DisplayName, user.Role, false, false); err != nil {
		t.Fatal(err)
	}
	if count, _ := database.ResumeTokenCount(ctx, userID); count != 0 {
		t.Fatalf("disable kept %d tokens", count)
	}
	if _, err := database.IssueResumeToken(ctx, userID, ""); !errors.Is(err, ErrResumeTokenInvalid) {
		t.Fatalf("issue for disabled user: %v", err)
	}
}

func TestResumeTokenTableAddedToExistingSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "srv-resume-existing.db")
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		`DROP INDEX auth_resume_tokens_user_idx`,
		`DROP INDEX auth_resume_tokens_prev_idx`,
		`DROP INDEX auth_resume_tokens_expiry_idx`,
		`DROP TABLE auth_resume_tokens`,
	} {
		if _, err := raw.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	var version, tables int
	if err := raw.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != CurrentSchemaVersion {
		t.Fatalf("version %d %v", version, err)
	}
	if err := raw.QueryRow(`SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name='auth_resume_tokens'`).Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("table not dropped: %d %v", tables, err)
	}
	_ = raw.Close()

	database, err = Open(path)
	if err != nil {
		t.Fatalf("open existing schema %d: %v", CurrentSchemaVersion, err)
	}
	t.Cleanup(func() { _ = database.Close() })
	ctx := context.Background()
	if err := database.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name='auth_resume_tokens'`).Scan(&tables); err != nil || tables != 1 {
		t.Fatalf("table missing after startup: %d %v", tables, err)
	}
	if err := database.db.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&version); err != nil || version != CurrentSchemaVersion {
		t.Fatalf("version changed: %d %v", version, err)
	}
	userID := resumeTestMember(t, database)
	if _, err := database.IssueResumeToken(ctx, userID, "after upgrade"); err != nil {
		t.Fatal(err)
	}
}
