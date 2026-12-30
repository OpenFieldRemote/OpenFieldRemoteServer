package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestLoginIndexesOnExistingDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reopen.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"users_login_idx", "email_code_sends_time_idx"} {
		if _, err := db.db.Exec("DROP INDEX " + name); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var journal string
	if err := db.db.QueryRow("PRAGMA journal_mode").Scan(&journal); err != nil || journal != "wal" {
		t.Fatalf("journal %q: %v", journal, err)
	}
	var count int
	if err := db.db.QueryRow("SELECT COUNT(*) FROM sqlite_schema WHERE type='index' AND name IN ('users_login_idx','email_code_sends_time_idx','auth_resume_tokens_prev_idx','auth_resume_tokens_expiry_idx')").Scan(&count); err != nil || count != 4 {
		t.Fatalf("missing login indexes: %d %v", count, err)
	}
	ctx := context.Background()
	if err := db.SetSettings(ctx, map[string]string{"name": "test", "port": "123", "extra": "unused"}); err != nil {
		t.Fatal(err)
	}
	got, err := db.Settings(ctx, "name", "port", "missing")
	if err != nil || len(got) != 2 || got["name"] != "test" || got["port"] != "123" {
		t.Fatalf("unexpected settings: %v", err)
	}
}
