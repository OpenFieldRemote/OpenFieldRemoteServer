package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestUpgradeAndBindExistingHost(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	member := resumeTestMember(t, db)
	join, _, err := db.CreateEnrollmentToken(ctx, member, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	host := Device{ID: "migrated", Name: "Studio", PublicKey: make([]byte, 32)}
	if _, err := db.AuthorizeDevice(ctx, host, join, false); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"account_device_settings", "removed_devices", "enrollment_logins", "mail_outbox", "account_tool_order"} {
		if _, err := db.db.Exec("DROP TABLE " + table); err != nil {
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
	if jobs, err := db.PendingMail(ctx); err != nil || len(jobs) != 0 {
		t.Fatal("outbox upgrade")
	}
	if _, err := db.SaveDevicePreferences(ctx, member, host.ID, DevicePreferences{SortOrder: -1}); err != nil {
		t.Fatal(err)
	}
	var tokens []string
	for i := 0; i < 2; i++ {
		saved, err := db.IssueResumeToken(ctx, member, "Mac")
		if err != nil {
			t.Fatal(err)
		}
		tokens = append(tokens, saved)
		login, err := db.LoginDeviceID(ctx, member, saved)
		if err != nil {
			t.Fatal(err)
		}
		token, _, err := db.CreateLoginEnrollmentToken(ctx, member, login, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if added, err := db.AuthorizeDevice(ctx, host, token, false); err != nil || added {
			t.Fatal("known key bind", err)
		}
		if _, err := db.AuthorizeDevice(ctx, Device{ID: "another"}, token, false); !errors.Is(err, ErrEnrollmentDenied) {
			t.Fatal("ticket replay")
		}
	}
	stranger, _, err := db.CreateLoginEnrollmentToken(ctx, ownerID, "unrelated", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AuthorizeDevice(ctx, host, stranger, false); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RemoveAccountDevice(ctx, ownerID, host.ID); !errors.Is(err, ErrAccessDenied) {
		t.Fatal("delegated removal")
	}
	removed, err := db.RemoveAccountDevice(ctx, member, host.ID)
	if err != nil || len(removed) != 2 || removed[0].UserID != member || removed[1].UserID != member {
		t.Fatal("wrong binding", err)
	}
	for _, saved := range tokens {
		if _, _, err := db.ResumeWithToken(ctx, saved, "Mac"); !errors.Is(err, ErrResumeTokenInvalid) {
			t.Fatal("bound login still works")
		}
	}
	if devices, err := db.DeviceDirectory(ctx, member, false); err != nil || len(devices) != 0 {
		t.Fatal("removed device remained in directory")
	}
}
