package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestEmailAccount(t *testing.T) {
	for _, invalid := range []string{"", "a@b", "a..b@cc.org", "a@b@c.org", "a@-c.org", "a@b..org", "a b@domain.net", "12345678", "Name <a@domain.net>"} {
		if _, ok := identity.LoginEmail(invalid); ok {
			t.Fatalf("invalid email accepted: %q", invalid)
		}
	}
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	email, valid := identity.LoginEmail(" Editor+Mac@Example.ORG ")
	if !valid || email != "editor+mac@example.org" {
		t.Fatal("normalization")
	}
	const password = "test-account-passphrase-only"
	cred, err := identity.DeriveCredential("owner", email, "Owner", "owner", password)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateOwner(ctx, cred); err != nil {
		t.Fatal(err)
	}
	saved, err := db.UserCredentialByUsername(ctx, "Editor+Mac@Example.org")
	if err != nil || saved.UserID != "owner" {
		t.Fatal("lookup", err)
	}
	d, err := identity.NewDirectory([]identity.Credential{saved})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = d.AuthenticateUser(email, password, "127.0.0.1", "OpenFieldRemote"); err != nil {
		t.Fatal(err)
	}
	if _, _, err = d.AuthenticateUser("local-admin", password, "127.0.0.1", "OpenFieldRemote"); err == nil {
		t.Fatal("unexpected legacy alias")
	}
	if _, _, err = db.CreateTeamInvitation(ctx, "owner", "test+phone@example.org", "Member", "member", time.Hour); err != nil {
		t.Fatal(err)
	}
}
