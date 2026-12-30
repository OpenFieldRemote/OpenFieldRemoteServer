package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestOIDCSubjectMappingsAreExactScopedAndRevocable(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("OIDC owner test password")
	adminCredential, _ := identity.DeriveCredential("user-oidc-admin", "oidc.admin", "OIDC Admin", "admin", "OIDC admin test password")
	memberCredential, _ := identity.DeriveCredential("user-oidc-member", "oidc.member", "OIDC Member", "member", "OIDC member test password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, adminCredential, false); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, memberCredential, false); err != nil {
		t.Fatal(err)
	}
	memberHash := sha256.Sum256([]byte("issuer\x00member-subject"))
	item, err := database.CreateOIDCSubjectMapping(ctx, adminCredential.UserID, memberCredential.UserID, memberHash[:])
	if err != nil || item.UserID != memberCredential.UserID || item.SubjectFingerprint == "" {
		t.Fatalf("mapping=%+v err=%v", item, err)
	}
	items, err := database.ListOIDCSubjectMappings(ctx)
	if err != nil || len(items) != 1 || items[0].ID != item.ID || items[0].UserID != item.UserID || items[0].SubjectFingerprint != item.SubjectFingerprint {
		t.Fatalf("items=%+v err=%v", items, err)
	}
	resolved, err := database.UserIDByOIDCSubjectHash(ctx, memberHash[:])
	if err != nil || resolved != memberCredential.UserID {
		t.Fatalf("resolved=%q err=%v", resolved, err)
	}
	if _, err := database.CreateOIDCSubjectMapping(ctx, ownerID, ownerID, memberHash[:]); !errors.Is(err, ErrTeamConflict) {
		t.Fatalf("duplicate digest err=%v", err)
	}
	ownerHash := sha256.Sum256([]byte("issuer\x00alternate-owner"))
	ownerMapping, err := database.CreateOIDCSubjectMapping(ctx, ownerID, ownerID, ownerHash[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.DeleteOIDCSubjectMapping(ctx, adminCredential.UserID, ownerMapping.ID); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("admin owner mapping revoke err=%v", err)
	}
	if _, err := database.DeleteOIDCSubjectMapping(ctx, ownerID, ownerMapping.ID); err != nil {
		t.Fatal(err)
	}
	removed, err := database.DeleteOIDCSubjectMapping(ctx, adminCredential.UserID, item.ID)
	if err != nil || removed.UserID != memberCredential.UserID {
		t.Fatalf("removed=%+v err=%v", removed, err)
	}
	if _, err := database.UserIDByOIDCSubjectHash(ctx, memberHash[:]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked mapping resolution err=%v", err)
	}
}

func TestOIDCSubjectMappingsExcludeDisabledAndResetAccounts(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("OIDC reset owner password")
	memberCredential, _ := identity.DeriveCredential("user-oidc-reset", "oidc.reset", "OIDC Reset", "member", "OIDC reset member password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, memberCredential, false); err != nil {
		t.Fatal(err)
	}
	subjectHash := sha256.Sum256([]byte("issuer\x00reset-subject"))
	if _, err := database.CreateOIDCSubjectMapping(ctx, ownerID, memberCredential.UserID, subjectHash[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := database.UpdateUser(ctx, memberCredential.UserID, memberCredential.DisplayName, memberCredential.Role, true); err != nil {
		t.Fatal(err)
	}
	if _, err := database.UserIDByOIDCSubjectHash(ctx, subjectHash[:]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("disabled mapping resolution err=%v", err)
	}
	if _, err := database.UpdateUser(ctx, memberCredential.UserID, memberCredential.DisplayName, memberCredential.Role, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.createAccountSecurityReset(ctx, ownerID, memberCredential.UserID, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := database.UserIDByOIDCSubjectHash(ctx, subjectHash[:]); !errors.Is(err, ErrNotFound) {
		t.Fatalf("reset mapping resolution err=%v", err)
	}
	items, err := database.ListOIDCSubjectMappings(ctx)
	if err != nil || len(items) != 0 {
		t.Fatalf("reset mappings=%+v err=%v", items, err)
	}
}

func TestOIDCSubjectMappingLimit(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("OIDC limit owner password")
	memberCredential, _ := identity.DeriveCredential("user-oidc-limit", "oidc.limit", "OIDC Limit", "member", "OIDC limit member password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, memberCredential, false); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < maxOIDCSubjectMappingsPerUser; index++ {
		hash := sha256.Sum256([]byte{byte(index)})
		if _, err := database.CreateOIDCSubjectMapping(ctx, ownerID, memberCredential.UserID, hash[:]); err != nil {
			t.Fatalf("mapping %d err=%v", index, err)
		}
	}
	overflow := sha256.Sum256([]byte("overflow"))
	if _, err := database.CreateOIDCSubjectMapping(ctx, ownerID, memberCredential.UserID, overflow[:]); !errors.Is(err, ErrOIDCSubjectMappingLimit) {
		t.Fatalf("overflow err=%v", err)
	}
}
