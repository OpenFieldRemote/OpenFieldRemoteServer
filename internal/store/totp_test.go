package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestOwnerTOTPRequiresRecoveryCodesPersistsAndRejectsReplay(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "openfield.db")
	database, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := identity.DeriveOwnerCredential("correct horse battery staple")
	if err != nil || database.CreateOwner(ctx, credential) != nil {
		t.Fatalf("owner err=%v", err)
	}
	sealed := make([]byte, 49)
	sealed[0] = 1
	if _, err := database.ConfigureOwnerTOTP(ctx, sealed, 100); !errors.Is(err, ErrRecoveryCodesRequired) {
		t.Fatalf("TOTP without recovery codes err=%v", err)
	}
	if _, _, err := database.ReplaceOwnerRecoveryCodes(ctx); err != nil {
		t.Fatal(err)
	}
	enabledAt := time.Date(2026, 7, 20, 12, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return enabledAt }
	configured, err := database.ConfigureOwnerTOTP(ctx, sealed, 100)
	if err != nil || !configured.Configured || configured.Algorithm != "SHA1" || configured.Digits != 6 || configured.PeriodSeconds != 30 ||
		configured.EnabledAt == nil || !configured.EnabledAt.Equal(enabledAt) || configured.SecretCiphertext != nil {
		t.Fatalf("configured=%+v err=%v", configured, err)
	}
	if err := database.AdvanceOwnerTOTPStep(ctx, 100); !errors.Is(err, ErrTOTPStepReplay) {
		t.Fatalf("enrollment step replay err=%v", err)
	}
	usedAt := enabledAt.Add(time.Minute)
	database.now = func() time.Time { return usedAt }
	if err := database.AdvanceOwnerTOTPStep(ctx, 101); err != nil {
		t.Fatal(err)
	}
	if err := database.AdvanceOwnerTOTPStep(ctx, 101); !errors.Is(err, ErrTOTPStepReplay) {
		t.Fatalf("same step replay err=%v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	loaded, err := reopened.OwnerTOTP(ctx)
	if err != nil || loaded.LastUsedStep != 101 || string(loaded.SecretCiphertext) != string(sealed) || loaded.LastUsedAt == nil || !loaded.LastUsedAt.Equal(usedAt) {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
	deleted, err := reopened.DeleteOwnerTOTP(ctx)
	if err != nil || !deleted {
		t.Fatalf("deleted=%v err=%v", deleted, err)
	}
	status, err := reopened.OwnerTOTPStatus(ctx)
	if err != nil || status.Configured {
		t.Fatalf("status=%+v err=%v", status, err)
	}
}

func TestUserTOTPAndRecoveryCodesAreAccountScoped(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	member, _ := identity.DeriveCredential("user-totp-member", "totp.member", "TOTP Member", "member", "member totp password")
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	memberCodes, _, err := database.ReplaceUserRecoveryCodes(ctx, member.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if valid, err := database.ConsumeUserRecoveryCode(ctx, ownerID, memberCodes[0]); err != nil || valid {
		t.Fatalf("owner consumed member recovery code valid=%v err=%v", valid, err)
	}
	if valid, err := database.ConsumeUserRecoveryCode(ctx, member.UserID, memberCodes[0]); err != nil || !valid {
		t.Fatalf("member recovery code valid=%v err=%v", valid, err)
	}
	sealed := make([]byte, 49)
	sealed[0] = 2
	configured, err := database.ConfigureUserTOTP(ctx, member.UserID, sealed, 200)
	if err != nil || !configured.Configured {
		t.Fatalf("configured=%+v err=%v", configured, err)
	}
	if status, err := database.OwnerTOTPStatus(ctx); err != nil || status.Configured {
		t.Fatalf("owner status=%+v err=%v", status, err)
	}
	loaded, err := database.UserTOTP(ctx, member.UserID)
	if err != nil || string(loaded.SecretCiphertext) != string(sealed) {
		t.Fatalf("member TOTP=%+v err=%v", loaded, err)
	}
	users, err := database.UserIDsWithTOTP(ctx)
	if err != nil || len(users) != 1 || users[0] != member.UserID {
		t.Fatalf("TOTP users=%v err=%v", users, err)
	}
	if err := database.AdvanceUserTOTPStep(ctx, member.UserID, 201); err != nil {
		t.Fatal(err)
	}
	if err := database.AdvanceUserTOTPStep(ctx, ownerID, 201); !errors.Is(err, ErrTOTPStepReplay) {
		t.Fatalf("owner advanced member TOTP err=%v", err)
	}
}
