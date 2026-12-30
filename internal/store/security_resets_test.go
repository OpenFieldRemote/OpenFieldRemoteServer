package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestAccountSecurityResetLocksThenAtomicallyReplacesEveryLoginFactor(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("owner security reset password")
	member, _ := identity.DeriveCredential("user-security-reset", "reset.member", "Reset Member", "member", "member password before reset")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	oldCodes, _, err := database.ReplaceUserRecoveryCodes(ctx, member.UserID)
	if err != nil {
		t.Fatal(err)
	}
	oldTOTP := make([]byte, 64)
	for index := range oldTOTP {
		oldTOTP[index] = 0x31
	}
	if _, err := database.ConfigureUserTOTP(ctx, member.UserID, oldTOTP, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := database.PasskeyUserHandle(ctx, member.UserID); err != nil {
		t.Fatal(err)
	}
	passkey, err := database.CreateUserPasskey(ctx, member.UserID, PasskeyCredential{
		Name: "Member Touch ID", RPID: "localhost", CredentialID: []byte("member-reset-credential"),
		PublicKeyDER: []byte("member-reset-public-key"), Algorithm: -8,
	})
	if err != nil {
		t.Fatal(err)
	}
	device := Device{ID: "reset-device", Name: "Reset Device", Platform: "darwin", Version: "test", PublicKey: []byte("reset-device-public-key")}
	if _, err := database.AuthorizeDevice(ctx, device, "", true); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserDeviceAccess(ctx, member.UserID, device.ID, AccessControl, ownerID); err != nil {
		t.Fatal(err)
	}
	viewerKey := make([]byte, 32)
	for index := range viewerKey {
		viewerKey[index] = byte(index + 1)
	}
	if _, _, err := database.RegisterViewerIdentityForUser(ctx, member.UserID, ViewerIdentity{ID: "viewer-reset-member", Name: "Reset Browser", PublicKey: viewerKey}); err != nil {
		t.Fatal(err)
	}

	secret, reset, err := database.createAccountSecurityReset(ctx, ownerID, member.UserID, time.Hour)
	if err != nil || secret == "" || reset.UserID != member.UserID || reset.Role != "member" {
		t.Fatalf("secret_present=%v reset=%+v err=%v", secret != "", reset, err)
	}
	loaded, err := database.User(ctx, member.UserID)
	if err != nil || !loaded.SecurityResetRequired || loaded.Disabled {
		t.Fatalf("locked user=%+v err=%v", loaded, err)
	}
	if _, err := database.UserCredentialByUsername(ctx, member.Username); !errors.Is(err, ErrNotFound) {
		t.Fatalf("locked password lookup err=%v", err)
	}
	if _, err := database.UserPasskeyByCredentialID(ctx, member.UserID, passkey.CredentialID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("locked passkey lookup err=%v", err)
	}
	if _, err := database.EffectiveDeviceAccess(ctx, member.UserID, device.ID); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("locked access err=%v", err)
	}
	if _, _, err := database.RegisterViewerIdentityForUser(ctx, member.UserID, ViewerIdentity{ID: "viewer-reset-blocked", Name: "Blocked Browser", PublicKey: viewerKey}); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("locked viewer registration err=%v", err)
	}
	var storedHash []byte
	if err := database.db.QueryRowContext(ctx, `SELECT secret_hash FROM account_security_resets WHERE id=?`, reset.ID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if len(storedHash) != 32 || string(storedHash) == secret {
		t.Fatalf("persisted reset material length=%d plaintext_match=%v", len(storedHash), string(storedHash) == secret)
	}
	if resolved, err := database.AccountSecurityResetBySecret(ctx, secret); err != nil || resolved.ID != reset.ID {
		t.Fatalf("resolved reset=%+v err=%v", resolved, err)
	}

	replacement, _ := identity.DeriveCredential(member.UserID, member.Username, member.DisplayName, member.Role, "member password after secure reset")
	newTOTP := make([]byte, 64)
	for index := range newTOTP {
		newTOTP[index] = 0x72
	}
	updated, newCodes, passkeysRevoked, err := database.CompleteAccountSecurityReset(ctx, secret, replacement, newTOTP, 200)
	if err != nil || updated.SecurityResetRequired || len(newCodes) != 10 || passkeysRevoked != 1 {
		t.Fatalf("updated=%+v codes=%d passkeys=%d err=%v", updated, len(newCodes), passkeysRevoked, err)
	}
	storedCredential, err := database.UserCredentialByUsername(ctx, member.Username)
	if err != nil || string(storedCredential.Digest) != string(replacement.Digest) {
		t.Fatalf("replacement credential=%+v err=%v", storedCredential, err)
	}
	configured, err := database.UserTOTP(ctx, member.UserID)
	if err != nil || string(configured.SecretCiphertext) != string(newTOTP) || configured.LastUsedStep != 200 {
		t.Fatalf("replacement TOTP=%+v err=%v", configured, err)
	}
	if valid, err := database.ConsumeUserRecoveryCode(ctx, member.UserID, oldCodes[0]); err != nil || valid {
		t.Fatalf("old recovery code valid=%v err=%v", valid, err)
	}
	if valid, err := database.ConsumeUserRecoveryCode(ctx, member.UserID, newCodes[0]); err != nil || !valid {
		t.Fatalf("new recovery code valid=%v err=%v", valid, err)
	}
	if passkeys, err := database.ListUserPasskeys(ctx, member.UserID); err != nil || len(passkeys) != 0 {
		t.Fatalf("passkeys=%+v err=%v", passkeys, err)
	}
	if access, err := database.EffectiveDeviceAccess(ctx, member.UserID, device.ID); err != nil || access.Access != AccessControl {
		t.Fatalf("preserved access=%+v err=%v", access, err)
	}
	if viewer, err := database.AuthorizeViewerIdentityForUser(ctx, member.UserID, "viewer-reset-member", viewerKey); err != nil || viewer.ID == "" {
		t.Fatalf("preserved viewer=%+v err=%v", viewer, err)
	}
	if _, _, _, err := database.CompleteAccountSecurityReset(ctx, secret, replacement, newTOTP, 201); !errors.Is(err, ErrSecurityResetInvalid) {
		t.Fatalf("replayed reset err=%v", err)
	}
}

func TestAccountSecurityResetAuthorizationRotationAndRollback(t *testing.T) {
	ctx := context.Background()
	database, err := Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("owner reset authorization password")
	member, _ := identity.DeriveCredential("user-reset-policy", "reset.policy", "Reset Policy", "member", "member policy password")
	disabled, _ := identity.DeriveCredential("user-reset-disabled", "reset.disabled", "Reset Disabled", "member", "disabled policy password")
	admin, _ := identity.DeriveCredential("user-reset-admin", "reset.admin", "Reset Admin", "admin", "admin policy password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, disabled, true); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, admin, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.createAccountSecurityReset(ctx, member.UserID, disabled.UserID, time.Hour); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("member actor err=%v", err)
	}
	if _, _, err := database.createAccountSecurityReset(ctx, ownerID, ownerID, time.Hour); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("owner target err=%v", err)
	}
	if _, _, err := database.createAccountSecurityReset(ctx, admin.UserID, admin.UserID, time.Hour); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("admin self target err=%v", err)
	}
	if _, _, err := database.createAccountSecurityReset(ctx, ownerID, disabled.UserID, time.Hour); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("disabled target err=%v", err)
	}
	if _, _, err := database.createAccountSecurityReset(ctx, ownerID, member.UserID, 25*time.Hour); !errors.Is(err, ErrTeamValidation) {
		t.Fatalf("long reset lifetime err=%v", err)
	}
	oldCodes, _, err := database.ReplaceUserRecoveryCodes(ctx, member.UserID)
	if err != nil {
		t.Fatal(err)
	}
	oldTOTP := make([]byte, 64)
	for index := range oldTOTP {
		oldTOTP[index] = 0x41
	}
	if _, err := database.ConfigureUserTOTP(ctx, member.UserID, oldTOTP, 300); err != nil {
		t.Fatal(err)
	}
	firstSecret, first, err := database.createAccountSecurityReset(ctx, ownerID, member.UserID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	secondSecret, second, err := database.createAccountSecurityReset(ctx, ownerID, member.UserID, time.Hour)
	if err != nil || second.ID == first.ID {
		t.Fatalf("second=%+v first=%+v err=%v", second, first, err)
	}
	if _, err := database.AccountSecurityResetBySecret(ctx, firstSecret); !errors.Is(err, ErrSecurityResetInvalid) {
		t.Fatalf("superseded reset err=%v", err)
	}
	if _, err := database.db.ExecContext(ctx, `CREATE TRIGGER fail_reset_totp BEFORE UPDATE ON user_totp
		WHEN NEW.last_used_step=777 BEGIN SELECT RAISE(ABORT, 'injected reset failure'); END`); err != nil {
		t.Fatal(err)
	}
	replacement, _ := identity.DeriveCredential(member.UserID, member.Username, member.DisplayName, member.Role, "replacement that must roll back")
	newTOTP := make([]byte, 64)
	for index := range newTOTP {
		newTOTP[index] = 0x52
	}
	if _, _, _, err := database.CompleteAccountSecurityReset(ctx, secondSecret, replacement, newTOTP, 777); err == nil {
		t.Fatal("injected TOTP failure unexpectedly committed")
	}
	locked, err := database.User(ctx, member.UserID)
	if err != nil || !locked.SecurityResetRequired {
		t.Fatalf("rollback user=%+v err=%v", locked, err)
	}
	var digest []byte
	if err := database.db.QueryRowContext(ctx, `SELECT password_digest FROM users WHERE id=?`, member.UserID).Scan(&digest); err != nil || string(digest) != string(member.Digest) {
		t.Fatalf("rollback digest_match=%v err=%v", string(digest) == string(member.Digest), err)
	}
	configured, err := database.UserTOTP(ctx, member.UserID)
	if err != nil || string(configured.SecretCiphertext) != string(oldTOTP) || configured.LastUsedStep != 300 {
		t.Fatalf("rollback TOTP=%+v err=%v", configured, err)
	}
	if valid, err := database.ConsumeUserRecoveryCode(ctx, member.UserID, oldCodes[0]); err != nil || !valid {
		t.Fatalf("rollback recovery valid=%v err=%v", valid, err)
	}
	if resolved, err := database.AccountSecurityResetBySecret(ctx, secondSecret); err != nil || resolved.ID != second.ID {
		t.Fatalf("rollback reset=%+v err=%v", resolved, err)
	}
}
