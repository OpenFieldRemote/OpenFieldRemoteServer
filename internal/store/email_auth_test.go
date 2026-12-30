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

func emailAuthTestStore(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	database, err := Open(filepath.Join(t.TempDir(), "srv-email.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	now := time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
	database.now = func() time.Time { return now }
	return database, &now
}

var testEmailLimits = EmailCodeLimits{
	TTL: 10 * time.Minute, ResendInterval: time.Minute, PerEmailHour: 5, PerIPHour: 20,
	MaxFailures: 5, LockDuration: 15 * time.Minute,
}

func codeDigest(code string) []byte {
	digest := sha256.Sum256([]byte(code))
	return digest[:]
}

func emailCodeErr(t *testing.T, err error, want error) *EmailCodeError {
	t.Helper()
	var typed *EmailCodeError
	if !errors.As(err, &typed) || !errors.Is(err, want) {
		t.Fatalf("expected %v, got %v", want, err)
	}
	return typed
}

func TestEmailCodeIssueAndSingleUse(t *testing.T) {
	database, _ := emailAuthTestStore(t)
	ctx := context.Background()
	issue := EmailCodeIssue{Email: "a@example.org", RemoteIP: "192.0.2.1", CodeHash: codeDigest("111111"), Limits: testEmailLimits}
	if err := database.IssueEmailCode(ctx, issue); err != nil {
		t.Fatal(err)
	}
	if err := database.VerifyEmailCode(ctx, "a@example.org", codeDigest("111111"), testEmailLimits); err != nil {
		t.Fatal(err)
	}
	emailCodeErr(t, database.VerifyEmailCode(ctx, "a@example.org", codeDigest("111111"), testEmailLimits), ErrEmailCodeInvalid)
	emailCodeErr(t, database.VerifyEmailCode(ctx, "nobody@example.org", codeDigest("111111"), testEmailLimits), ErrEmailCodeInvalid)
}

func TestEmailCodeExpiryAndReplacement(t *testing.T) {
	database, now := emailAuthTestStore(t)
	ctx := context.Background()
	issue := EmailCodeIssue{Email: "a@example.org", RemoteIP: "192.0.2.1", CodeHash: codeDigest("111111"), Limits: testEmailLimits}
	if err := database.IssueEmailCode(ctx, issue); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(61 * time.Second)
	issue.CodeHash = codeDigest("222222")
	if err := database.IssueEmailCode(ctx, issue); err != nil {
		t.Fatal(err)
	}
	emailCodeErr(t, database.VerifyEmailCode(ctx, "a@example.org", codeDigest("111111"), testEmailLimits), ErrEmailCodeInvalid)
	*now = now.Add(10*time.Minute + time.Second)
	emailCodeErr(t, database.VerifyEmailCode(ctx, "a@example.org", codeDigest("222222"), testEmailLimits), ErrEmailCodeExpired)
}

func TestEmailCodeResendAndHourlyLimits(t *testing.T) {
	database, now := emailAuthTestStore(t)
	ctx := context.Background()
	issue := EmailCodeIssue{Email: "a@example.org", RemoteIP: "192.0.2.1", CodeHash: codeDigest("111111"), Limits: testEmailLimits}
	if err := database.IssueEmailCode(ctx, issue); err != nil {
		t.Fatal(err)
	}
	limited := emailCodeErr(t, database.IssueEmailCode(ctx, issue), ErrEmailCodeRateLimited)
	if limited.RetryAfter != time.Minute {
		t.Fatalf("retry after %v", limited.RetryAfter)
	}
	for i := 0; i < 4; i++ {
		*now = now.Add(61 * time.Second)
		if err := database.IssueEmailCode(ctx, issue); err != nil {
			t.Fatalf("send %d: %v", i+2, err)
		}
	}
	*now = now.Add(61 * time.Second)
	limited = emailCodeErr(t, database.IssueEmailCode(ctx, issue), ErrEmailCodeRateLimited)
	if limited.RetryAfter <= time.Minute || limited.RetryAfter > time.Hour {
		t.Fatalf("hourly retry after %v", limited.RetryAfter)
	}
	*now = now.Add(time.Hour)
	if err := database.IssueEmailCode(ctx, issue); err != nil {
		t.Fatalf("after one hour: %v", err)
	}
	// Per-IP limit across many addresses.
	ipLimits := testEmailLimits
	ipLimits.PerIPHour = 3
	for i, email := range []string{"b@example.org", "c@example.org", "d@example.org"} {
		if err := database.IssueEmailCode(ctx, EmailCodeIssue{Email: email, RemoteIP: "198.51.100.7", CodeHash: codeDigest("1"), Limits: ipLimits}); err != nil {
			t.Fatalf("ip send %d: %v", i, err)
		}
	}
	emailCodeErr(t, database.IssueEmailCode(ctx, EmailCodeIssue{Email: "e@example.org", RemoteIP: "198.51.100.7", CodeHash: codeDigest("1"), Limits: ipLimits}), ErrEmailCodeRateLimited)
}

func TestEmailCodeFailureLock(t *testing.T) {
	database, now := emailAuthTestStore(t)
	ctx := context.Background()
	issue := EmailCodeIssue{Email: "a@example.org", RemoteIP: "192.0.2.1", CodeHash: codeDigest("111111"), Limits: testEmailLimits}
	if err := database.IssueEmailCode(ctx, issue); err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 4; attempt++ {
		failure := emailCodeErr(t, database.VerifyEmailCode(ctx, "a@example.org", codeDigest("000000"), testEmailLimits), ErrEmailCodeInvalid)
		if failure.AttemptsLeft != 5-attempt {
			t.Fatalf("attempt %d left %d", attempt, failure.AttemptsLeft)
		}
	}
	locked := emailCodeErr(t, database.VerifyEmailCode(ctx, "a@example.org", codeDigest("000000"), testEmailLimits), ErrEmailCodeLocked)
	if locked.RetryAfter != 15*time.Minute {
		t.Fatalf("lock %v", locked.RetryAfter)
	}
	// Even the right code is refused while locked, and the code was discarded.
	emailCodeErr(t, database.VerifyEmailCode(ctx, "a@example.org", codeDigest("111111"), testEmailLimits), ErrEmailCodeLocked)
	emailCodeErr(t, database.IssueEmailCode(ctx, issue), ErrEmailCodeLocked)
	*now = now.Add(15*time.Minute + time.Second)
	emailCodeErr(t, database.VerifyEmailCode(ctx, "a@example.org", codeDigest("111111"), testEmailLimits), ErrEmailCodeInvalid)
	issue.CodeHash = codeDigest("333333")
	if err := database.IssueEmailCode(ctx, issue); err != nil {
		t.Fatal(err)
	}
	if err := database.VerifyEmailCode(ctx, "a@example.org", codeDigest("333333"), testEmailLimits); err != nil {
		t.Fatal(err)
	}
}

func TestEmailCodeWithdrawReleasesResend(t *testing.T) {
	database, _ := emailAuthTestStore(t)
	ctx := context.Background()
	issue := EmailCodeIssue{Email: "a@example.org", RemoteIP: "192.0.2.1", CodeHash: codeDigest("111111"), Limits: testEmailLimits}
	if err := database.IssueEmailCode(ctx, issue); err != nil {
		t.Fatal(err)
	}
	if err := database.WithdrawEmailCode(ctx, "a@example.org", issue.CodeHash); err != nil {
		t.Fatal(err)
	}
	emailCodeErr(t, database.VerifyEmailCode(ctx, "a@example.org", codeDigest("111111"), testEmailLimits), ErrEmailCodeInvalid)
	if err := database.IssueEmailCode(ctx, issue); err != nil {
		t.Fatalf("resend after withdraw: %v", err)
	}
}

func testEmailCredential(t *testing.T) identity.Credential {
	t.Helper()
	credential, err := identity.DeriveCredential("pending", "pending@example.org", "pending", "member", "unused-random-password-0123456789")
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

func TestCreateEmailAccountOwnerBootstrapAndInvitation(t *testing.T) {
	database, _ := emailAuthTestStore(t)
	ctx := context.Background()
	first, created, err := database.CreateEmailAccount(ctx, "Lin@Example.org", "", testEmailCredential(t))
	if err != nil || !created || first.UserID != ownerID || first.Role != "owner" || first.Username != "lin@example.org" || first.DisplayName != "lin" {
		t.Fatalf("first account: %+v %v %v", first, created, err)
	}
	again, created, err := database.CreateEmailAccount(ctx, "lin@example.org", "", testEmailCredential(t))
	if err != nil || created || again.UserID != ownerID {
		t.Fatalf("existing account: %+v %v %v", again, created, err)
	}
	second, created, err := database.CreateEmailAccount(ctx, "guest@example.org", "", testEmailCredential(t))
	if err != nil || !created || second.Role != "member" || second.UserID == ownerID {
		t.Fatalf("second account: %+v %v %v", second, created, err)
	}
	if _, _, err := database.CreateTeamInvitation(ctx, ownerID, "ops@example.org", "运维", "admin", time.Hour); err != nil {
		t.Fatal(err)
	}
	status, err := database.EmailAccountStatus(ctx, "ops@example.org")
	if err != nil || !status.PendingInvitation || status.Exists || !status.OwnerExists {
		t.Fatalf("status %+v %v", status, err)
	}
	invited, created, err := database.CreateEmailAccount(ctx, "ops@example.org", "", testEmailCredential(t))
	if err != nil || !created || invited.Role != "admin" || invited.DisplayName != "运维" {
		t.Fatalf("invited account: %+v %v %v", invited, created, err)
	}
	status, _ = database.EmailAccountStatus(ctx, "ops@example.org")
	if status.PendingInvitation || !status.Exists {
		t.Fatalf("invitation should be consumed: %+v", status)
	}
	if _, err := database.UpdateUser(ctx, second.UserID, second.DisplayName, second.Role, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.CreateEmailAccount(ctx, "guest@example.org", "", testEmailCredential(t)); !errors.Is(err, ErrEmailAccountDisabled) {
		t.Fatalf("disabled account: %v", err)
	}
	credentials, err := database.ActiveUserCredentials(ctx)
	if err != nil || len(credentials) != 2 {
		t.Fatalf("active credentials %d %v", len(credentials), err)
	}
}

func TestCreateEmailAccountConfiguredOwner(t *testing.T) {
	database, _ := emailAuthTestStore(t)
	ctx := context.Background()
	early, _, err := database.CreateEmailAccount(ctx, "early@example.org", "boss@example.org", testEmailCredential(t))
	if err != nil || early.Role != "member" {
		t.Fatalf("early account should be member: %+v %v", early, err)
	}
	boss, _, err := database.CreateEmailAccount(ctx, "boss@example.org", "boss@example.org", testEmailCredential(t))
	if err != nil || boss.UserID != ownerID || boss.Role != "owner" {
		t.Fatalf("configured owner: %+v %v", boss, err)
	}
}

func TestSettingsAndSecret(t *testing.T) {
	database, _ := emailAuthTestStore(t)
	ctx := context.Background()
	if err := database.SetSettings(ctx, map[string]string{"a": "1", "b": "2"}); err != nil {
		t.Fatal(err)
	}
	if err := database.SetSettings(ctx, map[string]string{"a": ""}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := database.Setting(ctx, "a"); ok {
		t.Fatal("empty value should delete")
	}
	if value, ok, _ := database.Setting(ctx, "b"); !ok || value != "2" {
		t.Fatal("setting b missing")
	}
	first, err := database.EnsureSecretSetting(ctx, "k")
	if err != nil || len(first) != 32 {
		t.Fatal(err)
	}
	second, err := database.EnsureSecretSetting(ctx, "k")
	if err != nil || string(first) != string(second) {
		t.Fatal("secret must be stable")
	}
}
