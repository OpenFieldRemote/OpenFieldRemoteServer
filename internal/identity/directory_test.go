package identity

import (
	"crypto/sha256"
	"errors"
	"sync/atomic"
	"testing"
)

func TestDirectorySessionRemovalObserversRunAfterIndexCleanup(t *testing.T) {
	owner, err := DeriveOwnerCredential("session observer password")
	if err != nil {
		t.Fatal(err)
	}
	directory, err := NewDirectory([]Credential{owner})
	if err != nil {
		t.Fatal(err)
	}
	if directory.ObserveSessionRemovals(nil) {
		t.Fatal("nil observer was accepted")
	}
	token, _, err := directory.Authenticate("session observer password", "127.0.0.1", "Observer Browser")
	if err != nil {
		t.Fatal(err)
	}
	expected := sha256.Sum256([]byte(token))
	called := 0
	if !directory.ObserveSessionRemovals(func(hash [sha256.Size]byte) {
		called++
		if hash != expected {
			t.Fatalf("removed hash=%x expected=%x", hash, expected)
		}
		directory.mu.RLock()
		_, exists := directory.sessionOwners[hash]
		directory.mu.RUnlock()
		if exists {
			t.Fatal("observer ran before the account index forgot the session")
		}
		if !directory.Enabled() {
			t.Fatal("observer could not re-enter a directory read")
		}
	}) {
		t.Fatal("observer was not registered")
	}
	directory.Revoke(token)
	if called != 1 || directory.Valid(token) {
		t.Fatalf("observer calls=%d session valid=%v", called, directory.Valid(token))
	}
	directory.Revoke(token)
	if called != 1 {
		t.Fatalf("observer ran again for an absent session: %d", called)
	}
}

func TestDirectoryBindsPrincipalsAndIsolatesUserSessions(t *testing.T) {
	owner, err := DeriveOwnerCredential("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	member, err := DeriveCredential("user-operator-one", "operator.one", "值班操作员", "member", "operator password 2026")
	if err != nil {
		t.Fatal(err)
	}
	directory, err := NewDirectory([]Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	ownerToken, _, err := directory.Authenticate("correct horse battery staple", "192.0.2.1:1000", "Owner Safari")
	if err != nil {
		t.Fatal(err)
	}
	memberToken, _, err := directory.AuthenticateUser(" Operator.One ", "operator password 2026", "198.51.100.2:2000", "Member Firefox")
	if err != nil {
		t.Fatal(err)
	}
	ownerPrincipal, ok := directory.Principal(ownerToken)
	if !ok || ownerPrincipal.UserID != "owner" || ownerPrincipal.Role != "owner" || ownerPrincipal.SessionID == "" {
		t.Fatalf("owner principal=%+v ok=%v", ownerPrincipal, ok)
	}
	memberPrincipal, ok := directory.Principal(memberToken)
	if !ok || memberPrincipal.UserID != member.UserID || memberPrincipal.Username != member.Username || memberPrincipal.Role != "member" {
		t.Fatalf("member principal=%+v ok=%v", memberPrincipal, ok)
	}
	ownerSessions := directory.Sessions(ownerToken)
	memberSessions := directory.Sessions(memberToken)
	if len(ownerSessions) != 1 || ownerSessions[0].UserID != "owner" || len(memberSessions) != 1 || memberSessions[0].UserID != member.UserID {
		t.Fatalf("owner sessions=%+v member sessions=%+v", ownerSessions, memberSessions)
	}
	if renamed, err := directory.RenameSessionForToken(ownerToken, memberSessions[0].ID, "Cross-account rename"); err != nil || renamed {
		t.Fatalf("cross-account rename=%v err=%v", renamed, err)
	}
	if directory.RevokeSessionForToken(ownerToken, memberSessions[0].ID) || !directory.Valid(memberToken) {
		t.Fatal("owner session endpoint crossed into member sessions")
	}
	if renamed, err := directory.RenameSessionForToken(memberToken, memberSessions[0].ID, "值班浏览器"); err != nil || !renamed {
		t.Fatalf("own rename=%v err=%v", renamed, err)
	}
}

func TestDirectoryDispatchesPendingAuthenticationToExactUser(t *testing.T) {
	owner, _ := DeriveOwnerCredential("correct horse battery staple")
	member, _ := DeriveCredential("user-operator-two", "operator.two", "操作员二", "member", "operator second password")
	directory, err := NewDirectory([]Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := directory.BeginPasswordAuthenticationForUser("operator.two", "operator second password", "203.0.113.4:3000", "Member Browser")
	if err != nil || pending.UserID() != member.UserID {
		t.Fatalf("pending user=%q err=%v", pending.UserID(), err)
	}
	token, _, err := directory.CompletePendingAuthentication(pending, "203.0.113.4:3000", func() (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	principal, ok := directory.Principal(token)
	if !ok || principal.UserID != member.UserID {
		t.Fatalf("principal=%+v ok=%v", principal, ok)
	}
	ownerManager, _ := directory.accountByID("owner")
	if _, _, err := ownerManager.CompletePrimaryAuthentication(pending, "203.0.113.4:3000"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("owner completed member pending err=%v", err)
	}
}

func TestDirectoryDisableUserRevokesOnlyTheirBoundConnections(t *testing.T) {
	owner, _ := DeriveOwnerCredential("correct horse battery staple")
	member, _ := DeriveCredential("user-operator-three", "operator.three", "操作员三", "member", "operator third password")
	directory, err := NewDirectory([]Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	ownerToken, _, _ := directory.Authenticate("correct horse battery staple", "192.0.2.1", "Owner")
	memberToken, _, _ := directory.AuthenticateUser("operator.three", "operator third password", "192.0.2.2", "Member")
	var ownerClosed, memberClosed atomic.Int32
	if _, ok := directory.BindSession(ownerToken, func() { ownerClosed.Add(1) }); !ok {
		t.Fatal("owner bind rejected")
	}
	if _, ok := directory.BindSession(memberToken, func() { memberClosed.Add(1) }); !ok {
		t.Fatal("member bind rejected")
	}
	if revoked := directory.DisableUser(member.UserID); revoked != 1 {
		t.Fatalf("revoked=%d", revoked)
	}
	if memberClosed.Load() != 1 || ownerClosed.Load() != 0 || directory.Valid(memberToken) || !directory.Valid(ownerToken) {
		t.Fatalf("memberClosed=%d ownerClosed=%d memberValid=%v ownerValid=%v", memberClosed.Load(), ownerClosed.Load(), directory.Valid(memberToken), directory.Valid(ownerToken))
	}
	if _, _, err := directory.AuthenticateUser("operator.three", "operator third password", "192.0.2.2", "Member"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("disabled user authentication err=%v", err)
	}
}

func TestDirectoryRoleChangeRevokesSessionsAndBoundConnections(t *testing.T) {
	member, _ := DeriveCredential("user-role-member", "role.member", "Role Member", "member", "member role password")
	directory, err := NewDirectory([]Credential{member})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := directory.AuthenticateUser(member.Username, "member role password", "192.0.2.8", "Member")
	if err != nil {
		t.Fatal(err)
	}
	var closed atomic.Int32
	if _, ok := directory.BindSession(token, func() { closed.Add(1) }); !ok {
		t.Fatal("member bind rejected")
	}
	if err := directory.UpdatePrincipal(member.UserID, member.Username, "Renamed Member", "member"); err != nil {
		t.Fatal(err)
	}
	if !directory.Valid(token) || closed.Load() != 0 {
		t.Fatal("profile-only update revoked an active session")
	}
	if revoked, err := directory.UpdatePrincipalWithRevocation(member.UserID, member.Username, "Renamed Member", "auditor"); err != nil || revoked != 1 {
		t.Fatalf("role update revoked=%d err=%v", revoked, err)
	}
	if directory.Valid(token) || closed.Load() != 1 {
		t.Fatalf("role change valid=%v closed=%d", directory.Valid(token), closed.Load())
	}
}

func TestDirectoryMemberPasswordChangePreservesPrincipalAndRevokesSessions(t *testing.T) {
	member, _ := DeriveCredential("user-operator-four", "operator.four", "操作员四", "member", "operator fourth password")
	directory, err := NewDirectory([]Credential{member})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := directory.AuthenticateUser(member.Username, "operator fourth password", "192.0.2.4", "Member")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := directory.MarkRecentAuthentication(token, "192.0.2.4", AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	credential, version, err := directory.PreparePasswordChangeAfterReauthentication(token, "operator fourth password changed", "192.0.2.4")
	if err != nil || credential.UserID != member.UserID || credential.Role != "member" {
		t.Fatalf("credential=%+v err=%v", credential, err)
	}
	if err := directory.ApplyCredential(credential, version); err != nil {
		t.Fatal(err)
	}
	if directory.Valid(token) {
		t.Fatal("old member session survived password change")
	}
	newToken, _, err := directory.AuthenticateUser(member.Username, "operator fourth password changed", "192.0.2.4", "Member")
	if err != nil {
		t.Fatal(err)
	}
	principal, ok := directory.Principal(newToken)
	if !ok || principal.UserID != member.UserID || principal.Role != "member" {
		t.Fatalf("principal=%+v ok=%v", principal, ok)
	}
}

func TestDirectoryPasswordLimiterCoversUnknownAndMultipleUsernames(t *testing.T) {
	owner, _ := DeriveOwnerCredential("correct horse battery staple")
	member, _ := DeriveCredential("user-rate-member", "rate.member", "Rate Member", "member", "member rate password")
	directory, err := NewDirectory([]Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	remote := "198.51.100.90:9000"
	attempts := []struct{ username, password string }{
		{"missing.user", "some incorrect password"},
		{"local-admin", "wrong owner password one"},
		{"rate.member", "wrong member password one"},
		{"local-admin", "wrong owner password two"},
		{"rate.member", "wrong member password two"},
	}
	for index, attempt := range attempts {
		if _, _, err := directory.AuthenticateUser(attempt.username, attempt.password, remote, "Browser"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d err=%v", index, err)
		}
	}
	if _, _, err := directory.AuthenticateUser("rate.member", "member rate password", remote, "Browser"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("cross-username limiter err=%v", err)
	}
	if _, _, err := directory.AuthenticateUser("rate.member", "member rate password", "198.51.100.91:9000", "Browser"); err != nil {
		t.Fatalf("independent source login err=%v", err)
	}
}

func TestDirectoryExternalLimiterCoversMultiplePasskeyUsers(t *testing.T) {
	owner, _ := DeriveOwnerCredential("correct horse battery staple")
	member, _ := DeriveCredential("user-passkey-rate", "passkey.rate", "Passkey Rate", "member", "member passkey rate password")
	directory, err := NewDirectory([]Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	const remote = "198.51.100.77:7000"
	for attempt := 0; attempt < maxFailures; attempt++ {
		userID := owner.UserID
		if attempt%2 == 1 {
			userID = member.UserID
		}
		if _, _, err := directory.AuthenticateExternalForUser(userID, remote, "Passkey Browser", func() (bool, error) { return false, nil }); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d err=%v", attempt, err)
		}
	}
	if _, _, err := directory.AuthenticateExternalForUser(member.UserID, remote, "Passkey Browser", func() (bool, error) { return true, nil }); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("cross-user external limiter err=%v", err)
	}
}

func TestDirectoryExternalAuthenticationUsesExactUsernameAndGlobalLimiter(t *testing.T) {
	owner, _ := DeriveOwnerCredential("correct horse battery staple")
	member, _ := DeriveCredential("user-recovery-member", "recovery.member", "Recovery Member", "member", "member recovery password")
	directory, err := NewDirectory([]Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	verifiedUserID := ""
	token, _, userID, err := directory.AuthenticateExternalForUsername(" Recovery.Member ", "198.51.100.100:9000", "Recovery Browser", func(candidate string) (bool, error) {
		verifiedUserID = candidate
		return candidate == member.UserID, nil
	})
	if err != nil || userID != member.UserID || verifiedUserID != member.UserID {
		t.Fatalf("userID=%q verified=%q err=%v", userID, verifiedUserID, err)
	}
	principal, ok := directory.Principal(token)
	if !ok || principal.UserID != member.UserID {
		t.Fatalf("principal=%+v ok=%v", principal, ok)
	}
	remote := "198.51.100.101:9000"
	for attempt := 0; attempt < 5; attempt++ {
		_, _, _, err := directory.AuthenticateExternalForUsername("missing.user", remote, "Recovery Browser", func(candidate string) (bool, error) {
			if candidate != "unknown-recovery-user" {
				t.Fatalf("unknown candidate=%q", candidate)
			}
			return false, nil
		})
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d err=%v", attempt, err)
		}
	}
	if _, _, _, err := directory.AuthenticateExternalForUsername(member.Username, remote, "Recovery Browser", func(string) (bool, error) { return true, nil }); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("cross-username limiter err=%v", err)
	}
}

func TestDirectoryResolvedExternalAuthenticationSelectsExactUserAndSharesLimiter(t *testing.T) {
	owner, _ := DeriveOwnerCredential("correct horse battery staple")
	member, _ := DeriveCredential("user-oidc-resolved", "oidc.resolved", "OIDC Resolved", "member", "OIDC resolved member password")
	directory, err := NewDirectory([]Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := directory.BeginExternalAuthenticationResolved("198.51.100.120:9000", "OIDC Browser", func() (string, bool, error) {
		return member.UserID, true, nil
	})
	if err != nil || pending.UserID() != member.UserID {
		t.Fatalf("pending user=%q err=%v", pending.UserID(), err)
	}
	token, _, err := directory.CompletePrimaryAuthentication(pending, "198.51.100.120:9000")
	if err != nil {
		t.Fatal(err)
	}
	principal, ok := directory.Principal(token)
	if !ok || principal.UserID != member.UserID {
		t.Fatalf("principal=%+v ok=%v", principal, ok)
	}
	remote := "198.51.100.121:9000"
	resolverCalls := 0
	for attempt := 0; attempt < maxFailures; attempt++ {
		_, err := directory.BeginExternalAuthenticationResolved(remote, "OIDC Browser", func() (string, bool, error) {
			resolverCalls++
			return "", false, nil
		})
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d err=%v", attempt, err)
		}
	}
	if _, err := directory.BeginExternalAuthenticationResolved(remote, "OIDC Browser", func() (string, bool, error) {
		resolverCalls++
		return owner.UserID, true, nil
	}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("resolved external limiter err=%v", err)
	}
	if resolverCalls != maxFailures {
		t.Fatalf("resolver called after rate limit: %d", resolverCalls)
	}
}

func TestDirectoryRequireAuthenticationAndEmailStepUp(t *testing.T) {
	directory, err := NewDirectory(nil)
	if err != nil {
		t.Fatal(err)
	}
	if directory.Enabled() {
		t.Fatal("empty directory should not require authentication by default")
	}
	directory.RequireAuthentication()
	if !directory.Enabled() || directory.HasAccount("owner") {
		t.Fatal("required authentication must hold while the directory is empty")
	}
	credential, err := DeriveCredential("owner", "lin@example.org", "lin", "owner", "unused-random-password-0123456789")
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.AddCredential(credential); err != nil {
		t.Fatal(err)
	}
	token, _, err := directory.AuthenticateExternalForUser("owner", "192.0.2.1:1000", "OpenFieldRemote macOS", func() (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	info, err := directory.MarkRecentAuthentication(token, "192.0.2.1:1000", AuthenticationMethodEmail)
	if err != nil || !info.Recent || info.Method != AuthenticationMethodEmail {
		t.Fatalf("email step-up %+v %v", info, err)
	}
	if _, err := directory.ConsumeStrongRecentAuthentication(token, "192.0.2.1:1000"); err == nil {
		t.Fatal("email step-up must not satisfy the strong boundary")
	}
}
