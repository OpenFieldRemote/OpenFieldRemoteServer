package identity

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPBKDF2SHA256KnownVector(t *testing.T) {
	got := pbkdf2SHA256([]byte("password"), []byte("salt"), 1, 32)
	want, _ := hex.DecodeString("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
	if string(got) != string(want) {
		t.Fatalf("PBKDF2 = %x, want %x", got, want)
	}
}

func TestManagerDisabledAndPasswordPolicy(t *testing.T) {
	disabled, err := New("")
	if err != nil || disabled.Enabled() {
		t.Fatalf("disabled manager: enabled=%v err=%v", disabled.Enabled(), err)
	}
	if _, err := New("short"); err != ErrWeakPassword {
		t.Fatalf("weak password error = %v", err)
	}
}

func TestPersistedCredentialSurvivesManagerRestart(t *testing.T) {
	credential, err := DeriveOwnerCredential("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	first, err := NewFromCredential(credential)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := first.Authenticate("correct horse battery staple", "127.0.0.1:1000", "Studio Safari")
	if err != nil || !first.Valid(token) {
		t.Fatalf("first manager login: token=%q err=%v", token, err)
	}
	second, err := NewFromCredential(credential)
	if err != nil {
		t.Fatal(err)
	}
	if second.Valid(token) {
		t.Fatal("in-memory session unexpectedly survived manager restart")
	}
	if _, _, err := second.Authenticate("correct horse battery staple", "127.0.0.1:1000", "Studio Safari"); err != nil {
		t.Fatalf("persisted password did not survive restart: %v", err)
	}
}

func TestAuthenticateValidateRevokeAndExpire(t *testing.T) {
	now := time.Date(2026, 7, 19, 2, 0, 0, 0, time.UTC)
	manager, err := newManager("correct horse battery staple", 100, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	manager.sessionTTL = time.Minute

	if _, _, err := manager.Authenticate("wrong password", "127.0.0.1:1000", "Studio Safari"); err != ErrInvalidCredentials {
		t.Fatalf("wrong password error = %v", err)
	}
	token, expiresAt, err := manager.Authenticate("correct horse battery staple", "127.0.0.1:1000", "Studio Safari")
	if err != nil {
		t.Fatal(err)
	}
	if token == "" || !expiresAt.Equal(now.Add(time.Minute)) || !manager.Valid(token) {
		t.Fatalf("token=%q expires=%v valid=%v", token, expiresAt, manager.Valid(token))
	}
	manager.Revoke(token)
	if manager.Valid(token) {
		t.Fatal("revoked token is still valid")
	}

	token, _, err = manager.Authenticate("correct horse battery staple", "127.0.0.1:1000", "Studio Safari")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if manager.Valid(token) {
		t.Fatal("expired token is still valid")
	}
}

func TestLoginSessionsListRenameAndSelectiveRevocation(t *testing.T) {
	now := time.Date(2026, 7, 19, 2, 0, 0, 0, time.UTC)
	manager, err := newManager("correct horse battery staple", 10, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	first, _, err := manager.Authenticate("correct horse battery staple", "192.0.2.10:1000", "MacBook Safari")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	second, _, err := manager.Authenticate("correct horse battery staple", "198.51.100.20:2000", "Office Firefox")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if !manager.Valid(first) {
		t.Fatal("first login unexpectedly invalid")
	}
	sessions := manager.Sessions(first)
	if len(sessions) != 2 || !sessions[0].Current || sessions[0].Name != "MacBook Safari" ||
		sessions[0].RemoteIP != "192.0.2.10" || sessions[0].ID == first || sessions[0].LastSeenAt != now {
		t.Fatalf("sessions=%+v", sessions)
	}
	var secondID string
	for _, session := range sessions {
		if !session.Current {
			secondID = session.ID
		}
	}
	if renamed, err := manager.RenameSession(secondID, "办公室浏览器"); err != nil || !renamed {
		t.Fatalf("renamed=%v err=%v", renamed, err)
	}
	if got := manager.Sessions(first); len(got) != 2 || got[1].Name != "办公室浏览器" {
		t.Fatalf("renamed sessions=%+v", got)
	}
	if renamed, err := manager.RenameSession(secondID, "  "); err != ErrInvalidSessionName || renamed {
		t.Fatalf("empty rename renamed=%v err=%v", renamed, err)
	}
	if revoked := manager.RevokeOthers(first); revoked != 1 || manager.Valid(second) {
		t.Fatalf("revoked=%d second valid=%v", revoked, manager.Valid(second))
	}
	current := manager.Sessions(first)
	if len(current) != 1 || !manager.RevokeSession(current[0].ID) || manager.Valid(first) {
		t.Fatalf("current=%+v first valid=%v", current, manager.Valid(first))
	}
	third, _, err := manager.Authenticate("correct horse battery staple", "203.0.113.30:3000", "Home Chrome")
	if err != nil {
		t.Fatal(err)
	}
	if staleList := manager.Sessions(first); len(staleList) != 0 {
		t.Fatalf("revoked session listed other logins: %+v", staleList)
	}
	if revoked := manager.RevokeOthers(first); revoked != 0 || !manager.Valid(third) {
		t.Fatalf("revoked session removed other logins: revoked=%d thirdValid=%v", revoked, manager.Valid(third))
	}
	if _, _, err := manager.Authenticate("correct horse battery staple", "127.0.0.1:1", strings.Repeat("名", 81)); err != ErrInvalidSessionName {
		t.Fatalf("invalid name error=%v", err)
	}
}

func TestOIDCSessionBindingRevokesOnlyExactProviderSession(t *testing.T) {
	manager, err := newManager("correct horse battery staple", 10, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	firstHash := sha256.Sum256([]byte("issuer-scoped-session-one"))
	secondHash := sha256.Sum256([]byte("issuer-scoped-session-two"))
	issueOIDC := func(name string, binding [sha256.Size]byte) string {
		proof, err := manager.BeginExternalAuthentication("192.0.2.10", name, func() (bool, error) { return true, nil })
		if err != nil {
			t.Fatal(err)
		}
		token, _, err := manager.CompletePendingAuthentication(proof.WithOIDCSession(binding), "192.0.2.10", func() (bool, error) { return true, nil })
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	first := issueOIDC("OIDC Safari", firstHash)
	second := issueOIDC("OIDC Firefox", secondHash)
	password, _, err := manager.Authenticate("correct horse battery staple", "192.0.2.11", "Password Browser")
	if err != nil {
		t.Fatal(err)
	}
	var firstClosed, secondClosed atomic.Int32
	if _, ok := manager.BindSession(first, func() { firstClosed.Add(1) }); !ok {
		t.Fatal("bind first OIDC session")
	}
	if _, ok := manager.BindSession(second, func() { secondClosed.Add(1) }); !ok {
		t.Fatal("bind second OIDC session")
	}
	if revoked := manager.RevokeOIDCSessionsByHash(firstHash); revoked != 1 {
		t.Fatalf("revoked=%d", revoked)
	}
	if manager.Valid(first) || !manager.Valid(second) || !manager.Valid(password) || firstClosed.Load() != 1 || secondClosed.Load() != 0 {
		t.Fatalf("first=%v second=%v password=%v callbacks=%d/%d", manager.Valid(first), manager.Valid(second), manager.Valid(password), firstClosed.Load(), secondClosed.Load())
	}
	cleared := issueOIDC("OIDC session without sid after recent", firstHash)
	if !manager.BindOIDCSession(cleared, [sha256.Size]byte{}, false) || manager.RevokeOIDCSessionsByHash(firstHash) != 0 || !manager.Valid(cleared) {
		t.Fatal("OIDC reauthentication without sid left a stale provider-session binding")
	}
	if !manager.BindOIDCSession(password, secondHash, true) || manager.RevokeOIDCSessionsByHash(secondHash) != 2 {
		t.Fatal("successful OIDC reauthentication did not replace the current session binding")
	}
	if manager.Valid(second) || manager.Valid(password) || !manager.Valid(cleared) || secondClosed.Load() != 1 {
		t.Fatalf("second=%v password=%v cleared=%v second callback=%d", manager.Valid(second), manager.Valid(password), manager.Valid(cleared), secondClosed.Load())
	}
}

func TestSessionBindingsFollowSelectiveRevocationAndRelease(t *testing.T) {
	manager, err := newManager("correct horse battery staple", 10, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	first, _, err := manager.Authenticate("correct horse battery staple", "192.0.2.10:1000", "MacBook Safari")
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := manager.Authenticate("correct horse battery staple", "198.51.100.20:2000", "Office Firefox")
	if err != nil {
		t.Fatal(err)
	}
	var firstClosed, releasedClosed, secondClosed atomic.Int32
	if _, ok := manager.BindSession(first, func() { firstClosed.Add(1) }); !ok {
		t.Fatal("first session binding was rejected")
	}
	release, ok := manager.BindSession(first, func() { releasedClosed.Add(1) })
	if !ok {
		t.Fatal("releasable session binding was rejected")
	}
	release()
	release()
	if _, ok := manager.BindSession(second, func() { secondClosed.Add(1) }); !ok {
		t.Fatal("second session binding was rejected")
	}
	listed := manager.Sessions(first)
	if len(listed) != 2 || listed[0].RemoteConnections != 1 || listed[1].RemoteConnections != 1 {
		t.Fatalf("bound session counts=%+v", listed)
	}
	if revoked := manager.RevokeOthers(first); revoked != 1 || secondClosed.Load() != 1 || firstClosed.Load() != 0 || releasedClosed.Load() != 0 {
		t.Fatalf("revoked=%d first=%d released=%d second=%d", revoked, firstClosed.Load(), releasedClosed.Load(), secondClosed.Load())
	}
	sessions := manager.Sessions(first)
	if len(sessions) != 1 || !manager.RevokeSession(sessions[0].ID) || firstClosed.Load() != 1 || releasedClosed.Load() != 0 {
		t.Fatalf("sessions=%+v first=%d released=%d", sessions, firstClosed.Load(), releasedClosed.Load())
	}
	if _, ok := manager.BindSession(first, func() {}); ok {
		t.Fatal("revoked session accepted a new binding")
	}
}

func TestExpiredSessionClosesBindings(t *testing.T) {
	now := time.Date(2026, 7, 19, 2, 0, 0, 0, time.UTC)
	manager, err := newManager("correct horse battery staple", 10, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	manager.sessionTTL = time.Minute
	token, _, err := manager.Authenticate("correct horse battery staple", "127.0.0.1:1000", "Studio Safari")
	if err != nil {
		t.Fatal(err)
	}
	var closed atomic.Int32
	if _, ok := manager.BindSession(token, func() { closed.Add(1) }); !ok {
		t.Fatal("session binding was rejected")
	}
	now = now.Add(time.Minute)
	if manager.Valid(token) || closed.Load() != 1 {
		t.Fatalf("valid=%v closed=%d", manager.Valid(token), closed.Load())
	}
}

func TestSessionTimerAndCapacityEvictionCloseBindings(t *testing.T) {
	t.Run("timer", func(t *testing.T) {
		manager, err := newManager("correct horse battery staple", 10, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		manager.sessionTTL = 100 * time.Millisecond
		token, _, err := manager.Authenticate("correct horse battery staple", "127.0.0.1:1000", "Expiring Safari")
		if err != nil {
			t.Fatal(err)
		}
		closed := make(chan struct{}, 1)
		if _, ok := manager.BindSession(token, func() { closed <- struct{}{} }); !ok {
			t.Fatal("expiring session binding was rejected")
		}
		select {
		case <-closed:
		case <-time.After(time.Second):
			t.Fatal("session timer did not close binding")
		}
		if manager.Valid(token) {
			t.Fatal("timer-expired token is still valid")
		}
	})

	t.Run("capacity", func(t *testing.T) {
		manager, err := newManager("correct horse battery staple", 10, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		oldest, _, err := manager.Authenticate("correct horse battery staple", "127.0.0.1:1000", "Oldest Safari")
		if err != nil {
			t.Fatal(err)
		}
		var closed atomic.Int32
		if _, ok := manager.BindSession(oldest, func() { closed.Add(1) }); !ok {
			t.Fatal("oldest session binding was rejected")
		}
		var newest string
		for index := 0; index < maxSessions; index++ {
			newest, _, err = manager.Authenticate("correct horse battery staple", "127.0.0.1:1000", "Capacity Browser")
			if err != nil {
				t.Fatal(err)
			}
		}
		if closed.Load() != 1 || manager.Valid(oldest) {
			t.Fatalf("capacity eviction closed=%d oldestValid=%v", closed.Load(), manager.Valid(oldest))
		}
		manager.RevokeOthers(newest)
		manager.Revoke(newest)
	})
}

func TestPasswordChangeRevokesSessionsAndRejectsOldPassword(t *testing.T) {
	manager, err := newManager("correct horse battery staple", 10, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	oldToken, _, err := manager.Authenticate("correct horse battery staple", "127.0.0.1:1000", "Studio Safari")
	if err != nil {
		t.Fatal(err)
	}
	var closed atomic.Int32
	if _, ok := manager.BindSession(oldToken, func() { closed.Add(1) }); !ok {
		t.Fatal("password-change session binding was rejected")
	}
	if _, _, err := manager.PreparePasswordChange("wrong current password", "a different long new password", "127.0.0.2:1000"); err != ErrInvalidCredentials {
		t.Fatalf("wrong current password error = %v", err)
	}
	credential, version, err := manager.PreparePasswordChange("correct horse battery staple", "a different long new password", "127.0.0.1:1000")
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.ApplyCredential(credential, version); err != nil {
		t.Fatal(err)
	}
	if manager.Valid(oldToken) {
		t.Fatal("old session survived password change")
	}
	if closed.Load() != 1 {
		t.Fatalf("password change closed bindings=%d", closed.Load())
	}
	if _, _, err := manager.Authenticate("correct horse battery staple", "127.0.0.3:1000", "Studio Safari"); err != ErrInvalidCredentials {
		t.Fatalf("old password error = %v", err)
	}
	if _, _, err := manager.Authenticate("a different long new password", "127.0.0.3:1000", "Studio Safari"); err != nil {
		t.Fatalf("new password login: %v", err)
	}
}

func TestReauthenticateDoesNotCreateSession(t *testing.T) {
	manager, err := newManager("correct horse battery staple", 10, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Reauthenticate("wrong password", "192.0.2.10:1000"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password error=%v", err)
	}
	if err := manager.Reauthenticate("correct horse battery staple", "192.0.2.10:1000"); err != nil {
		t.Fatal(err)
	}
	if sessions := manager.Sessions(""); len(sessions) != 0 {
		t.Fatalf("reauthentication created sessions: %+v", sessions)
	}
}

func TestRecentAuthenticationIsBoundToSessionSourceMethodAndLifetime(t *testing.T) {
	now := time.Date(2026, 7, 20, 6, 0, 0, 0, time.UTC)
	manager, err := newManager("correct horse battery staple", 10, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	first, _, err := manager.Authenticate("correct horse battery staple", "192.0.2.10:1000", "First Browser")
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := manager.Authenticate("correct horse battery staple", "192.0.2.20:1000", "Second Browser")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.MarkRecentAuthentication(first, "192.0.2.10", "recovery_code"); !errors.Is(err, ErrInvalidAuthenticationMethod) {
		t.Fatalf("invalid method error=%v", err)
	}
	marked, err := manager.MarkRecentAuthentication(first, "192.0.2.10", AuthenticationMethodPasskey)
	if err != nil || !marked.Recent || marked.Method != AuthenticationMethodPasskey || marked.VerifiedAt == nil || marked.ExpiresAt == nil ||
		!marked.ExpiresAt.Equal(now.Add(RecentAuthenticationLifetime)) {
		t.Fatalf("marked=%+v err=%v", marked, err)
	}
	if current := manager.RecentAuthentication(first, "192.0.2.10:9999"); !current.Recent || current.Method != AuthenticationMethodPasskey {
		t.Fatalf("same-source status=%+v", current)
	}
	if crossSource := manager.RecentAuthentication(first, "192.0.2.11"); crossSource.Recent {
		t.Fatalf("cross-source status=%+v", crossSource)
	}
	if otherSession := manager.RecentAuthentication(second, "192.0.2.10"); otherSession.Recent {
		t.Fatalf("other-session status=%+v", otherSession)
	}
	oidcMarked, err := manager.MarkRecentAuthentication(first, "192.0.2.10", AuthenticationMethodOIDC)
	if err != nil || !oidcMarked.Recent || oidcMarked.Method != AuthenticationMethodOIDC {
		t.Fatalf("OIDC marked=%+v err=%v", oidcMarked, err)
	}
	now = now.Add(RecentAuthenticationLifetime)
	if expired := manager.RecentAuthentication(first, "192.0.2.10"); expired.Recent {
		t.Fatalf("expired status=%+v", expired)
	}
	if !manager.Valid(first) {
		t.Fatal("recent authentication expiry invalidated the login session")
	}
}

func TestRecentAuthenticationAuthorizesPasswordChangeAndCredentialChangeClearsIt(t *testing.T) {
	manager, err := newManager("correct horse battery staple", 10, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := manager.Authenticate("correct horse battery staple", "192.0.2.10:1000", "Studio Browser")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.PreparePasswordChangeAfterReauthentication(token, "a different long new password", "192.0.2.10"); !errors.Is(err, ErrRecentAuthenticationRequired) {
		t.Fatalf("missing step-up error=%v", err)
	}
	if _, err := manager.MarkRecentAuthentication(token, "192.0.2.10", AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.PreparePasswordChangeAfterReauthentication(token, "correct horse battery staple", "192.0.2.10"); !errors.Is(err, ErrPasswordUnchanged) {
		t.Fatalf("unchanged password error=%v", err)
	}
	credential, version, err := manager.PreparePasswordChangeAfterReauthentication(token, "a different long new password", "192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.ApplyCredential(credential, version); err != nil {
		t.Fatal(err)
	}
	if manager.Valid(token) || manager.RecentAuthentication(token, "192.0.2.10").Recent {
		t.Fatal("password change preserved login or recent authentication")
	}
}

func TestStrongRecentAuthenticationIsSingleUseAndRejectsPasswordOIDCAndWrongSource(t *testing.T) {
	now := time.Date(2026, 7, 27, 6, 0, 0, 0, time.UTC)
	manager, err := newManager("strong recent single use password", 10, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := manager.Authenticate("strong recent single use password", "192.0.2.30", "Security Browser")
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{AuthenticationMethodPassword, AuthenticationMethodOIDC} {
		if _, err := manager.MarkRecentAuthentication(token, "192.0.2.30", method); err != nil {
			t.Fatal(err)
		}
		if _, err := manager.ConsumeStrongRecentAuthentication(token, "192.0.2.30"); !errors.Is(err, ErrRecentAuthenticationRequired) {
			t.Fatalf("method %q strong consumption err=%v", method, err)
		}
		if current := manager.RecentAuthentication(token, "192.0.2.30"); !current.Recent || current.Method != method {
			t.Fatalf("weak marker was consumed method=%q current=%+v", method, current)
		}
	}
	if _, err := manager.MarkRecentAuthentication(token, "192.0.2.30", AuthenticationMethodPasskey); err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ConsumeStrongRecentAuthentication(token, "192.0.2.31"); !errors.Is(err, ErrRecentAuthenticationRequired) {
		t.Fatalf("wrong-source consumption err=%v", err)
	}
	consumed, err := manager.ConsumeStrongRecentAuthentication(token, "192.0.2.30")
	if err != nil || !consumed.Recent || consumed.Method != AuthenticationMethodPasskey {
		t.Fatalf("consumed=%+v err=%v", consumed, err)
	}
	if current := manager.RecentAuthentication(token, "192.0.2.30"); current.Recent {
		t.Fatalf("consumed marker remained current=%+v", current)
	}
	if _, err := manager.ConsumeStrongRecentAuthentication(token, "192.0.2.30"); !errors.Is(err, ErrRecentAuthenticationRequired) {
		t.Fatalf("replay consumption err=%v", err)
	}
	if !manager.Valid(token) {
		t.Fatal("consuming strong recent invalidated login session")
	}
	if _, err := manager.MarkRecentAuthentication(token, "192.0.2.30", AuthenticationMethodTOTP); err != nil {
		t.Fatal(err)
	}
	var successes atomic.Int32
	results := make(chan error, 16)
	for attempt := 0; attempt < cap(results); attempt++ {
		go func() {
			_, err := manager.ConsumeStrongRecentAuthentication(token, "192.0.2.30")
			if err == nil {
				successes.Add(1)
			}
			results <- err
		}()
	}
	for attempt := 0; attempt < cap(results); attempt++ {
		if err := <-results; err != nil && !errors.Is(err, ErrRecentAuthenticationRequired) {
			t.Fatalf("concurrent consumption err=%v", err)
		}
	}
	if successes.Load() != 1 {
		t.Fatalf("concurrent strong marker successes=%d", successes.Load())
	}
}

func TestExternalReauthenticationSharesLimiterWithoutCreatingSession(t *testing.T) {
	now := time.Date(2026, 7, 20, 7, 0, 0, 0, time.UTC)
	manager, err := newManager("correct horse battery staple", 10, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < maxFailures; attempt++ {
		if err := manager.ReauthenticateExternal("198.51.100.9:1000", func() (bool, error) { return false, nil }); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d error=%v", attempt, err)
		}
	}
	called := false
	if err := manager.ReauthenticateExternal("198.51.100.9:2000", func() (bool, error) {
		called = true
		return true, nil
	}); !errors.Is(err, ErrRateLimited) || called {
		t.Fatalf("rate-limited error=%v called=%v", err, called)
	}
	if sessions := manager.Sessions(""); len(sessions) != 0 {
		t.Fatalf("external reauthentication created sessions: %+v", sessions)
	}
}

func TestLoginRateLimit(t *testing.T) {
	now := time.Date(2026, 7, 19, 2, 0, 0, 0, time.UTC)
	manager, err := newManager("correct horse battery staple", 10, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxFailures; i++ {
		if _, _, err := manager.Authenticate("wrong", "192.0.2.1:1234", "Support Browser"); err != ErrInvalidCredentials {
			t.Fatalf("failure %d error = %v", i, err)
		}
	}
	if _, _, err := manager.Authenticate("correct horse battery staple", "192.0.2.1:9999", "Support Browser"); err != ErrRateLimited {
		t.Fatalf("rate limit error = %v", err)
	}
	now = now.Add(failureWindow)
	if _, _, err := manager.Authenticate("correct horse battery staple", "192.0.2.1:9999", "Support Browser"); err != nil {
		t.Fatalf("login after window: %v", err)
	}
}

func TestExternalAuthenticationSharesSessionsAndRateLimit(t *testing.T) {
	now := time.Date(2026, 7, 20, 4, 0, 0, 0, time.UTC)
	manager, err := newManager("correct horse battery staple", 10, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	verifierCalls := 0
	token, expiresAt, err := manager.AuthenticateExternal("192.0.2.10:1234", "Recovery Browser", func() (bool, error) {
		verifierCalls++
		return true, nil
	})
	if err != nil || token == "" || !manager.Valid(token) || !expiresAt.Equal(now.Add(defaultSessionTTL)) || verifierCalls != 1 {
		t.Fatalf("token=%q expires=%v valid=%v calls=%d err=%v", token, expiresAt, manager.Valid(token), verifierCalls, err)
	}
	listed := manager.Sessions(token)
	if len(listed) != 1 || listed[0].Name != "Recovery Browser" || listed[0].RemoteIP != "192.0.2.10" || !listed[0].Current {
		t.Fatalf("sessions=%+v", listed)
	}

	for attempt := 0; attempt < maxFailures; attempt++ {
		if _, _, err := manager.AuthenticateExternal("198.51.100.20:1000", "Blocked Browser", func() (bool, error) {
			verifierCalls++
			return false, nil
		}); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d error=%v", attempt, err)
		}
	}
	beforeBlocked := verifierCalls
	if _, _, err := manager.AuthenticateExternal("198.51.100.20:2000", "Blocked Browser", func() (bool, error) {
		verifierCalls++
		return true, nil
	}); !errors.Is(err, ErrRateLimited) || verifierCalls != beforeBlocked {
		t.Fatalf("blocked error=%v calls=%d before=%d", err, verifierCalls, beforeBlocked)
	}

	backendErr := errors.New("credential store unavailable")
	if _, _, err := manager.AuthenticateExternal("203.0.113.30:3000", "Error Browser", func() (bool, error) {
		return false, backendErr
	}); !errors.Is(err, backendErr) {
		t.Fatalf("backend error=%v", err)
	}
	if _, _, err := manager.AuthenticateExternal("203.0.113.30:3000", "Error Browser", func() (bool, error) {
		return true, nil
	}); err != nil {
		t.Fatalf("backend error incorrectly consumed rate limit: %v", err)
	}
}

func TestExternalAuthenticationRejectsConcurrentCredentialChange(t *testing.T) {
	manager, err := newManager("correct horse battery staple", 10, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = manager.AuthenticateExternal("127.0.0.1:1000", "Recovery Browser", func() (bool, error) {
		credential, version, prepareErr := manager.PreparePasswordChange("correct horse battery staple", "a different long new password", "127.0.0.1:1000")
		if prepareErr != nil {
			return false, prepareErr
		}
		if applyErr := manager.ApplyCredential(credential, version); applyErr != nil {
			return false, applyErr
		}
		return true, nil
	})
	if !errors.Is(err, ErrCredentialChanged) {
		t.Fatalf("concurrent change error=%v", err)
	}
	if sessions := manager.Sessions(""); len(sessions) != 0 {
		t.Fatalf("concurrent credential change issued sessions: %+v", sessions)
	}
}

func TestPendingPasswordAuthenticationNeedsSameSourceFreshFactorAndCreatesNoIntermediateSession(t *testing.T) {
	now := time.Date(2026, 7, 20, 13, 0, 0, 0, time.UTC)
	manager, err := newManager("correct horse battery staple", 10, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	pending, err := manager.BeginPasswordAuthentication("correct horse battery staple", "192.0.2.10:1000", "MFA Browser")
	if err != nil || !pending.ExpiresAt().Equal(now.Add(AdditionalFactorLifetime)) {
		t.Fatalf("pending=%+v err=%v", pending, err)
	}
	if sessions := manager.Sessions(""); len(sessions) != 0 {
		t.Fatalf("primary proof created an intermediate session: %+v", sessions)
	}
	called := false
	if _, _, err := manager.CompletePendingAuthentication(pending, "192.0.2.11:2000", func() (bool, error) {
		called = true
		return true, nil
	}); !errors.Is(err, ErrInvalidCredentials) || called {
		t.Fatalf("cross-source err=%v called=%v", err, called)
	}
	if _, _, err := manager.CompletePendingAuthentication(pending, "192.0.2.10:2000", func() (bool, error) {
		return false, nil
	}); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("invalid factor err=%v", err)
	}
	token, expiresAt, err := manager.CompletePendingAuthentication(pending, "192.0.2.10:3000", func() (bool, error) {
		return true, nil
	})
	if err != nil || token == "" || !manager.Valid(token) || !expiresAt.Equal(now.Add(defaultSessionTTL)) {
		t.Fatalf("token=%q expires=%v valid=%v err=%v", token, expiresAt, manager.Valid(token), err)
	}
	sessions := manager.Sessions(token)
	if len(sessions) != 1 || sessions[0].Name != "MFA Browser" || sessions[0].RemoteIP != "192.0.2.10" {
		t.Fatalf("sessions=%+v", sessions)
	}
}

func TestPendingAuthenticationExpiresAndPasswordChangeInvalidatesProof(t *testing.T) {
	now := time.Date(2026, 7, 20, 14, 0, 0, 0, time.UTC)
	manager, err := newManager("correct horse battery staple", 10, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	expiring, err := manager.BeginPasswordAuthentication("correct horse battery staple", "127.0.0.1", "Expiring Browser")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(AdditionalFactorLifetime)
	if _, _, err := manager.CompletePendingAuthentication(expiring, "127.0.0.1", func() (bool, error) { return true, nil }); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expired pending err=%v", err)
	}
	now = now.Add(time.Second)
	changed, err := manager.BeginPasswordAuthentication("correct horse battery staple", "127.0.0.1", "Changed Browser")
	if err != nil {
		t.Fatal(err)
	}
	credential, version, err := manager.PreparePasswordChange("correct horse battery staple", "a different long new password", "127.0.0.1")
	if err != nil || manager.ApplyCredential(credential, version) != nil {
		t.Fatalf("password change err=%v", err)
	}
	if _, _, err := manager.CompletePendingAuthentication(changed, "127.0.0.1", func() (bool, error) { return true, nil }); !errors.Is(err, ErrCredentialChanged) {
		t.Fatalf("credential-changed pending err=%v", err)
	}
}

func TestVerifiedPrimaryProofCanOnlyIssueForSameSourceBeforeExpiryAndCredentialChange(t *testing.T) {
	now := time.Date(2026, 7, 20, 14, 30, 0, 0, time.UTC)
	manager, err := newManager("correct horse battery staple", 10, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	crossSource, err := manager.BeginPasswordAuthentication("correct horse battery staple", "192.0.2.20:1000", "Policy Browser")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.CompletePrimaryAuthentication(crossSource, "192.0.2.21:2000"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("cross-source primary completion err=%v", err)
	}
	token, _, err := manager.CompletePrimaryAuthentication(crossSource, "192.0.2.20:3000")
	if err != nil || !manager.Valid(token) {
		t.Fatalf("valid primary completion token=%q err=%v", token, err)
	}

	expired, err := manager.BeginPasswordAuthentication("correct horse battery staple", "192.0.2.20", "Expired Policy Browser")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(AdditionalFactorLifetime)
	if _, _, err := manager.CompletePrimaryAuthentication(expired, "192.0.2.20"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expired primary completion err=%v", err)
	}

	now = now.Add(time.Second)
	changed, err := manager.BeginPasswordAuthentication("correct horse battery staple", "192.0.2.20", "Changed Policy Browser")
	if err != nil {
		t.Fatal(err)
	}
	credential, version, err := manager.PreparePasswordChange("correct horse battery staple", "a different long policy password", "192.0.2.20")
	if err != nil || manager.ApplyCredential(credential, version) != nil {
		t.Fatalf("password change err=%v", err)
	}
	if _, _, err := manager.CompletePrimaryAuthentication(changed, "192.0.2.20"); !errors.Is(err, ErrCredentialChanged) {
		t.Fatalf("credential-changed primary completion err=%v", err)
	}
}

func TestTOTPRecentAuthenticationMethodAndRevokeAll(t *testing.T) {
	manager, err := newManager("correct horse battery staple", 10, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	first, _, _ := manager.Authenticate("correct horse battery staple", "127.0.0.1", "First")
	second, _, _ := manager.Authenticate("correct horse battery staple", "127.0.0.1", "Second")
	closed := 0
	if _, ok := manager.BindSession(first, func() { closed++ }); !ok {
		t.Fatal("bind first session")
	}
	marked, err := manager.MarkRecentAuthentication(first, "127.0.0.1", AuthenticationMethodTOTP)
	if err != nil || marked.Method != AuthenticationMethodTOTP {
		t.Fatalf("marked=%+v err=%v", marked, err)
	}
	if revoked := manager.RevokeAll(); revoked != 2 || closed != 1 || manager.Valid(first) || manager.Valid(second) {
		t.Fatalf("revoked=%d closed=%d first=%v second=%v", revoked, closed, manager.Valid(first), manager.Valid(second))
	}
}

func TestAdditionalFactorLimiterCannotBeResetByRepeatingCorrectPassword(t *testing.T) {
	now := time.Date(2026, 7, 20, 15, 0, 0, 0, time.UTC)
	manager, err := newManager("correct horse battery staple", 10, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	pending, err := manager.BeginPasswordAuthentication("correct horse battery staple", "192.0.2.40:1000", "MFA Browser")
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; attempt < maxFailures; attempt++ {
		if _, _, err := manager.CompletePendingAuthentication(pending, "192.0.2.40:2000", func() (bool, error) { return false, nil }); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("attempt %d err=%v", attempt, err)
		}
		// A known primary password is not allowed to reset the second-factor
		// guessing budget.
		if _, err := manager.BeginPasswordAuthentication("correct horse battery staple", "192.0.2.40:3000", "MFA Browser"); err != nil {
			t.Fatalf("repeat primary attempt %d err=%v", attempt, err)
		}
	}
	called := false
	if _, _, err := manager.CompletePendingAuthentication(pending, "192.0.2.40:4000", func() (bool, error) {
		called = true
		return true, nil
	}); !errors.Is(err, ErrRateLimited) || called {
		t.Fatalf("blocked err=%v called=%v", err, called)
	}
	if err := manager.Reauthenticate("correct horse battery staple", "192.0.2.40:5000"); err != nil {
		t.Fatal(err)
	}
	if err := manager.ReauthenticateAdditionalFactor("192.0.2.40:6000", func() (bool, error) {
		called = true
		return true, nil
	}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("additional reauthentication limiter err=%v", err)
	}
	now = now.Add(failureWindow)
	fresh, err := manager.BeginPasswordAuthentication("correct horse battery staple", "192.0.2.40:7000", "MFA Browser")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := manager.CompletePendingAuthentication(fresh, "192.0.2.40:7000", func() (bool, error) { return true, nil }); err != nil {
		t.Fatalf("completion after limiter window err=%v", err)
	}
}
