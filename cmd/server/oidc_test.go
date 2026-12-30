package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/oidcauth"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

type serverOIDCProviderState struct {
	mu           sync.Mutex
	nonce        string
	subject      string
	sid          string
	challenge    string
	authTime     *time.Time
	logoutSigner jose.Signer
}

func TestOIDCPublicConfigurationExposesOnlyPolicyPresence(t *testing.T) {
	provider, _ := newServerOIDCTestProvider(t)
	secretACR := "urn:private-idp:assurance:gold"
	secretAMR := "private-hardware-factor"
	client, err := oidcauth.New(context.Background(), oidcauth.Config{
		Issuer: provider.URL, ClientID: "openfield-server-test",
		RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback", AllowedSubject: "configured-owner", Name: "Example Identity",
		AssurancePolicy: oidcauth.AssurancePolicy{AllowedACRValues: []string{secretACR}, RequiredAMRValues: []string{secretAMR}},
	})
	if err != nil {
		t.Fatal(err)
	}
	configuration := oidcConfig(client)
	if !configuration.Available || configuration.Name != "Example Identity" || !configuration.AssurancePolicyConfigured || !configuration.BackchannelLogoutAvailable || !configuration.BackchannelSessionLogoutAvailable {
		t.Fatalf("configuration=%+v", configuration)
	}
	raw, err := json.Marshal(configuration)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secretACR) || strings.Contains(string(raw), secretAMR) {
		t.Fatalf("public configuration leaked policy values: %s", raw)
	}
	if reason := oidcFailureReason(oidcauth.ErrAssurancePolicyDenied); reason != "assurance_policy" {
		t.Fatalf("failure reason=%q", reason)
	}
	disabled := oidcConfig(nil)
	if disabled.Available || disabled.AssurancePolicyConfigured || disabled.BackchannelLogoutAvailable || disabled.BackchannelSessionLogoutAvailable {
		t.Fatalf("disabled configuration=%+v", disabled)
	}
}

func TestOIDCBackchannelLogoutRevokesOnlyMappedUserSessionsAndRejectsReplay(t *testing.T) {
	provider, providerState := newServerOIDCTestProvider(t)
	client, err := oidcauth.New(context.Background(), oidcauth.Config{
		Issuer: provider.URL, ClientID: "openfield-server-test", RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback",
		AllowedSubject: "configured-owner", Name: "Example Identity",
	})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := identity.DeriveOwnerCredential("OIDC backchannel owner password")
	if err != nil {
		t.Fatal(err)
	}
	member, err := identity.DeriveCredential("user-oidc-backchannel-member", "oidc.backchannel", "OIDC Backchannel Member", "member", "OIDC backchannel member password")
	if err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	ownerToken, _, err := directory.AuthenticateUser(owner.Username, "OIDC backchannel owner password", "127.0.0.1", "Owner Browser")
	if err != nil {
		t.Fatal(err)
	}
	memberTokenOne, _, err := directory.AuthenticateUser(member.Username, "OIDC backchannel member password", "127.0.0.2", "Member Browser One")
	if err != nil {
		t.Fatal(err)
	}
	memberTokenTwo, _, err := directory.AuthenticateUser(member.Username, "OIDC backchannel member password", "127.0.0.3", "Member Browser Two")
	if err != nil {
		t.Fatal(err)
	}
	revokedConnections := 0
	if _, ok := directory.BindSession(memberTokenOne, func() { revokedConnections++ }); !ok {
		t.Fatal("bind first member session")
	}
	if _, ok := directory.BindSession(memberTokenTwo, func() { revokedConnections++ }); !ok {
		t.Fatal("bind second member session")
	}
	database, err := store.Open(filepath.Join(t.TempDir(), "oidc-backchannel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.CreateOwner(context.Background(), owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(context.Background(), member, false); err != nil {
		t.Fatal(err)
	}
	subjectHash, err := client.SubjectHash("mapped-member-subject")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateOIDCSubjectMapping(context.Background(), owner.UserID, member.UserID, subjectHash[:]); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	token := signServerBackchannelLogoutToken(t, providerState.logoutSigner, provider.URL, "mapped-member-subject", "server-logout-1", now, nil)
	type auditEvent struct{ action, userID, outcome string }
	audits := make([]auditEvent, 0, 3)
	limiter := newOIDCBackchannelLimiter()
	audit := func(_ *http.Request, action, userID, outcome string) {
		audits = append(audits, auditEvent{action, userID, outcome})
	}
	request := func(rawToken string) *httptest.ResponseRecorder {
		body := url.Values{"logout_token": []string{rawToken}}.Encode()
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/auth/oidc/backchannel-logout", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:44000"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		finishOIDCBackchannelLogout(w, r, nil, directory, client, database, limiter, audit)
		return w
	}
	insecureBody := url.Values{"logout_token": []string{token}}.Encode()
	insecureRequest := httptest.NewRequest(http.MethodPost, "http://remote.example/api/v1/auth/oidc/backchannel-logout", strings.NewReader(insecureBody))
	insecureRequest.RemoteAddr = "198.51.100.10:44000"
	insecureRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	insecureResponse := httptest.NewRecorder()
	finishOIDCBackchannelLogout(insecureResponse, insecureRequest, nil, directory, client, database, limiter, audit)
	if insecureResponse.Code != http.StatusBadRequest || !directory.Valid(memberTokenOne) || !directory.Valid(memberTokenTwo) {
		t.Fatalf("insecure status=%d memberOne=%v memberTwo=%v", insecureResponse.Code, directory.Valid(memberTokenOne), directory.Valid(memberTokenTwo))
	}
	audits = audits[:0]
	first := request(token)
	if first.Code != http.StatusOK || first.Header().Get("Cache-Control") != "no-store" || first.Body.Len() != 0 {
		t.Fatalf("first status=%d headers=%v body=%q", first.Code, first.Header(), first.Body.String())
	}
	if directory.Valid(memberTokenOne) || directory.Valid(memberTokenTwo) || !directory.Valid(ownerToken) || revokedConnections != 2 {
		t.Fatalf("memberOne=%v memberTwo=%v owner=%v callbacks=%d", directory.Valid(memberTokenOne), directory.Valid(memberTokenTwo), directory.Valid(ownerToken), revokedConnections)
	}
	if len(audits) != 1 || audits[0] != (auditEvent{"auth.oidc_backchannel_logout", member.UserID, "success"}) {
		t.Fatalf("audits=%+v", audits)
	}
	if replay := request(token); replay.Code != http.StatusBadRequest {
		t.Fatalf("replay status=%d", replay.Code)
	}
	unknown := signServerBackchannelLogoutToken(t, providerState.logoutSigner, provider.URL, "unmapped-subject", "server-logout-unknown", now, nil)
	if response := request(unknown); response.Code != http.StatusOK || !directory.Valid(ownerToken) {
		t.Fatalf("unknown status=%d ownerValid=%v", response.Code, directory.Valid(ownerToken))
	}
	invalid := signServerBackchannelLogoutToken(t, providerState.logoutSigner, provider.URL, "configured-owner", "server-logout-nonce", now, map[string]any{"nonce": "forbidden"})
	if response := request(invalid); response.Code != http.StatusBadRequest || !directory.Valid(ownerToken) {
		t.Fatalf("invalid status=%d ownerValid=%v", response.Code, directory.Valid(ownerToken))
	}
	if len(audits) != 1 {
		t.Fatalf("replay, unknown subject, or unsigned failure amplified persistent account audit: %+v", audits)
	}
}

func TestOIDCBackchannelSIDLogoutRevokesOnlyBoundProviderSession(t *testing.T) {
	provider, providerState := newServerOIDCTestProvider(t)
	client, err := oidcauth.New(context.Background(), oidcauth.Config{
		Issuer: provider.URL, ClientID: "openfield-server-test", RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback",
		AllowedSubject: "configured-owner", Name: "Example Identity",
	})
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := identity.DeriveOwnerCredential("OIDC sid owner password")
	member, _ := identity.DeriveCredential("user-oidc-sid-member", "oidc.sid", "OIDC SID Member", "member", "OIDC sid member password")
	directory, err := identity.NewDirectory([]identity.Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(filepath.Join(t.TempDir(), "oidc-sid.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.CreateOwner(context.Background(), owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(context.Background(), member, false); err != nil {
		t.Fatal(err)
	}
	subjectHash, _ := client.SubjectHash("mapped-sid-member")
	if _, err := database.CreateOIDCSubjectMapping(context.Background(), owner.UserID, member.UserID, subjectHash[:]); err != nil {
		t.Fatal(err)
	}
	sidOne := sha256.Sum256([]byte(provider.URL + "\x00sid\x00provider-session-one"))
	sidTwo := sha256.Sum256([]byte(provider.URL + "\x00sid\x00provider-session-two"))
	issueOIDC := func(userID, remote, name string, binding [sha256.Size]byte) string {
		proof, err := directory.BeginExternalAuthenticationForUser(userID, remote, name, func() (bool, error) { return true, nil })
		if err != nil {
			t.Fatal(err)
		}
		token, _, err := directory.CompletePrimaryAuthentication(proof.WithOIDCSession(binding), remote)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	memberOne := issueOIDC(member.UserID, "127.0.0.2", "Member OIDC One", sidOne)
	memberTwo := issueOIDC(member.UserID, "127.0.0.3", "Member OIDC Two", sidTwo)
	ownerOne := issueOIDC(owner.UserID, "127.0.0.4", "Owner OIDC One", sidOne)
	memberPassword, _, err := directory.AuthenticateUser(member.Username, "OIDC sid member password", "127.0.0.5", "Member Password")
	if err != nil {
		t.Fatal(err)
	}
	memberClosed, ownerClosed := 0, 0
	_, _ = directory.BindSession(memberOne, func() { memberClosed++ })
	_, _ = directory.BindSession(ownerOne, func() { ownerClosed++ })
	type auditEvent struct{ userID, outcome string }
	audits := make([]auditEvent, 0, 2)
	limiter := newOIDCBackchannelLimiter()
	request := func(raw string) int {
		body := url.Values{"logout_token": []string{raw}}.Encode()
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/auth/oidc/backchannel-logout", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:45000"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		finishOIDCBackchannelLogout(w, r, nil, directory, client, database, limiter, func(_ *http.Request, action, userID, outcome string) {
			if action != "auth.oidc_backchannel_logout" {
				t.Errorf("action=%q", action)
			}
			audits = append(audits, auditEvent{userID, outcome})
		})
		return w.Code
	}
	now := time.Now().UTC()
	subjectAndSID := signServerBackchannelLogoutToken(t, providerState.logoutSigner, provider.URL, "mapped-sid-member", "sid-sub-logout", now, map[string]any{"sid": "provider-session-one"})
	if status := request(subjectAndSID); status != http.StatusOK {
		t.Fatalf("subject+sid status=%d", status)
	}
	if directory.Valid(memberOne) || !directory.Valid(memberTwo) || !directory.Valid(memberPassword) || !directory.Valid(ownerOne) || memberClosed != 1 || ownerClosed != 0 {
		t.Fatalf("memberOne=%v memberTwo=%v password=%v owner=%v callbacks=%d/%d", directory.Valid(memberOne), directory.Valid(memberTwo), directory.Valid(memberPassword), directory.Valid(ownerOne), memberClosed, ownerClosed)
	}
	sidOnly := signServerBackchannelLogoutToken(t, providerState.logoutSigner, provider.URL, "", "sid-only-logout", now, map[string]any{"sid": "provider-session-one"})
	if status := request(sidOnly); status != http.StatusOK || directory.Valid(ownerOne) || ownerClosed != 1 {
		t.Fatalf("sid-only status=%d owner=%v callback=%d", status, directory.Valid(ownerOne), ownerClosed)
	}
	if len(audits) != 2 || audits[0] != (auditEvent{member.UserID, "success"}) || audits[1] != (auditEvent{owner.UserID, "success"}) {
		t.Fatalf("audits=%+v", audits)
	}
}

func TestOIDCBackchannelFailureLimiterIsBoundedPerRemoteAndExpires(t *testing.T) {
	limiter := newOIDCBackchannelLimiter()
	now := time.Date(2026, 7, 27, 10, 0, 0, 0, time.UTC)
	for index := 0; index < maximumOIDCBackchannelFailures; index++ {
		if !limiter.allowed("192.0.2.10", now) {
			t.Fatalf("blocked after %d failures", index)
		}
		limiter.failed("192.0.2.10", now)
	}
	if limiter.allowed("192.0.2.10", now) || !limiter.allowed("192.0.2.11", now) {
		t.Fatal("failure limit was not scoped to the exact remote")
	}
	limiter.succeeded("192.0.2.10")
	if !limiter.allowed("192.0.2.10", now) {
		t.Fatal("successful signed request did not clear the remote failure window")
	}
	limiter.failed("192.0.2.10", now)
	if !limiter.allowed("192.0.2.10", now.Add(oidcBackchannelFailureWindow)) {
		t.Fatal("expired failure window was not purged")
	}
}

func signServerBackchannelLogoutToken(t *testing.T, signer jose.Signer, issuer, subject, jti string, now time.Time, extra map[string]any) string {
	t.Helper()
	additional := map[string]any{"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}}
	for key, value := range extra {
		additional[key] = value
	}
	raw, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer: issuer, Subject: subject, Audience: jwt.Audience{"openfield-server-test"}, ID: jti,
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Minute)),
	}).Claims(additional).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOIDCHandlersIssueNormalOwnerSession(t *testing.T) {
	provider, providerState := newServerOIDCTestProvider(t)
	client, err := oidcauth.New(context.Background(), oidcauth.Config{
		Issuer: provider.URL, ClientID: "openfield-server-test", ClientSecret: "test-secret",
		RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback", AllowedSubject: "configured-owner", Name: "Example Identity",
	})
	if err != nil {
		t.Fatal(err)
	}
	manager := &fakeIdentity{enabled: true, token: "oidc-owner-session"}
	beginRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/auth/oidc/begin", strings.NewReader(`{"clientName":"Safari · macOS"}`))
	beginRequest.RemoteAddr = "127.0.0.1:41000"
	beginRequest.Header.Set("Origin", "http://127.0.0.1:8787")
	beginRecorder := httptest.NewRecorder()
	beginOIDCLogin(beginRecorder, beginRequest, manager, client)
	if beginRecorder.Code != http.StatusOK || beginRecorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("begin status=%d headers=%v body=%s", beginRecorder.Code, beginRecorder.Header(), beginRecorder.Body.String())
	}
	var beginPayload struct {
		AuthorizationURL string `json:"authorizationUrl"`
	}
	if err := json.Unmarshal(beginRecorder.Body.Bytes(), &beginPayload); err != nil {
		t.Fatal(err)
	}
	transactionCookie := cookieNamed(beginRecorder.Result().Cookies(), oidcTransactionCookieName)
	if transactionCookie == nil || !transactionCookie.HttpOnly || transactionCookie.SameSite != http.SameSiteLaxMode || transactionCookie.Path != "/api/v1/auth/oidc/callback" {
		t.Fatalf("transaction cookie=%+v", transactionCookie)
	}
	authorizationURL, err := url.Parse(beginPayload.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	query := authorizationURL.Query()
	providerState.mu.Lock()
	providerState.nonce = query.Get("nonce")
	providerState.challenge = query.Get("code_challenge")
	providerState.subject = "configured-owner"
	providerState.mu.Unlock()

	callbackRequest := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/auth/oidc/callback?state="+url.QueryEscape(query.Get("state"))+"&code=valid-code", nil)
	callbackRequest.RemoteAddr = "127.0.0.1:41001"
	callbackRequest.AddCookie(transactionCookie)
	callbackRecorder := httptest.NewRecorder()
	outcomes := make([]string, 0, 1)
	finishOIDCLogin(callbackRecorder, callbackRequest, nil, manager, client, func(_ *http.Request, action, _ string, outcome string) {
		if action != "auth.oidc_login" {
			t.Errorf("audit action=%q", action)
		}
		outcomes = append(outcomes, outcome)
	})
	if callbackRecorder.Code != http.StatusSeeOther || callbackRecorder.Header().Get("Location") != "/?auth=oidc-success" {
		t.Fatalf("callback status=%d headers=%v body=%s", callbackRecorder.Code, callbackRecorder.Header(), callbackRecorder.Body.String())
	}
	if manager.authCalls != 1 || manager.authSessionName != "Safari · macOS" || len(outcomes) != 1 || outcomes[0] != "success" {
		t.Fatalf("manager calls=%d name=%q outcomes=%v", manager.authCalls, manager.authSessionName, outcomes)
	}
	sessionCookie := cookieNamed(callbackRecorder.Result().Cookies(), sessionCookieName)
	clearedTransaction := cookieNamed(callbackRecorder.Result().Cookies(), oidcTransactionCookieName)
	if sessionCookie == nil || sessionCookie.Value != manager.token || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie=%+v", sessionCookie)
	}
	if clearedTransaction == nil || clearedTransaction.MaxAge != -1 || clearedTransaction.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cleared transaction=%+v", clearedTransaction)
	}
}

func TestOIDCCallbackMapsVerifiedSubjectToExistingMember(t *testing.T) {
	provider, providerState := newServerOIDCTestProvider(t)
	client, err := oidcauth.New(context.Background(), oidcauth.Config{
		Issuer: provider.URL, ClientID: "openfield-server-test", ClientSecret: "test-secret",
		RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback", AllowedSubject: "configured-owner", Name: "Example Identity",
	})
	if err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("OIDC mapped owner password")
	member, _ := identity.DeriveCredential("user-oidc-http-member", "oidc.http", "OIDC HTTP Member", "member", "OIDC mapped member password")
	if err := database.CreateOwner(context.Background(), owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(context.Background(), member, false); err != nil {
		t.Fatal(err)
	}
	subjectHash, err := client.SubjectHash("mapped-member-subject")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateOIDCSubjectMapping(context.Background(), owner.UserID, member.UserID, subjectHash[:]); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	beginRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/auth/oidc/begin", strings.NewReader(`{"clientName":"Mapped Member Browser"}`))
	beginRequest.RemoteAddr = "127.0.0.1:42000"
	beginRequest.Header.Set("Origin", "http://127.0.0.1:8787")
	beginRecorder := httptest.NewRecorder()
	beginOIDCLogin(beginRecorder, beginRequest, directory, client)
	var beginPayload struct {
		AuthorizationURL string `json:"authorizationUrl"`
	}
	if beginRecorder.Code != http.StatusOK || json.Unmarshal(beginRecorder.Body.Bytes(), &beginPayload) != nil {
		t.Fatalf("begin status=%d body=%s", beginRecorder.Code, beginRecorder.Body.String())
	}
	authorizationURL, _ := url.Parse(beginPayload.AuthorizationURL)
	query := authorizationURL.Query()
	providerState.mu.Lock()
	providerState.nonce, providerState.challenge, providerState.subject = query.Get("nonce"), query.Get("code_challenge"), "mapped-member-subject"
	providerState.sid = "mapped-member-provider-session"
	providerState.mu.Unlock()
	callbackRequest := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/auth/oidc/callback?state="+url.QueryEscape(query.Get("state"))+"&code=valid-code", nil)
	callbackRequest.RemoteAddr = "127.0.0.1:42001"
	callbackRequest.AddCookie(cookieNamed(beginRecorder.Result().Cookies(), oidcTransactionCookieName))
	callbackRecorder := httptest.NewRecorder()
	auditUserID, auditOutcome := "", ""
	policyUserID := ""
	finishOIDCLoginWithPolicyResolver(callbackRecorder, callbackRequest, nil, directory, client, database, func(_ context.Context, userID string) (bool, func(), error) {
		policyUserID = userID
		return false, func() {}, nil
	}, nil,
		func(_ *http.Request, action, userID, outcome string) {
			if action != "auth.oidc_login" {
				t.Errorf("audit action=%q", action)
			}
			auditUserID, auditOutcome = userID, outcome
		})
	if callbackRecorder.Code != http.StatusSeeOther || callbackRecorder.Header().Get("Location") != "/?auth=oidc-success" || auditUserID != member.UserID || auditOutcome != "success" || policyUserID != member.UserID {
		t.Fatalf("callback status=%d location=%q audit=%q/%q policy=%q", callbackRecorder.Code, callbackRecorder.Header().Get("Location"), auditUserID, auditOutcome, policyUserID)
	}
	sessionCookie := cookieNamed(callbackRecorder.Result().Cookies(), sessionCookieName)
	if sessionCookie == nil {
		t.Fatal("mapped member callback did not issue a session cookie")
	}
	principal, ok := directory.Principal(sessionCookie.Value)
	if !ok || principal.UserID != member.UserID || principal.Role != "member" {
		t.Fatalf("cookie=%+v principal=%+v ok=%v", sessionCookie, principal, ok)
	}
	sessionHash := sha256.Sum256([]byte(provider.URL + "\x00sid\x00mapped-member-provider-session"))
	if revoked := directory.RevokeOIDCSessions(member.UserID, sessionHash); len(revoked) != 1 || revoked[0] != member.UserID || directory.Valid(sessionCookie.Value) {
		t.Fatalf("callback sid binding revoked=%v valid=%v", revoked, directory.Valid(sessionCookie.Value))
	}
}

func TestOIDCReauthenticationBindsFreshProviderProofToCurrentMappedSession(t *testing.T) {
	provider, providerState := newServerOIDCTestProvider(t)
	client, err := oidcauth.New(context.Background(), oidcauth.Config{
		Issuer: provider.URL, ClientID: "openfield-server-test", ClientSecret: "test-secret",
		RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback", AllowedSubject: "configured-owner", Name: "Example Identity",
	})
	if err != nil {
		t.Fatal(err)
	}
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("OIDC reauthentication owner password")
	member, _ := identity.DeriveCredential("user-oidc-reauth-member", "oidc.reauth", "OIDC Reauth Member", "member", "OIDC reauthentication member password")
	if err := database.CreateOwner(context.Background(), owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(context.Background(), member, false); err != nil {
		t.Fatal(err)
	}
	subjectHash, err := client.SubjectHash("mapped-reauth-subject")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateOIDCSubjectMapping(context.Background(), owner.UserID, member.UserID, subjectHash[:]); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := directory.AuthenticateUser(member.Username, "OIDC reauthentication member password", "127.0.0.1", "Member Browser")
	if err != nil {
		t.Fatal(err)
	}
	unauthenticatedRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/auth/oidc/reauth/begin", nil)
	unauthenticatedRequest.RemoteAddr = "127.0.0.1:42990"
	unauthenticatedRequest.Header.Set("Origin", "http://127.0.0.1:8787")
	unauthenticatedRecorder := httptest.NewRecorder()
	beginOIDCReauthentication(unauthenticatedRecorder, unauthenticatedRequest, directory, client)
	if unauthenticatedRecorder.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated begin status=%d", unauthenticatedRecorder.Code)
	}
	crossOriginRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/auth/oidc/reauth/begin", nil)
	crossOriginRequest.RemoteAddr = "127.0.0.1:42991"
	crossOriginRequest.Header.Set("Origin", "http://attacker.example")
	crossOriginRequest.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	crossOriginRecorder := httptest.NewRecorder()
	beginOIDCReauthentication(crossOriginRecorder, crossOriginRequest, directory, client)
	if crossOriginRecorder.Code != http.StatusForbidden {
		t.Fatalf("cross-origin begin status=%d", crossOriginRecorder.Code)
	}
	type transaction struct {
		cookie *http.Cookie
		query  url.Values
	}
	begin := func() transaction {
		request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/auth/oidc/reauth/begin", nil)
		request.RemoteAddr = "127.0.0.1:43000"
		request.Header.Set("Origin", "http://127.0.0.1:8787")
		request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		recorder := httptest.NewRecorder()
		beginOIDCReauthentication(recorder, request, directory, client)
		var payload struct {
			AuthorizationURL string `json:"authorizationUrl"`
		}
		if recorder.Code != http.StatusOK || json.Unmarshal(recorder.Body.Bytes(), &payload) != nil {
			t.Fatalf("begin status=%d body=%s", recorder.Code, recorder.Body.String())
		}
		authorizationURL, err := url.Parse(payload.AuthorizationURL)
		if err != nil {
			t.Fatal(err)
		}
		query := authorizationURL.Query()
		if query.Get("prompt") != "login" || query.Get("max_age") != "0" {
			t.Fatalf("reauthentication query=%v", query)
		}
		return transaction{cookie: cookieNamed(recorder.Result().Cookies(), oidcTransactionCookieName), query: query}
	}
	audits := make([]string, 0, 3)
	callback := func(item transaction, subject, sid string) *httptest.ResponseRecorder {
		authTime := time.Now().UTC()
		providerState.mu.Lock()
		providerState.nonce, providerState.challenge, providerState.subject, providerState.authTime = item.query.Get("nonce"), item.query.Get("code_challenge"), subject, &authTime
		providerState.sid = sid
		providerState.mu.Unlock()
		request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/auth/oidc/callback?state="+url.QueryEscape(item.query.Get("state"))+"&code=valid-code", nil)
		request.RemoteAddr = "127.0.0.1:43001"
		request.AddCookie(item.cookie) // Deliberately no SameSite=Strict login Cookie on the cross-site callback.
		recorder := httptest.NewRecorder()
		finishOIDCLoginWithPolicyResolver(recorder, request, nil, directory, client, database, nil, nil,
			func(_ *http.Request, action, userID, outcome string) {
				audits = append(audits, action+":"+userID+":"+outcome)
			})
		return recorder
	}

	mismatch := callback(begin(), "configured-owner", "")
	if mismatch.Header().Get("Location") != "/?auth=oidc-reauth-denied" || directory.RecentAuthentication(token, "127.0.0.1").Recent {
		t.Fatalf("mismatch status=%d location=%q recent=%+v", mismatch.Code, mismatch.Header().Get("Location"), directory.RecentAuthentication(token, "127.0.0.1"))
	}
	revoked := begin()
	success := callback(begin(), "mapped-reauth-subject", "reauth-provider-session")
	recent := directory.RecentAuthentication(token, "127.0.0.1")
	if success.Header().Get("Location") != "/?auth=oidc-reauth-success" || !recent.Recent || recent.Method != identity.AuthenticationMethodOIDC {
		t.Fatalf("success status=%d location=%q recent=%+v", success.Code, success.Header().Get("Location"), recent)
	}
	if cookieNamed(success.Result().Cookies(), sessionCookieName) != nil || !directory.Valid(token) {
		t.Fatalf("reauthentication issued/replaced session unexpectedly: cookies=%+v valid=%v", success.Result().Cookies(), directory.Valid(token))
	}
	reauthHash := sha256.Sum256([]byte(provider.URL + "\x00sid\x00reauth-provider-session"))
	if users := directory.RevokeOIDCSessions(member.UserID, reauthHash); len(users) != 1 || users[0] != member.UserID || directory.Valid(token) {
		t.Fatalf("reauth sid binding users=%v valid=%v", users, directory.Valid(token))
	}
	revokedResult := callback(revoked, "mapped-reauth-subject", "reauth-provider-session")
	if revokedResult.Header().Get("Location") != "/?auth=oidc-reauth-denied" {
		t.Fatalf("revoked callback status=%d location=%q", revokedResult.Code, revokedResult.Header().Get("Location"))
	}
	if len(audits) != 3 || audits[0] != "auth.oidc_reauthenticate:"+member.UserID+":denied" || audits[1] != "auth.oidc_reauthenticate:"+member.UserID+":success" || audits[2] != "auth.oidc_reauthenticate:"+member.UserID+":denied" {
		t.Fatalf("audits=%v", audits)
	}
}

func TestOIDCHandlersRejectCrossOriginInsecureReplayAndWrongSubject(t *testing.T) {
	provider, providerState := newServerOIDCTestProvider(t)
	client, err := oidcauth.New(context.Background(), oidcauth.Config{
		Issuer: provider.URL, ClientID: "openfield-server-test", RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback",
		AllowedSubject: "configured-owner", Name: "Example Identity",
	})
	if err != nil {
		t.Fatal(err)
	}
	manager := &fakeIdentity{enabled: true, token: "token"}
	request := httptest.NewRequest(http.MethodPost, "https://remote.example/api/v1/auth/oidc/begin", strings.NewReader(`{"clientName":"Browser"}`))
	request.RemoteAddr = "192.0.2.10:4000"
	request.Header.Set("Origin", "https://attacker.example")
	recorder := httptest.NewRecorder()
	beginOIDCLogin(recorder, request, manager, client)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("cross-origin status=%d", recorder.Code)
	}
	request = httptest.NewRequest(http.MethodPost, "http://remote.example/api/v1/auth/oidc/begin", strings.NewReader(`{"clientName":"Browser"}`))
	request.RemoteAddr = "192.0.2.10:4000"
	request.Header.Set("Origin", "http://remote.example")
	recorder = httptest.NewRecorder()
	beginOIDCLogin(recorder, request, manager, client)
	if recorder.Code != http.StatusUpgradeRequired {
		t.Fatalf("insecure status=%d", recorder.Code)
	}

	beginRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/auth/oidc/begin", strings.NewReader(`{"clientName":"Browser"}`))
	beginRequest.RemoteAddr = "127.0.0.1:4000"
	beginRequest.Header.Set("Origin", "http://127.0.0.1:8787")
	beginRecorder := httptest.NewRecorder()
	beginOIDCLogin(beginRecorder, beginRequest, manager, client)
	var payload struct {
		AuthorizationURL string `json:"authorizationUrl"`
	}
	_ = json.Unmarshal(beginRecorder.Body.Bytes(), &payload)
	authorizationURL, _ := url.Parse(payload.AuthorizationURL)
	transactionCookie := cookieNamed(beginRecorder.Result().Cookies(), oidcTransactionCookieName)
	query := authorizationURL.Query()
	providerState.mu.Lock()
	providerState.nonce, providerState.challenge, providerState.subject = query.Get("nonce"), query.Get("code_challenge"), "not-the-owner"
	providerState.mu.Unlock()

	callback := func(remote string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/auth/oidc/callback?state="+url.QueryEscape(query.Get("state"))+"&code=valid-code", nil)
		r.RemoteAddr = remote
		r.AddCookie(transactionCookie)
		w := httptest.NewRecorder()
		finishOIDCLogin(w, r, nil, manager, client, nil)
		return w
	}
	changedIP := callback("127.0.0.2:4000")
	if changedIP.Header().Get("Location") != "/?auth=oidc-denied" || manager.authCalls != 0 {
		t.Fatalf("changed IP status=%d location=%q calls=%d", changedIP.Code, changedIP.Header().Get("Location"), manager.authCalls)
	}
	replay := callback("127.0.0.1:4001")
	if replay.Header().Get("Location") != "/?auth=oidc-denied" || manager.authCalls != 0 {
		t.Fatalf("replay status=%d location=%q calls=%d", replay.Code, replay.Header().Get("Location"), manager.authCalls)
	}

	// Start a fresh transaction so the provider can return a correctly signed
	// token whose exact subject is nevertheless not the configured owner.
	beginRecorder = httptest.NewRecorder()
	beginRequest = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/auth/oidc/begin", strings.NewReader(`{"clientName":"Browser"}`))
	beginRequest.RemoteAddr = "127.0.0.1:4000"
	beginRequest.Header.Set("Origin", "http://127.0.0.1:8787")
	beginOIDCLogin(beginRecorder, beginRequest, manager, client)
	_ = json.Unmarshal(beginRecorder.Body.Bytes(), &payload)
	authorizationURL, _ = url.Parse(payload.AuthorizationURL)
	query = authorizationURL.Query()
	transactionCookie = cookieNamed(beginRecorder.Result().Cookies(), oidcTransactionCookieName)
	providerState.mu.Lock()
	providerState.nonce, providerState.challenge, providerState.subject = query.Get("nonce"), query.Get("code_challenge"), "not-the-owner"
	providerState.mu.Unlock()
	denied := callback("127.0.0.1:4001")
	if denied.Header().Get("Location") != "/?auth=oidc-denied" || manager.authCalls != 1 || cookieNamed(denied.Result().Cookies(), sessionCookieName) != nil {
		t.Fatalf("wrong subject status=%d location=%q calls=%d cookies=%v", denied.Code, denied.Header().Get("Location"), manager.authCalls, denied.Result().Cookies())
	}
}

func TestOIDCCallbackUsesSharedRateLimit(t *testing.T) {
	provider, _ := newServerOIDCTestProvider(t)
	client, err := oidcauth.New(context.Background(), oidcauth.Config{
		Issuer: provider.URL, ClientID: "openfield-server-test", RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback", AllowedSubject: "configured-owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	manager := &fakeIdentity{enabled: true, token: "token", authError: identity.ErrRateLimited}
	beginRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/auth/oidc/begin", strings.NewReader(`{"clientName":"Browser"}`))
	beginRequest.RemoteAddr = "127.0.0.1:5000"
	beginRequest.Header.Set("Origin", "http://127.0.0.1:8787")
	beginRecorder := httptest.NewRecorder()
	beginOIDCLogin(beginRecorder, beginRequest, manager, client)
	var payload struct {
		AuthorizationURL string `json:"authorizationUrl"`
	}
	_ = json.Unmarshal(beginRecorder.Body.Bytes(), &payload)
	authorizationURL, _ := url.Parse(payload.AuthorizationURL)
	callbackRequest := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/auth/oidc/callback?state="+url.QueryEscape(authorizationURL.Query().Get("state"))+"&code=unused", nil)
	callbackRequest.RemoteAddr = "127.0.0.1:5001"
	callbackRequest.AddCookie(cookieNamed(beginRecorder.Result().Cookies(), oidcTransactionCookieName))
	callbackRecorder := httptest.NewRecorder()
	finishOIDCLogin(callbackRecorder, callbackRequest, nil, manager, client, nil)
	if callbackRecorder.Header().Get("Location") != "/?auth=oidc-rate-limited" || callbackRecorder.Header().Get("Retry-After") != "300" {
		t.Fatalf("rate limit status=%d headers=%v", callbackRecorder.Code, callbackRecorder.Header())
	}
}

func cookieNamed(cookies []*http.Cookie, name string) *http.Cookie {
	for _, cookie := range cookies {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

func newServerOIDCTestProvider(t *testing.T) (*httptest.Server, *serverOIDCProviderState) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: privateKey}, (&jose.SignerOptions{}).WithHeader("kid", "server-test-key"))
	if err != nil {
		t.Fatal(err)
	}
	logoutSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: privateKey},
		(&jose.SignerOptions{}).WithHeader("kid", "server-test-key").WithType("logout+jwt"))
	if err != nil {
		t.Fatal(err)
	}
	state := &serverOIDCProviderState{logoutSigner: logoutSigner}
	var server *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize", "token_endpoint": server.URL + "/token",
			"jwks_uri": server.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"ES256"},
			"code_challenge_methods_supported": []string{"S256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []jose.JSONWebKey{{Key: &privateKey.PublicKey, KeyID: "server-test-key", Algorithm: string(jose.ES256), Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		state.mu.Lock()
		nonce, subject, sid, challenge, authenticationTime := state.nonce, state.subject, state.sid, state.challenge, state.authTime
		state.mu.Unlock()
		if r.Form.Get("code") != "valid-code" || oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != challenge {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		now := time.Now().UTC()
		extraClaims := map[string]any{"nonce": nonce}
		if sid != "" {
			extraClaims["sid"] = sid
		}
		if authenticationTime != nil {
			extraClaims["auth_time"] = authenticationTime.Unix()
		}
		raw, signErr := jwt.Signed(signer).Claims(jwt.Claims{
			Issuer: server.URL, Subject: subject, Audience: jwt.Audience{"openfield-server-test"},
			Expiry: jwt.NewNumericDate(now.Add(10 * time.Minute)), IssuedAt: jwt.NewNumericDate(now),
		}).Claims(extraClaims).Serialize()
		if signErr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "unused", "token_type": "Bearer", "expires_in": 600, "id_token": raw})
	})
	server = httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server, state
}
