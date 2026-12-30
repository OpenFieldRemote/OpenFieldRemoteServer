package oidcauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

func TestConfigValidationRequiresExactSecureCallback(t *testing.T) {
	valid := Config{Issuer: "https://id.example/tenant", ClientID: "openfield", RedirectURL: "https://remote.example/api/v1/auth/oidc/callback", AllowedSubject: "owner-123", Name: "公司 SSO"}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	loopback := valid
	loopback.Issuer = "http://127.0.0.1:9000"
	loopback.RedirectURL = "http://localhost:8787/api/v1/auth/oidc/callback"
	if err := loopback.Validate(); err != nil {
		t.Fatal(err)
	}
	tests := []Config{
		{Issuer: valid.Issuer},
		{AssurancePolicy: AssurancePolicy{RequiredAMRValues: []string{"mfa"}}},
		withConfig(valid, func(c *Config) { c.Issuer = "http://id.example" }),
		withConfig(valid, func(c *Config) { c.RedirectURL = "http://remote.example/api/v1/auth/oidc/callback" }),
		withConfig(valid, func(c *Config) { c.RedirectURL = "https://remote.example/wrong" }),
		withConfig(valid, func(c *Config) { c.RedirectURL += "?next=/" }),
		withConfig(valid, func(c *Config) { c.AllowedSubject = " owner-123" }),
		withConfig(valid, func(c *Config) { c.AllowedSubject = "owner\n123" }),
		withConfig(valid, func(c *Config) { c.Name = "Company\nSSO" }),
		withConfig(valid, func(c *Config) { c.AssurancePolicy.AllowedACRValues = []string{"duplicate", "duplicate"} }),
	}
	for index, item := range tests {
		if err := item.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("case %d err=%v", index, err)
		}
	}
	if (Config{}).Enabled() || (Config{}).Validate() != nil {
		t.Fatal("empty OIDC configuration must remain disabled")
	}
}

func TestDiscoveryRequiresSecureEndpointsAndAdvertisedS256(t *testing.T) {
	newMetadataServer := func(mutate func(map[string]any)) *httptest.Server {
		var server *httptest.Server
		server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			metadata := map[string]any{
				"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize", "token_endpoint": server.URL + "/token",
				"jwks_uri": server.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"ES256"},
				"code_challenge_methods_supported": []string{"S256"},
			}
			mutate(metadata)
			writeProviderJSON(t, w, metadata)
		}))
		t.Cleanup(server.Close)
		return server
	}
	for _, test := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "insecure authorization endpoint", mutate: func(metadata map[string]any) { metadata["authorization_endpoint"] = "http://id.example/authorize" }},
		{name: "PKCE S256 not advertised", mutate: func(metadata map[string]any) { metadata["code_challenge_methods_supported"] = []string{"plain"} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := newMetadataServer(test.mutate)
			_, err := newClient(context.Background(), Config{
				Issuer: server.URL, ClientID: "openfield", RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback", AllowedSubject: "owner",
			}, server.Client(), time.Now)
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func withConfig(config Config, mutate func(*Config)) Config {
	mutate(&config)
	return config
}

type testProviderState struct {
	mu              sync.Mutex
	nonce           string
	subject         string
	issuedAt        time.Time
	authTime        *time.Time
	assuranceClaims map[string]any
	codeChallenge   string
	verifierSeen    string
	privateKey      *ecdsa.PrivateKey
	logoutSigner    jose.Signer
}

func TestParseAssurancePolicyIsStrictBoundedAndDoesNotEchoValues(t *testing.T) {
	policy, err := ParseAssurancePolicy(`["urn:example:aal2","urn:example:aal3"]`, `["pwd","mfa"]`)
	if err != nil || !policy.Enabled() || len(policy.AllowedACRValues) != 2 || len(policy.RequiredAMRValues) != 2 {
		t.Fatalf("policy=%+v err=%v", policy, err)
	}
	secretValue := "secret-provider-taxonomy"
	bad := []struct {
		acr string
		amr string
	}{
		{acr: `[]`},
		{acr: `null`},
		{acr: `{"value":"aal2"}`},
		{acr: `["duplicate","duplicate"]`},
		{acr: `["contains space"]`},
		{acr: `["line\nbreak"]`},
		{acr: `["` + secretValue + `"] {}`},
		{amr: `["pwd",7]`},
	}
	for index, item := range bad {
		_, err := ParseAssurancePolicy(item.acr, item.amr)
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("case %d err=%v", index, err)
		}
		if strings.Contains(err.Error(), secretValue) {
			t.Fatalf("case %d leaked policy value: %v", index, err)
		}
	}
	tooMany := make([]string, maximumAssuranceList+1)
	for index := range tooMany {
		tooMany[index] = fmt.Sprintf("method-%d", index)
	}
	rawTooMany, _ := json.Marshal(tooMany)
	if _, err := ParseAssurancePolicy("", string(rawTooMany)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("oversized list err=%v", err)
	}
	tooLong := strings.Repeat("a", maximumAssuranceBytes+1)
	if _, err := ParseAssurancePolicy(`[`+strconv.Quote(tooLong)+`]`, ""); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("oversized value err=%v", err)
	}
	if policy, err := ParseAssurancePolicy("", ""); err != nil || policy.Enabled() {
		t.Fatalf("empty policy=%+v err=%v", policy, err)
	}
}

func TestAssurancePolicyRequestsAndEnforcesSignedClaims(t *testing.T) {
	now := time.Date(2026, 7, 24, 8, 0, 0, 0, time.UTC)
	provider, state := newTestProvider(t, now)
	policy := AssurancePolicy{AllowedACRValues: []string{"urn:example:aal2", "urn:example:aal3"}, RequiredAMRValues: []string{"pwd", "mfa"}}
	client, err := newClient(context.Background(), Config{
		Issuer: provider.URL, ClientID: "openfield-test", RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback", AllowedSubject: "owner-subject",
		AssurancePolicy: policy,
	}, provider.Client(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if !client.AssurancePolicyConfigured() {
		t.Fatal("assurance policy must be reported as configured")
	}
	policy.AllowedACRValues[0] = "mutated-after-client-construction"
	policy.RequiredAMRValues[0] = "mutated-after-client-construction"
	verify := func(purpose Purpose, claims map[string]any) error {
		var begin BeginResult
		var beginErr error
		if purpose == PurposeReauthentication {
			begin, beginErr = client.BeginReauthentication("192.0.2.30", "opaque-session", "owner")
		} else {
			begin, beginErr = client.Begin("192.0.2.30", "Browser")
		}
		if beginErr != nil {
			t.Fatal(beginErr)
		}
		authorizationURL, parseErr := url.Parse(begin.AuthorizationURL)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		query := authorizationURL.Query()
		if query.Get("acr_values") != "urn:example:aal2 urn:example:aal3" {
			t.Fatalf("purpose=%q acr_values=%q", purpose, query.Get("acr_values"))
		}
		state.mu.Lock()
		state.nonce, state.subject, state.issuedAt, state.codeChallenge = query.Get("nonce"), "owner-subject", now, query.Get("code_challenge")
		state.assuranceClaims = claims
		if purpose == PurposeReauthentication {
			fresh := now
			state.authTime = &fresh
		} else {
			state.authTime = nil
		}
		state.mu.Unlock()
		attempt, consumeErr := client.Consume(query.Get("state"), begin.BrowserToken, "192.0.2.30")
		if consumeErr != nil {
			t.Fatal(consumeErr)
		}
		_, verifyErr := client.VerifyIdentity(context.Background(), attempt, "valid-code")
		return verifyErr
	}
	for _, purpose := range []Purpose{PurposeLogin, PurposeReauthentication} {
		if err := verify(purpose, map[string]any{"acr": "urn:example:aal3", "amr": []string{"mfa", "hwk", "pwd"}}); err != nil {
			t.Fatalf("purpose=%q valid claims err=%v", purpose, err)
		}
	}
	denied := []map[string]any{
		{"amr": []string{"pwd", "mfa"}},
		{"acr": "urn:example:aal1", "amr": []string{"pwd", "mfa"}},
		{"acr": []string{"urn:example:aal2"}, "amr": []string{"pwd", "mfa"}},
		{"acr": "urn:example:aal2"},
		{"acr": "urn:example:aal2", "amr": []string{"pwd"}},
		{"acr": "urn:example:aal2", "amr": "pwd mfa"},
		{"acr": "urn:example:aal2", "amr": []string{"pwd", "mfa", "mfa"}},
		{"acr": "urn:example:aal2", "amr": []string{"pwd", "mfa", "bad method"}},
	}
	for index, claims := range denied {
		err := verify(PurposeLogin, claims)
		if !errors.Is(err, ErrAssurancePolicyDenied) || err.Error() != ErrAssurancePolicyDenied.Error() {
			t.Fatalf("case %d err=%v", index, err)
		}
	}
}

func TestAuthorizationCodePKCENonceAndSubjectFlow(t *testing.T) {
	now := time.Date(2026, 7, 20, 8, 0, 0, 0, time.UTC)
	provider, state := newTestProvider(t, now)
	config := Config{
		Issuer: provider.URL, ClientID: "openfield-test", ClientSecret: "test-secret",
		RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback", AllowedSubject: "owner-subject", Name: "Test SSO",
	}
	client, err := newClient(context.Background(), config, provider.Client(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	begin, err := client.Begin("192.0.2.10", "Safari · macOS")
	if err != nil {
		t.Fatal(err)
	}
	authorizationURL, err := url.Parse(begin.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	query := authorizationURL.Query()
	if query.Get("response_type") != "code" || query.Get("scope") != "openid" || query.Get("code_challenge_method") != "S256" || query.Get("state") == "" || query.Get("nonce") == "" || query.Get("acr_values") != "" {
		t.Fatalf("authorization query=%v", query)
	}
	state.mu.Lock()
	state.nonce = query.Get("nonce")
	state.subject = "owner-subject"
	state.issuedAt = now
	state.codeChallenge = query.Get("code_challenge")
	state.mu.Unlock()
	attempt, err := client.Consume(query.Get("state"), begin.BrowserToken, "192.0.2.10")
	if err != nil || attempt.ClientName() != "Safari · macOS" || attempt.Purpose() != PurposeLogin {
		t.Fatalf("attempt=%+v err=%v", attempt, err)
	}
	if _, _, bound := attempt.ReauthenticationBinding(); bound {
		t.Fatal("login attempt unexpectedly carries a reauthentication binding")
	}
	if err := verifyOwner(client, attempt); err != nil {
		t.Fatal(err)
	}
	state.mu.Lock()
	verifierSeen, challenge := state.verifierSeen, state.codeChallenge
	state.mu.Unlock()
	if verifierSeen == "" || oauth2.S256ChallengeFromVerifier(verifierSeen) != challenge {
		t.Fatalf("PKCE verifier=%q challenge=%q", verifierSeen, challenge)
	}
	if _, err := client.Consume(query.Get("state"), begin.BrowserToken, "192.0.2.10"); !errors.Is(err, ErrTransactionInvalid) {
		t.Fatalf("replayed transaction err=%v", err)
	}
}

func TestVerifyIdentityReturnsOnlyIssuerScopedSubjectDigest(t *testing.T) {
	now := time.Date(2026, 7, 20, 8, 0, 0, 0, time.UTC)
	provider, state := newTestProvider(t, now)
	client, err := newClient(context.Background(), Config{
		Issuer: provider.URL, ClientID: "openfield-test", RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback", AllowedSubject: "owner-subject",
	}, provider.Client(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	begin, err := client.Begin("192.0.2.11", "Member Browser")
	if err != nil {
		t.Fatal(err)
	}
	authorizationURL, _ := url.Parse(begin.AuthorizationURL)
	query := authorizationURL.Query()
	state.mu.Lock()
	state.nonce, state.subject, state.issuedAt, state.codeChallenge = query.Get("nonce"), "member-stable-subject", now, query.Get("code_challenge")
	state.assuranceClaims = map[string]any{"sid": "provider-session-one"}
	state.mu.Unlock()
	attempt, err := client.Consume(query.Get("state"), begin.BrowserToken, "192.0.2.11")
	if err != nil {
		t.Fatal(err)
	}
	verified, err := client.VerifyIdentity(context.Background(), attempt, "valid-code")
	if err != nil || verified.LegacyOwner {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	expected, err := client.SubjectHash("member-stable-subject")
	if err != nil || verified.SubjectHash != expected {
		t.Fatalf("subject hash=%x expected=%x err=%v", verified.SubjectHash, expected, err)
	}
	if !verified.HasSession || verified.SessionHash != client.oidcSessionHash("provider-session-one") {
		t.Fatalf("session binding=%x present=%v", verified.SessionHash, verified.HasSession)
	}
	if _, err := client.SubjectHash(" member-stable-subject "); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("whitespace subject err=%v", err)
	}
	if client.IsLegacyOwnerSubject("member-stable-subject") || !client.IsLegacyOwnerSubject("owner-subject") {
		t.Fatal("legacy owner subject comparison is not exact")
	}
	badBegin, err := client.Begin("192.0.2.12", "Bad SID Browser")
	if err != nil {
		t.Fatal(err)
	}
	badURL, _ := url.Parse(badBegin.AuthorizationURL)
	badQuery := badURL.Query()
	state.mu.Lock()
	state.nonce, state.subject, state.issuedAt, state.codeChallenge = badQuery.Get("nonce"), "member-stable-subject", now, badQuery.Get("code_challenge")
	state.assuranceClaims = map[string]any{"sid": "invalid sid"}
	state.mu.Unlock()
	badAttempt, err := client.Consume(badQuery.Get("state"), badBegin.BrowserToken, "192.0.2.12")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.VerifyIdentity(context.Background(), badAttempt, "valid-code"); !errors.Is(err, ErrIDTokenInvalid) {
		t.Fatalf("invalid sid err=%v", err)
	}
}

func TestReauthenticationRequiresFreshAuthenticationTimeAndKeepsBindingServerSide(t *testing.T) {
	now := time.Date(2026, 7, 20, 8, 0, 0, 0, time.UTC)
	provider, state := newTestProvider(t, now)
	client, err := newClient(context.Background(), Config{
		Issuer: provider.URL, ClientID: "openfield-test", RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback", AllowedSubject: "owner-subject",
	}, provider.Client(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	verify := func(authenticationTime *time.Time) error {
		begin, err := client.BeginReauthentication("192.0.2.20", "opaque-session-token", "owner")
		if err != nil {
			t.Fatal(err)
		}
		authorizationURL, err := url.Parse(begin.AuthorizationURL)
		if err != nil {
			t.Fatal(err)
		}
		query := authorizationURL.Query()
		if query.Get("prompt") != "login" || query.Get("max_age") != "0" || query.Get("state") == "" || query.Get("nonce") == "" {
			t.Fatalf("reauthentication authorization query=%v", query)
		}
		if strings.Contains(begin.AuthorizationURL, "opaque-session-token") || strings.Contains(begin.AuthorizationURL, "owner") {
			t.Fatal("server-side reauthentication binding leaked into authorization URL")
		}
		state.mu.Lock()
		state.nonce, state.subject, state.issuedAt, state.authTime, state.codeChallenge = query.Get("nonce"), "owner-subject", now, authenticationTime, query.Get("code_challenge")
		state.mu.Unlock()
		attempt, err := client.Consume(query.Get("state"), begin.BrowserToken, "192.0.2.20")
		if err != nil || attempt.Purpose() != PurposeReauthentication {
			t.Fatalf("attempt purpose=%q err=%v", attempt.Purpose(), err)
		}
		token, userID, bound := attempt.ReauthenticationBinding()
		if !bound || token != "opaque-session-token" || userID != "owner" {
			t.Fatalf("binding token=%q user=%q bound=%v", token, userID, bound)
		}
		_, err = client.VerifyIdentity(context.Background(), attempt, "valid-code")
		return err
	}
	fresh := now
	if err := verify(&fresh); err != nil {
		t.Fatalf("fresh auth_time err=%v", err)
	}
	if err := verify(nil); !errors.Is(err, ErrAuthenticationTimeInvalid) {
		t.Fatalf("missing auth_time err=%v", err)
	}
	stale := now.Add(-authTimePastLeeway - time.Second)
	if err := verify(&stale); !errors.Is(err, ErrAuthenticationTimeInvalid) {
		t.Fatalf("stale auth_time err=%v", err)
	}
	future := now.Add(issuedAtFutureLeeway + time.Second)
	if err := verify(&future); !errors.Is(err, ErrAuthenticationTimeInvalid) {
		t.Fatalf("future auth_time err=%v", err)
	}
	if _, err := client.BeginReauthentication("192.0.2.20", "", "owner"); !errors.Is(err, ErrTransactionInvalid) {
		t.Fatalf("empty session binding err=%v", err)
	}
}

func TestTransactionBindingAndVerificationFailures(t *testing.T) {
	now := time.Date(2026, 7, 20, 8, 0, 0, 0, time.UTC)
	provider, state := newTestProvider(t, now)
	client, err := newClient(context.Background(), Config{
		Issuer: provider.URL, ClientID: "openfield-test", RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback", AllowedSubject: "owner-subject",
	}, provider.Client(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	begin, _ := client.Begin("192.0.2.10", "Browser")
	authorizationURL, _ := url.Parse(begin.AuthorizationURL)
	if _, err := client.Consume(authorizationURL.Query().Get("state"), "wrong-browser", "192.0.2.10"); !errors.Is(err, ErrTransactionInvalid) {
		t.Fatalf("wrong browser err=%v", err)
	}
	if _, err := client.Consume(authorizationURL.Query().Get("state"), begin.BrowserToken, "192.0.2.10"); !errors.Is(err, ErrTransactionInvalid) {
		t.Fatalf("wrong browser did not burn state: %v", err)
	}

	begin, _ = client.Begin("192.0.2.10", "Browser")
	authorizationURL, _ = url.Parse(begin.AuthorizationURL)
	if _, err := client.Consume(authorizationURL.Query().Get("state"), begin.BrowserToken, "198.51.100.4"); !errors.Is(err, ErrTransactionInvalid) {
		t.Fatalf("changed remote IP err=%v", err)
	}

	verify := func(subject, nonce string, issuedAt time.Time) error {
		begin, beginErr := client.Begin("192.0.2.10", "Browser")
		if beginErr != nil {
			t.Fatal(beginErr)
		}
		authorizationURL, _ := url.Parse(begin.AuthorizationURL)
		query := authorizationURL.Query()
		state.mu.Lock()
		state.subject, state.issuedAt, state.codeChallenge = subject, issuedAt, query.Get("code_challenge")
		if nonce == "expected" {
			state.nonce = query.Get("nonce")
		} else {
			state.nonce = nonce
		}
		state.mu.Unlock()
		attempt, consumeErr := client.Consume(query.Get("state"), begin.BrowserToken, "192.0.2.10")
		if consumeErr != nil {
			t.Fatal(consumeErr)
		}
		return verifyOwner(client, attempt)
	}
	if err := verify("other-subject", "expected", now); !errors.Is(err, ErrSubjectDenied) {
		t.Fatalf("subject err=%v", err)
	}
	if err := verify("owner-subject", "wrong-nonce", now); !errors.Is(err, ErrNonceMismatch) {
		t.Fatalf("nonce err=%v", err)
	}
	if err := verify("owner-subject", "expected", now.Add(6*time.Minute)); !errors.Is(err, ErrIssuedAtInvalid) {
		t.Fatalf("issued-at err=%v", err)
	}
	if err := verify("owner-subject", "expected", time.Time{}); !errors.Is(err, ErrIssuedAtInvalid) {
		t.Fatalf("missing issued-at err=%v", err)
	}
}

func TestTransactionsExpireAndAreBoundedPerRemote(t *testing.T) {
	now := time.Date(2026, 7, 20, 8, 0, 0, 0, time.UTC)
	provider, _ := newTestProvider(t, now)
	client, err := newClient(context.Background(), Config{
		Issuer: provider.URL, ClientID: "openfield-test", RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback", AllowedSubject: "owner",
	}, provider.Client(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	first, err := client.Begin("192.0.2.10", "Browser")
	if err != nil {
		t.Fatal(err)
	}
	firstURL, _ := url.Parse(first.AuthorizationURL)
	for index := 1; index < maximumPerRemote; index++ {
		if _, err := client.Begin("192.0.2.10", "Browser"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := client.Begin("192.0.2.10", "Browser"); !errors.Is(err, ErrTooManyTransactions) {
		t.Fatalf("per-remote limit err=%v", err)
	}
	now = now.Add(transactionTTL)
	if _, err := client.Consume(firstURL.Query().Get("state"), first.BrowserToken, "192.0.2.10"); !errors.Is(err, ErrTransactionInvalid) {
		t.Fatalf("expired transaction err=%v", err)
	}
	if _, err := client.Begin("192.0.2.10", "Browser"); err != nil {
		t.Fatalf("expired transactions were not purged: %v", err)
	}
}

func TestBackchannelLogoutValidatesSubjectEventLifetimeAndReplay(t *testing.T) {
	now := time.Date(2026, 7, 27, 9, 0, 0, 0, time.UTC)
	provider, state := newTestProvider(t, now)
	client, err := newClient(context.Background(), Config{
		Issuer: provider.URL, ClientID: "openfield-test", RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback", AllowedSubject: "owner-subject",
	}, provider.Client(), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	valid := signBackchannelLogoutToken(t, state.logoutSigner, provider.URL, "openfield-test", "member-subject", "logout-1", now, nil)
	verified, err := client.VerifyBackchannelLogout(context.Background(), valid)
	if err != nil || verified.LegacyOwner {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	expected, _ := client.SubjectHash("member-subject")
	if verified.SubjectHash != expected {
		t.Fatalf("subject hash=%x expected=%x", verified.SubjectHash, expected)
	}
	if _, err := client.VerifyBackchannelLogout(context.Background(), valid); !errors.Is(err, ErrLogoutTokenReplay) {
		t.Fatalf("replay err=%v", err)
	}
	client.ReleaseBackchannelLogout(verified)
	if _, err := client.VerifyBackchannelLogout(context.Background(), valid); err != nil {
		t.Fatalf("released reservation err=%v", err)
	}
	owner := signBackchannelLogoutToken(t, state.logoutSigner, provider.URL, "openfield-test", "owner-subject", "logout-owner", now, map[string]any{"sid": "provider-session"})
	ownerVerified, err := client.VerifyBackchannelLogout(context.Background(), owner)
	if err != nil || !ownerVerified.LegacyOwner || !ownerVerified.HasSubject || !ownerVerified.HasSession || ownerVerified.SessionHash != client.oidcSessionHash("provider-session") {
		t.Fatalf("owner verified=%+v err=%v", ownerVerified, err)
	}
	sidOnly := signBackchannelLogoutToken(t, state.logoutSigner, provider.URL, "openfield-test", "", "sid-only", now, map[string]any{"sid": "upstream-session"})
	sidVerified, err := client.VerifyBackchannelLogout(context.Background(), sidOnly)
	if err != nil || sidVerified.HasSubject || !sidVerified.HasSession || sidVerified.LegacyOwner {
		t.Fatalf("sid-only verified=%+v err=%v", sidVerified, err)
	}

	type testCase struct {
		name     string
		issuer   string
		audience string
		subject  string
		jti      string
		issuedAt time.Time
		expiry   time.Time
		extra    map[string]any
		signer   jose.Signer
	}
	wrongTypeSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: state.privateKey},
		(&jose.SignerOptions{}).WithHeader("kid", "test-key").WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []testCase{
		{name: "wrong issuer", issuer: provider.URL + "/other", audience: "openfield-test", subject: "member", jti: "bad-issuer"},
		{name: "wrong audience", issuer: provider.URL, audience: "other-client", subject: "member", jti: "bad-aud"},
		{name: "missing subject and sid", issuer: provider.URL, audience: "openfield-test", jti: "missing-target"},
		{name: "sid whitespace", issuer: provider.URL, audience: "openfield-test", jti: "bad-sid", extra: map[string]any{"sid": "bad sid"}},
		{name: "missing jti", issuer: provider.URL, audience: "openfield-test", subject: "member"},
		{name: "jti whitespace", issuer: provider.URL, audience: "openfield-test", subject: "member", jti: "bad jti"},
		{name: "nonce prohibited", issuer: provider.URL, audience: "openfield-test", subject: "member", jti: "has-nonce", extra: map[string]any{"nonce": "not-allowed"}},
		{name: "missing event", issuer: provider.URL, audience: "openfield-test", subject: "member", jti: "no-event", extra: map[string]any{"events": map[string]any{}}},
		{name: "event not object", issuer: provider.URL, audience: "openfield-test", subject: "member", jti: "event-scalar", extra: map[string]any{"events": map[string]any{backchannelLogoutEvent: true}}},
		{name: "future issued at", issuer: provider.URL, audience: "openfield-test", subject: "member", jti: "future-iat", issuedAt: now.Add(logoutTokenClockLeeway + time.Second), expiry: now.Add(time.Minute)},
		{name: "excessive lifetime", issuer: provider.URL, audience: "openfield-test", subject: "member", jti: "long-lived", expiry: now.Add(maximumLogoutTokenLifetime + time.Second)},
		{name: "wrong typ", issuer: provider.URL, audience: "openfield-test", subject: "member", jti: "wrong-typ", signer: wrongTypeSigner},
	}
	for _, item := range cases {
		t.Run(item.name, func(t *testing.T) {
			issuedAt, expiry := item.issuedAt, item.expiry
			if issuedAt.IsZero() {
				issuedAt = now
			}
			if expiry.IsZero() {
				expiry = now.Add(time.Minute)
			}
			signer := item.signer
			if signer == nil {
				signer = state.logoutSigner
			}
			raw := signBackchannelLogoutTokenAt(t, signer, item.issuer, item.audience, item.subject, item.jti, issuedAt, expiry, item.extra)
			if _, err := client.VerifyBackchannelLogout(context.Background(), raw); !errors.Is(err, ErrLogoutTokenInvalid) || err.Error() != ErrLogoutTokenInvalid.Error() {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func signBackchannelLogoutToken(t *testing.T, signer jose.Signer, issuer, audience, subject, jti string, now time.Time, extra map[string]any) string {
	t.Helper()
	return signBackchannelLogoutTokenAt(t, signer, issuer, audience, subject, jti, now, now.Add(time.Minute), extra)
}

func signBackchannelLogoutTokenAt(t *testing.T, signer jose.Signer, issuer, audience, subject, jti string, issuedAt, expiry time.Time, extra map[string]any) string {
	t.Helper()
	claims := jwt.Claims{
		Issuer: issuer, Subject: subject, Audience: jwt.Audience{audience}, ID: jti,
		IssuedAt: jwt.NewNumericDate(issuedAt), Expiry: jwt.NewNumericDate(expiry),
	}
	events := map[string]any{backchannelLogoutEvent: map[string]any{}}
	additional := map[string]any{"events": events}
	for key, value := range extra {
		additional[key] = value
	}
	raw, err := jwt.Signed(signer).Claims(claims).Claims(additional).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func newTestProvider(t *testing.T, now time.Time) (*httptest.Server, *testProviderState) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: privateKey}, (&jose.SignerOptions{}).WithHeader("kid", "test-key"))
	if err != nil {
		t.Fatal(err)
	}
	logoutSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: privateKey},
		(&jose.SignerOptions{}).WithHeader("kid", "test-key").WithType("logout+jwt"))
	if err != nil {
		t.Fatal(err)
	}
	state := &testProviderState{issuedAt: now, subject: "owner-subject", privateKey: privateKey, logoutSigner: logoutSigner}
	var server *httptest.Server
	handler := http.NewServeMux()
	handler.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeProviderJSON(t, w, map[string]any{
			"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize", "token_endpoint": server.URL + "/token",
			"jwks_uri": server.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"ES256"},
			"code_challenge_methods_supported": []string{"S256"},
		})
	})
	handler.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		writeProviderJSON(t, w, map[string]any{"keys": []jose.JSONWebKey{{Key: &privateKey.PublicKey, KeyID: "test-key", Algorithm: string(jose.ES256), Use: "sig"}}})
	})
	handler.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Form.Get("code") != "valid-code" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		state.mu.Lock()
		nonce, subject, issuedAt, authenticationTime, challenge := state.nonce, state.subject, state.issuedAt, state.authTime, state.codeChallenge
		assuranceClaims := make(map[string]any, len(state.assuranceClaims))
		for key, value := range state.assuranceClaims {
			assuranceClaims[key] = value
		}
		state.verifierSeen = r.Form.Get("code_verifier")
		verifier := state.verifierSeen
		state.mu.Unlock()
		if verifier == "" || oauth2.S256ChallengeFromVerifier(verifier) != challenge {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		claims := jwt.Claims{
			Issuer: server.URL, Subject: subject, Audience: jwt.Audience{"openfield-test"},
			// go-oidc validates exp against the process wall clock, while the
			// injected clock below intentionally keeps iat/auth_time scenarios
			// deterministic. Keep the provider token live for the actual test run.
			Expiry: jwt.NewNumericDate(time.Now().Add(10 * time.Minute)),
		}
		if !issuedAt.IsZero() {
			claims.IssuedAt = jwt.NewNumericDate(issuedAt)
		}
		extraClaims := map[string]any{"nonce": nonce}
		if authenticationTime != nil {
			extraClaims["auth_time"] = authenticationTime.Unix()
		}
		for key, value := range assuranceClaims {
			extraClaims[key] = value
		}
		rawIDToken, err := jwt.Signed(signer).Claims(claims).Claims(extraClaims).Serialize()
		if err != nil {
			t.Errorf("sign ID token: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		writeProviderJSON(t, w, map[string]any{"access_token": "unused", "token_type": "Bearer", "expires_in": 600, "id_token": rawIDToken})
	})
	server = httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server, state
}

func writeProviderJSON(t *testing.T, w http.ResponseWriter, value any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(value); err != nil && !strings.Contains(err.Error(), "closed") {
		t.Errorf("encode provider response: %v", err)
	}
}

func verifyOwner(client *Client, attempt Attempt) error {
	identity, err := client.VerifyIdentity(context.Background(), attempt, "valid-code")
	if err != nil {
		return err
	}
	if !identity.LegacyOwner {
		return ErrSubjectDenied
	}
	return nil
}
