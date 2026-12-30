// Package oidcauth implements the optional OpenID Connect login flow.
// It deliberately issues no application session itself: a verified OIDC
// identity is handed to the local identity manager so password, Passkey,
// recovery-code, and OIDC logins share the same bounded session policy.
package oidcauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	transactionTTL               = 5 * time.Minute
	maximumTransactions          = 256
	maximumPerRemote             = 8
	providerHTTPTimeout          = 10 * time.Second
	callbackPath                 = "/api/v1/auth/oidc/callback"
	maximumSubjectBytes          = 512
	maximumDisplayRunes          = 60
	maximumAssuranceList         = 16
	maximumAssuranceBytes        = 128
	maximumAssuranceJSON         = 4096
	issuedAtFutureLeeway         = 5 * time.Minute
	authTimePastLeeway           = time.Minute
	maximumLogoutTokenBytes      = 32 * 1024
	maximumLogoutIdentifierBytes = 512
	maximumLogoutTokenLifetime   = 5 * time.Minute
	logoutTokenClockLeeway       = 30 * time.Second
	maximumLogoutTokenReplays    = 4096
	backchannelLogoutEvent       = "http://schemas.openid.net/event/backchannel-logout"
)

var (
	ErrDisabled                  = errors.New("OIDC is not configured")
	ErrInvalidConfig             = errors.New("invalid OIDC configuration")
	ErrTransactionInvalid        = errors.New("OIDC transaction is invalid, expired, or already used")
	ErrTooManyTransactions       = errors.New("too many active OIDC transactions")
	ErrTokenExchange             = errors.New("OIDC token exchange failed")
	ErrMissingIDToken            = errors.New("OIDC token response did not contain an ID token")
	ErrIDTokenInvalid            = errors.New("OIDC ID token validation failed")
	ErrNonceMismatch             = errors.New("OIDC nonce did not match")
	ErrIssuedAtInvalid           = errors.New("OIDC issued-at claim is invalid")
	ErrAuthenticationTimeInvalid = errors.New("OIDC authentication-time claim is invalid")
	ErrAssurancePolicyDenied     = errors.New("OIDC assurance policy was not satisfied")
	ErrSubjectDenied             = errors.New("OIDC subject has no permitted local mapping")
	ErrLogoutTokenInvalid        = errors.New("OIDC back-channel logout token validation failed")
	ErrLogoutTokenReplay         = errors.New("OIDC back-channel logout token was already used")
)

// Purpose is server-owned transaction context. It is never selected from a
// callback parameter, so a browser cannot turn a login into a step-up (or the
// reverse) by editing the redirect URL.
type Purpose string

const (
	PurposeLogin            Purpose = "login"
	PurposeReauthentication Purpose = "reauthentication"
)

// Config contains operator-provided OIDC settings. AllowedSubject remains an
// exact, case-sensitive owner fallback; additional subjects are explicitly
// digest-mapped to existing local users. No email, domain, or group fallback
// is used.
type Config struct {
	Issuer          string
	ClientID        string
	ClientSecret    string
	RedirectURL     string
	AllowedSubject  string
	Name            string
	AssurancePolicy AssurancePolicy
}

// AssurancePolicy is an optional deployment-owned gate over signed ID Token
// claims. ACR is an exact, case-sensitive any-of list; AMR is an exact,
// case-sensitive all-of list. Values are never returned by VerifiedIdentity.
type AssurancePolicy struct {
	AllowedACRValues  []string
	RequiredAMRValues []string
}

// ParseAssurancePolicy parses the two deployment environment values as strict
// JSON string arrays. An explicitly supplied empty array is rejected so a
// misspelled or ineffective policy cannot silently disable itself.
func ParseAssurancePolicy(allowedACRJSON, requiredAMRJSON string) (AssurancePolicy, error) {
	allowedACR, err := parseAssuranceValues(allowedACRJSON, "allowed ACR")
	if err != nil {
		return AssurancePolicy{}, err
	}
	requiredAMR, err := parseAssuranceValues(requiredAMRJSON, "required AMR")
	if err != nil {
		return AssurancePolicy{}, err
	}
	return AssurancePolicy{AllowedACRValues: allowedACR, RequiredAMRValues: requiredAMR}, nil
}

func parseAssuranceValues(raw, label string) ([]string, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > maximumAssuranceJSON {
		return nil, fmt.Errorf("%w: %s policy JSON is too large", ErrInvalidConfig, label)
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	var values []string
	if err := decoder.Decode(&values); err != nil || values == nil {
		return nil, fmt.Errorf("%w: %s policy must be one JSON string array", ErrInvalidConfig, label)
	}
	if err := ensureJSONEOF(decoder); err != nil {
		return nil, fmt.Errorf("%w: %s policy must contain one JSON value", ErrInvalidConfig, label)
	}
	if len(values) == 0 {
		return nil, fmt.Errorf("%w: supplied %s policy must not be empty", ErrInvalidConfig, label)
	}
	if err := validateAssuranceValues(values); err != nil {
		return nil, fmt.Errorf("%w: invalid %s policy", ErrInvalidConfig, label)
	}
	return append([]string(nil), values...), nil
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

func validateAssuranceValues(values []string) error {
	if len(values) == 0 || len(values) > maximumAssuranceList {
		return ErrInvalidConfig
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value == "" || len(value) > maximumAssuranceBytes || !utf8.ValidString(value) ||
			strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return ErrInvalidConfig
		}
		if _, duplicate := seen[value]; duplicate {
			return ErrInvalidConfig
		}
		seen[value] = struct{}{}
	}
	return nil
}

func (p AssurancePolicy) Enabled() bool {
	return len(p.AllowedACRValues) > 0 || len(p.RequiredAMRValues) > 0
}

func (p AssurancePolicy) validate() error {
	if len(p.AllowedACRValues) > 0 {
		if err := validateAssuranceValues(p.AllowedACRValues); err != nil {
			return fmt.Errorf("%w: invalid allowed ACR policy", ErrInvalidConfig)
		}
	}
	if len(p.RequiredAMRValues) > 0 {
		if err := validateAssuranceValues(p.RequiredAMRValues); err != nil {
			return fmt.Errorf("%w: invalid required AMR policy", ErrInvalidConfig)
		}
	}
	return nil
}

func (p AssurancePolicy) clone() AssurancePolicy {
	return AssurancePolicy{
		AllowedACRValues:  append([]string(nil), p.AllowedACRValues...),
		RequiredAMRValues: append([]string(nil), p.RequiredAMRValues...),
	}
}

// Enabled reports whether any OIDC setting was provided. Partially supplied
// settings are considered enabled so validation fails closed at startup.
func (c Config) Enabled() bool {
	return c.Issuer != "" || c.ClientID != "" || c.ClientSecret != "" || c.RedirectURL != "" || c.AllowedSubject != "" || c.Name != "" || c.AssurancePolicy.Enabled()
}

// Validate rejects ambiguous or insecure provider and callback settings.
// Plain HTTP is accepted only for an explicitly loopback development URL.
func (c Config) Validate() error {
	if !c.Enabled() {
		return nil
	}
	if strings.TrimSpace(c.Issuer) == "" || strings.TrimSpace(c.ClientID) == "" || strings.TrimSpace(c.RedirectURL) == "" || c.AllowedSubject == "" {
		return fmt.Errorf("%w: issuer, client ID, redirect URL, and allowed subject are required", ErrInvalidConfig)
	}
	if err := c.AssurancePolicy.validate(); err != nil {
		return err
	}
	if c.Issuer != strings.TrimSpace(c.Issuer) || c.ClientID != strings.TrimSpace(c.ClientID) ||
		c.RedirectURL != strings.TrimSpace(c.RedirectURL) || c.AllowedSubject != strings.TrimSpace(c.AllowedSubject) {
		return fmt.Errorf("%w: values must not contain surrounding whitespace", ErrInvalidConfig)
	}
	if !utf8.ValidString(c.AllowedSubject) || len(c.AllowedSubject) > maximumSubjectBytes || strings.IndexFunc(c.AllowedSubject, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("%w: allowed subject must contain 1 to %d valid UTF-8 bytes without control characters", ErrInvalidConfig, maximumSubjectBytes)
	}
	name := strings.TrimSpace(c.Name)
	if name != c.Name || !utf8.ValidString(name) || utf8.RuneCountInString(name) > maximumDisplayRunes ||
		strings.IndexFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("%w: provider name must contain at most %d valid characters without controls or surrounding whitespace", ErrInvalidConfig, maximumDisplayRunes)
	}
	if err := validateSecureURL(c.Issuer, false); err != nil {
		return fmt.Errorf("%w: issuer: %v", ErrInvalidConfig, err)
	}
	redirect, err := url.Parse(c.RedirectURL)
	if err != nil || redirect.Path != callbackPath || redirect.RawQuery != "" || redirect.Fragment != "" {
		return fmt.Errorf("%w: redirect URL must use the exact path %s without query or fragment", ErrInvalidConfig, callbackPath)
	}
	if err := validateSecureURL(c.RedirectURL, true); err != nil {
		return fmt.Errorf("%w: redirect URL: %v", ErrInvalidConfig, err)
	}
	return nil
}

func validateSecureURL(raw string, callback bool) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil {
		return errors.New("must be an absolute URL without user information")
	}
	if !callback && (parsed.RawQuery != "" || parsed.Fragment != "") {
		return errors.New("must not contain a query or fragment")
	}
	if parsed.Scheme == "https" {
		return nil
	}
	if parsed.Scheme != "http" || !loopbackHost(parsed.Hostname()) {
		return errors.New("must use HTTPS except on an explicit loopback host")
	}
	return nil
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type transaction struct {
	state        string
	browserToken string
	nonce        string
	codeVerifier string
	remoteIP     string
	clientName   string
	purpose      Purpose
	sessionToken string
	userID       string
	createdAt    time.Time
	expiresAt    time.Time
}

// BeginResult contains only the values the HTTP layer needs to redirect and
// bind the initiating browser. State, nonce, and verifier remain server-side.
type BeginResult struct {
	AuthorizationURL string
	BrowserToken     string
	ExpiresAt        time.Time
}

// Attempt is a single-consumption authorization transaction. Its secrets are
// intentionally inaccessible to callers and are used only by Verify.
type Attempt struct {
	transaction
}

func (a Attempt) ClientName() string { return a.clientName }

func (a Attempt) Purpose() Purpose { return a.purpose }

// ReauthenticationBinding returns the opaque application session and local
// principal captured by BeginReauthentication. The values never cross the
// browser boundary and are available only after the state is consumed.
func (a Attempt) ReauthenticationBinding() (sessionToken, userID string, ok bool) {
	if a.purpose != PurposeReauthentication || a.sessionToken == "" || a.userID == "" {
		return "", "", false
	}
	return a.sessionToken, a.userID, true
}

// VerifiedIdentity is the minimum server-visible result of a successful OIDC
// verification. It intentionally contains no raw subject or token claims.
type VerifiedIdentity struct {
	SubjectHash     [sha256.Size]byte
	LegacyOwner     bool
	AuthenticatedAt *time.Time
	SessionHash     [sha256.Size]byte
	HasSession      bool
}

// VerifiedBackchannelLogout contains only issuer-scoped digests needed by the
// HTTP layer. The raw subject, sid, jti, claims, and token never leave this
// package. replayKey and expiresAt let an internal failure release the
// short-lived replay reservation without exposing identifier material.
type VerifiedBackchannelLogout struct {
	SubjectHash [sha256.Size]byte
	HasSubject  bool
	LegacyOwner bool
	SessionHash [sha256.Size]byte
	HasSession  bool
	replayKey   [sha256.Size]byte
	expiresAt   time.Time
}

// Client owns provider discovery metadata, the strict ID-token verifier, and
// a bounded in-memory transaction set. Transactions vanish on restart.
type Client struct {
	config             Config
	oauth              oauth2.Config
	verifier           *oidc.IDTokenVerifier
	httpClient         *http.Client
	now                func() time.Time
	mu                 sync.Mutex
	transactions       map[string]transaction
	logoutTokenReplays map[[sha256.Size]byte]time.Time
}

// New performs OIDC discovery immediately and fails startup when an explicitly
// configured provider cannot be validated or reached.
func New(ctx context.Context, config Config) (*Client, error) {
	return newClient(ctx, config, &http.Client{Timeout: providerHTTPTimeout}, time.Now)
}

func newClient(ctx context.Context, config Config, httpClient *http.Client, now func() time.Time) (*Client, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if !config.Enabled() {
		return nil, ErrDisabled
	}
	if config.Name == "" {
		config.Name = "企业身份登录"
	}
	config.AssurancePolicy = config.AssurancePolicy.clone()
	if httpClient == nil {
		httpClient = &http.Client{Timeout: providerHTTPTimeout}
	}
	providerContext := oidc.ClientContext(ctx, httpClient)
	provider, err := oidc.NewProvider(providerContext, config.Issuer)
	if err != nil {
		return nil, fmt.Errorf("discover OIDC provider: %w", err)
	}
	var metadata struct {
		AuthorizationEndpoint         string   `json:"authorization_endpoint"`
		TokenEndpoint                 string   `json:"token_endpoint"`
		JWKSURI                       string   `json:"jwks_uri"`
		CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, fmt.Errorf("read OIDC provider metadata: %w", err)
	}
	for name, endpoint := range map[string]string{
		"authorization endpoint": metadata.AuthorizationEndpoint,
		"token endpoint":         metadata.TokenEndpoint,
		"JWKS endpoint":          metadata.JWKSURI,
	} {
		if err := validateProviderEndpoint(endpoint); err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrInvalidConfig, name, err)
		}
	}
	if !containsString(metadata.CodeChallengeMethodsSupported, "S256") {
		return nil, fmt.Errorf("%w: provider metadata must advertise PKCE S256 support", ErrInvalidConfig)
	}
	client := &Client{
		config: config,
		oauth: oauth2.Config{
			ClientID: config.ClientID, ClientSecret: config.ClientSecret, RedirectURL: config.RedirectURL,
			Endpoint: provider.Endpoint(), Scopes: []string{oidc.ScopeOpenID},
		},
		verifier:   provider.VerifierContext(providerContext, &oidc.Config{ClientID: config.ClientID, Now: now}),
		httpClient: httpClient, now: now, transactions: make(map[string]transaction),
		logoutTokenReplays: make(map[[sha256.Size]byte]time.Time),
	}
	return client, nil
}

func validateProviderEndpoint(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return errors.New("must be an absolute URL without user information or fragment")
	}
	if parsed.Scheme == "https" {
		return nil
	}
	if parsed.Scheme != "http" || !loopbackHost(parsed.Hostname()) {
		return errors.New("must use HTTPS except on an explicit loopback host")
	}
	return nil
}

func containsString(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func (c *Client) Name() string { return c.config.Name }

func (c *Client) AssurancePolicyConfigured() bool { return c.config.AssurancePolicy.Enabled() }

func (c *Client) RedirectURL() string { return c.config.RedirectURL }

func (c *Client) SecureCookies() bool {
	parsed, err := url.Parse(c.config.RedirectURL)
	return err == nil && parsed.Scheme == "https"
}

// Begin creates transaction-specific state, nonce, PKCE verifier, and browser
// binding. No token or user claim is returned to the browser.
func (c *Client) Begin(remoteIP, clientName string) (BeginResult, error) {
	return c.begin(remoteIP, clientName, PurposeLogin, "", "")
}

// BeginReauthentication creates a fresh OP authentication transaction bound
// to the already authenticated local session and expected local principal.
// The binding remains in server memory and is not placed in state or the URL.
func (c *Client) BeginReauthentication(remoteIP, sessionToken, userID string) (BeginResult, error) {
	if sessionToken == "" || len(sessionToken) > 1024 || userID == "" || len(userID) > 128 {
		return BeginResult{}, ErrTransactionInvalid
	}
	return c.begin(remoteIP, "", PurposeReauthentication, sessionToken, userID)
}

func (c *Client) begin(remoteIP, clientName string, purpose Purpose, sessionToken, userID string) (BeginResult, error) {
	state, err := randomToken()
	if err != nil {
		return BeginResult{}, err
	}
	browserToken, err := randomToken()
	if err != nil {
		return BeginResult{}, err
	}
	nonce, err := randomToken()
	if err != nil {
		return BeginResult{}, err
	}
	verifier, err := randomToken()
	if err != nil {
		return BeginResult{}, err
	}
	now := c.now().UTC()
	item := transaction{state: state, browserToken: browserToken, nonce: nonce, codeVerifier: verifier,
		remoteIP: remoteIP, clientName: clientName, purpose: purpose, sessionToken: sessionToken, userID: userID,
		createdAt: now, expiresAt: now.Add(transactionTTL)}

	c.mu.Lock()
	c.purgeExpiredLocked(now)
	remoteCount := 0
	for _, active := range c.transactions {
		if active.remoteIP == remoteIP {
			remoteCount++
		}
	}
	if remoteCount >= maximumPerRemote {
		c.mu.Unlock()
		return BeginResult{}, ErrTooManyTransactions
	}
	if len(c.transactions) >= maximumTransactions {
		c.removeOldestLocked()
	}
	c.transactions[state] = item
	c.mu.Unlock()
	time.AfterFunc(transactionTTL, func() {
		c.mu.Lock()
		active, ok := c.transactions[state]
		if ok && constantString(active.browserToken, browserToken) {
			delete(c.transactions, state)
		}
		c.mu.Unlock()
	})

	options := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if len(c.config.AssurancePolicy.AllowedACRValues) > 0 {
		options = append(options, oauth2.SetAuthURLParam("acr_values", strings.Join(c.config.AssurancePolicy.AllowedACRValues, " ")))
	}
	if purpose == PurposeReauthentication {
		options = append(options, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	authorizationURL := c.oauth.AuthCodeURL(state, options...)
	return BeginResult{AuthorizationURL: authorizationURL, BrowserToken: browserToken, ExpiresAt: item.expiresAt}, nil
}

// Consume atomically removes and validates a transaction. A wrong browser
// token or changed remote IP still burns the state to prevent replay/probing.
func (c *Client) Consume(state, browserToken, remoteIP string) (Attempt, error) {
	c.mu.Lock()
	item, ok := c.transactions[state]
	if ok {
		delete(c.transactions, state)
	}
	c.mu.Unlock()
	if !ok || !c.now().UTC().Before(item.expiresAt) || !constantString(item.browserToken, browserToken) || !constantString(item.remoteIP, remoteIP) {
		return Attempt{}, ErrTransactionInvalid
	}
	return Attempt{transaction: item}, nil
}

// VerifyIdentity exchanges the authorization code with the original PKCE
// verifier, validates the signed ID Token, checks nonce/iat, and returns only a
// provider-scoped digest plus the legacy owner-match bit. Returned errors omit
// upstream bodies, tokens, claims, and raw subjects.
func (c *Client) VerifyIdentity(ctx context.Context, attempt Attempt, code string) (VerifiedIdentity, error) {
	providerContext := oidc.ClientContext(ctx, c.httpClient)
	token, err := c.oauth.Exchange(providerContext, code, oauth2.VerifierOption(attempt.codeVerifier))
	if err != nil {
		return VerifiedIdentity{}, ErrTokenExchange
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return VerifiedIdentity{}, ErrMissingIDToken
	}
	idToken, err := c.verifier.Verify(providerContext, rawIDToken)
	if err != nil {
		return VerifiedIdentity{}, ErrIDTokenInvalid
	}
	if !constantString(idToken.Nonce, attempt.nonce) {
		return VerifiedIdentity{}, ErrNonceMismatch
	}
	now := c.now().UTC()
	if idToken.IssuedAt.IsZero() || idToken.IssuedAt.After(now.Add(issuedAtFutureLeeway)) {
		return VerifiedIdentity{}, ErrIssuedAtInvalid
	}
	var tokenClaims struct {
		AuthenticationTime *json.Number    `json:"auth_time"`
		ACR                json.RawMessage `json:"acr"`
		AMR                json.RawMessage `json:"amr"`
		SessionID          json.RawMessage `json:"sid"`
	}
	if err := idToken.Claims(&tokenClaims); err != nil {
		return VerifiedIdentity{}, ErrIDTokenInvalid
	}
	var authenticatedAt *time.Time
	if tokenClaims.AuthenticationTime != nil {
		seconds, err := tokenClaims.AuthenticationTime.Int64()
		if err != nil {
			return VerifiedIdentity{}, ErrAuthenticationTimeInvalid
		}
		value := time.Unix(seconds, 0).UTC()
		authenticatedAt = &value
	}
	if attempt.purpose == PurposeReauthentication {
		if authenticatedAt == nil || authenticatedAt.Before(attempt.createdAt.Add(-authTimePastLeeway)) || authenticatedAt.After(now.Add(issuedAtFutureLeeway)) {
			return VerifiedIdentity{}, ErrAuthenticationTimeInvalid
		}
	}
	if err := c.verifyAssurancePolicy(tokenClaims.ACR, tokenClaims.AMR); err != nil {
		return VerifiedIdentity{}, err
	}
	subjectHash, err := c.SubjectHash(idToken.Subject)
	if err != nil {
		return VerifiedIdentity{}, ErrIDTokenInvalid
	}
	var sessionHash [sha256.Size]byte
	hasSession := len(bytes.TrimSpace(tokenClaims.SessionID)) > 0
	if hasSession {
		var sid string
		if json.Unmarshal(tokenClaims.SessionID, &sid) != nil || !validLogoutIdentifier(sid) {
			return VerifiedIdentity{}, ErrIDTokenInvalid
		}
		sessionHash = c.oidcSessionHash(sid)
	}
	return VerifiedIdentity{
		SubjectHash: subjectHash, LegacyOwner: constantString(idToken.Subject, c.config.AllowedSubject), AuthenticatedAt: authenticatedAt,
		SessionHash: sessionHash, HasSession: hasSession,
	}, nil
}

// VerifyBackchannelLogout validates and reserves a single OpenID Connect
// Back-Channel Logout token. OpenField's Alpha profile requires the recommended
// protected typ=logout+jwt defense, at least one of sub/sid, and a five-minute
// maximum lifetime. A sid is compared only through an issuer-scoped digest
// bound to the local login session created from the original ID Token.
func (c *Client) VerifyBackchannelLogout(ctx context.Context, rawToken string) (VerifiedBackchannelLogout, error) {
	if rawToken == "" || len(rawToken) > maximumLogoutTokenBytes || strings.TrimSpace(rawToken) != rawToken {
		return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
	}
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(headerJSON) > 4096 {
		return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
	}
	header, err := decodeUniqueJSONObject(headerJSON)
	if err != nil {
		return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
	}
	var tokenType, algorithm string
	if json.Unmarshal(header["typ"], &tokenType) != nil || tokenType != "logout+jwt" ||
		json.Unmarshal(header["alg"], &algorithm) != nil || algorithm == "" || algorithm == "none" {
		return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(payloadJSON) > maximumLogoutTokenBytes {
		return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
	}
	claims, err := decodeUniqueJSONObject(payloadJSON)
	if err != nil {
		return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
	}
	if _, present := claims["nonce"]; present {
		return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
	}
	idToken, err := c.verifier.Verify(oidc.ClientContext(ctx, c.httpClient), rawToken)
	if err != nil || idToken.IssuedAt.IsZero() || idToken.Expiry.IsZero() {
		return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
	}
	now := c.now().UTC()
	issuedAt, expiresAt := idToken.IssuedAt.UTC(), idToken.Expiry.UTC()
	if issuedAt.After(now.Add(logoutTokenClockLeeway)) || issuedAt.Before(now.Add(-maximumLogoutTokenLifetime)) ||
		!expiresAt.After(now) || !expiresAt.After(issuedAt) || expiresAt.After(issuedAt.Add(maximumLogoutTokenLifetime)) ||
		expiresAt.After(now.Add(maximumLogoutTokenLifetime)) {
		return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
	}
	var jti string
	if json.Unmarshal(claims["jti"], &jti) != nil || !validLogoutIdentifier(jti) {
		return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
	}
	eventsJSON, present := claims["events"]
	if !present {
		return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
	}
	events, err := decodeUniqueJSONObject(eventsJSON)
	if err != nil {
		return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
	}
	eventValue, present := events[backchannelLogoutEvent]
	if !present {
		return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
	}
	if _, err := decodeUniqueJSONObject(eventValue); err != nil {
		return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
	}
	var sessionHash [sha256.Size]byte
	sidJSON, hasSession := claims["sid"]
	if hasSession {
		var sid string
		if json.Unmarshal(sidJSON, &sid) != nil || !validLogoutIdentifier(sid) {
			return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
		}
		sessionHash = c.oidcSessionHash(sid)
	}
	hasSubject := idToken.Subject != ""
	if !hasSubject && !hasSession {
		return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
	}
	var subjectHash [sha256.Size]byte
	if hasSubject {
		subjectHash, err = c.SubjectHash(idToken.Subject)
		if err != nil {
			return VerifiedBackchannelLogout{}, ErrLogoutTokenInvalid
		}
	}
	replayKey := sha256.Sum256([]byte(jti))
	c.mu.Lock()
	c.purgeLogoutTokenReplaysLocked(now)
	if _, replayed := c.logoutTokenReplays[replayKey]; replayed {
		c.mu.Unlock()
		return VerifiedBackchannelLogout{}, ErrLogoutTokenReplay
	}
	if len(c.logoutTokenReplays) >= maximumLogoutTokenReplays {
		c.removeEarliestLogoutTokenReplayLocked()
	}
	c.logoutTokenReplays[replayKey] = expiresAt
	c.mu.Unlock()
	return VerifiedBackchannelLogout{
		SubjectHash: subjectHash, HasSubject: hasSubject,
		LegacyOwner: hasSubject && constantString(idToken.Subject, c.config.AllowedSubject),
		SessionHash: sessionHash, HasSession: hasSession,
		replayKey: replayKey, expiresAt: expiresAt,
	}, nil
}

// ReleaseBackchannelLogout allows a transient local storage/runtime failure to
// be retried by the IdP. Successful, unknown-subject, and denied requests keep
// their replay reservation until the signed token expires.
func (c *Client) ReleaseBackchannelLogout(verified VerifiedBackchannelLogout) {
	if verified.replayKey == ([sha256.Size]byte{}) || verified.expiresAt.IsZero() {
		return
	}
	c.mu.Lock()
	if expiry, ok := c.logoutTokenReplays[verified.replayKey]; ok && expiry.Equal(verified.expiresAt) {
		delete(c.logoutTokenReplays, verified.replayKey)
	}
	c.mu.Unlock()
}

func decodeUniqueJSONObject(raw []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	opening, err := decoder.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, ErrLogoutTokenInvalid
	}
	result := make(map[string]json.RawMessage)
	for decoder.More() {
		keyToken, err := decoder.Token()
		key, ok := keyToken.(string)
		if err != nil || !ok {
			return nil, ErrLogoutTokenInvalid
		}
		if _, duplicate := result[key]; duplicate {
			return nil, ErrLogoutTokenInvalid
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return nil, ErrLogoutTokenInvalid
		}
		result[key] = value
	}
	closing, err := decoder.Token()
	if err != nil || closing != json.Delim('}') || ensureJSONEOF(decoder) != nil {
		return nil, ErrLogoutTokenInvalid
	}
	return result, nil
}

func validLogoutIdentifier(value string) bool {
	return value != "" && len(value) <= maximumLogoutIdentifierBytes && utf8.ValidString(value) &&
		strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) < 0
}

func (c *Client) purgeLogoutTokenReplaysLocked(now time.Time) {
	for key, expiry := range c.logoutTokenReplays {
		if !now.Before(expiry) {
			delete(c.logoutTokenReplays, key)
		}
	}
}

func (c *Client) removeEarliestLogoutTokenReplayLocked() {
	var earliestKey [sha256.Size]byte
	var earliest time.Time
	found := false
	for key, expiry := range c.logoutTokenReplays {
		if !found || expiry.Before(earliest) {
			earliestKey, earliest, found = key, expiry, true
		}
	}
	if found {
		delete(c.logoutTokenReplays, earliestKey)
	}
}

func (c *Client) verifyAssurancePolicy(acrJSON, amrJSON json.RawMessage) error {
	policy := c.config.AssurancePolicy
	if !policy.Enabled() {
		return nil
	}
	if len(policy.AllowedACRValues) > 0 {
		acrJSON = bytes.TrimSpace(acrJSON)
		var acr string
		if len(acrJSON) == 0 || acrJSON[0] != '"' || json.Unmarshal(acrJSON, &acr) != nil || validateAssuranceValues([]string{acr}) != nil ||
			!containsString(policy.AllowedACRValues, acr) {
			return ErrAssurancePolicyDenied
		}
	}
	if len(policy.RequiredAMRValues) > 0 {
		amrJSON = bytes.TrimSpace(amrJSON)
		var amr []string
		if len(amrJSON) == 0 || amrJSON[0] != '[' || json.Unmarshal(amrJSON, &amr) != nil || validateAssuranceValues(amr) != nil {
			return ErrAssurancePolicyDenied
		}
		for _, required := range policy.RequiredAMRValues {
			if !containsString(amr, required) {
				return ErrAssurancePolicyDenied
			}
		}
	}
	return nil
}

// SubjectHash validates an operator-entered exact subject and derives the same
// issuer-scoped digest used for verified ID Tokens. Callers must never log the
// input value.
func (c *Client) SubjectHash(subject string) ([sha256.Size]byte, error) {
	if subject == "" || subject != strings.TrimSpace(subject) || !utf8.ValidString(subject) || len(subject) > maximumSubjectBytes ||
		strings.IndexFunc(subject, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return [sha256.Size]byte{}, fmt.Errorf("%w: subject must contain 1 to %d valid UTF-8 bytes without controls or surrounding whitespace", ErrInvalidConfig, maximumSubjectBytes)
	}
	return sha256.Sum256([]byte(c.config.Issuer + "\x00" + subject)), nil
}

func (c *Client) oidcSessionHash(sid string) [sha256.Size]byte {
	return sha256.Sum256([]byte(c.config.Issuer + "\x00sid\x00" + sid))
}

// IsLegacyOwnerSubject lets the management API reject a redundant or
// conflicting database mapping without exposing the configured fallback.
func (c *Client) IsLegacyOwnerSubject(subject string) bool {
	return constantString(subject, c.config.AllowedSubject)
}

func randomToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func constantString(left, right string) bool {
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func (c *Client) purgeExpiredLocked(now time.Time) {
	for state, item := range c.transactions {
		if !now.Before(item.expiresAt) {
			delete(c.transactions, state)
		}
	}
}

func (c *Client) removeOldestLocked() {
	oldestState := ""
	var oldest time.Time
	for state, item := range c.transactions {
		if oldestState == "" || item.createdAt.Before(oldest) {
			oldestState, oldest = state, item.createdAt
		}
	}
	if oldestState != "" {
		delete(c.transactions, oldestState)
	}
}
