package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/deploymentsecret"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/mailer"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

// Email verification code login (contract section 1). Codes are six random
// digits stored as an HMAC keyed with a per-server secret, valid for ten
// minutes and usable once. Limits are enforced in the store transaction.

const (
	emailCodeTTL            = 10 * time.Minute
	emailCodeResendInterval = 60 * time.Second
	emailCodePerEmailHour   = 5
	emailCodePerIPHour      = 20
	emailCodeMaxFailures    = 5
	emailCodeLockDuration   = 15 * time.Minute

	registrationOpen   = "open"
	registrationInvite = "invite"
	registrationDomain = "domain"

	settingRegistrationPolicy  = "registration.policy"
	settingRegistrationDomains = "registration.domains"
	settingSMTPHost            = "smtp.host"
	settingSMTPPort            = "smtp.port"
	settingSMTPUsername        = "smtp.username"
	settingSMTPPassword        = "smtp.password"
	settingSMTPFrom            = "smtp.from"
	settingSMTPTLS             = "smtp.tls"
	settingEmailCodeKey        = "email_code.hmac_key"
	maxRegistrationDomains     = 50
)

var emailCodeLimits = store.EmailCodeLimits{
	TTL: emailCodeTTL, ResendInterval: emailCodeResendInterval, PerEmailHour: emailCodePerEmailHour,
	PerIPHour: emailCodePerIPHour, MaxFailures: emailCodeMaxFailures, LockDuration: emailCodeLockDuration,
}

type emailAuthAuditFunc func(r *http.Request, action, actorID, outcome string, metadata map[string]any)

// emailAuthService owns code issuance, verification, account creation and
// the mail/registration settings.
type emailAuthService struct {
	database     *store.Store
	directory    *identity.Directory
	logger       *slog.Logger
	ownerEmail   string
	envSMTP      mailer.Config
	mailLog      bool
	instanceName func() string
	audit        emailAuthAuditFunc
	key          []byte
	// senderOverride replaces SMTP delivery (tests only).
	senderOverride mailer.Sender
	accountMu      sync.Mutex
	resumeLimiter  *resumeRateLimiter
	mailQueue      *mailQueue
	setupPending   atomic.Bool
	reviewer       reviewAccount
}

func newEmailAuthService(ctx context.Context, database *store.Store, directory *identity.Directory, logger *slog.Logger,
	ownerEmail string, envSMTP mailer.Config, mailLog bool, instanceName func() string, audit emailAuthAuditFunc) (*emailAuthService, error) {
	key, err := database.EnsureSecretSetting(ctx, settingEmailCodeKey)
	if err != nil {
		return nil, err
	}
	if instanceName == nil {
		instanceName = func() string { return "" }
	}
	queue, err := newMailQueue(database)
	if err != nil {
		return nil, err
	}
	return &emailAuthService{
		database: database, directory: directory, logger: logger, ownerEmail: ownerEmail, envSMTP: envSMTP,
		mailLog: mailLog, instanceName: instanceName, audit: audit, key: key,
		mailQueue:     queue,
		resumeLimiter: newResumeRateLimiter(resumePerIPHour, resumeWindow),
	}, nil
}

// smtpConfigFromEnvironment reads OPENFIELD_SMTP_*.
func smtpConfigFromEnvironment() (mailer.Config, error) {
	host := strings.TrimSpace(os.Getenv("OPENFIELD_SMTP_HOST"))
	if host == "" {
		return mailer.Config{}, nil
	}
	config := mailer.Config{
		Host: host, Username: os.Getenv("OPENFIELD_SMTP_USERNAME"), From: os.Getenv("OPENFIELD_SMTP_FROM"),
		TLS: os.Getenv("OPENFIELD_SMTP_TLS"),
	}
	if raw := strings.TrimSpace(os.Getenv("OPENFIELD_SMTP_PORT")); raw != "" {
		port, err := strconv.Atoi(raw)
		if err != nil {
			return mailer.Config{}, errors.New("OPENFIELD_SMTP_PORT must be a number")
		}
		config.Port = port
	}
	password, err := deploymentsecret.Resolve("OPENFIELD_SMTP_PASSWORD", "", os.Getenv("OPENFIELD_SMTP_PASSWORD_FILE"), 1024)
	if err != nil {
		return mailer.Config{}, err
	}
	config.Password = password
	return config.Normalize()
}

func (s *emailAuthService) codeHash(email, code string) []byte {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte("openfield-email-code-v1\n" + email + "\n" + code))
	return mac.Sum(nil)
}

func generateEmailCode() (string, error) {
	value, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", value.Int64()), nil
}

// adminSMTP returns the admin-configured SMTP override, if any.
func (s *emailAuthService) adminSMTP(ctx context.Context) (mailer.Config, bool, error) {
	values, err := s.database.Settings(ctx, settingSMTPHost, settingSMTPPort, settingSMTPUsername, settingSMTPPassword, settingSMTPFrom, settingSMTPTLS)
	if err != nil {
		return mailer.Config{}, false, err
	}
	if values[settingSMTPHost] == "" {
		return mailer.Config{}, false, nil
	}
	port, _ := strconv.Atoi(values[settingSMTPPort])
	return mailer.Config{
		Host: values[settingSMTPHost], Port: port, Username: values[settingSMTPUsername], Password: values[settingSMTPPassword],
		From: values[settingSMTPFrom], TLS: values[settingSMTPTLS],
	}, true, nil
}

// effectiveSMTP returns the SMTP configuration in use and where it came from:
// "admin", "environment" or "".
func (s *emailAuthService) effectiveSMTP(ctx context.Context) (mailer.Config, string, error) {
	config, ok, err := s.adminSMTP(ctx)
	if err != nil {
		return mailer.Config{}, "", err
	}
	if ok {
		normalized, err := config.Normalize()
		return normalized, "admin", err
	}
	if s.envSMTP.Host != "" {
		return s.envSMTP, "environment", nil
	}
	return mailer.Config{}, "", nil
}

func (s *emailAuthService) sender(ctx context.Context) (mailer.Sender, error) {
	if s.senderOverride != nil {
		return s.senderOverride, nil
	}
	config, source, err := s.effectiveSMTP(ctx)
	if err != nil {
		return nil, err
	}
	if source != "" {
		return mailer.NewSMTP(config)
	}
	if s.mailLog {
		return mailer.Log{Logger: s.logger}, nil
	}
	return nil, mailer.ErrNotConfigured
}

func (s *emailAuthService) mailAvailable(ctx context.Context) bool {
	_, err := s.sender(ctx)
	return err == nil
}

func (s *emailAuthService) registrationPolicy(ctx context.Context) (string, []string) {
	values, err := s.database.Settings(ctx, settingRegistrationPolicy, settingRegistrationDomains)
	if err != nil {
		return registrationInvite, nil
	}
	policy := values[settingRegistrationPolicy]
	if policy != registrationInvite && policy != registrationDomain {
		policy = registrationOpen
	}
	raw := values[settingRegistrationDomains]
	domains := make([]string, 0)
	for _, domain := range strings.Split(raw, ",") {
		if domain = strings.TrimSpace(domain); domain != "" {
			domains = append(domains, domain)
		}
	}
	return policy, domains
}

// normalizeRegistrationDomain accepts "example.org" or "@example.org".
func normalizeRegistrationDomain(raw string) (string, bool) {
	domain := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(raw), "@"))
	if domain == "" {
		return "", false
	}
	if _, ok := identity.LoginEmail("x@" + domain); !ok {
		return "", false
	}
	return domain, true
}

// registrationAllowed decides whether a not-yet-existing email may create an
// account.
func (s *emailAuthService) registrationAllowed(ctx context.Context, email string, status store.EmailAccountStatus) bool {
	if s.setupPending.Load() {
		return false
	}
	if s.ownerEmail != "" && email == s.ownerEmail && !status.OwnerExists {
		return true
	}
	// Bootstrap: with no configured owner, the first account on an empty
	// server is always allowed and becomes the owner.
	if s.ownerEmail == "" && status.UserCount == 0 {
		return true
	}
	if status.PendingInvitation {
		return true
	}
	policy, domains := s.registrationPolicy(ctx)
	switch policy {
	case registrationInvite:
		return false
	case registrationDomain:
		_, domain, _ := strings.Cut(email, "@")
		for _, allowed := range domains {
			if domain == allowed {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func retryAfterSeconds(duration time.Duration) int {
	seconds := int((duration + time.Second - 1) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	return seconds
}

func normalizeEmailLocale(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(raw), "zh") {
		return "zh-CN"
	}
	return "en-US"
}

// emailAuthPreflight applies the common same-origin and transport checks.
func emailAuthPreflight(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Cache-Control", "no-store")
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return false
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for remote login"})
		return false
	}
	return true
}

func (s *emailAuthService) recordAudit(r *http.Request, action, actorID, outcome string, metadata map[string]any) {
	if s.audit != nil {
		s.audit(r, action, actorID, outcome, metadata)
	}
}

// sendCode issues and queues one code. It writes the response itself.
func (s *emailAuthService) sendCode(w http.ResponseWriter, r *http.Request, email, locale, auditAction, actorID string) bool {
	return s.sendScopedCode(w, r, email, locale, auditAction, actorID, "")
}

func (s *emailAuthService) sendScopedCode(w http.ResponseWriter, r *http.Request, email, locale, auditAction, actorID, scope string) bool {
	ctx := r.Context()
	var sender mailer.Sender = discardMail{}
	var code string
	var err error
	if review := s.reviewer.code; review != "" && email == s.reviewer.email {
		code = review
	} else if sender, err = s.sender(ctx); err != nil {
		s.recordAudit(r, auditAction, actorID, "error", map[string]any{"reason": "mail_unavailable"})
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "mail_unavailable"})
		return false
	} else if code, err = generateEmailCode(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return false
	}
	hash := s.codeHash(scope+email, code)
	err = s.queueMail(ctx, pendingMail{sender: sender, CodeHash: hash, Message: mailer.Message{
		To: email, Code: code, Purpose: auditAction, Locale: locale, Instance: s.instanceName(), Minutes: int(emailCodeTTL / time.Minute),
	}}, &store.EmailCodeIssue{
		Email: email, RemoteIP: requestRemoteIP(r), CodeHash: hash, Locale: locale, Limits: emailCodeLimits,
	})
	var limited *store.EmailCodeError
	if errors.As(err, &limited) {
		seconds := retryAfterSeconds(limited.RetryAfter)
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		s.recordAudit(r, auditAction, actorID, "rate_limited", nil)
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate_limited", "retryAfter": seconds})
		return false
	}
	if errors.Is(err, errMailQueueFull) {
		s.recordAudit(r, auditAction, actorID, "error", map[string]any{"reason": "mail_queue_full"})
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "mail_unavailable"})
		return false
	}
	if err != nil {
		s.logger.Error("issue email code", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return false
	}
	s.recordAudit(r, auditAction, actorID, "success", map[string]any{"queued": true})
	writeJSON(w, http.StatusOK, map[string]any{
		"sent": true, "queued": true, "expiresIn": int(emailCodeTTL / time.Second), "resendAfter": int(emailCodeResendInterval / time.Second),
	})
	return true
}

// POST /api/v1/auth/email-code
func (s *emailAuthService) emailCodeHandler(w http.ResponseWriter, r *http.Request) {
	if !emailAuthPreflight(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	var input struct {
		Email  string `json:"email"`
		Locale string `json:"locale"`
	}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_email"})
		return
	}
	email, ok := identity.LoginEmail(input.Email)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_email"})
		return
	}
	status, err := s.database.EmailAccountStatus(r.Context(), email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return
	}
	if status.Exists && status.Disabled {
		s.recordAudit(r, "auth.email_code", "unknown", "denied", map[string]any{"reason": "account_disabled"})
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "account_disabled"})
		return
	}
	if !status.Exists && !s.registrationAllowed(r.Context(), email, status) {
		s.recordAudit(r, "auth.email_code", "unknown", "denied", map[string]any{"reason": "registration_closed"})
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "registration_closed"})
		return
	}
	s.sendCode(w, r, email, normalizeEmailLocale(input.Locale), "auth.email_code", "unknown")
}

func writeEmailCodeFailure(w http.ResponseWriter, err error) {
	var typed *store.EmailCodeError
	if !errors.As(err, &typed) {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return
	}
	switch {
	case errors.Is(err, store.ErrEmailCodeLocked):
		seconds := retryAfterSeconds(typed.RetryAfter)
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		writeJSON(w, http.StatusLocked, map[string]any{"error": "locked", "retryAfter": seconds})
	case errors.Is(err, store.ErrEmailCodeExpired):
		writeJSON(w, http.StatusGone, map[string]string{"error": "code_expired"})
	default:
		left := typed.AttemptsLeft
		if left < 0 {
			left = 0
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_code", "attemptsLeft": left})
	}
}

// ensureAccount creates (if needed) and loads the account for a verified email.
func (s *emailAuthService) ensureAccount(ctx context.Context, email string, status store.EmailAccountStatus) (identity.Credential, bool, error) {
	s.accountMu.Lock()
	defer s.accountMu.Unlock()
	var credential identity.Credential
	var created bool
	var err error
	if status.Exists {
		credential, err = s.database.UserCredentialByUsername(ctx, email)
		if errors.Is(err, store.ErrNotFound) {
			return identity.Credential{}, false, store.ErrEmailAccountDisabled
		}
	} else {
		seed, seedErr := identity.EmailCredentialSeed()
		if seedErr != nil {
			return identity.Credential{}, false, seedErr
		}
		credential, created, err = s.database.CreateEmailAccount(ctx, email, s.ownerEmail, seed)
	}
	if err != nil {
		return identity.Credential{}, false, err
	}
	if !s.directory.HasAccount(credential.UserID) {
		if err := s.directory.AddCredential(credential); err != nil && !s.directory.HasAccount(credential.UserID) {
			return identity.Credential{}, false, err
		}
	}
	return credential, created, nil
}

// POST /api/v1/auth/email-login
func (s *emailAuthService) emailLoginHandler(w http.ResponseWriter, r *http.Request) {
	if !emailAuthPreflight(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	var input struct {
		Email      string `json:"email"`
		Code       string `json:"code"`
		ClientName string `json:"clientName"`
		Remember   bool   `json:"remember"`
		Browser    bool   `json:"browser"`
	}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	email, ok := identity.LoginEmail(input.Email)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_email"})
		return
	}
	clientName := strings.TrimSpace(input.ClientName)
	if utf8.RuneCountInString(clientName) > 80 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_client_name"})
		return
	}
	ctx := r.Context()
	status, err := s.database.EmailAccountStatus(ctx, email)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return
	}
	if status.Exists && status.Disabled {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "account_disabled"})
		return
	}
	if !status.Exists && !s.registrationAllowed(ctx, email, status) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "registration_closed"})
		return
	}
	code := strings.TrimSpace(input.Code)
	if err := s.database.VerifyEmailCode(ctx, email, s.codeHash(email, code), emailCodeLimits); err != nil {
		s.recordAudit(r, "auth.email_login", "unknown", "denied", map[string]any{"reason": "invalid_code"})
		writeEmailCodeFailure(w, err)
		return
	}
	credential, created, err := s.ensureAccount(ctx, email, status)
	if errors.Is(err, store.ErrEmailAccountDisabled) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "account_disabled"})
		return
	}
	if err != nil {
		s.logger.Error("create email account", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return
	}
	if created {
		s.recordAudit(r, "auth.email_register", credential.UserID, "success", map[string]any{"role": credential.Role})
	}
	remote := requestRemoteIP(r)
	token, expiresAt, err := s.directory.AuthenticateExternalForUser(credential.UserID, remote, clientName, func() (bool, error) { return true, nil })
	if errors.Is(err, identity.ErrRateLimited) {
		w.Header().Set("Retry-After", "300")
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate_limited", "retryAfter": 300})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return
	}
	_, _ = s.directory.MarkRecentAuthentication(token, remote, identity.AuthenticationMethodEmail)
	s.recordAudit(r, "auth.login", credential.UserID, "success", map[string]any{"method": identity.AuthenticationMethodEmail})
	if input.Browser {
		s.forgetBrowser(w, r)
	}
	var resume string
	if input.Remember {
		resume = s.issueResumeToken(r, credential.UserID, clientName)
	}
	s.finishLogin(w, r, token, expiresAt, credential.UserID, resume, input.Browser, map[string]any{"authenticated": true, "newAccount": created, "email": email})
}

// POST /api/v1/auth/reauth/email-code sends a code to the signed-in user.
func (s *emailAuthService) reauthCodeHandler(w http.ResponseWriter, r *http.Request) {
	principal, allowed := requireConsoleRole(s.directory, w, r, "owner", "admin", "member", "auditor")
	if !allowed || !emailAuthPreflight(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var input struct {
		Locale string `json:"locale"`
	}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	email, ok := identity.LoginEmail(principal.Username)
	if !ok {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "account_has_no_email"})
		return
	}
	s.sendCode(w, r, email, normalizeEmailLocale(input.Locale), "auth.reauthenticate_email_code", principal.UserID)
}

// POST /api/v1/auth/reauth/email confirms the code and marks the current
// session as recently authenticated.
func (s *emailAuthService) reauthHandler(w http.ResponseWriter, r *http.Request) {
	principal, allowed := requireConsoleRole(s.directory, w, r, "owner", "admin", "member", "auditor")
	if !allowed || !emailAuthPreflight(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var input struct {
		Code string `json:"code"`
	}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	email, ok := identity.LoginEmail(principal.Username)
	if !ok {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "account_has_no_email"})
		return
	}
	if err := s.database.VerifyEmailCode(r.Context(), email, s.codeHash(email, strings.TrimSpace(input.Code)), emailCodeLimits); err != nil {
		s.recordAudit(r, "auth.reauthenticate_email", principal.UserID, "denied", nil)
		writeEmailCodeFailure(w, err)
		return
	}
	info, err := s.directory.MarkRecentAuthentication(consoleSessionToken(r), requestRemoteIP(r), identity.AuthenticationMethodEmail)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	s.recordAudit(r, "auth.reauthenticate_email", principal.UserID, "success", map[string]any{"method": identity.AuthenticationMethodEmail})
	writeJSON(w, http.StatusOK, map[string]any{"reauthentication": info})
}

// GET /api/v1/auth/reauth reports the step-up state and methods.
func (s *emailAuthService) reauthStatusHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if _, allowed := requireConsoleRole(s.directory, w, r, "owner", "admin", "member", "auditor"); !allowed {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"reauthentication": s.directory.RecentAuthentication(consoleSessionToken(r), requestRemoteIP(r)),
		"windowSeconds":    int(identity.RecentAuthenticationLifetime.Seconds()),
		// Phase 1 offers only email codes; the other keys stay for clients
		// that validate the full method map.
		"methods": map[string]bool{"email": s.mailAvailable(r.Context()), "password": false, "passkey": false, "totp": false, "oidc": false},
	})
}

type authSettingsSMTPView struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	From        string `json:"from"`
	TLS         string `json:"tls"`
	PasswordSet bool   `json:"passwordSet"`
	Source      string `json:"source"`
}

func (s *emailAuthService) settingsView(ctx context.Context) (map[string]any, error) {
	policy, domains := s.registrationPolicy(ctx)
	config, source, err := s.effectiveSMTP(ctx)
	view := authSettingsSMTPView{Source: source}
	if err != nil {
		// A malformed admin override is still shown so it can be corrected.
		raw, _, rawErr := s.adminSMTP(ctx)
		if rawErr != nil {
			return nil, rawErr
		}
		config, view.Source = raw, "admin"
	}
	view.Host, view.Port, view.Username, view.From, view.TLS = config.Host, config.Port, config.Username, config.From, config.TLS
	view.PasswordSet = config.Password != ""
	return map[string]any{
		"registration":          policy,
		"domains":               domains,
		"smtp":                  view,
		"environmentSMTP":       s.envSMTP.Host != "",
		"mailLog":               s.mailLog,
		"mail":                  s.mailAvailable(ctx),
		"codeTtlSeconds":        int(emailCodeTTL / time.Second),
		"resendIntervalSeconds": int(emailCodeResendInterval / time.Second),
		"perEmailHourly":        emailCodePerEmailHour,
		"perIpHourly":           emailCodePerIPHour,
		"maxFailures":           emailCodeMaxFailures,
		"lockSeconds":           int(emailCodeLockDuration / time.Second),
	}, nil
}

type authSettingsSMTPInput struct {
	Host     string  `json:"host"`
	Port     int     `json:"port"`
	Username string  `json:"username"`
	Password *string `json:"password"`
	From     string  `json:"from"`
	TLS      string  `json:"tls"`
}

// GET/PUT /api/v1/admin/auth-settings
func (s *emailAuthService) adminSettingsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	principal, allowed := requireConsoleRole(s.directory, w, r, "owner", "admin")
	if !allowed {
		return
	}
	switch r.Method {
	case http.MethodGet:
		view, err := s.settingsView(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
			return
		}
		writeJSON(w, http.StatusOK, view)
	case http.MethodPut:
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		if !requireRecentAuthentication(s.directory, w, r) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16384)
		var input struct {
			Registration *string                `json:"registration"`
			Domains      []string               `json:"domains"`
			SMTP         *authSettingsSMTPInput `json:"smtp"`
		}
		if decodeJSONBody(r, &input) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
			return
		}
		updates := map[string]string{}
		metadata := map[string]any{}
		if input.Registration != nil {
			policy := *input.Registration
			if policy != registrationOpen && policy != registrationInvite && policy != registrationDomain {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_registration_policy"})
				return
			}
			domains := make([]string, 0, len(input.Domains))
			seen := map[string]bool{}
			for _, raw := range input.Domains {
				domain, ok := normalizeRegistrationDomain(raw)
				if !ok {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_domain"})
					return
				}
				if !seen[domain] {
					seen[domain] = true
					domains = append(domains, domain)
				}
			}
			if len(domains) > maxRegistrationDomains || (policy == registrationDomain && len(domains) == 0) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_domain"})
				return
			}
			updates[settingRegistrationPolicy] = policy
			updates[settingRegistrationDomains] = strings.Join(domains, ",")
			metadata["registration"] = policy
			metadata["domains"] = len(domains)
		}
		if input.SMTP != nil {
			smtpInput := *input.SMTP
			if strings.TrimSpace(smtpInput.Host) == "" {
				for _, key := range []string{settingSMTPHost, settingSMTPPort, settingSMTPUsername, settingSMTPPassword, settingSMTPFrom, settingSMTPTLS} {
					updates[key] = ""
				}
				metadata["smtp"] = "cleared"
			} else {
				password := ""
				if smtpInput.Password != nil {
					password = *smtpInput.Password
				} else if existing, ok, err := s.adminSMTP(r.Context()); err == nil && ok {
					password = existing.Password
				}
				config, err := (mailer.Config{
					Host: smtpInput.Host, Port: smtpInput.Port, Username: smtpInput.Username, Password: password,
					From: smtpInput.From, TLS: smtpInput.TLS,
				}).Normalize()
				if err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_smtp", "detail": err.Error()})
					return
				}
				updates[settingSMTPHost] = config.Host
				updates[settingSMTPPort] = strconv.Itoa(config.Port)
				updates[settingSMTPUsername] = config.Username
				updates[settingSMTPPassword] = config.Password
				updates[settingSMTPFrom] = config.From
				updates[settingSMTPTLS] = config.TLS
				metadata["smtp"] = "updated"
				metadata["smtpPasswordChanged"] = smtpInput.Password != nil
			}
		}
		if len(updates) > 0 {
			if err := s.database.SetSettings(r.Context(), updates); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
				return
			}
		}
		s.recordAudit(r, "instance.auth_settings_update", principal.UserID, "success", metadata)
		view, err := s.settingsView(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
			return
		}
		writeJSON(w, http.StatusOK, view)
	default:
		w.Header().Set("Allow", "GET, PUT")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

// POST /api/v1/admin/test-mail sends a test code mail to the signed-in admin.
// The code is random and not stored, so it cannot be used to sign in.
func (s *emailAuthService) adminTestMailHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	principal, allowed := requireConsoleRole(s.directory, w, r, "owner", "admin")
	if !allowed {
		return
	}
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var input struct {
		Locale string `json:"locale"`
	}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	email, ok := identity.LoginEmail(principal.Username)
	if !ok {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "account_has_no_email"})
		return
	}
	sender, err := s.sender(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "mail_unavailable"})
		return
	}
	code, err := generateEmailCode()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return
	}
	sendContext, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	if err := sender.SendCode(sendContext, mailer.Message{To: email, Code: code, Locale: normalizeEmailLocale(input.Locale),
		Instance: s.instanceName(), Minutes: int(emailCodeTTL / time.Minute)}); err != nil {
		s.recordAudit(r, "instance.test_mail", principal.UserID, "error", nil)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "mail_delivery_failed", "detail": err.Error()})
		return
	}
	s.recordAudit(r, "instance.test_mail", principal.UserID, "success", nil)
	writeJSON(w, http.StatusOK, map[string]any{"sent": true, "to": email})
}

// publicConfig is the unauthenticated login summary in /api/v1/config.
func (s *emailAuthService) publicConfig(ctx context.Context) map[string]any {
	policy, _ := s.registrationPolicy(ctx)
	return map[string]any{
		"available": true, "mail": s.mailAvailable(ctx), "registration": policy,
		"codeLength": 6, "codeTtlSeconds": int(emailCodeTTL / time.Second), "resendAfterSeconds": int(emailCodeResendInterval / time.Second),
	}
}

func (s *emailAuthService) registerRoutes(mux *http.ServeMux) {
	s.registerWebAccount(mux)
	mux.HandleFunc("/api/v1/auth/email-code", postOnly(s.emailCodeHandler))
	mux.HandleFunc("/api/v1/auth/email-login", postOnly(s.emailLoginHandler))
	mux.HandleFunc("/api/v1/auth/resume", postOnly(s.resumeHandler))
	mux.HandleFunc("/api/v1/auth/forget", postOnly(s.forgetHandler))
	mux.HandleFunc("/api/v1/auth/reauth", getOnly(s.reauthStatusHandler))
	mux.HandleFunc("/api/v1/auth/reauth/email-code", postOnly(s.reauthCodeHandler))
	mux.HandleFunc("/api/v1/auth/reauth/email", postOnly(s.reauthHandler))
	mux.HandleFunc("/api/v1/admin/auth-settings", s.adminSettingsHandler)
	mux.HandleFunc("/api/v1/admin/test-mail", postOnly(s.adminTestMailHandler))
}
