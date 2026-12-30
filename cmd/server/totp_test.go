package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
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
	openfieldtotp "github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/totp"
)

func TestPasswordTOTPLoginCreatesNoIntermediateSessionBindsSourceAndRejectsReplay(t *testing.T) {
	database, manager, runtime, secret := configuredTOTPTestSystem(t)
	pending := newPendingAuthenticationStore()
	now := runtime.now()
	code, err := openfieldtotp.Generate(secret, now, openfieldtotp.Digits)
	if err != nil {
		t.Fatal(err)
	}
	begin := func(remote string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/login",
			strings.NewReader(`{"password":"correct horse battery staple","clientName":"TOTP Browser"}`))
		request.RemoteAddr = remote
		request.Header.Set("Origin", "http://127.0.0.1")
		recorder := httptest.NewRecorder()
		loginLocalAdminWithPolicy(recorder, request, manager, true, pending)
		return recorder
	}
	primary := begin("127.0.0.1:1000")
	if primary.Code != http.StatusAccepted || !strings.Contains(primary.Body.String(), `"mfaRequired":true`) || cookieNamed(primary.Result().Cookies(), sessionCookieName) != nil {
		t.Fatalf("primary status=%d body=%s cookies=%+v", primary.Code, primary.Body.String(), primary.Result().Cookies())
	}
	mfaCookie := cookieNamed(primary.Result().Cookies(), mfaCookieName)
	if mfaCookie == nil || !mfaCookie.HttpOnly || mfaCookie.SameSite != http.SameSiteStrictMode || mfaCookie.Path != "/api/v1/auth/mfa" {
		t.Fatalf("mfa cookie=%+v", mfaCookie)
	}
	complete := func(remote, value string, cookie *http.Cookie) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/mfa/totp", strings.NewReader(`{"code":"`+value+`"}`))
		request.RemoteAddr = remote
		request.Header.Set("Origin", "http://127.0.0.1")
		request.AddCookie(cookie)
		recorder := httptest.NewRecorder()
		completeTOTPLogin(recorder, request, manager, database, runtime, pending, &sync.Mutex{}, nil)
		return recorder
	}
	crossSource := complete("127.0.0.2:2000", code, mfaCookie)
	if crossSource.Code != http.StatusUnauthorized || cookieNamed(crossSource.Result().Cookies(), sessionCookieName) != nil {
		t.Fatalf("cross-source status=%d body=%s cookies=%+v", crossSource.Code, crossSource.Body.String(), crossSource.Result().Cookies())
	}
	finished := complete("127.0.0.1:3000", code, mfaCookie)
	if finished.Code != http.StatusOK || !strings.Contains(finished.Body.String(), `"method":"password+totp"`) {
		t.Fatalf("finish status=%d body=%s", finished.Code, finished.Body.String())
	}
	sessionCookie := cookieNamed(finished.Result().Cookies(), sessionCookieName)
	if sessionCookie == nil || !manager.Valid(sessionCookie.Value) {
		t.Fatalf("session cookie=%+v sessions=%+v", sessionCookie, manager.Sessions(""))
	}
	if recent := manager.RecentAuthentication(sessionCookie.Value, "127.0.0.1"); !recent.Recent || recent.Method != identity.AuthenticationMethodTOTP {
		t.Fatalf("recent=%+v", recent)
	}
	secondPrimary := begin("127.0.0.1:4000")
	secondMFA := cookieNamed(secondPrimary.Result().Cookies(), mfaCookieName)
	replay := complete("127.0.0.1:5000", code, secondMFA)
	if replay.Code != http.StatusUnauthorized || !strings.Contains(replay.Body.String(), "invalid_credentials") {
		t.Fatalf("replay status=%d body=%s", replay.Code, replay.Body.String())
	}
}

func TestPasswordLoginRechecksTOTPPolicyAfterPrimaryVerificationBeforeIssuingSession(t *testing.T) {
	database, manager := unconfiguredTOTPTestSystem(t)
	if _, _, err := database.ReplaceOwnerRecoveryCodes(context.Background()); err != nil {
		t.Fatal(err)
	}
	secret := []byte("12345678901234567890")
	sealed, err := openfieldtotp.Seal(testTOTPKey(), secret)
	if err != nil {
		t.Fatal(err)
	}
	defer openfieldtotp.Zero(sealed)

	var policyMu sync.Mutex
	policyMu.Lock()
	policyReached := make(chan struct{})
	basePolicy := storedTOTPPolicy(database, &policyMu)
	resolver := func(ctx context.Context, userID string) (bool, func(), error) {
		close(policyReached)
		return basePolicy(ctx, userID)
	}
	pending := newPendingAuthenticationStore()
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/login",
		strings.NewReader(`{"password":"correct horse battery staple","clientName":"Policy Race Browser"}`))
	request.RemoteAddr = "127.0.0.1:1000"
	request.Header.Set("Origin", "http://127.0.0.1")
	recorder := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		loginLocalAdminWithPolicyResolver(recorder, request, manager, resolver, pending)
		close(done)
	}()
	<-policyReached
	step := time.Now().UTC().Unix()/openfieldtotp.PeriodSeconds - 1
	if _, err := database.ConfigureOwnerTOTP(context.Background(), sealed, step); err != nil {
		policyMu.Unlock()
		<-done
		t.Fatal(err)
	}
	policyMu.Unlock()
	<-done
	if recorder.Code != http.StatusAccepted || !strings.Contains(recorder.Body.String(), `"mfaRequired":true`) ||
		cookieNamed(recorder.Result().Cookies(), sessionCookieName) != nil || cookieNamed(recorder.Result().Cookies(), mfaCookieName) == nil {
		t.Fatalf("status=%d body=%s cookies=%+v", recorder.Code, recorder.Body.String(), recorder.Result().Cookies())
	}
}

func TestMemberPasswordAndTOTPLoginBindsExactPrincipal(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	member, _ := identity.DeriveCredential("user-login-member", "login.member", "Login Member", "member", "member login password")
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.ReplaceUserRecoveryCodes(ctx, member.UserID); err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2026, 7, 20, 12, 0, 0, 0, time.UTC)
	secret := []byte("12345678901234567890")
	sealed, err := openfieldtotp.SealForUser(testTOTPKey(), member.UserID, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ConfigureUserTOTP(ctx, member.UserID, sealed, fixed.Unix()/openfieldtotp.PeriodSeconds-1); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{member})
	if err != nil {
		t.Fatal(err)
	}
	pending := newPendingAuthenticationStore()
	var auditedUser, auditedOutcome string
	loginRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/login",
		strings.NewReader(`{"username":" LOGIN.Member ","password":"member login password","clientName":"Member Browser"}`))
	loginRequest.RemoteAddr = "127.0.0.1:1000"
	loginRequest.Header.Set("Origin", "http://127.0.0.1")
	loginRecorder := httptest.NewRecorder()
	loginUserWithPolicyResolver(loginRecorder, loginRequest, directory, storedTOTPPolicy(database, &sync.Mutex{}), pending, func(userID, outcome string) {
		auditedUser, auditedOutcome = userID, outcome
	})
	if loginRecorder.Code != http.StatusAccepted || auditedUser != member.UserID || auditedOutcome != "mfa_required" {
		t.Fatalf("status=%d body=%s audit=%s/%s", loginRecorder.Code, loginRecorder.Body.String(), auditedUser, auditedOutcome)
	}
	mfaCookie := cookieNamed(loginRecorder.Result().Cookies(), mfaCookieName)
	if mfaCookie == nil || cookieNamed(loginRecorder.Result().Cookies(), sessionCookieName) != nil {
		t.Fatalf("cookies=%+v", loginRecorder.Result().Cookies())
	}
	code, err := openfieldtotp.Generate(secret, fixed, openfieldtotp.Digits)
	if err != nil {
		t.Fatal(err)
	}
	runtime := &totpRuntime{key: testTOTPKey(), available: true, now: func() time.Time { return fixed }}
	finishRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/mfa/totp", strings.NewReader(`{"code":"`+code+`"}`))
	finishRequest.RemoteAddr = "127.0.0.1:1000"
	finishRequest.Header.Set("Origin", "http://127.0.0.1")
	finishRequest.AddCookie(mfaCookie)
	finishRecorder := httptest.NewRecorder()
	completeTOTPLogin(finishRecorder, finishRequest, directory, database, runtime, pending, &sync.Mutex{}, nil)
	if finishRecorder.Code != http.StatusOK || !strings.Contains(finishRecorder.Body.String(), `"user":"login.member"`) {
		t.Fatalf("finish status=%d body=%s", finishRecorder.Code, finishRecorder.Body.String())
	}
	sessionCookie := cookieNamed(finishRecorder.Result().Cookies(), sessionCookieName)
	if sessionCookie == nil {
		t.Fatalf("finish cookies=%+v", finishRecorder.Result().Cookies())
	}
	principal, ok := directory.Principal(sessionCookie.Value)
	if !ok || principal.UserID != member.UserID || principal.Role != "member" {
		t.Fatalf("principal=%+v ok=%v", principal, ok)
	}
}

func TestMemberSelfServiceRecoveryTOTPAndPasswordStayAccountScoped(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("owner self service password")
	member, _ := identity.DeriveCredential("user-self-service-member", "self.member", "Self Service Member", "member", "member self service password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	ownerCodes, _, err := database.ReplaceUserRecoveryCodes(ctx, owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	ownerToken, _, err := directory.Authenticate("owner self service password", "127.0.0.1", "Owner Browser")
	if err != nil {
		t.Fatal(err)
	}
	memberToken, _, err := directory.AuthenticateUser(member.Username, "member self service password", "127.0.0.1", "Member Browser")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := directory.MarkRecentAuthentication(memberToken, "127.0.0.1", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	memberRequest := func(method, target, body, token string) *http.Request {
		request := httptest.NewRequest(method, "http://127.0.0.1"+target, strings.NewReader(body))
		request.RemoteAddr = "127.0.0.1:41000"
		request.Header.Set("Origin", "http://127.0.0.1")
		request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		return request
	}
	recoveryHandler := authRecoveryCodesHandler(directory, database, &sync.Mutex{}, nil)
	rotated := httptest.NewRecorder()
	recoveryHandler(rotated, memberRequest(http.MethodPost, "/api/v1/auth/recovery-codes/rotate", "", memberToken))
	var recoveryPayload struct {
		Codes []string `json:"codes"`
	}
	if rotated.Code != http.StatusOK || json.Unmarshal(rotated.Body.Bytes(), &recoveryPayload) != nil || len(recoveryPayload.Codes) != 10 {
		t.Fatalf("member recovery rotation status=%d body=%s", rotated.Code, rotated.Body.String())
	}
	if ownerStatus, err := database.UserRecoveryCodeStatus(ctx, owner.UserID); err != nil || ownerStatus.Remaining != 10 {
		t.Fatalf("owner recovery status=%+v err=%v", ownerStatus, err)
	}

	fixed := time.Date(2026, 7, 20, 12, 30, 0, 0, time.UTC)
	runtime := &totpRuntime{key: testTOTPKey(), available: true, now: func() time.Time { return fixed }}
	enrollments := newTOTPEnrollmentStore()
	enrollments.now = runtime.now
	started := httptest.NewRecorder()
	beginTOTPEnrollment(started, memberRequest(http.MethodPost, "/api/v1/auth/totp/begin", "", memberToken), directory, database, runtime, enrollments, func() string { return "Team Instance" }, nil)
	var enrollment struct {
		Secret          string `json:"secret"`
		ProvisioningURI string `json:"provisioningUri"`
	}
	if started.Code != http.StatusOK || json.Unmarshal(started.Body.Bytes(), &enrollment) != nil || enrollment.Secret == "" ||
		!strings.Contains(enrollment.ProvisioningURI, "self.member") {
		t.Fatalf("member TOTP begin status=%d body=%s", started.Code, started.Body.String())
	}
	secret, err := openfieldtotp.DecodeSecret(enrollment.Secret)
	if err != nil {
		t.Fatal(err)
	}
	defer openfieldtotp.Zero(secret)
	code, _ := openfieldtotp.Generate(secret, fixed, openfieldtotp.Digits)
	finished := httptest.NewRecorder()
	finishTOTPEnrollment(finished, memberRequest(http.MethodPost, "/api/v1/auth/totp/finish", `{"code":"`+code+`"}`, memberToken), directory, database, enrollments, &sync.Mutex{}, nil)
	if finished.Code != http.StatusOK || !strings.Contains(finished.Body.String(), `"configured":true`) {
		t.Fatalf("member TOTP finish status=%d body=%s", finished.Code, finished.Body.String())
	}
	if status, err := database.UserTOTPStatus(ctx, member.UserID); err != nil || !status.Configured {
		t.Fatalf("member TOTP status=%+v err=%v", status, err)
	}
	if status, err := database.UserTOTPStatus(ctx, owner.UserID); err != nil || status.Configured {
		t.Fatalf("owner TOTP status=%+v err=%v", status, err)
	}

	runtime.now = func() time.Time { return fixed.Add(time.Duration(openfieldtotp.PeriodSeconds) * time.Second) }
	nextCode, _ := openfieldtotp.Generate(secret, runtime.now(), openfieldtotp.Digits)
	reauthenticated := httptest.NewRecorder()
	reauthenticateWithTOTP(reauthenticated, memberRequest(http.MethodPost, "/api/v1/auth/reauth/totp", `{"code":"`+nextCode+`"}`, memberToken), directory, database, runtime, nil)
	if reauthenticated.Code != http.StatusOK || !directory.RecentAuthentication(memberToken, "127.0.0.1").Recent {
		t.Fatalf("member TOTP reauth status=%d body=%s", reauthenticated.Code, reauthenticated.Body.String())
	}
	deniedDisable := httptest.NewRecorder()
	manageTOTP(deniedDisable, memberRequest(http.MethodDelete, "/api/v1/auth/totp", "", memberToken), nil, directory, database, runtime,
		newPendingAuthenticationStore(), enrollments, &sync.Mutex{}, nil, nil)
	if deniedDisable.Code != http.StatusConflict || !strings.Contains(deniedDisable.Body.String(), "mfa_required_by_account_policy") {
		t.Fatalf("member TOTP disable status=%d body=%s", deniedDisable.Code, deniedDisable.Body.String())
	}

	changed := httptest.NewRecorder()
	authPasswordHandler(directory, database, &sync.Mutex{}, nil, "instance-test")(
		changed, memberRequest(http.MethodPost, "/api/v1/auth/password", `{"newPassword":"member replacement password"}`, memberToken),
	)
	if changed.Code != http.StatusOK || directory.Valid(memberToken) || !directory.Valid(ownerToken) {
		t.Fatalf("member password change status=%d body=%s member_valid=%v owner_valid=%v", changed.Code, changed.Body.String(), directory.Valid(memberToken), directory.Valid(ownerToken))
	}
	if memberStatus, err := database.UserRecoveryCodeStatus(ctx, member.UserID); err != nil || memberStatus.Remaining != 0 {
		t.Fatalf("member recovery after password=%+v err=%v", memberStatus, err)
	}
	if valid, err := database.ConsumeUserRecoveryCode(ctx, owner.UserID, ownerCodes[0]); err != nil || !valid {
		t.Fatalf("owner recovery after member password valid=%v err=%v", valid, err)
	}
	if status, err := database.UserTOTPStatus(ctx, member.UserID); err != nil || !status.Configured {
		t.Fatalf("member TOTP after password=%+v err=%v", status, err)
	}

	pending := newPendingAuthenticationStore()
	loginRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/login",
		strings.NewReader(`{"username":"self.member","password":"member replacement password","clientName":"Member New Password"}`))
	loginRequest.RemoteAddr = "127.0.0.1:42000"
	loginRequest.Header.Set("Origin", "http://127.0.0.1")
	loginRecorder := httptest.NewRecorder()
	loginUserWithPolicyResolver(loginRecorder, loginRequest, directory, storedTOTPPolicy(database, &sync.Mutex{}), pending, nil)
	if loginRecorder.Code != http.StatusAccepted || !strings.Contains(loginRecorder.Body.String(), `"mfaRequired":true`) {
		t.Fatalf("member new password login status=%d body=%s", loginRecorder.Code, loginRecorder.Body.String())
	}
	mfaCookie := cookieNamed(loginRecorder.Result().Cookies(), mfaCookieName)
	runtime.now = func() time.Time { return fixed.Add(2 * time.Duration(openfieldtotp.PeriodSeconds) * time.Second) }
	loginCode, _ := openfieldtotp.Generate(secret, runtime.now(), openfieldtotp.Digits)
	finishLogin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/mfa/totp", strings.NewReader(`{"code":"`+loginCode+`"}`))
	finishLogin.RemoteAddr = "127.0.0.1:42001"
	finishLogin.Header.Set("Origin", "http://127.0.0.1")
	finishLogin.AddCookie(mfaCookie)
	finishLoginRecorder := httptest.NewRecorder()
	completeTOTPLogin(finishLoginRecorder, finishLogin, directory, database, runtime, pending, &sync.Mutex{}, nil)
	if finishLoginRecorder.Code != http.StatusOK || cookieNamed(finishLoginRecorder.Result().Cookies(), sessionCookieName) == nil {
		t.Fatalf("member new password MFA status=%d body=%s", finishLoginRecorder.Code, finishLoginRecorder.Body.String())
	}
}

func TestMemberWithoutTOTPIsNotActivatedByPasswordOnly(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	member, _ := identity.DeriveCredential("user-incomplete-member", "incomplete.member", "Incomplete Member", "member", "incomplete member password")
	if _, err := database.CreateUser(context.Background(), member, false); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{member})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/login",
		strings.NewReader(`{"username":"incomplete.member","password":"incomplete member password"}`))
	request.RemoteAddr = "127.0.0.1:1000"
	recorder := httptest.NewRecorder()
	loginUserWithPolicyResolver(recorder, request, directory, storedTOTPPolicy(database, &sync.Mutex{}), newPendingAuthenticationStore(), nil)
	if recorder.Code != http.StatusForbidden || !strings.Contains(recorder.Body.String(), "account_setup_incomplete") || len(directory.Sessions("not-a-token")) != 0 {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if cookieNamed(recorder.Result().Cookies(), sessionCookieName) != nil || cookieNamed(recorder.Result().Cookies(), mfaCookieName) != nil {
		t.Fatalf("cookies=%+v", recorder.Result().Cookies())
	}
}

func TestTOTPEnrollmentNeedsRecoveryAndRecentAuthThenStrongProofControlsDisable(t *testing.T) {
	database, manager := unconfiguredTOTPTestSystem(t)
	key := testTOTPKey()
	runtime, err := newTOTPRuntime(base64.RawURLEncoding.EncodeToString(key), database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.close)
	now := time.Now().UTC().Truncate(time.Second)
	runtime.now = func() time.Time { return now }
	enrollments := newTOTPEnrollmentStore()
	enrollments.now = runtime.now
	token, _, err := manager.Authenticate("correct horse battery staple", "127.0.0.1", "Settings Browser")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.MarkRecentAuthentication(token, "127.0.0.1", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	begin := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/totp/begin", nil)
		request.RemoteAddr = "127.0.0.1:1000"
		request.Header.Set("Origin", "http://127.0.0.1")
		request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		recorder := httptest.NewRecorder()
		beginTOTPEnrollment(recorder, request, manager, database, runtime, enrollments, func() string { return "家庭实例" }, nil)
		return recorder
	}
	withoutRecovery := begin()
	if withoutRecovery.Code != http.StatusConflict || !strings.Contains(withoutRecovery.Body.String(), "recovery_codes_required") {
		t.Fatalf("without recovery status=%d body=%s", withoutRecovery.Code, withoutRecovery.Body.String())
	}
	if _, _, err := database.ReplaceOwnerRecoveryCodes(context.Background()); err != nil {
		t.Fatal(err)
	}
	started := begin()
	var enrollment struct {
		Secret          string `json:"secret"`
		ProvisioningURI string `json:"provisioningUri"`
	}
	if started.Code != http.StatusOK || json.Unmarshal(started.Body.Bytes(), &enrollment) != nil || enrollment.Secret == "" ||
		!strings.HasPrefix(enrollment.ProvisioningURI, "otpauth://totp/") || !strings.Contains(enrollment.ProvisioningURI, "issuer=%E5%AE%B6%E5%BA%AD%E5%AE%9E%E4%BE%8B") {
		t.Fatalf("started status=%d body=%s enrollment=%+v", started.Code, started.Body.String(), enrollment)
	}
	secret, err := openfieldtotp.DecodeSecret(enrollment.Secret)
	if err != nil {
		t.Fatal(err)
	}
	code, _ := openfieldtotp.Generate(secret, now, openfieldtotp.Digits)
	finishRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/totp/finish", strings.NewReader(`{"code":"`+code+`"}`))
	finishRequest.RemoteAddr = "127.0.0.1:2000"
	finishRequest.Header.Set("Origin", "http://127.0.0.1")
	finishRequest.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	finishRecorder := httptest.NewRecorder()
	finishTOTPEnrollment(finishRecorder, finishRequest, manager, database, enrollments, &sync.Mutex{}, nil)
	if finishRecorder.Code != http.StatusOK || !strings.Contains(finishRecorder.Body.String(), `"configured":true`) {
		t.Fatalf("finish status=%d body=%s", finishRecorder.Code, finishRecorder.Body.String())
	}
	configured, err := database.OwnerTOTP(context.Background())
	if err != nil || string(configured.SecretCiphertext) == string(secret) || configured.LastUsedStep != now.Unix()/openfieldtotp.PeriodSeconds {
		t.Fatalf("configured=%+v err=%v", configured, err)
	}
	// A password-only recent marker cannot disable the newly active factor.
	if _, err := manager.MarkRecentAuthentication(token, "127.0.0.1", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	deleteRequest := func() *http.Request {
		request := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1/api/v1/auth/totp", nil)
		request.RemoteAddr = "127.0.0.1:3000"
		request.Header.Set("Origin", "http://127.0.0.1")
		request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		return request
	}
	denied := httptest.NewRecorder()
	manageTOTP(denied, deleteRequest(), nil, manager, database, runtime, newPendingAuthenticationStore(), enrollments, &sync.Mutex{}, nil, nil)
	if denied.Code != http.StatusPreconditionRequired || !strings.Contains(denied.Body.String(), "strong_recent_authentication_required") {
		t.Fatalf("password-only disable status=%d body=%s", denied.Code, denied.Body.String())
	}
	if _, err := manager.MarkRecentAuthentication(token, "127.0.0.1", identity.AuthenticationMethodTOTP); err != nil {
		t.Fatal(err)
	}
	disabled := httptest.NewRecorder()
	manageTOTP(disabled, deleteRequest(), nil, manager, database, runtime, newPendingAuthenticationStore(), enrollments, &sync.Mutex{}, nil, nil)
	if disabled.Code != http.StatusOK || manager.Valid(token) {
		t.Fatalf("disable status=%d body=%s valid=%v", disabled.Code, disabled.Body.String(), manager.Valid(token))
	}
	if status, err := database.OwnerTOTPStatus(context.Background()); err != nil || status.Configured {
		t.Fatalf("status=%+v err=%v", status, err)
	}
}

func TestConfiguredTOTPRequiresMatchingDeploymentKeyAtStartup(t *testing.T) {
	database, _, _, _ := configuredTOTPTestSystem(t)
	if _, err := newTOTPRuntime("", database); err == nil {
		t.Fatal("configured TOTP started without its deployment key")
	}
	wrong := make([]byte, 32)
	wrong[0] = 99
	if _, err := newTOTPRuntime(base64.RawURLEncoding.EncodeToString(wrong), database); err == nil {
		t.Fatal("configured TOTP started with a wrong deployment key")
	}
}

func TestRecoveryCodesCannotBeEmptiedWhileTOTPIsEnabled(t *testing.T) {
	database, manager, _, _ := configuredTOTPTestSystem(t)
	token, _, err := manager.Authenticate("correct horse battery staple", "127.0.0.1", "Settings Browser")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.MarkRecentAuthentication(token, "127.0.0.1", identity.AuthenticationMethodTOTP); err != nil {
		t.Fatal(err)
	}
	handler := authRecoveryCodesHandler(manager, database, &sync.Mutex{}, nil)
	request := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1/api/v1/auth/recovery-codes", nil)
	request.RemoteAddr = "127.0.0.1:1000"
	request.Header.Set("Origin", "http://127.0.0.1")
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	recorder := httptest.NewRecorder()
	handler(recorder, request)
	if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), "recovery_codes_required_for_totp") {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	status, err := database.OwnerRecoveryCodeStatus(context.Background())
	if err != nil || status.Remaining != 10 {
		t.Fatalf("status=%+v err=%v", status, err)
	}
}

func TestOIDCWithConfiguredTOTPReturnsPendingTransactionBeforeSession(t *testing.T) {
	database, manager, runtime, secret := configuredTOTPTestSystem(t)
	provider, providerState := newServerOIDCTestProvider(t)
	client, err := oidcauth.New(context.Background(), oidcauth.Config{
		Issuer: provider.URL, ClientID: "openfield-server-test", ClientSecret: "test-secret",
		RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback", AllowedSubject: "configured-owner", Name: "Example Identity",
	})
	if err != nil {
		t.Fatal(err)
	}
	beginRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/auth/oidc/begin", strings.NewReader(`{"clientName":"OIDC MFA Browser"}`))
	beginRequest.RemoteAddr = "127.0.0.1:41000"
	beginRequest.Header.Set("Origin", "http://127.0.0.1:8787")
	beginRecorder := httptest.NewRecorder()
	beginOIDCLogin(beginRecorder, beginRequest, manager, client)
	var beginPayload struct {
		AuthorizationURL string `json:"authorizationUrl"`
	}
	if beginRecorder.Code != http.StatusOK || json.Unmarshal(beginRecorder.Body.Bytes(), &beginPayload) != nil {
		t.Fatalf("begin status=%d body=%s", beginRecorder.Code, beginRecorder.Body.String())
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
	providerState.sid = "oidc-mfa-provider-session"
	providerState.mu.Unlock()
	callbackRequest := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/auth/oidc/callback?state="+url.QueryEscape(query.Get("state"))+"&code=valid-code", nil)
	callbackRequest.RemoteAddr = "127.0.0.1:41001"
	callbackRequest.AddCookie(cookieNamed(beginRecorder.Result().Cookies(), oidcTransactionCookieName))
	callbackRecorder := httptest.NewRecorder()
	pending := newPendingAuthenticationStore()
	var policyMu sync.Mutex
	finishOIDCLoginWithPolicyResolver(callbackRecorder, callbackRequest, nil, manager, client, nil,
		storedTOTPPolicy(database, &policyMu), pending, nil)
	if callbackRecorder.Code != http.StatusSeeOther || callbackRecorder.Header().Get("Location") != "/?auth=oidc-mfa-required" || cookieNamed(callbackRecorder.Result().Cookies(), sessionCookieName) != nil {
		t.Fatalf("callback status=%d location=%q cookies=%+v", callbackRecorder.Code, callbackRecorder.Header().Get("Location"), callbackRecorder.Result().Cookies())
	}
	mfaCookie := cookieNamed(callbackRecorder.Result().Cookies(), mfaCookieName)
	if mfaCookie == nil || !mfaCookie.HttpOnly || mfaCookie.Path != "/api/v1/auth/mfa" || mfaCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("mfa cookie=%+v", mfaCookie)
	}
	code, _ := openfieldtotp.Generate(secret, runtime.now(), openfieldtotp.Digits)
	finishRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/mfa/totp", strings.NewReader(`{"code":"`+code+`"}`))
	finishRequest.RemoteAddr = "127.0.0.1:41002"
	finishRequest.Header.Set("Origin", "http://127.0.0.1")
	finishRequest.AddCookie(mfaCookie)
	finishRecorder := httptest.NewRecorder()
	completeTOTPLogin(finishRecorder, finishRequest, manager, database, runtime, pending, &sync.Mutex{}, nil)
	sessionCookie := cookieNamed(finishRecorder.Result().Cookies(), sessionCookieName)
	if finishRecorder.Code != http.StatusOK || !strings.Contains(finishRecorder.Body.String(), `"method":"oidc+totp"`) || sessionCookie == nil || !manager.Valid(sessionCookie.Value) || len(manager.Sessions(sessionCookie.Value)) != 1 {
		t.Fatalf("finish status=%d body=%s cookie=%+v", finishRecorder.Code, finishRecorder.Body.String(), sessionCookie)
	}
	sessionHash := sha256.Sum256([]byte(provider.URL + "\x00sid\x00oidc-mfa-provider-session"))
	if revoked := manager.RevokeOIDCSessionsByHash(sessionHash); revoked != 1 || manager.Valid(sessionCookie.Value) {
		t.Fatalf("OIDC+TOTP sid binding revoked=%d valid=%v", revoked, manager.Valid(sessionCookie.Value))
	}
}

func configuredTOTPTestSystem(t *testing.T) (*store.Store, *identity.Manager, *totpRuntime, []byte) {
	t.Helper()
	database, manager := unconfiguredTOTPTestSystem(t)
	if _, _, err := database.ReplaceOwnerRecoveryCodes(context.Background()); err != nil {
		t.Fatal(err)
	}
	key := testTOTPKey()
	secret := []byte("12345678901234567890")
	sealed, err := openfieldtotp.Seal(key, secret)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if _, err := database.ConfigureOwnerTOTP(context.Background(), sealed, now.Unix()/openfieldtotp.PeriodSeconds-1); err != nil {
		t.Fatal(err)
	}
	runtime, err := newTOTPRuntime(base64.RawURLEncoding.EncodeToString(key), database)
	if err != nil {
		t.Fatal(err)
	}
	runtime.now = func() time.Time { return now }
	t.Cleanup(runtime.close)
	return database, manager, runtime, secret
}

func unconfiguredTOTPTestSystem(t *testing.T) (*store.Store, *identity.Manager) {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	credential, err := identity.DeriveOwnerCredential("correct horse battery staple")
	if err != nil || database.CreateOwner(context.Background(), credential) != nil {
		t.Fatalf("owner err=%v", err)
	}
	manager, err := identity.NewFromCredential(credential)
	if err != nil {
		t.Fatal(err)
	}
	return database, manager
}

func testTOTPKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func TestPendingAuthenticationStoreClaimsExactlyOnce(t *testing.T) {
	store := newPendingAuthenticationStore()
	if _, ok := store.claim("missing"); ok {
		t.Fatal("missing transaction claimed")
	}
	manager, err := identity.New("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	proof, err := manager.BeginPasswordAuthentication("correct horse battery staple", "127.0.0.1", "Browser")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := store.begin(proof, "password")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.claim(token); !ok {
		t.Fatal("first claim failed")
	}
	if _, ok := store.claim(token); ok {
		t.Fatal("concurrent claim succeeded")
	}
	store.release(token)
	if _, ok := store.claim(token); !ok {
		t.Fatal("released transaction was not retryable")
	}
	store.finish(token)
	if _, ok := store.claim(token); ok {
		t.Fatal("finished transaction replayed")
	}
}

func TestUnconfiguredRuntimeIsUnavailableWithoutKey(t *testing.T) {
	database, _ := unconfiguredTOTPTestSystem(t)
	runtime, err := newTOTPRuntime("", database)
	if err != nil || runtime.available || runtime.reason != "encryption_key_missing" {
		t.Fatalf("runtime=%+v err=%v", runtime, err)
	}
	if _, err := newTOTPRuntime("not-base64url", database); !errors.Is(err, openfieldtotp.ErrInvalidEncryptionKey) {
		t.Fatalf("invalid key err=%v", err)
	}
}
