package main

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	openfieldtotp "github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/totp"
)

func TestAccountSecurityResetHTTPFlowRevokesSessionsAndReturnsNewRecoveryCodesOnce(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("owner assisted reset password")
	admin, _ := identity.DeriveCredential("user-http-security-reset-admin", "http.reset.admin", "HTTP Reset Admin", "admin", "admin assisted reset password")
	member, _ := identity.DeriveCredential("user-http-security-reset", "http.reset", "HTTP Reset", "member", "member password before assisted reset")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	for _, credential := range []identity.Credential{admin, member} {
		if _, err := database.CreateUser(ctx, credential, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := database.PasskeyUserHandle(ctx, member.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUserPasskey(ctx, member.UserID, store.PasskeyCredential{
		Name: "Reset Touch ID", RPID: "127.0.0.1", CredentialID: []byte("http-reset-passkey"),
		PublicKeyDER: []byte("http-reset-public-key"), Algorithm: -8,
	}); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, admin, member})
	if err != nil {
		t.Fatal(err)
	}
	adminToken, _, err := directory.AuthenticateUser(admin.Username, "admin assisted reset password", "127.0.0.3", "Admin")
	if err != nil {
		t.Fatal(err)
	}
	ownerToken, _, err := directory.Authenticate("owner assisted reset password", "127.0.0.1", "Owner")
	if err != nil {
		t.Fatal(err)
	}
	memberToken, _, err := directory.AuthenticateUser(member.Username, "member password before assisted reset", "127.0.0.2", "Member")
	if err != nil {
		t.Fatal(err)
	}
	runtime := &totpRuntime{key: testTOTPKey(), available: true, now: time.Now}
	pendingResets := newSecurityResetEnrollmentStore()
	pendingAuthentications := newPendingAuthenticationStore()
	totpEnrollments := newTOTPEnrollmentStore()
	var credentialMutationMu sync.Mutex
	mux := http.NewServeMux()
	registerTeamRoutes(mux, slog.Default(), database, directory, teamSecurityResetDependencies{
		runtime: runtime, credentialMutationMu: &credentialMutationMu,
		pendingAuthentications: pendingAuthentications, totpEnrollments: totpEnrollments,
	})
	registerSecurityResetRoutes(mux, slog.Default(), database, directory, runtime, pendingResets,
		pendingAuthentications, totpEnrollments, &credentialMutationMu, func() string { return "Reset Test" })

	teamRequest := func(path, body, token, remoteIP string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, strings.NewReader(body))
		r.RemoteAddr = remoteIP + ":2000"
		r.Header.Set("Origin", "http://127.0.0.1")
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	withoutRecent := teamRequest("/api/v1/team/users/"+member.UserID+"/security-reset", `{}`, ownerToken, "127.0.0.1")
	if withoutRecent.Code != http.StatusPreconditionRequired {
		t.Fatalf("non-recent status=%d body=%s", withoutRecent.Code, withoutRecent.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, "127.0.0.1", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	weakPrepare := teamRequest("/api/v1/team/users/"+member.UserID+"/security-reset", `{}`, ownerToken, "127.0.0.1")
	if weakPrepare.Code != http.StatusPreconditionRequired || !strings.Contains(weakPrepare.Body.String(), "strong_recent_authentication_required") {
		t.Fatalf("password prepare status=%d body=%s", weakPrepare.Code, weakPrepare.Body.String())
	}
	if recent := directory.RecentAuthentication(ownerToken, "127.0.0.1"); !recent.Recent || recent.Method != identity.AuthenticationMethodPassword {
		t.Fatalf("weak recent marker should not be consumed: %+v", recent)
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, "127.0.0.1", identity.AuthenticationMethodPasskey); err != nil {
		t.Fatal(err)
	}
	invalidLifetime := teamRequest("/api/v1/team/users/"+member.UserID+"/security-reset", `{"expiresHours":25}`, ownerToken, "127.0.0.1")
	if invalidLifetime.Code != http.StatusBadRequest {
		t.Fatalf("invalid lifetime status=%d body=%s", invalidLifetime.Code, invalidLifetime.Body.String())
	}
	if recent := directory.RecentAuthentication(ownerToken, "127.0.0.1"); !recent.Recent || recent.Method != identity.AuthenticationMethodPasskey {
		t.Fatalf("invalid request consumed strong marker: %+v", recent)
	}
	created := teamRequest("/api/v1/team/users/"+member.UserID+"/security-reset", `{}`, ownerToken, "127.0.0.1")
	var prepared struct {
		Approval                     store.AccountSecurityResetApproval `json:"approval"`
		AccountLocked                bool                               `json:"accountLocked"`
		SecretCreated                bool                               `json:"secretCreated"`
		StrongAuthenticationConsumed bool                               `json:"strongAuthenticationConsumed"`
	}
	if created.Code != http.StatusAccepted || json.Unmarshal(created.Body.Bytes(), &prepared) != nil ||
		prepared.Approval.UserID != member.UserID || prepared.Approval.Status != "pending" || prepared.Approval.PreparedAuthenticationMethod != identity.AuthenticationMethodPasskey ||
		prepared.AccountLocked || prepared.SecretCreated || !prepared.StrongAuthenticationConsumed {
		t.Fatalf("prepare status=%d body=%s payload=%+v", created.Code, created.Body.String(), prepared)
	}
	if recent := directory.RecentAuthentication(ownerToken, "127.0.0.1"); recent.Recent {
		t.Fatalf("prepare strong marker was reusable: %+v", recent)
	}
	if !directory.Valid(memberToken) {
		t.Fatal("member session was revoked during prepare")
	}
	if user, err := database.User(ctx, member.UserID); err != nil || user.SecurityResetRequired {
		t.Fatalf("prepare locked member user=%+v err=%v", user, err)
	}
	listRequest := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/team/security-reset-approvals", nil)
	listRequest.RemoteAddr = "127.0.0.1:2000"
	listRequest.AddCookie(&http.Cookie{Name: sessionCookieName, Value: ownerToken})
	listRecorder := httptest.NewRecorder()
	mux.ServeHTTP(listRecorder, listRequest)
	var listed struct {
		Approvals               []store.AccountSecurityResetApproval `json:"approvals"`
		MaxApprovals            int                                  `json:"maxApprovals"`
		ApprovalLifetimeSeconds int                                  `json:"approvalLifetimeSeconds"`
	}
	if listRecorder.Code != http.StatusOK || json.Unmarshal(listRecorder.Body.Bytes(), &listed) != nil || len(listed.Approvals) != 1 ||
		listed.Approvals[0].ID != prepared.Approval.ID || listed.MaxApprovals != 64 || listed.ApprovalLifetimeSeconds != 900 {
		t.Fatalf("list status=%d body=%s payload=%+v", listRecorder.Code, listRecorder.Body.String(), listed)
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, "127.0.0.1", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	cancelledResponse := teamRequest("/api/v1/team/security-reset-approvals/"+prepared.Approval.ID+"/cancel", `{}`, ownerToken, "127.0.0.1")
	var cancelled struct {
		Approval store.AccountSecurityResetApproval `json:"approval"`
	}
	if cancelledResponse.Code != http.StatusOK || json.Unmarshal(cancelledResponse.Body.Bytes(), &cancelled) != nil ||
		cancelled.Approval.Status != "cancelled" || cancelled.Approval.CancelledBy != owner.UserID {
		t.Fatalf("cancel status=%d body=%s payload=%+v", cancelledResponse.Code, cancelledResponse.Body.String(), cancelled)
	}
	if !directory.Valid(memberToken) {
		t.Fatal("member session was revoked by cancellation")
	}
	if user, err := database.User(ctx, member.UserID); err != nil || user.SecurityResetRequired {
		t.Fatalf("cancel locked member user=%+v err=%v", user, err)
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, "127.0.0.1", identity.AuthenticationMethodTOTP); err != nil {
		t.Fatal(err)
	}
	created = teamRequest("/api/v1/team/users/"+member.UserID+"/security-reset", `{}`, ownerToken, "127.0.0.1")
	if created.Code != http.StatusAccepted || json.Unmarshal(created.Body.Bytes(), &prepared) != nil || prepared.Approval.Status != "pending" {
		t.Fatalf("prepare after cancel status=%d body=%s payload=%+v", created.Code, created.Body.String(), prepared)
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, "127.0.0.1", identity.AuthenticationMethodPasskey); err != nil {
		t.Fatal(err)
	}
	selfApproval := teamRequest("/api/v1/team/security-reset-approvals/"+prepared.Approval.ID+"/approve", `{}`, ownerToken, "127.0.0.1")
	if selfApproval.Code != http.StatusConflict || !strings.Contains(selfApproval.Body.String(), "distinct_approver_required") {
		t.Fatalf("self approval status=%d body=%s", selfApproval.Code, selfApproval.Body.String())
	}
	withoutApproverRecent := teamRequest("/api/v1/team/security-reset-approvals/"+prepared.Approval.ID+"/approve", `{}`, adminToken, "127.0.0.3")
	if withoutApproverRecent.Code != http.StatusPreconditionRequired {
		t.Fatalf("approver non-recent status=%d body=%s", withoutApproverRecent.Code, withoutApproverRecent.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(adminToken, "127.0.0.3", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	weakApproval := teamRequest("/api/v1/team/security-reset-approvals/"+prepared.Approval.ID+"/approve", `{}`, adminToken, "127.0.0.3")
	if weakApproval.Code != http.StatusPreconditionRequired || !strings.Contains(weakApproval.Body.String(), "strong_recent_authentication_required") {
		t.Fatalf("password approval status=%d body=%s", weakApproval.Code, weakApproval.Body.String())
	}
	if recent := directory.RecentAuthentication(adminToken, "127.0.0.3"); !recent.Recent || recent.Method != identity.AuthenticationMethodPassword {
		t.Fatalf("weak approval marker should not be consumed: %+v", recent)
	}
	if _, err := directory.MarkRecentAuthentication(adminToken, "127.0.0.3", identity.AuthenticationMethodTOTP); err != nil {
		t.Fatal(err)
	}
	created = teamRequest("/api/v1/team/security-reset-approvals/"+prepared.Approval.ID+"/approve", `{}`, adminToken, "127.0.0.3")
	var creation struct {
		Approval                     store.AccountSecurityResetApproval `json:"approval"`
		ResetPath                    string                             `json:"resetPath"`
		Reset                        store.AccountSecurityReset         `json:"reset"`
		SessionsRevoked              int                                `json:"sessionsRevoked"`
		StrongAuthenticationConsumed bool                               `json:"strongAuthenticationConsumed"`
	}
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &creation) != nil || creation.Approval.Status != "issued" ||
		creation.Approval.ApprovedAuthenticationMethod != identity.AuthenticationMethodTOTP || !creation.StrongAuthenticationConsumed ||
		!strings.Contains(creation.ResetPath, "#reset=") || creation.Reset.UserID != member.UserID || creation.SessionsRevoked != 1 {
		t.Fatalf("create status=%d body=%s payload=%+v", created.Code, created.Body.String(), creation)
	}
	if recent := directory.RecentAuthentication(adminToken, "127.0.0.3"); recent.Recent {
		t.Fatalf("approval strong marker was reusable: %+v", recent)
	}
	if directory.Valid(memberToken) {
		t.Fatal("member session survived security reset initiation")
	}
	if _, _, err := directory.AuthenticateUser(member.Username, "member password before assisted reset", "127.0.0.2", "Old Password"); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("old runtime password err=%v", err)
	}
	fragment := strings.TrimPrefix(creation.ResetPath, "/#reset=")
	resetSecret, err := url.QueryUnescape(fragment)
	if err != nil || resetSecret == "" {
		t.Fatalf("reset fragment=%q err=%v", fragment, err)
	}

	beginRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/security-reset/begin",
		strings.NewReader(`{"secret":"`+resetSecret+`","password":"member password after assisted reset"}`))
	beginRequest.RemoteAddr = "127.0.0.2:3000"
	beginRequest.Header.Set("Origin", "http://127.0.0.1")
	beginRequest.Header.Set("Content-Type", "application/json")
	beginRecorder := httptest.NewRecorder()
	mux.ServeHTTP(beginRecorder, beginRequest)
	var begin struct {
		TOTPSecret string `json:"totpSecret"`
	}
	if beginRecorder.Code != http.StatusOK || json.Unmarshal(beginRecorder.Body.Bytes(), &begin) != nil || begin.TOTPSecret == "" {
		t.Fatalf("begin status=%d body=%s", beginRecorder.Code, beginRecorder.Body.String())
	}
	cookie := cookieNamed(beginRecorder.Result().Cookies(), securityResetCookieName)
	if cookie == nil || cookie.Path != "/api/v1/security-reset" || cookie.HttpOnly == false {
		t.Fatalf("security reset cookie=%+v", cookie)
	}
	decodedSecret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(begin.TOTPSecret)
	if err != nil {
		t.Fatal(err)
	}
	code, err := openfieldtotp.Generate(decodedSecret, time.Now().UTC(), openfieldtotp.Digits)
	if err != nil {
		t.Fatal(err)
	}
	finishRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/security-reset/finish", strings.NewReader(`{"code":"`+code+`"}`))
	finishRequest.RemoteAddr = "127.0.0.2:3000"
	finishRequest.Header.Set("Origin", "http://127.0.0.1")
	finishRequest.Header.Set("Content-Type", "application/json")
	finishRequest.AddCookie(cookie)
	finishRecorder := httptest.NewRecorder()
	mux.ServeHTTP(finishRecorder, finishRequest)
	var finish struct {
		RecoveryCodes   []string `json:"recoveryCodes"`
		PasskeysRevoked int      `json:"passkeysRevoked"`
		Reauthenticate  bool     `json:"reauthenticate"`
	}
	if finishRecorder.Code != http.StatusOK || json.Unmarshal(finishRecorder.Body.Bytes(), &finish) != nil ||
		len(finish.RecoveryCodes) != 10 || finish.PasskeysRevoked != 1 || !finish.Reauthenticate {
		t.Fatalf("finish status=%d body=%s payload=%+v", finishRecorder.Code, finishRecorder.Body.String(), finish)
	}
	if _, _, err := directory.AuthenticateUser(member.Username, "member password before assisted reset", "127.0.0.2", "Old Password"); !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("old password after completion err=%v", err)
	}
	newToken, _, err := directory.AuthenticateUser(member.Username, "member password after assisted reset", "127.0.0.2", "New Password")
	if err != nil || newToken == "" {
		t.Fatalf("new password token_present=%v err=%v", newToken != "", err)
	}
	directory.Revoke(newToken)
	user, err := database.User(ctx, member.UserID)
	if err != nil || user.SecurityResetRequired {
		t.Fatalf("completed user=%+v err=%v", user, err)
	}
	if passkeys, err := database.ListUserPasskeys(ctx, member.UserID); err != nil || len(passkeys) != 0 {
		t.Fatalf("passkeys=%+v err=%v", passkeys, err)
	}

	replayRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/security-reset/finish", strings.NewReader(`{"code":"`+code+`"}`))
	replayRequest.RemoteAddr = "127.0.0.2:3000"
	replayRequest.Header.Set("Origin", "http://127.0.0.1")
	replayRequest.AddCookie(cookie)
	replayRecorder := httptest.NewRecorder()
	mux.ServeHTTP(replayRecorder, replayRequest)
	if replayRecorder.Code != http.StatusUnauthorized {
		t.Fatalf("replay status=%d body=%s", replayRecorder.Code, replayRecorder.Body.String())
	}
	events, err := database.ListAudit(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]bool{}
	for _, event := range events {
		actions[event.Action] = true
	}
	for _, action := range []string{"team.user.security_reset_prepare", "team.user.security_reset_cancel", "team.user.security_reset_approve", "team.user.security_reset_complete"} {
		if !actions[action] {
			t.Errorf("missing audit action %q", action)
		}
	}
}

func TestAccountSecurityResetPreparationRejectsUnavailableTOTPAndSelfTargetWithoutLocking(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("owner reset policy password")
	member, _ := identity.DeriveCredential("user-reset-unavailable", "reset.unavailable", "Reset Unavailable", "member", "member unavailable password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	directory, _ := identity.NewDirectory([]identity.Credential{owner, member})
	ownerToken, _, _ := directory.Authenticate("owner reset policy password", "127.0.0.1", "Owner")
	if _, err := directory.MarkRecentAuthentication(ownerToken, "127.0.0.1", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	var credentialMutationMu sync.Mutex
	mux := http.NewServeMux()
	registerTeamRoutes(mux, slog.Default(), database, directory, teamSecurityResetDependencies{
		runtime: &totpRuntime{available: false}, credentialMutationMu: &credentialMutationMu,
	})
	request := func(userID string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/team/users/"+userID+"/security-reset", strings.NewReader(`{}`))
		r.RemoteAddr = "127.0.0.1:1000"
		r.Header.Set("Origin", "http://127.0.0.1")
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: ownerToken})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if response := request(member.UserID); response.Code != http.StatusConflict {
		t.Fatalf("unavailable status=%d body=%s", response.Code, response.Body.String())
	}
	if user, err := database.User(ctx, member.UserID); err != nil || user.SecurityResetRequired {
		t.Fatalf("unavailable flow locked user=%+v err=%v", user, err)
	}

	mux = http.NewServeMux()
	registerTeamRoutes(mux, slog.Default(), database, directory, teamSecurityResetDependencies{
		runtime: &totpRuntime{key: testTOTPKey(), available: true}, credentialMutationMu: &credentialMutationMu,
	})
	if response := request(owner.UserID); response.Code != http.StatusPreconditionRequired || !strings.Contains(response.Body.String(), "strong_recent_authentication_required") {
		t.Fatalf("weak owner target status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, "127.0.0.1", identity.AuthenticationMethodPasskey); err != nil {
		t.Fatal(err)
	}
	if response := request(owner.UserID); response.Code != http.StatusBadRequest {
		t.Fatalf("owner target status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAccountSecurityResetHTTPOwnerBreakGlassRequiresTwoAdmins(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("owner break glass http password")
	adminOne, _ := identity.DeriveCredential("user-http-break-admin-one", "http.break.one", "HTTP Break One", "admin", "http break admin one password")
	adminTwo, _ := identity.DeriveCredential("user-http-break-admin-two", "http.break.two", "HTTP Break Two", "admin", "http break admin two password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	for _, credential := range []identity.Credential{adminOne, adminTwo} {
		if _, err := database.CreateUser(ctx, credential, false); err != nil {
			t.Fatal(err)
		}
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, adminOne, adminTwo})
	if err != nil {
		t.Fatal(err)
	}
	ownerToken, _, _ := directory.Authenticate("owner break glass http password", "127.0.0.1", "Owner")
	adminOneToken, _, _ := directory.AuthenticateUser(adminOne.Username, "http break admin one password", "127.0.0.2", "Admin One")
	adminTwoToken, _, _ := directory.AuthenticateUser(adminTwo.Username, "http break admin two password", "127.0.0.3", "Admin Two")
	if _, err := directory.MarkRecentAuthentication(adminOneToken, "127.0.0.2", identity.AuthenticationMethodPasskey); err != nil {
		t.Fatal(err)
	}
	if _, err := directory.MarkRecentAuthentication(adminTwoToken, "127.0.0.3", identity.AuthenticationMethodTOTP); err != nil {
		t.Fatal(err)
	}
	var credentialMutationMu sync.Mutex
	mux := http.NewServeMux()
	registerTeamRoutes(mux, slog.Default(), database, directory, teamSecurityResetDependencies{
		runtime: &totpRuntime{key: testTOTPKey(), available: true}, credentialMutationMu: &credentialMutationMu,
		pendingAuthentications: newPendingAuthenticationStore(), totpEnrollments: newTOTPEnrollmentStore(),
	})
	request := func(path, token, remoteIP string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, strings.NewReader(`{}`))
		r.RemoteAddr = remoteIP + ":2000"
		r.Header.Set("Origin", "http://127.0.0.1")
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	preparedResponse := request("/api/v1/team/users/"+owner.UserID+"/security-reset", adminOneToken, "127.0.0.2")
	var prepared struct {
		Approval      store.AccountSecurityResetApproval `json:"approval"`
		AccountLocked bool                               `json:"accountLocked"`
		SecretCreated bool                               `json:"secretCreated"`
	}
	if preparedResponse.Code != http.StatusAccepted || json.Unmarshal(preparedResponse.Body.Bytes(), &prepared) != nil ||
		prepared.Approval.Role != "owner" || prepared.Approval.PreparedAuthenticationMethod != identity.AuthenticationMethodPasskey || prepared.AccountLocked || prepared.SecretCreated {
		t.Fatalf("prepare owner status=%d body=%s payload=%+v", preparedResponse.Code, preparedResponse.Body.String(), prepared)
	}
	if !directory.Valid(ownerToken) {
		t.Fatal("owner session was revoked during break-glass prepare")
	}
	approvedResponse := request("/api/v1/team/security-reset-approvals/"+prepared.Approval.ID+"/approve", adminTwoToken, "127.0.0.3")
	var approved struct {
		Approval  store.AccountSecurityResetApproval `json:"approval"`
		Reset     store.AccountSecurityReset         `json:"reset"`
		ResetPath string                             `json:"resetPath"`
	}
	if approvedResponse.Code != http.StatusCreated || json.Unmarshal(approvedResponse.Body.Bytes(), &approved) != nil ||
		approved.Approval.ApprovedBy != adminTwo.UserID || approved.Approval.ApprovedAuthenticationMethod != identity.AuthenticationMethodTOTP ||
		approved.Reset.Role != "owner" || !strings.Contains(approved.ResetPath, "#reset=") {
		t.Fatalf("approve owner status=%d body=%s payload=%+v", approvedResponse.Code, approvedResponse.Body.String(), approved)
	}
	if directory.Valid(ownerToken) {
		t.Fatal("owner session survived approved break-glass reset")
	}
}
