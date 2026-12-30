package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/nativeauthhandoff"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/nativeauthscope"
)

func TestNativeAuthenticationHandoffTransfersExplicitBrowserApprovalAndRecentState(t *testing.T) {
	credential, err := identity.DeriveOwnerCredential("native handoff owner password")
	if err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{credential})
	if err != nil {
		t.Fatal(err)
	}
	browserToken, _, err := directory.Authenticate("native handoff owner password", "127.0.0.1", "Safari")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := directory.MarkRecentAuthentication(browserToken, "127.0.0.1", identity.AuthenticationMethodPasskey); err != nil {
		t.Fatal(err)
	}
	var audits []string
	scopes := nativeauthscope.NewStore()
	if !directory.ObserveSessionRemovals(scopes.RevokeHash) {
		t.Fatal("observe native scope lifecycle")
	}
	handler := nativeAuthenticationHandoffHandler(directory, nativeauthhandoff.NewStore(), scopes, func(_ *http.Request, userID, outcome string, metadata map[string]any) {
		audits = append(audits, userID+":"+outcome+":"+metadata["operation"].(string))
		for _, value := range metadata {
			if strings.Contains(strings.ToLower(valueString(value)), "token") || strings.Contains(valueString(value), browserToken) {
				t.Fatal("audit metadata contains authentication material")
			}
		}
	})

	created := performNativeHandoffRequest(t, handler, http.MethodPost, "/api/v1/auth/native-handoffs",
		`{"username":"local-admin","clientName":"OpenField Viewer · macOS","operation":"terminal","intent":{"version":1,"deviceId":"studio-mac","port":0,"name":"","targetId":""},"requireRecent":true}`, "", "127.0.0.1:2001")
	if created.Code != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", created.Code, created.Body.String())
	}
	var createPayload struct {
		HandoffID       string `json:"handoffId"`
		PollToken       string `json:"pollToken"`
		ExpiresAt       int64  `json:"expiresAt"`
		IntervalSeconds int64  `json:"intervalSeconds"`
		IntentVersion   int    `json:"intentVersion"`
		IntentDigest    string `json:"intentDigest"`
	}
	if json.Unmarshal(created.Body.Bytes(), &createPayload) != nil || createPayload.HandoffID == "" || createPayload.PollToken == "" || createPayload.ExpiresAt == 0 || createPayload.IntervalSeconds != 2 || createPayload.IntentVersion != 1 || !nativeauthscope.ValidDigest(createPayload.IntentDigest) {
		t.Fatalf("create payload=%+v", createPayload)
	}

	read := performNativeHandoffRequest(t, handler, http.MethodGet, "/api/v1/auth/native-handoffs/"+createPayload.HandoffID, "", browserToken, "127.0.0.1:2002")
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"accountMatches":true`) || strings.Contains(read.Body.String(), createPayload.PollToken) {
		t.Fatalf("read status=%d body=%s", read.Code, read.Body.String())
	}
	approved := performNativeHandoffRequest(t, handler, http.MethodPost, "/api/v1/auth/native-handoffs/"+createPayload.HandoffID+"/approve", "", browserToken, "127.0.0.1:2002")
	if approved.Code != http.StatusNoContent {
		t.Fatalf("approve status=%d body=%s", approved.Code, approved.Body.String())
	}
	poll := performNativeHandoffRequest(t, handler, http.MethodPost, "/api/v1/auth/native-handoffs/"+createPayload.HandoffID+"/poll",
		`{"pollToken":"`+createPayload.PollToken+`"}`, "", "127.0.0.1:2999")
	if poll.Code != http.StatusOK || !strings.Contains(poll.Body.String(), `"status":"approved"`) {
		t.Fatalf("poll status=%d body=%s", poll.Code, poll.Body.String())
	}
	if !strings.Contains(poll.Body.String(), `"operation":"terminal"`) || !strings.Contains(poll.Body.String(), `"scopeVersion":2`) || !strings.Contains(poll.Body.String(), `"intentDigest":"`+createPayload.IntentDigest+`"`) {
		t.Fatalf("poll scope body=%s", poll.Body.String())
	}
	cookie := cookieNamed(poll.Result().Cookies(), sessionCookieName)
	if cookie == nil || cookie.Value == browserToken || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("native session cookie=%+v", cookie)
	}
	principal, ok := directory.Principal(cookie.Value)
	recent := directory.RecentAuthentication(cookie.Value, "127.0.0.1")
	if !ok || principal.UserID != credential.UserID || !recent.Recent || recent.Method != identity.AuthenticationMethodPasskey {
		t.Fatalf("principal=%+v ok=%v recent=%+v", principal, ok, recent)
	}
	var nativeSession identity.SessionInfo
	for _, session := range directory.Sessions(browserToken) {
		if session.ID == principal.SessionID {
			nativeSession = session
			break
		}
	}
	if nativeSession.ID == "" || nativeSession.Name != "原生任务 · terminal · OpenField Viewer · macOS" || nativeSession.Current || nativeSession.RemoteConnections != 0 {
		t.Fatalf("native login session=%+v", nativeSession)
	}
	for _, forbidden := range []string{"studio-mac", createPayload.IntentDigest, createPayload.HandoffID, createPayload.PollToken} {
		if strings.Contains(nativeSession.Name, forbidden) {
			t.Fatalf("native login session name contains scoped/private value %q: %q", forbidden, nativeSession.Name)
		}
	}
	if scope, scoped, err := scopes.Lookup(cookie.Value); err != nil || !scoped || scope.Operation != "terminal" || scope.Intent.DeviceID != "studio-mac" || scope.Digest != createPayload.IntentDigest || scope.Source != "127.0.0.1" {
		t.Fatalf("native scope=%+v scoped=%v err=%v", scope, scoped, err)
	}
	if summary, ok := scopes.SummaryForSession(principal.SessionID); !ok || summary.Operation != "terminal" || summary.Version != nativeauthscope.SessionSummaryVersion {
		t.Fatalf("native session summary=%+v ok=%v", summary, ok)
	}
	if renamed, err := directory.RenameSession(principal.SessionID, "我的临时终端任务"); err != nil || !renamed {
		t.Fatalf("rename native login session renamed=%v err=%v", renamed, err)
	}
	if summary, ok := scopes.SummaryForSession(principal.SessionID); !ok || summary.Operation != "terminal" {
		t.Fatalf("rename changed authoritative summary=%+v ok=%v", summary, ok)
	}
	if !directory.RevokeSession(principal.SessionID) || directory.Valid(cookie.Value) || !directory.Valid(browserToken) {
		t.Fatal("revoking the native login session did not isolate it from the approving browser session")
	}
	if _, ok := scopes.SummaryForSession(principal.SessionID); ok {
		t.Fatal("revoking the native login session retained its scope projection")
	}
	if replay := performNativeHandoffRequest(t, handler, http.MethodPost, "/api/v1/auth/native-handoffs/"+createPayload.HandoffID+"/poll",
		`{"pollToken":"`+createPayload.PollToken+`"}`, "", "127.0.0.1:2999"); replay.Code != http.StatusNotFound {
		t.Fatalf("replay status=%d body=%s", replay.Code, replay.Body.String())
	}
	if strings.Join(audits, ",") != "owner:approved:terminal,owner:completed:terminal" {
		t.Fatalf("audits=%v", audits)
	}
}

func TestNativeAuthenticationSessionNameIsBoundedAndOnlyLabelsOperationAndReviewedClient(t *testing.T) {
	client := strings.Repeat("长", 80)
	name := nativeAuthenticationSessionName(client, "directory-put")
	if len([]rune(name)) != 80 || !strings.HasPrefix(name, "原生任务 · directory-put · ") || !strings.HasSuffix(name, "…") {
		t.Fatalf("bounded native session name=%q runes=%d", name, len([]rune(name)))
	}
	for _, forbidden := range []string{"deviceId", "targetId", "intentDigest", "remoteName", "localPath", "pollToken"} {
		if strings.Contains(name, forbidden) {
			t.Fatalf("native session label contains forbidden field %q", forbidden)
		}
	}
	if got := nativeAuthenticationSessionName("OpenField Viewer · Linux", "account-status"); got != "原生任务 · account-status · OpenField Viewer · Linux" {
		t.Fatalf("account status native session name=%q", got)
	}
}

func TestNativeAuthenticationHandoffFailsClosedOnAccountRecentSourceAndBrowserSessionChange(t *testing.T) {
	owner, _ := identity.DeriveOwnerCredential("handoff fail owner password")
	member, _ := identity.DeriveCredential("user-handoff-member", "member", "Member", "member", "handoff fail member password")
	directory, err := identity.NewDirectory([]identity.Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	ownerToken, _, _ := directory.Authenticate("handoff fail owner password", "127.0.0.1", "Owner Browser")
	memberToken, _, _ := directory.AuthenticateUser("member", "handoff fail member password", "127.0.0.1", "Member Browser")
	handler := nativeAuthenticationHandoffHandler(directory, nativeauthhandoff.NewStore(), nativeauthscope.NewStore(), nil)

	create := func(username string, recent bool) (string, string) {
		response := performNativeHandoffRequest(t, handler, http.MethodPost, "/api/v1/auth/native-handoffs",
			`{"username":"`+username+`","clientName":"Viewer","operation":"devices","intent":{"version":1,"deviceId":"","port":0,"name":"","targetId":""},"requireRecent":`+valueString(recent)+`}`, "", "127.0.0.1:3001")
		var payload struct {
			ID    string `json:"handoffId"`
			Token string `json:"pollToken"`
		}
		if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &payload) != nil {
			t.Fatalf("create status=%d body=%s", response.Code, response.Body.String())
		}
		return payload.ID, payload.Token
	}

	mismatchID, _ := create("member", false)
	if response := performNativeHandoffRequest(t, handler, http.MethodPost, "/api/v1/auth/native-handoffs/"+mismatchID+"/approve", "", ownerToken, "127.0.0.1:3002"); response.Code != http.StatusConflict {
		t.Fatalf("mismatch status=%d body=%s", response.Code, response.Body.String())
	}
	recentID, _ := create("local-admin", true)
	if response := performNativeHandoffRequest(t, handler, http.MethodPost, "/api/v1/auth/native-handoffs/"+recentID+"/approve", "", ownerToken, "127.0.0.1:3002"); response.Code != http.StatusPreconditionRequired {
		t.Fatalf("recent status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, "127.0.0.1", identity.AuthenticationMethodPasskey); err != nil {
		t.Fatal(err)
	}
	recentChangedID, recentChangedToken := create("local-admin", true)
	if response := performNativeHandoffRequest(t, handler, http.MethodPost, "/api/v1/auth/native-handoffs/"+recentChangedID+"/approve", "", ownerToken, "127.0.0.1:3002"); response.Code != http.StatusNoContent {
		t.Fatalf("recent approval status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, "127.0.0.1", identity.AuthenticationMethodTOTP); err != nil {
		t.Fatal(err)
	}
	if response := performNativeHandoffRequest(t, handler, http.MethodPost, "/api/v1/auth/native-handoffs/"+recentChangedID+"/poll",
		`{"pollToken":"`+recentChangedToken+`"}`, "", "127.0.0.1:3003"); response.Code != http.StatusUnauthorized || len(response.Result().Cookies()) != 0 {
		t.Fatalf("changed recent status=%d cookies=%v body=%s", response.Code, response.Result().Cookies(), response.Body.String())
	}

	changedID, changedToken := create("member", false)
	if response := performNativeHandoffRequest(t, handler, http.MethodPost, "/api/v1/auth/native-handoffs/"+changedID+"/approve", "", memberToken, "127.0.0.1:3002"); response.Code != http.StatusNoContent {
		t.Fatalf("approval status=%d body=%s", response.Code, response.Body.String())
	}
	directory.Revoke(memberToken)
	if response := performNativeHandoffRequest(t, handler, http.MethodPost, "/api/v1/auth/native-handoffs/"+changedID+"/poll",
		`{"pollToken":"`+changedToken+`"}`, "", "127.0.0.1:3003"); response.Code != http.StatusUnauthorized || len(response.Result().Cookies()) != 0 {
		t.Fatalf("changed session status=%d cookies=%v body=%s", response.Code, response.Result().Cookies(), response.Body.String())
	}

	sourceID, sourceToken := create("local-admin", false)
	if response := performNativeHandoffRequest(t, handler, http.MethodPost, "/api/v1/auth/native-handoffs/"+sourceID+"/poll",
		`{"pollToken":"`+sourceToken+`"}`, "", "127.0.0.2:3003"); response.Code != http.StatusNotFound {
		t.Fatalf("cross-source poll status=%d body=%s", response.Code, response.Body.String())
	}
	if response := performNativeHandoffRequest(t, handler, http.MethodPost, "/api/v1/auth/native-handoffs/"+sourceID+"/deny", "", ownerToken, "127.0.0.1:3002"); response.Code != http.StatusNoContent {
		t.Fatalf("deny status=%d body=%s", response.Code, response.Body.String())
	}
	if response := performNativeHandoffRequest(t, handler, http.MethodPost, "/api/v1/auth/native-handoffs/"+sourceID+"/poll",
		`{"pollToken":"`+sourceToken+`"}`, "", "127.0.0.1:3003"); response.Code != http.StatusForbidden {
		t.Fatalf("denied poll status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestNativeAuthenticationHandoffRejectsPostWithoutExactOrigin(t *testing.T) {
	credential, err := identity.DeriveOwnerCredential("native handoff origin password")
	if err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{credential})
	if err != nil {
		t.Fatal(err)
	}
	handler := nativeAuthenticationHandoffHandler(directory, nativeauthhandoff.NewStore(), nativeauthscope.NewStore(), nil)
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/native-handoffs", strings.NewReader(
		`{"username":"local-admin","clientName":"Viewer","operation":"devices","requireRecent":false}`))
	request.RemoteAddr = "127.0.0.1:4001"
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden || !strings.Contains(recorder.Body.String(), `"code":"native_handoff_origin"`) {
		t.Fatalf("missing origin status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func performNativeHandoffRequest(t *testing.T, handler http.Handler, method, path, body, token, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(body))
	request.RemoteAddr = remoteAddr
	request.Header.Set("Origin", "http://127.0.0.1")
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func valueString(value any) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}
