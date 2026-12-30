package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountinventory"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/nativeauthscope"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func accountInventoryFixture(t *testing.T) (*store.Store, *principalFakeIdentity, *nativeauthscope.Store, http.HandlerFunc) {
	t.Helper()
	database, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.EnsureInstance(context.Background(), "Account Inventory Test"); err != nil {
		t.Fatal(err)
	}
	credential, err := identity.DeriveOwnerCredential("account inventory owner password")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateOwner(context.Background(), credential); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	recentExpires := now.Add(time.Minute)
	manager := &principalFakeIdentity{
		fakeIdentity: &fakeIdentity{
			enabled: true, token: "inventory-session-token",
			recent: identity.RecentAuthenticationInfo{Recent: true, Method: "password", VerifiedAt: &now, ExpiresAt: &recentExpires},
			sessions: []identity.SessionInfo{{
				ID: "login-current", UserID: credential.UserID, Username: credential.Username, DisplayName: credential.DisplayName, Role: credential.Role,
				Name: "Current Browser", RemoteIP: "127.0.0.1", CreatedAt: now.Add(-time.Hour), LastSeenAt: now,
				ExpiresAt: now.Add(time.Hour), Current: true, RemoteConnections: 0,
			}, {
				ID: "login-native", UserID: credential.UserID, Username: credential.Username, DisplayName: credential.DisplayName, Role: credential.Role,
				Name: "Native Terminal", RemoteIP: "127.0.0.1", CreatedAt: now.Add(-30 * time.Minute), LastSeenAt: now,
				ExpiresAt: now.Add(time.Hour), RemoteConnections: 1,
			}},
		},
		principal: identity.Principal{UserID: credential.UserID, Username: credential.Username, DisplayName: credential.DisplayName, Role: credential.Role, SessionID: "login-current"},
	}
	scopes := nativeauthscope.NewStore()
	if err := scopes.RegisterSessionIntent(
		"inventory-native-token", "login-native", "terminal",
		nativeauthscope.Intent{Version: nativeauthscope.IntentVersion, DeviceID: "studio-mac"},
		"127.0.0.1", now.Add(time.Hour),
	); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return database, manager, scopes, accountInventoryExportHandler(logger, manager, database, scopes, "0.4.33-alpha", nil)
}

func accountInventoryRequest(manager *principalFakeIdentity, path string) *http.Request {
	request := httptest.NewRequest(http.MethodGet, "http://localhost:8787"+path, nil)
	request.RemoteAddr = "127.0.0.1:45000"
	request.Header.Set("Origin", "http://localhost:8787")
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	return request
}

type changingAccountInventoryIdentity struct {
	*principalFakeIdentity
	sessionCalls int
	mutate       func()
}

func (f *changingAccountInventoryIdentity) Sessions(token string) []identity.SessionInfo {
	f.sessionCalls++
	if f.sessionCalls == 2 && f.mutate != nil {
		f.mutate()
	}
	return f.fakeIdentity.Sessions(token)
}

func TestAccountInventoryExportRequiresRecentAndProducesVerifiablePrivateFile(t *testing.T) {
	database, manager, _, handler := accountInventoryFixture(t)
	defer database.Close()

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, accountInventoryRequest(manager, "/api/v1/auth/account-inventory/export"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/vnd.openfield.account-inventory+json; version=2; charset=utf-8" {
		t.Fatalf("content type=%q", got)
	}
	if got := recorder.Header().Get("Content-Disposition"); !strings.Contains(got, "openfield-account-inventory-v2-") {
		t.Fatalf("disposition=%q", got)
	}
	verified, err := accountinventory.Verify(recorder.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if verified.Version != accountinventory.Version || verified.Profile != accountinventory.Profile || verified.AccountRole != "owner" ||
		verified.ScopeMode != "all-active-devices" || verified.SessionCount != 2 || verified.NativeSessionCount != 1 || verified.ProductVersion != "0.4.33-alpha" {
		t.Fatalf("verification=%+v", verified)
	}
	if recorder.Header().Get("X-OpenField-Account-Inventory-Sessions") != "2" || recorder.Header().Get("X-OpenField-Account-Inventory-Native-Sessions") != "1" {
		t.Fatalf("count headers=%v", recorder.Header())
	}
	var envelope accountinventory.Envelope
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), `"nativeScope":{"version":1,"operation":"terminal"}`) {
		t.Fatal("v2 export does not contain the terminal operation summary")
	}
	privateText := recorder.Body.String() + "\n" + string(payload)
	for _, forbidden := range []string{
		manager.token, "passwordDigest", "passwordVerifier", "secretCiphertext", "credentialId", "publicKey", "subjectHash",
		"inventory-native-token", "studio-mac", `"intentDigest"`, `"deviceId"`, `"handoffId"`, `"pollToken"`,
	} {
		if strings.Contains(privateText, forbidden) {
			t.Fatalf("private export disclosed forbidden value or field %q", forbidden)
		}
	}
	digest := sha256.Sum256(recorder.Body.Bytes())
	if got, want := recorder.Header().Get("Content-Digest"), "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":"; got != want {
		t.Fatalf("content digest=%q want=%q", got, want)
	}
	events, err := database.ListAudit(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if event.Action == "account.inventory.export" && event.ActorID == "owner" {
			found = true
		}
	}
	if !found {
		t.Fatalf("export audit event missing: %+v", events)
	}
}

func TestAccountInventoryExportUsesConfiguredIndependentSigningIdentity(t *testing.T) {
	database, manager, scopes, _ := accountInventoryFixture(t)
	defer database.Close()
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "audit-signing-key.json")
	publicPath := filepath.Join(directory, "audit-trust-key.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	handler := accountInventoryExportHandler(
		slog.New(slog.NewTextHandler(io.Discard, nil)), manager, database, scopes, "0.4.220-alpha", signer,
	)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, accountInventoryRequest(manager, "/api/v1/auth/account-inventory/export"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if got := recorder.Header().Get("Content-Type"); got != "application/vnd.openfield.account-inventory+json; version=3; charset=utf-8" {
		t.Fatalf("content type=%q", got)
	}
	if got := recorder.Header().Get("Content-Disposition"); !strings.Contains(got, "openfield-account-inventory-v3-") {
		t.Fatalf("disposition=%q", got)
	}
	if recorder.Header().Get("X-OpenField-Account-Inventory-Signed") != "true" ||
		recorder.Header().Get("X-OpenField-Account-Inventory-Signature-Key-Id") != trust.KeyID {
		t.Fatalf("signature headers=%v", recorder.Header())
	}
	verified, err := accountinventory.VerifyWithTrust(recorder.Body.Bytes(), []auditexport.TrustKey{trust})
	if err != nil {
		t.Fatal(err)
	}
	if !verified.Signed || !verified.SignatureTrusted || verified.SignatureKeyID != trust.KeyID ||
		verified.Version != accountinventory.Version || verified.ProductVersion != "0.4.220-alpha" ||
		verified.InventorySHA256 == "" || verified.FileSHA256 == verified.InventorySHA256 {
		t.Fatalf("verification=%+v", verified)
	}
	if strings.Contains(recorder.Body.String(), "publicKey") || strings.Contains(recorder.Body.String(), trust.PublicKey) {
		t.Fatal("signed account inventory learned trust from its own contents")
	}
	digest := sha256.Sum256(recorder.Body.Bytes())
	if got, want := recorder.Header().Get("Content-Digest"), "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":"; got != want {
		t.Fatalf("content digest=%q want=%q", got, want)
	}
	events, err := database.ListAudit(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if event.Action != "account.inventory.export" || event.Outcome != "success" {
			continue
		}
		found = event.Metadata["signed"] == true && event.Metadata["signatureKeyId"] == trust.KeyID &&
			event.Metadata["fileSha256"] == verified.FileSHA256 && event.Metadata["inventorySha256"] == verified.InventorySHA256
	}
	if !found {
		t.Fatalf("signed export audit evidence missing: %+v", events)
	}
}

func TestAccountInventoryExportRejectsCrossOriginInsecureRemoteAndWrongMethod(t *testing.T) {
	for name, prepare := range map[string]func(*principalFakeIdentity) *http.Request{
		"cross origin": func(manager *principalFakeIdentity) *http.Request {
			request := accountInventoryRequest(manager, "/api/v1/auth/account-inventory/export")
			request.Header.Set("Origin", "https://attacker.example")
			return request
		},
		"insecure remote": func(manager *principalFakeIdentity) *http.Request {
			request := httptest.NewRequest(http.MethodGet, "http://relay.example/api/v1/auth/account-inventory/export", nil)
			request.RemoteAddr = "198.51.100.20:45000"
			request.Header.Set("Origin", "http://relay.example")
			request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
			return request
		},
		"wrong method": func(manager *principalFakeIdentity) *http.Request {
			request := accountInventoryRequest(manager, "/api/v1/auth/account-inventory/export")
			request.Method = http.MethodPost
			return request
		},
	} {
		t.Run(name, func(t *testing.T) {
			database, manager, _, handler := accountInventoryFixture(t)
			defer database.Close()
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, prepare(manager))
			if recorder.Code == http.StatusOK {
				t.Fatalf("unsafe request exported an inventory: %s", recorder.Body.String())
			}
			if recorder.Header().Get("Content-Disposition") != "" {
				t.Fatal("rejected export received download disposition")
			}
		})
	}
}

func TestAccountInventoryExportRejectsMissingRecentQueryAndCrossAccountSession(t *testing.T) {
	for name, test := range map[string]struct {
		mutate func(*principalFakeIdentity)
		path   string
		want   int
	}{
		"missing recent":        {mutate: func(manager *principalFakeIdentity) { manager.recent = identity.RecentAuthenticationInfo{} }, path: "/api/v1/auth/account-inventory/export", want: http.StatusPreconditionRequired},
		"query":                 {mutate: func(*principalFakeIdentity) {}, path: "/api/v1/auth/account-inventory/export?unexpected=1", want: http.StatusBadRequest},
		"cross account session": {mutate: func(manager *principalFakeIdentity) { manager.sessions[0].UserID = "other-user" }, path: "/api/v1/auth/account-inventory/export", want: http.StatusInternalServerError},
		"wrong current session": {mutate: func(manager *principalFakeIdentity) { manager.sessions[0].ID = "other-session" }, path: "/api/v1/auth/account-inventory/export", want: http.StatusInternalServerError},
	} {
		t.Run(name, func(t *testing.T) {
			database, manager, _, handler := accountInventoryFixture(t)
			defer database.Close()
			test.mutate(manager)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, accountInventoryRequest(manager, test.path))
			if recorder.Code != test.want {
				t.Fatalf("status=%d want=%d body=%s", recorder.Code, test.want, recorder.Body.String())
			}
			if recorder.Header().Get("Content-Disposition") != "" {
				t.Fatal("failed export received download disposition")
			}
		})
	}
}

func TestAccountInventoryNativeScopeSnapshotDetectsPromotionDemotionAndOperationChange(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	scopes := nativeauthscope.NewStore()
	sessions := []identity.SessionInfo{{
		ID: "login-native", UserID: "owner", Name: "Native", RemoteIP: "127.0.0.1",
		CreatedAt: now.Add(-time.Minute), LastSeenAt: now, ExpiresAt: now.Add(time.Hour), Current: true,
	}}
	if err := scopes.RegisterSessionIntent("native-token", "login-native", "terminal",
		nativeauthscope.Intent{Version: nativeauthscope.IntentVersion, DeviceID: "studio-mac"}, "127.0.0.1", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	items := accountInventorySessions(sessions, "owner", scopes)
	if len(items) != 1 || items[0].NativeScope == nil || items[0].NativeScope.Operation != "terminal" || !accountInventoryNativeScopesMatch(items, scopes) {
		t.Fatalf("native scope was not projected exactly: %+v", items)
	}

	scopes.RevokeSession("login-native")
	if accountInventoryNativeScopesMatch(items, scopes) {
		t.Fatal("scope demotion after snapshot was not detected")
	}
	withoutScope := accountInventorySessions(sessions, "owner", scopes)
	if err := scopes.RegisterSessionIntent("native-token-2", "login-native", "devices",
		nativeauthscope.Intent{Version: nativeauthscope.IntentVersion}, "127.0.0.1", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if accountInventoryNativeScopesMatch(withoutScope, scopes) || accountInventoryNativeScopesMatch(items, scopes) {
		t.Fatal("scope promotion or operation change after snapshot was not detected")
	}
}

func TestAccountInventoryExportRejectsLoginSessionDrift(t *testing.T) {
	database, manager, scopes, _ := accountInventoryFixture(t)
	defer database.Close()
	changing := &changingAccountInventoryIdentity{principalFakeIdentity: manager}
	changing.mutate = func() { manager.sessions[1].Name = "Renamed During Export" }
	handler := accountInventoryExportHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), changing, database, scopes, "0.4.220-alpha", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, accountInventoryRequest(manager, "/api/v1/auth/account-inventory/export"))
	if recorder.Code != http.StatusConflict || recorder.Header().Get("Content-Disposition") != "" {
		t.Fatalf("status=%d headers=%v body=%s", recorder.Code, recorder.Header(), recorder.Body.String())
	}
	events, err := database.ListAudit(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event.Action == "account.inventory.export" && event.Outcome == "success" {
			t.Fatalf("drifted inventory was audited as exported: %+v", event)
		}
	}
}

func TestAccountInventoryExportAllowsCurrentSessionActivityDuringSnapshot(t *testing.T) {
	database, manager, scopes, _ := accountInventoryFixture(t)
	defer database.Close()
	changing := &changingAccountInventoryIdentity{principalFakeIdentity: manager}
	changing.mutate = func() { manager.sessions[0].LastSeenAt = manager.sessions[0].LastSeenAt.Add(time.Second) }
	handler := accountInventoryExportHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), changing, database, scopes, "0.4.220-alpha", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, accountInventoryRequest(manager, "/api/v1/auth/account-inventory/export"))
	if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Disposition") == "" {
		t.Fatalf("status=%d headers=%v body=%s", recorder.Code, recorder.Header(), recorder.Body.String())
	}
	verified, err := accountinventory.Verify(recorder.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if verified.SessionCount != len(manager.sessions) {
		t.Fatalf("session count=%d want=%d", verified.SessionCount, len(manager.sessions))
	}
}

func TestAccountInventoryExportWithRealDirectoryDoesNotRejectItsOwnAuthenticationTouch(t *testing.T) {
	database, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, _, err := database.EnsureInstance(context.Background(), "Real Directory Inventory Test"); err != nil {
		t.Fatal(err)
	}
	const password = "real directory inventory owner password"
	credential, err := identity.DeriveOwnerCredential(password)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateOwner(context.Background(), credential); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{credential})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := directory.AuthenticateUser(credential.Username, password, "127.0.0.1", "Real Browser")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := directory.MarkRecentAuthentication(token, "127.0.0.1", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	handler := accountInventoryExportHandler(
		slog.New(slog.NewTextHandler(io.Discard, nil)), directory, database, nativeauthscope.NewStore(), "0.4.220-alpha", nil,
	)
	request := httptest.NewRequest(http.MethodGet, "http://localhost:8787/api/v1/auth/account-inventory/export", nil)
	request.RemoteAddr = "127.0.0.1:45000"
	request.Header.Set("Origin", "http://localhost:8787")
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Disposition") == "" {
		t.Fatalf("status=%d headers=%v body=%s", recorder.Code, recorder.Header(), recorder.Body.String())
	}
	verified, err := accountinventory.Verify(recorder.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if verified.SessionCount != 1 {
		t.Fatalf("session count=%d want=1", verified.SessionCount)
	}
}

func TestAccountInventorySessionSnapshotsRequireExactMatch(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	base := accountinventory.LoginSession{
		ID: "login-one", Name: "Browser", RemoteIP: "127.0.0.1", CreatedAt: now.Add(-time.Hour), LastSeenAt: now,
		ExpiresAt: now.Add(time.Hour), Current: true, RemoteConnections: 1,
		NativeScope: &accountinventory.NativeScope{Version: 1, Operation: "terminal"},
	}
	clone := func() accountinventory.LoginSession {
		item := base
		if base.NativeScope != nil {
			copyScope := *base.NativeScope
			item.NativeScope = &copyScope
		}
		return item
	}
	mutations := map[string]func(*accountinventory.LoginSession){
		"id":                 func(item *accountinventory.LoginSession) { item.ID = "login-two" },
		"name":               func(item *accountinventory.LoginSession) { item.Name = "Renamed" },
		"remote IP":          func(item *accountinventory.LoginSession) { item.RemoteIP = "127.0.0.2" },
		"created":            func(item *accountinventory.LoginSession) { item.CreatedAt = item.CreatedAt.Add(time.Second) },
		"expiry":             func(item *accountinventory.LoginSession) { item.ExpiresAt = item.ExpiresAt.Add(time.Second) },
		"current":            func(item *accountinventory.LoginSession) { item.Current = false },
		"remote connections": func(item *accountinventory.LoginSession) { item.RemoteConnections++ },
		"native operation":   func(item *accountinventory.LoginSession) { item.NativeScope.Operation = "devices" },
		"native removed":     func(item *accountinventory.LoginSession) { item.NativeScope = nil },
	}
	if !accountInventorySessionsMatch([]accountinventory.LoginSession{base}, []accountinventory.LoginSession{clone()}) {
		t.Fatal("equal session snapshots did not match")
	}
	lastSeenAdvanced := clone()
	lastSeenAdvanced.LastSeenAt = lastSeenAdvanced.LastSeenAt.Add(time.Second)
	if !accountInventorySessionsMatch([]accountinventory.LoginSession{base}, []accountinventory.LoginSession{lastSeenAdvanced}) {
		t.Fatal("ordinary session activity made the stable session snapshot mismatch")
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := clone()
			mutate(&changed)
			if accountInventorySessionsMatch([]accountinventory.LoginSession{base}, []accountinventory.LoginSession{changed}) {
				t.Fatal("changed session snapshots matched")
			}
		})
	}
	if accountInventorySessionsMatch([]accountinventory.LoginSession{base}, nil) {
		t.Fatal("different session counts matched")
	}
}
