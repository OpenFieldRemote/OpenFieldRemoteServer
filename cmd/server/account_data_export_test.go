package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountdata"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestAccountDataExportRequiresSignerAndProducesTrustedPrivateArchive(t *testing.T) {
	database, manager, scopes, _ := accountInventoryFixture(t)
	defer database.Close()
	if err := database.RecordAudit(context.Background(), store.AuditEvent{
		ActorType: "user", ActorID: manager.principal.UserID, Action: "account.data.fixture", TargetType: "device", TargetID: "private-data-device",
		Outcome: "success", RemoteIP: "127.0.0.1", Metadata: map[string]any{"secret": "private-audit-metadata"},
	}); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	unsigned := accountDataExportHandler(logger, manager, database, scopes, "0.4.221-alpha", nil)
	recorder := httptest.NewRecorder()
	unsigned.ServeHTTP(recorder, accountInventoryRequest(manager, "/api/v1/auth/account-data/export"))
	if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), "account_data_signing_unavailable") ||
		recorder.Header().Get("Content-Disposition") != "" {
		t.Fatalf("unsigned status=%d headers=%v body=%s", recorder.Code, recorder.Header(), recorder.Body.String())
	}

	directory := t.TempDir()
	privatePath, publicPath := filepath.Join(directory, "audit-private.json"), filepath.Join(directory, "audit-public.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	handler := accountDataExportHandler(logger, manager, database, scopes, "0.4.221-alpha", signer)
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, accountInventoryRequest(manager, "/api/v1/auth/account-data/export"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if recorder.Header().Get("Content-Type") != "application/vnd.openfield.account-data+json; version=2; charset=utf-8" ||
		!strings.Contains(recorder.Header().Get("Content-Disposition"), "openfield-account-data-v2-") ||
		recorder.Header().Get("X-OpenField-Account-Data-Signed") != "true" ||
		recorder.Header().Get("X-OpenField-Account-Data-Signature-Key-Id") != trust.KeyID ||
		recorder.Header().Get("X-OpenField-Account-Data-Audit-Activities") != "1" {
		t.Fatalf("headers=%v", recorder.Header())
	}
	verified, err := accountdata.VerifySigned(recorder.Body.Bytes(), []auditexport.TrustKey{trust})
	if err != nil {
		t.Fatal(err)
	}
	if !verified.Signed || !verified.SignatureTrusted || verified.ProductVersion != "0.4.221-alpha" ||
		verified.SessionCount != 2 || verified.AuditActivityCount != 1 || verified.SchemaVersion < 1 || verified.AuditHighWaterSequence < 1 {
		t.Fatalf("verification=%+v", verified)
	}
	for _, forbidden := range []string{trust.PublicKey, "private-audit-metadata", "private-data-device", "inventory-native-token", "studio-mac", "passwordDigest", "subjectHash"} {
		if strings.Contains(recorder.Body.String(), forbidden) {
			t.Fatalf("account data export leaked %q", forbidden)
		}
	}
	digest := sha256.Sum256(recorder.Body.Bytes())
	if got, want := recorder.Header().Get("Content-Digest"), "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":"; got != want {
		t.Fatalf("digest=%q want=%q", got, want)
	}
	events, err := database.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if event.Action == "account.data.export" && event.Outcome == "success" {
			found = event.Metadata["fileSha256"] == verified.FileSHA256 && event.Metadata["signatureKeyId"] == trust.KeyID &&
				event.Metadata["auditActivityCount"] == float64(1)
		}
	}
	if !found {
		t.Fatalf("required export audit missing: %+v", events)
	}
}

func TestAccountDataExportRejectsUnsafeRequestsAndSessionDrift(t *testing.T) {
	for name, prepare := range map[string]func(*principalFakeIdentity) *http.Request{
		"cross-origin": func(manager *principalFakeIdentity) *http.Request {
			request := accountInventoryRequest(manager, "/api/v1/auth/account-data/export")
			request.Header.Set("Origin", "https://attacker.example")
			return request
		},
		"query": func(manager *principalFakeIdentity) *http.Request {
			return accountInventoryRequest(manager, "/api/v1/auth/account-data/export?unexpected=1")
		},
		"wrong-method": func(manager *principalFakeIdentity) *http.Request {
			request := accountInventoryRequest(manager, "/api/v1/auth/account-data/export")
			request.Method = http.MethodPost
			return request
		},
	} {
		t.Run(name, func(t *testing.T) {
			database, manager, scopes, _ := accountInventoryFixture(t)
			defer database.Close()
			signer, _ := accountDataServerTestSigner(t)
			handler := accountDataExportHandler(slog.Default(), manager, database, scopes, "0.4.221-alpha", signer)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, prepare(manager))
			if recorder.Code == http.StatusOK || recorder.Header().Get("Content-Disposition") != "" {
				t.Fatalf("status=%d headers=%v body=%s", recorder.Code, recorder.Header(), recorder.Body.String())
			}
		})
	}

	database, manager, scopes, _ := accountInventoryFixture(t)
	defer database.Close()
	changing := &changingAccountInventoryIdentity{principalFakeIdentity: manager}
	changing.mutate = func() { manager.sessions[1].RemoteConnections++ }
	signer, _ := accountDataServerTestSigner(t)
	handler := accountDataExportHandler(slog.Default(), changing, database, scopes, "0.4.221-alpha", signer)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, accountInventoryRequest(manager, "/api/v1/auth/account-data/export"))
	if recorder.Code != http.StatusConflict || recorder.Header().Get("Content-Disposition") != "" {
		t.Fatalf("drift status=%d headers=%v body=%s", recorder.Code, recorder.Header(), recorder.Body.String())
	}
}

func TestAccountDataExportRequiresRecent(t *testing.T) {
	database, manager, scopes, _ := accountInventoryFixture(t)
	defer database.Close()
	manager.recent = identity.RecentAuthenticationInfo{}
	signer, _ := accountDataServerTestSigner(t)
	handler := accountDataExportHandler(slog.Default(), manager, database, scopes, "0.4.221-alpha", signer)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, accountInventoryRequest(manager, "/api/v1/auth/account-data/export"))
	if recorder.Code != http.StatusPreconditionRequired || recorder.Header().Get("Content-Disposition") != "" {
		t.Fatalf("status=%d headers=%v body=%s", recorder.Code, recorder.Header(), recorder.Body.String())
	}
}

func accountDataServerTestSigner(t *testing.T) (*auditexport.Signer, auditexport.TrustKey) {
	t.Helper()
	directory := t.TempDir()
	privatePath, publicPath := filepath.Join(directory, "audit-private.json"), filepath.Join(directory, "audit-public.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	return signer, trust
}
