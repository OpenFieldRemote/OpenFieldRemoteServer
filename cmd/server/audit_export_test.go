package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestAuditExportRequiresRecentAuthenticationAndReturnsVerifiableSnapshot(t *testing.T) {
	ctx := context.Background()
	databasePath := filepath.Join(t.TempDir(), "openfield.db")
	database, err := store.Open(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	instance, _, err := database.EnsureInstance(ctx, "Audit Export Instance")
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := identity.DeriveOwnerCredential("audit export owner password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 2; index++ {
		if err := database.RecordAudit(ctx, store.AuditEvent{
			ID: "audit-handler-export-" + strconv.Itoa(index), OccurredAt: time.Now().UTC().Add(time.Duration(-2+index) * time.Minute),
			ActorType: "user", ActorID: owner.UserID, Action: "test.audit_export", TargetType: "instance", TargetID: instance.ID,
			Outcome: "success", RemoteIP: "192.0.2.20", Metadata: map[string]any{"sequence": index},
		}); err != nil {
			t.Fatal(err)
		}
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := directory.AuthenticateUser(owner.Username, "audit export owner password", "127.0.0.1", "Audit Export Browser")
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := auditExportHandler(logger, directory, database)
	request := func(tokenValue, origin, rawQuery string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/audit/export"+rawQuery, nil)
		r.RemoteAddr = "127.0.0.1:43122"
		if tokenValue != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: tokenValue})
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		handler(w, r)
		return w
	}
	if response := request("", "http://127.0.0.1", ""); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(token, "http://127.0.0.1", ""); response.Code != http.StatusPreconditionRequired || !strings.Contains(response.Body.String(), "recent_authentication_required") {
		t.Fatalf("without recent status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(token, "127.0.0.1", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	if response := request(token, "https://evil.example", ""); response.Code != http.StatusForbidden {
		t.Fatalf("cross origin status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(token, "http://127.0.0.1", "?limit=1&limit=2"); response.Code != http.StatusBadRequest {
		t.Fatalf("repeated query status=%d body=%s", response.Code, response.Body.String())
	}
	response := request(token, "http://127.0.0.1", "")
	if response.Code != http.StatusOK {
		t.Fatalf("export status=%d body=%s", response.Code, response.Body.String())
	}
	if !strings.HasPrefix(response.Header().Get("Content-Type"), "application/vnd.openfield.audit+json") ||
		!strings.HasPrefix(response.Header().Get("Content-Disposition"), "attachment; filename=\"openfield-audit-") ||
		response.Header().Get("Cache-Control") != "no-store, max-age=0" {
		t.Fatalf("export headers=%v", response.Header())
	}
	body := response.Body.Bytes()
	digest := sha256.Sum256(body)
	if got, want := response.Header().Get("Content-Digest"), "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":"; got != want {
		t.Fatalf("content digest=%q want=%q", got, want)
	}
	verified, err := auditexport.Verify(body, response.Header().Get("Content-Digest"))
	if err != nil || verified.EventCount != 2 || verified.Scope != "global" {
		t.Fatalf("offline verification=%+v err=%v", verified, err)
	}
	var document auditExportDocument
	if err := json.Unmarshal(body, &document); err != nil {
		t.Fatal(err)
	}
	if document.Format != "openfield-audit-export" || document.Version != 1 || document.Instance.ID != instance.ID ||
		document.Scope.Mode != "global" || document.Scope.Redacted || document.EventCount != 2 || document.Truncated || len(document.Events) != 2 {
		t.Fatalf("document=%+v", document)
	}
	if !document.Events[0].OccurredAt.Before(document.Events[1].OccurredAt) || document.Events[0].RemoteIP == "" || document.Events[0].Metadata == nil {
		t.Fatalf("events=%+v", document.Events)
	}
	eventsJSON, err := json.Marshal(document.Events)
	if err != nil {
		t.Fatal(err)
	}
	eventsDigest := sha256.Sum256(eventsJSON)
	if document.Integrity.Algorithm != "SHA-256" || document.Integrity.Canonical != "compact JSON bytes of events array" ||
		document.Integrity.EventsSHA256 != hex.EncodeToString(eventsDigest[:]) {
		t.Fatalf("event integrity=%+v", document.Integrity)
	}
	events, err := database.ListAudit(ctx, 1)
	if err != nil || len(events) != 1 || events[0].Action != "audit.export" || events[0].ActorID != owner.UserID || events[0].Metadata["sha256"] == "" {
		t.Fatalf("export audit=%+v err=%v", events, err)
	}
	rawDatabase, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawDatabase.Close()
	if _, err := rawDatabase.ExecContext(ctx, `CREATE TRIGGER reject_audit_export BEFORE INSERT ON audit_events
		WHEN NEW.action='audit.export' BEGIN SELECT RAISE(ABORT, 'audit export unavailable'); END`); err != nil {
		t.Fatal(err)
	}
	failure := request(token, "http://127.0.0.1", "?limit=1")
	if failure.Code != http.StatusInternalServerError || !strings.Contains(failure.Body.String(), "unable to record audit export") ||
		failure.Header().Get("Content-Disposition") != "" || failure.Header().Get("Content-Digest") != "" {
		t.Fatalf("audit failure status=%d headers=%v body=%s", failure.Code, failure.Header(), failure.Body.String())
	}
}

func TestAuditExportSignsEnvelopeWithConfiguredDeploymentKey(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	instance, _, err := database.EnsureInstance(ctx, "Signed Audit Export")
	if err != nil {
		t.Fatal(err)
	}
	owner, _ := identity.DeriveOwnerCredential("signed audit owner password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordAudit(ctx, store.AuditEvent{
		ID: "signed-audit-event", OccurredAt: time.Now().UTC().Add(-time.Minute), ActorType: "user", ActorID: owner.UserID,
		Action: "test.signed_export", TargetType: "instance", TargetID: instance.ID, Outcome: "success",
	}); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := directory.AuthenticateUser(owner.Username, "signed audit owner password", "127.0.0.1", "Signed Audit Browser")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := directory.MarkRecentAuthentication(token, "127.0.0.1", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	keyDirectory := t.TempDir()
	privatePath := filepath.Join(keyDirectory, "signing.json")
	publicPath := filepath.Join(keyDirectory, "trust.json")
	if _, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := auditexport.ReadTrustKey(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/audit/export?limit=10", nil)
	r.RemoteAddr = "127.0.0.1:44100"
	r.Header.Set("Origin", "http://127.0.0.1")
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	w := httptest.NewRecorder()
	auditExportHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), directory, database, signer)(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("X-OpenField-Audit-Signed"); got != "true" {
		t.Fatalf("signed header=%q", got)
	}
	if got := w.Header().Get("X-OpenField-Audit-Key-Id"); got != signer.KeyID() {
		t.Fatalf("key header=%q", got)
	}
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "application/vnd.openfield.audit-signed+json") ||
		!strings.Contains(w.Header().Get("Content-Disposition"), ".signed.json") {
		t.Fatalf("headers=%v", w.Header())
	}
	if bytes.Contains(w.Body.Bytes(), []byte(`"publicKey"`)) || bytes.Contains(w.Body.Bytes(), []byte(`"privateSeed"`)) {
		t.Fatalf("signed envelope included key material: %s", w.Body.String())
	}
	if _, err := auditexport.VerifyWithTrust(w.Body.Bytes(), w.Header().Get("Content-Digest"), nil); err == nil ||
		!strings.Contains(err.Error(), "independently trusted") {
		t.Fatalf("missing trust err=%v", err)
	}
	verified, err := auditexport.VerifyWithTrust(w.Body.Bytes(), w.Header().Get("Content-Digest"), []auditexport.TrustKey{trust})
	if err != nil || !verified.Signed || !verified.SignatureTrusted || verified.SignatureKeyID != signer.KeyID() ||
		verified.InstanceID != instance.ID || verified.EventCount != 1 {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	events, err := database.ListAudit(ctx, 1)
	if err != nil || len(events) != 1 || events[0].Action != "audit.export" || events[0].Metadata["signed"] != true ||
		events[0].Metadata["signatureKeyId"] != signer.KeyID() {
		t.Fatalf("audit=%+v err=%v", events, err)
	}
}

func TestAuditExportKeepsMemberScopeRedacted(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, _, err := database.EnsureInstance(ctx, "Scoped Export Instance"); err != nil {
		t.Fatal(err)
	}
	owner, _ := identity.DeriveOwnerCredential("scoped export owner password")
	member, _ := identity.DeriveCredential("user-http-audit-export", "http.audit.export", "HTTP Audit Export", "member", "scoped export member password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	if err := database.RecordAudit(ctx, store.AuditEvent{ActorType: "user", ActorID: member.UserID, Action: "member.exportable",
		TargetType: "account", TargetID: member.UserID, Outcome: "success", RemoteIP: "203.0.113.9", Metadata: map[string]any{"method": "password"}}); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := directory.AuthenticateUser(member.Username, "scoped export member password", "127.0.0.1", "Scoped Export Browser")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := directory.MarkRecentAuthentication(token, "127.0.0.1", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/audit/export?limit=10", nil)
	r.RemoteAddr = "127.0.0.1:44001"
	r.Header.Set("Origin", "http://127.0.0.1")
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	w := httptest.NewRecorder()
	auditExportHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), directory, database)(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var document auditExportDocument
	if err := json.Unmarshal(w.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if document.Scope.Mode != "scoped" || !document.Scope.Redacted || len(document.Events) != 1 ||
		document.Events[0].ActorID != member.UserID || document.Events[0].RemoteIP != "" || document.Events[0].Metadata != nil {
		t.Fatalf("scoped document=%+v", document)
	}
}

func TestParseAuditExportQueryUsesExclusiveSnapshotBoundary(t *testing.T) {
	generatedAt := time.Date(2026, 7, 20, 5, 6, 7, 800_000_000, time.UTC)
	r := httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/audit/export?from=2026-07-01T00%3A00%3A00Z&limit=25", nil)
	query, err := parseAuditExportQuery(r, generatedAt)
	if err != nil {
		t.Fatal(err)
	}
	if query.Limit != 25 || query.From == nil || query.From.Format(time.RFC3339) != "2026-07-01T00:00:00Z" || query.Until == nil ||
		!query.Until.Equal(time.Date(2026, 7, 20, 5, 6, 8, 0, time.UTC)) {
		t.Fatalf("query=%+v", query)
	}
	invalid := httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/audit/export?from=2026-08-01T00%3A00%3A00Z&until=2026-07-01T00%3A00%3A00Z", nil)
	if _, err := parseAuditExportQuery(invalid, generatedAt); err == nil {
		t.Fatal("reverse date range was accepted")
	}
}
