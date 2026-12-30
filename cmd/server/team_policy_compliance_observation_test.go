package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestTeamHostPolicyComplianceObservationHandlerSamplesAndSignsOfflineFleet(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "policy-compliance.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if _, _, err := database.EnsureInstance(ctx, "Policy Compliance Test"); err != nil {
		t.Fatal(err)
	}
	ownerPassword := "policy compliance owner password"
	owner, _ := identity.DeriveOwnerCredential(ownerPassword)
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"compliance-handler-a", "compliance-handler-b"} {
		publicKey, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := database.AuthorizeDevice(ctx, store.Device{ID: id, Name: id, Platform: "linux", Version: "test", PublicKey: publicKey}, "", true); err != nil {
			t.Fatal(err)
		}
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner})
	if err != nil {
		t.Fatal(err)
	}
	remoteIP := "127.0.0.44"
	token, _, err := directory.AuthenticateUser(owner.Username, ownerPassword, remoteIP, "Policy Compliance Owner")
	if err != nil {
		t.Fatal(err)
	}
	keyDirectory := t.TempDir()
	privatePath, publicPath := filepath.Join(keyDirectory, "audit-signing.json"), filepath.Join(keyDirectory, "audit-trust.json")
	if _, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, time.Now().UTC().Truncate(time.Second)); err != nil {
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
	handler := teamHostPolicyComplianceObservationHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), directory, database, relay.New(""), signer)
	request := func(path string) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler(response, trustRequest(http.MethodGet, path, "", token, remoteIP))
		return response
	}
	summary := request("/api/v1/team-host-policy-compliance-observations")
	if summary.Code != http.StatusOK || !strings.Contains(summary.Body.String(), `"activeDeviceCount":2`) ||
		!strings.Contains(summary.Body.String(), `"offlineCount":2`) || !strings.Contains(summary.Body.String(), `"continuedComplianceProven":false`) ||
		strings.Contains(summary.Body.String(), "compliance-handler-a") {
		t.Fatalf("summary status=%d body=%s", summary.Code, summary.Body.String())
	}
	if response := request("/api/v1/team-host-policy-compliance-observations?download=1"); response.Code != http.StatusPreconditionRequired {
		t.Fatalf("non-recent status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(token, remoteIP, identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	exported := request("/api/v1/team-host-policy-compliance-observations?download=1")
	if exported.Code != http.StatusOK || exported.Header().Get("X-OpenField-Policy-Compliance-Matched") != "0" ||
		exported.Header().Get("X-OpenField-Policy-Compliance-Mismatch") != "0" || exported.Header().Get("X-OpenField-Evidence-Scope") != "sampled-current-policy-compliance" {
		t.Fatalf("export status=%d headers=%v body=%s", exported.Code, exported.Header(), exported.Body.String())
	}
	verified, err := auditexport.VerifyPolicyComplianceObservation(exported.Body.Bytes(), exported.Header().Get("Content-Digest"), []auditexport.TrustKey{trust}, nil, nil)
	if err != nil || verified.ActiveDeviceCount != 2 || verified.OfflineCount != 2 || verified.MatchedCount != 0 || verified.FreshnessEvaluated {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	events, err := database.ListAudit(ctx, 1)
	if err != nil || len(events) != 1 || events[0].Action != "device.trust_policy.compliance_observation_export" {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	if response := request("/api/v1/team-host-policy-compliance-observations?download=true"); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid query status=%d body=%s", response.Code, response.Body.String())
	}
}
