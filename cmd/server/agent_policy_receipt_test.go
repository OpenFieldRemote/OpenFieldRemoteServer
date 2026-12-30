package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestAgentPolicyAcceptanceReceiptExportsOriginalAgentSignatureWithServerWitness(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "agent-policy-receipt.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if _, _, err := database.EnsureInstance(ctx, "Agent Receipt Test"); err != nil {
		t.Fatal(err)
	}
	ownerPassword := "agent receipt owner password"
	owner, _ := identity.DeriveOwnerCredential(ownerPassword)
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	agentPublicKey, agentPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const deviceID = "ofd-agent-receipt-test"
	if _, err := database.AuthorizeDevice(ctx, store.Device{ID: deviceID, Name: "Agent Receipt", Platform: "darwin", Version: "test", PublicKey: agentPublicKey}, "", true); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	policyDigest := sha256.Sum256([]byte("agent receipt policy signer"))
	policyKeyID := "ed25519-" + base64.RawURLEncoding.EncodeToString(policyDigest[:])
	ack := protocol.TeamTrustPolicyAck{Version: 2, DeviceID: deviceID, Revision: 4, PolicyKeyID: policyKeyID,
		PolicyExpiresAt: now.Add(time.Hour).Unix(), EffectiveMaxTrustLease: "7d", EffectiveMaxSessionDuration: "1h",
		EffectiveCapabilities: []string{"screen"}, State: "enforced", AcceptedAt: now.Unix()}
	agentSignature := ed25519.Sign(agentPrivateKey, protocol.TeamTrustPolicyAckPayload(ack))
	if _, err := database.RecordDeviceTrustPolicyReceipt(ctx, store.DeviceTrustPolicyReceipt{DeviceID: deviceID, PolicyKeyID: policyKeyID,
		Revision: 4, PolicyExpiresAt: time.Unix(ack.PolicyExpiresAt, 0).UTC(), State: "enforced", EffectiveMaxTrustLease: "7d", PolicyVersion: 2,
		EffectiveMaxSessionDuration: "1h", EffectiveCapabilities: []string{"screen"}, AcceptedAt: now,
		AgentPublicKey: agentPublicKey, AgentSignature: agentSignature}); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner})
	if err != nil {
		t.Fatal(err)
	}
	remoteIP := "127.0.0.42"
	token, _, err := directory.AuthenticateUser(owner.Username, ownerPassword, remoteIP, "Agent Receipt Owner")
	if err != nil {
		t.Fatal(err)
	}
	keyDirectory := t.TempDir()
	privatePath, publicPath := filepath.Join(keyDirectory, "audit-signing.json"), filepath.Join(keyDirectory, "audit-trust.json")
	if _, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, now); err != nil {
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
	handler := agentTeamHostPolicyAcceptanceReceiptHandler(slog.New(slog.NewTextHandler(io.Discard, nil)), directory, database, signer)
	path := "/api/v1/agent-team-host-policy-acceptance-receipts?deviceId=" + deviceID + "&policyKeyId=" + policyKeyID + "&revision=4"
	request := func() *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		handler(response, trustRequest(http.MethodGet, path, "", token, remoteIP))
		return response
	}
	if response := request(); response.Code != http.StatusPreconditionRequired {
		t.Fatalf("non-recent status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(token, remoteIP, identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	response := request()
	if response.Code != http.StatusOK || response.Header().Get("X-OpenField-Evidence-Scope") != "point-in-time-agent-policy-acceptance" ||
		response.Header().Get("X-OpenField-Agent-Key-Fingerprint") == "" || !strings.HasPrefix(response.Header().Get("Content-Type"), "application/vnd.openfield.agent-team-host-policy") {
		t.Fatalf("status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	verified, err := auditexport.VerifyAgentPolicyReceipt(response.Body.Bytes(), response.Header().Get("Content-Digest"), []auditexport.TrustKey{trust}, response.Header().Get("X-OpenField-Agent-Key-Fingerprint"))
	if err != nil || verified.DeviceID != deviceID || verified.Revision != 4 || !verified.AgentSignatureVerified || !verified.ServerWitnessTrusted ||
		!verified.AgentKeyIndependentlyPinned || verified.CurrentComplianceProven {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	events, err := database.ListAudit(ctx, 1)
	if err != nil || len(events) != 1 || events[0].Action != "device.trust_policy.agent_receipt_export" || events[0].TargetID != deviceID {
		t.Fatalf("events=%+v err=%v", events, err)
	}
}
