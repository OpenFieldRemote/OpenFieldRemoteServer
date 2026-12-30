package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicy"
)

func newTrustMutationTest(t *testing.T) (*store.Store, *identity.Directory, identity.Credential, string) {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	owner, err := identity.DeriveOwnerCredential("trust mutation owner password")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateOwner(context.Background(), owner); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := directory.Authenticate("trust mutation owner password", "127.0.0.1", "Trust Test")
	if err != nil {
		t.Fatal(err)
	}
	return database, directory, owner, token
}

func trustRequest(method, path, body, token, remoteIP string) *http.Request {
	r := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(body))
	r.RemoteAddr = remoteIP + ":4100"
	r.Header.Set("Origin", "http://127.0.0.1")
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	}
	return r
}

func TestViewerIdentityEnrollmentAndRevocationRequireRecentAuthentication(t *testing.T) {
	database, directory, owner, token := newTrustMutationTest(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	viewerID, viewerName := "viewer-step-up-test", "Step-up Browser"
	encodedKey := base64.RawURLEncoding.EncodeToString(publicKey)
	signature := ed25519.Sign(privateKey, protocol.ViewerEnrollmentPayload(viewerID, viewerName, encodedKey))
	bodyBytes, _ := json.Marshal(map[string]string{
		"id": viewerID, "name": viewerName, "publicKey": encodedKey,
		"signature": base64.RawURLEncoding.EncodeToString(signature),
	})
	body := string(bodyBytes)
	handler := viewerIdentitiesHandler(slog.Default(), database, directory)

	denied := httptest.NewRecorder()
	handler(denied, trustRequest(http.MethodPost, "/api/v1/viewer-identities", body, token, "127.0.0.1"))
	if denied.Code != http.StatusPreconditionRequired || !strings.Contains(denied.Body.String(), "recent_authentication_required") {
		t.Fatalf("non-recent enrollment status=%d body=%s", denied.Code, denied.Body.String())
	}
	if _, err := database.ViewerIdentity(context.Background(), viewerID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("viewer was persisted before step-up: %v", err)
	}

	if _, err := directory.MarkRecentAuthentication(token, "127.0.0.1", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	created := httptest.NewRecorder()
	handler(created, trustRequest(http.MethodPost, "/api/v1/viewer-identities", body, token, "127.0.0.1"))
	if created.Code != http.StatusCreated || !strings.Contains(created.Body.String(), `"created":true`) {
		t.Fatalf("recent enrollment status=%d body=%s", created.Code, created.Body.String())
	}

	// Reconnecting with the already-enrolled private key is an authentication
	// proof, not a new trust grant, and remains usable after the recent marker
	// no longer matches the request source.
	reconnected := httptest.NewRecorder()
	handler(reconnected, trustRequest(http.MethodPost, "/api/v1/viewer-identities", body, token, "127.0.0.2"))
	if reconnected.Code != http.StatusOK || !strings.Contains(reconnected.Body.String(), `"created":false`) {
		t.Fatalf("existing viewer reconnect status=%d body=%s", reconnected.Code, reconnected.Body.String())
	}

	actions := viewerIdentityActionsHandler(slog.Default(), database, relay.New(""), directory)
	revokeDenied := httptest.NewRecorder()
	actions(revokeDenied, trustRequest(http.MethodPost, "/api/v1/viewer-identities/"+viewerID+"/revoke", "", token, "127.0.0.2"))
	if revokeDenied.Code != http.StatusPreconditionRequired {
		t.Fatalf("non-recent revoke status=%d body=%s", revokeDenied.Code, revokeDenied.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(token, "127.0.0.2", identity.AuthenticationMethodOIDC); err != nil {
		t.Fatal(err)
	}
	revoked := httptest.NewRecorder()
	actions(revoked, trustRequest(http.MethodPost, "/api/v1/viewer-identities/"+viewerID+"/revoke", "", token, "127.0.0.2"))
	if revoked.Code != http.StatusNoContent {
		t.Fatalf("recent revoke status=%d body=%s", revoked.Code, revoked.Body.String())
	}
	item, err := database.ViewerIdentity(context.Background(), viewerID)
	if err != nil || item.Status != "revoked" {
		t.Fatalf("revoked viewer=%+v err=%v", item, err)
	}
	events, err := database.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	assertAuditOutcome(t, events, owner.UserID, "viewer_identity.enroll", "denied")
	assertAuditOutcome(t, events, owner.UserID, "viewer_identity.enroll", "success")
	assertAuditOutcome(t, events, owner.UserID, "viewer_identity.revoke", "denied")
	assertAuditOutcome(t, events, owner.UserID, "viewer_identity.revoke", "success")
}

func TestDeviceTeamTrustPolicyRequiresIndependentSignerRecentAuthAndStrictJSON(t *testing.T) {
	database, directory, owner, token := newTrustMutationTest(t)
	device := store.Device{ID: "managed-host", Name: "Managed Host", Platform: "darwin", Version: "test", PublicKey: []byte("managed-host-key")}
	if _, err := database.AuthorizeDevice(context.Background(), device, "", true); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1784649600, 0).UTC()
	privatePath := filepath.Join(t.TempDir(), "policy-private.json")
	bundlePath := filepath.Join(t.TempDir(), "policy-trust.json")
	if _, err := teampolicy.GenerateKeyPair(privatePath, bundlePath, now); err != nil {
		t.Fatal(err)
	}
	signer, err := teampolicy.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := teampolicy.ReadTrustBundle(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	authorizer := &storeAgentAuthorizer{
		database: database, logger: slog.Default(), teamPolicySigner: signer, teamPolicyTTL: teampolicy.DefaultPolicyTTL,
	}
	baseline, err := authorizer.TeamTrustPolicy(context.Background(), device.ID, now)
	if err != nil || baseline.Revision != 1 || baseline.Enforced || baseline.MaxTrustLease != "" ||
		teampolicy.Verify(*baseline, bundle, device.ID, now) != nil {
		t.Fatalf("baseline=%+v err=%v", baseline, err)
	}
	hub := relay.NewWithAuthorizer("", authorizer)
	hub.SetTeamTrustPolicyProvider(authorizer)
	handler := deviceActionHandler(slog.Default(), database, hub, directory)
	body := `{"enforced":true,"maxTrustLease":"7d","maxSessionDuration":"1h","allowedCapabilities":["screen","files"]}`

	denied := httptest.NewRecorder()
	handler(denied, trustRequest(http.MethodPost, "/api/v1/devices/managed-host/trust-policy", body, token, "127.0.0.1"))
	if denied.Code != http.StatusPreconditionRequired || !strings.Contains(denied.Body.String(), "recent_authentication_required") {
		t.Fatalf("non-recent policy status=%d body=%s", denied.Code, denied.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(token, "127.0.0.1", identity.AuthenticationMethodPasskey); err != nil {
		t.Fatal(err)
	}
	unknown := httptest.NewRecorder()
	handler(unknown, trustRequest(http.MethodPost, "/api/v1/devices/managed-host/trust-policy", `{"enforced":true,"maxTrustLease":"7d","unknown":true}`, token, "127.0.0.1"))
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status=%d body=%s", unknown.Code, unknown.Body.String())
	}
	invalidCeiling := httptest.NewRecorder()
	handler(invalidCeiling, trustRequest(http.MethodPost, "/api/v1/devices/managed-host/trust-policy",
		`{"enforced":true,"maxTrustLease":"7d","maxSessionDuration":"1h","allowedCapabilities":["files","screen"]}`, token, "127.0.0.1"))
	if invalidCeiling.Code != http.StatusBadRequest {
		t.Fatalf("noncanonical capability ceiling status=%d body=%s", invalidCeiling.Code, invalidCeiling.Body.String())
	}

	updated := httptest.NewRecorder()
	handler(updated, trustRequest(http.MethodPost, "/api/v1/devices/managed-host/trust-policy", body, token, "127.0.0.1"))
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"revision":2`) ||
		!strings.Contains(updated.Body.String(), `"delivery":"next_connect"`) || !strings.Contains(updated.Body.String(), `"changed":true`) {
		t.Fatalf("updated status=%d body=%s", updated.Code, updated.Body.String())
	}
	desired, err := database.DeviceTrustPolicy(context.Background(), device.ID)
	if err != nil || !desired.Enforced || desired.MaxTrustLease != "7d" || desired.MaxSessionDuration != "1h" ||
		len(desired.AllowedCapabilities) != 2 || desired.AllowedCapabilities[1] != protocol.CapabilityFiles || desired.Revision != 2 || desired.UpdatedBy != owner.UserID {
		t.Fatalf("desired=%+v err=%v", desired, err)
	}
	signed, err := authorizer.TeamTrustPolicy(context.Background(), device.ID, now)
	if err != nil || signed.Version != 2 || signed.Revision != 2 || signed.MaxSessionDuration != "1h" ||
		len(signed.AllowedCapabilities) != 2 || teampolicy.Verify(*signed, bundle, device.ID, now) != nil {
		t.Fatalf("signed=%+v err=%v", signed, err)
	}

	idempotent := httptest.NewRecorder()
	handler(idempotent, trustRequest(http.MethodPost, "/api/v1/devices/managed-host/trust-policy", body, token, "127.0.0.1"))
	if idempotent.Code != http.StatusOK || !strings.Contains(idempotent.Body.String(), `"changed":false`) ||
		!strings.Contains(idempotent.Body.String(), `"delivery":"unchanged"`) {
		t.Fatalf("idempotent status=%d body=%s", idempotent.Code, idempotent.Body.String())
	}
	events, err := database.ListAudit(context.Background(), 4)
	if err != nil || len(events) < 3 {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	foundSuccess := false
	for _, event := range events {
		if event.Action == "device.trust_policy.update" && event.Outcome == "success" {
			foundSuccess = true
			encoded, _ := json.Marshal(event.Metadata)
			if strings.Contains(string(encoded), "viewer") || strings.Contains(string(encoded), "signature") || !strings.Contains(string(encoded), "revision") {
				t.Fatalf("policy audit metadata=%s", encoded)
			}
		}
	}
	if !foundSuccess {
		t.Fatalf("policy audit events=%+v", events)
	}
}

func TestDeviceTeamTrustPolicyBatchPreviewIsReadOnlyAndApplyIsAtomic(t *testing.T) {
	database, directory, owner, token := newTrustMutationTest(t)
	for _, id := range []string{"batch-host-a", "batch-host-b"} {
		device := store.Device{ID: id, Name: id, Platform: "darwin", Version: "test", PublicKey: []byte("key-" + id)}
		if _, err := database.AuthorizeDevice(context.Background(), device, "", true); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Unix(1784743200, 0).UTC()
	privatePath := filepath.Join(t.TempDir(), "batch-policy-private.json")
	bundlePath := filepath.Join(t.TempDir(), "batch-policy-trust.json")
	if _, err := teampolicy.GenerateKeyPair(privatePath, bundlePath, now); err != nil {
		t.Fatal(err)
	}
	signer, err := teampolicy.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	authorizer := &storeAgentAuthorizer{
		database: database, logger: slog.Default(), teamPolicySigner: signer, teamPolicyTTL: teampolicy.DefaultPolicyTTL,
	}
	hub := relay.NewWithAuthorizer("", authorizer)
	hub.SetTeamTrustPolicyProvider(authorizer)
	handler := deviceTrustPolicyBatchHandler(slog.Default(), database, hub, directory)
	path := "/api/v1/device-trust-policy-batches"
	previewBody := `{"mode":"preview","targets":[{"deviceId":"batch-host-a","expectedRevision":1},{"deviceId":"batch-host-b","expectedRevision":1}],"enforced":true,"maxTrustLease":"7d","maxSessionDuration":"30m","allowedCapabilities":["screen","control","files"]}`

	unknown := httptest.NewRecorder()
	handler(unknown, trustRequest(http.MethodPost, path, strings.TrimSuffix(previewBody, "}")+`,"unknown":true}`, token, "127.0.0.9"))
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown preview status=%d body=%s", unknown.Code, unknown.Body.String())
	}
	preview := httptest.NewRecorder()
	handler(preview, trustRequest(http.MethodPost, path, previewBody, token, "127.0.0.9"))
	if preview.Code != http.StatusOK || !strings.Contains(preview.Body.String(), `"mode":"preview"`) ||
		!strings.Contains(preview.Body.String(), `"changedCount":2`) || strings.Contains(preview.Body.String(), "signature") {
		t.Fatalf("preview status=%d body=%s", preview.Code, preview.Body.String())
	}
	for _, id := range []string{"batch-host-a", "batch-host-b"} {
		policy, err := database.DeviceTrustPolicy(context.Background(), id)
		if err != nil || policy.Configured || policy.Revision != 1 {
			t.Fatalf("preview persisted %s policy=%+v err=%v", id, policy, err)
		}
	}

	applyBody := strings.Replace(previewBody, `"mode":"preview"`, `"mode":"apply"`, 1)
	denied := httptest.NewRecorder()
	handler(denied, trustRequest(http.MethodPost, path, applyBody, token, "127.0.0.9"))
	if denied.Code != http.StatusPreconditionRequired {
		t.Fatalf("non-recent apply status=%d body=%s", denied.Code, denied.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(token, "127.0.0.9", identity.AuthenticationMethodPasskey); err != nil {
		t.Fatal(err)
	}
	if _, changed, err := database.UpdateDeviceTrustPolicy(context.Background(), "batch-host-b", owner.UserID, true, "8h"); err != nil || !changed {
		t.Fatalf("advance target changed=%v err=%v", changed, err)
	}
	conflict := httptest.NewRecorder()
	handler(conflict, trustRequest(http.MethodPost, path, applyBody, token, "127.0.0.9"))
	if conflict.Code != http.StatusConflict {
		t.Fatalf("stale apply status=%d body=%s", conflict.Code, conflict.Body.String())
	}
	if policy, err := database.DeviceTrustPolicy(context.Background(), "batch-host-a"); err != nil || policy.Configured || policy.Revision != 1 {
		t.Fatalf("stale apply partially persisted=%+v err=%v", policy, err)
	}

	currentBody := `{"mode":"apply","targets":[{"deviceId":"batch-host-a","expectedRevision":1},{"deviceId":"batch-host-b","expectedRevision":2}],"enforced":true,"maxTrustLease":"7d","maxSessionDuration":"30m","allowedCapabilities":["screen","control","files"]}`
	applied := httptest.NewRecorder()
	handler(applied, trustRequest(http.MethodPost, path, currentBody, token, "127.0.0.9"))
	if applied.Code != http.StatusOK || !strings.Contains(applied.Body.String(), `"changedCount":2`) ||
		!strings.Contains(applied.Body.String(), `"next_connect":2`) || strings.Contains(applied.Body.String(), "signature") {
		t.Fatalf("applied status=%d body=%s", applied.Code, applied.Body.String())
	}
	first, err := database.DeviceTrustPolicy(context.Background(), "batch-host-a")
	if err != nil || first.Revision != 2 || first.MaxTrustLease != "7d" || first.MaxSessionDuration != "30m" || len(first.AllowedCapabilities) != 3 || first.UpdatedBy != owner.UserID {
		t.Fatalf("first applied=%+v err=%v", first, err)
	}
	second, err := database.DeviceTrustPolicy(context.Background(), "batch-host-b")
	if err != nil || second.Revision != 3 || second.MaxTrustLease != "7d" || second.MaxSessionDuration != "30m" || len(second.AllowedCapabilities) != 3 || second.UpdatedBy != owner.UserID {
		t.Fatalf("second applied=%+v err=%v", second, err)
	}
	events, err := database.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	assertAuditOutcome(t, events, owner.UserID, "device.trust_policy.batch_update", "denied")
	assertAuditOutcome(t, events, owner.UserID, "device.trust_policy.batch_update", "success")
	perDevice := 0
	for _, event := range events {
		if event.Action == "device.trust_policy.update" && event.Outcome == "success" && event.Metadata["batch"] == true {
			perDevice++
			encoded, _ := json.Marshal(event.Metadata)
			if strings.Contains(string(encoded), "signature") || strings.Contains(string(encoded), "keyId") {
				t.Fatalf("batch audit leaked signer material: %s", encoded)
			}
		}
	}
	if perDevice != 2 {
		t.Fatalf("per-device batch audit count=%d events=%+v", perDevice, events)
	}
}

func TestDeviceTeamPolicyCandidateKeyProbeIsPerDeviceRecentAndSignatureOpaque(t *testing.T) {
	database, directory, owner, token := newTrustMutationTest(t)
	device := store.Device{ID: "rotation-probe-host", Name: "Rotation Probe Host", Platform: "darwin", Version: "test", PublicKey: []byte("rotation-probe-key")}
	if _, err := database.AuthorizeDevice(context.Background(), device, "", true); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1784653200, 0).UTC()
	activePrivate, activeBundle := filepath.Join(t.TempDir(), "active-private.json"), filepath.Join(t.TempDir(), "active-bundle.json")
	if _, err := teampolicy.GenerateKeyPair(activePrivate, activeBundle, now); err != nil {
		t.Fatal(err)
	}
	activeSigner, err := teampolicy.LoadSigner(activePrivate)
	if err != nil {
		t.Fatal(err)
	}
	nextPrivate, nextBundlePath := filepath.Join(t.TempDir(), "next-private.json"), filepath.Join(t.TempDir(), "next-bundle.json")
	if _, err := teampolicy.GenerateKeyPair(nextPrivate, nextBundlePath, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	nextSigner, err := teampolicy.LoadSigner(nextPrivate)
	if err != nil {
		t.Fatal(err)
	}
	nextBundle, err := teampolicy.ReadTrustBundle(nextBundlePath)
	if err != nil {
		t.Fatal(err)
	}
	authorizer := &storeAgentAuthorizer{database: database, logger: slog.Default(), teamPolicySigner: activeSigner, teamPolicyTTL: time.Hour}
	hub := relay.NewWithAuthorizer("", authorizer)
	hub.SetTeamTrustPolicyProvider(authorizer)
	var deliveredDevice string
	var delivered protocol.TeamTrustPolicy
	handler := deviceActionHandler(slog.Default(), database, hub, directory, teamPolicyRotationConfig{
		nextSigner: nextSigner, ttl: time.Hour,
		push: func(deviceID string, policy *protocol.TeamTrustPolicy) error {
			deliveredDevice = deviceID
			delivered = *policy
			return nil
		},
	})
	path := "/api/v1/devices/" + device.ID + "/trust-policy-key-probe"

	denied := httptest.NewRecorder()
	handler(denied, trustRequest(http.MethodPost, path, `{}`, token, "127.0.0.8"))
	if denied.Code != http.StatusPreconditionRequired {
		t.Fatalf("non-recent probe status=%d body=%s", denied.Code, denied.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(token, "127.0.0.8", identity.AuthenticationMethodPasskey); err != nil {
		t.Fatal(err)
	}
	unknown := httptest.NewRecorder()
	handler(unknown, trustRequest(http.MethodPost, path, `{"unexpected":true}`, token, "127.0.0.8"))
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown probe field status=%d body=%s", unknown.Code, unknown.Body.String())
	}
	accepted := httptest.NewRecorder()
	handler(accepted, trustRequest(http.MethodPost, path, `{}`, token, "127.0.0.8"))
	if accepted.Code != http.StatusAccepted || !strings.Contains(accepted.Body.String(), `"pushed":true`) ||
		strings.Contains(accepted.Body.String(), "signature") || strings.Contains(accepted.Body.String(), "keyId") {
		t.Fatalf("accepted probe status=%d body=%s", accepted.Code, accepted.Body.String())
	}
	if deliveredDevice != device.ID || delivered.DeviceID != device.ID || delivered.Revision != 1 || delivered.KeyID != nextSigner.KeyID() ||
		teampolicy.Verify(delivered, nextBundle, device.ID, time.Now().UTC()) != nil {
		t.Fatalf("delivered device=%q policy=%+v", deliveredDevice, delivered)
	}
	events, err := database.ListAudit(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	assertAuditOutcome(t, events, owner.UserID, "device.trust_policy.key_probe", "denied")
	assertAuditOutcome(t, events, owner.UserID, "device.trust_policy.key_probe", "success")
	for _, event := range events {
		if event.Action != "device.trust_policy.key_probe" {
			continue
		}
		encoded, _ := json.Marshal(event.Metadata)
		if strings.Contains(string(encoded), "key") || strings.Contains(string(encoded), "signature") {
			t.Fatalf("probe audit leaked signer material: %s", encoded)
		}
	}

	offlineHandler := deviceActionHandler(slog.Default(), database, hub, directory, teamPolicyRotationConfig{
		nextSigner: nextSigner, ttl: time.Hour,
		push: func(string, *protocol.TeamTrustPolicy) error { return relay.ErrDeviceOffline },
	})
	offline := httptest.NewRecorder()
	offlineHandler(offline, trustRequest(http.MethodPost, path, `{}`, token, "127.0.0.8"))
	if offline.Code != http.StatusConflict || !strings.Contains(offline.Body.String(), "online") {
		t.Fatalf("offline probe status=%d body=%s", offline.Code, offline.Body.String())
	}
}

func TestDeviceTeamPolicyCandidateKeyProbeBatchIsExactPreparedAndPerDevice(t *testing.T) {
	database, directory, owner, token := newTrustMutationTest(t)
	deviceIDs := []string{"probe-batch-a", "probe-batch-b", "probe-batch-c"}
	for _, deviceID := range deviceIDs {
		if _, err := database.AuthorizeDevice(context.Background(), store.Device{
			ID: deviceID, Name: deviceID, Platform: "darwin", Version: "test", PublicKey: []byte("key-" + deviceID),
		}, "", true); err != nil {
			t.Fatal(err)
		}
	}
	policyB, changed, err := database.UpdateDeviceTrustPolicy(context.Background(), deviceIDs[1], owner.UserID, true, "7d")
	if err != nil || !changed || policyB.Revision != 2 {
		t.Fatalf("policyB=%+v changed=%v err=%v", policyB, changed, err)
	}
	now := time.Unix(1784653200, 0).UTC()
	activePrivate, activeBundlePath := filepath.Join(t.TempDir(), "active-private.json"), filepath.Join(t.TempDir(), "active-bundle.json")
	if _, err := teampolicy.GenerateKeyPair(activePrivate, activeBundlePath, now); err != nil {
		t.Fatal(err)
	}
	activeSigner, err := teampolicy.LoadSigner(activePrivate)
	if err != nil {
		t.Fatal(err)
	}
	nextPrivate, nextBundlePath := filepath.Join(t.TempDir(), "next-private.json"), filepath.Join(t.TempDir(), "next-bundle.json")
	if _, err := teampolicy.GenerateKeyPair(nextPrivate, nextBundlePath, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	nextSigner, err := teampolicy.LoadSigner(nextPrivate)
	if err != nil {
		t.Fatal(err)
	}
	nextBundle, err := teampolicy.ReadTrustBundle(nextBundlePath)
	if err != nil {
		t.Fatal(err)
	}
	authorizer := &storeAgentAuthorizer{database: database, logger: slog.Default(), teamPolicySigner: activeSigner, teamPolicyTTL: time.Hour}
	hub := relay.NewWithAuthorizer("", authorizer)
	hub.SetTeamTrustPolicyProvider(authorizer)
	delivered := make(map[string]protocol.TeamTrustPolicy)
	pushCalls := 0
	handler := teamPolicyKeyProbeBatchHandler(slog.Default(), database, hub, directory, teamPolicyRotationConfig{
		nextSigner: nextSigner, ttl: time.Hour,
		push: func(deviceID string, policy *protocol.TeamTrustPolicy) error {
			pushCalls++
			delivered[deviceID] = *policy
			switch deviceID {
			case deviceIDs[1]:
				return relay.ErrDeviceOffline
			case deviceIDs[2]:
				return errors.New("test delivery failure")
			default:
				return nil
			}
		},
	})
	path := "/api/v1/team-policy-key-probes"
	body := `{"targets":[{"deviceId":"probe-batch-a","expectedRevision":1},{"deviceId":"probe-batch-b","expectedRevision":2},{"deviceId":"probe-batch-c","expectedRevision":1}]}`
	unconfigured := httptest.NewRecorder()
	teamPolicyKeyProbeBatchHandler(slog.Default(), database, hub, directory, teamPolicyRotationConfig{})(unconfigured, trustRequest(http.MethodPost, path, body, token, "127.0.0.9"))
	if unconfigured.Code != http.StatusServiceUnavailable || pushCalls != 0 {
		t.Fatalf("unconfigured status=%d pushes=%d body=%s", unconfigured.Code, pushCalls, unconfigured.Body.String())
	}
	member, err := identity.DeriveCredential("probe-batch-member", "probe.batch.member", "Probe Batch Member", "member", "probe batch member password")
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.AddCredential(member); err != nil {
		t.Fatalf("add member err=%v", err)
	}
	memberToken, _, err := directory.AuthenticateUser(member.Username, "probe batch member password", "127.0.0.10", "Member")
	if err != nil {
		t.Fatal(err)
	}
	forbidden := httptest.NewRecorder()
	handler(forbidden, trustRequest(http.MethodPost, path, body, memberToken, "127.0.0.10"))
	if forbidden.Code != http.StatusForbidden || pushCalls != 0 {
		t.Fatalf("member status=%d pushes=%d body=%s", forbidden.Code, pushCalls, forbidden.Body.String())
	}

	denied := httptest.NewRecorder()
	handler(denied, trustRequest(http.MethodPost, path, body, token, "127.0.0.9"))
	if denied.Code != http.StatusPreconditionRequired || pushCalls != 0 {
		t.Fatalf("non-recent status=%d pushes=%d body=%s", denied.Code, pushCalls, denied.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(token, "127.0.0.9", identity.AuthenticationMethodPasskey); err != nil {
		t.Fatal(err)
	}
	unknown := httptest.NewRecorder()
	handler(unknown, trustRequest(http.MethodPost, path, `{"targets":[],"unexpected":true}`, token, "127.0.0.9"))
	if unknown.Code != http.StatusBadRequest || pushCalls != 0 {
		t.Fatalf("unknown status=%d pushes=%d body=%s", unknown.Code, pushCalls, unknown.Body.String())
	}
	stale := httptest.NewRecorder()
	staleBody := `{"targets":[{"deviceId":"probe-batch-a","expectedRevision":1},{"deviceId":"probe-batch-b","expectedRevision":1}]}`
	handler(stale, trustRequest(http.MethodPost, path, staleBody, token, "127.0.0.9"))
	if stale.Code != http.StatusConflict || pushCalls != 0 {
		t.Fatalf("stale status=%d pushes=%d body=%s", stale.Code, pushCalls, stale.Body.String())
	}
	invalidTTLHandler := teamPolicyKeyProbeBatchHandler(slog.Default(), database, hub, directory, teamPolicyRotationConfig{
		nextSigner: nextSigner, ttl: time.Second,
		push: func(string, *protocol.TeamTrustPolicy) error {
			pushCalls++
			return nil
		},
	})
	signingFailure := httptest.NewRecorder()
	invalidTTLHandler(signingFailure, trustRequest(http.MethodPost, path, body, token, "127.0.0.9"))
	if signingFailure.Code != http.StatusInternalServerError || pushCalls != 0 {
		t.Fatalf("signing failure status=%d pushes=%d body=%s", signingFailure.Code, pushCalls, signingFailure.Body.String())
	}

	accepted := httptest.NewRecorder()
	handler(accepted, trustRequest(http.MethodPost, path, body, token, "127.0.0.9"))
	if accepted.Code != http.StatusAccepted || pushCalls != 3 || strings.Contains(accepted.Body.String(), "signature") || strings.Contains(accepted.Body.String(), "keyId") {
		t.Fatalf("accepted status=%d pushes=%d body=%s", accepted.Code, pushCalls, accepted.Body.String())
	}
	var response struct {
		TargetCount  int                           `json:"targetCount"`
		PushedCount  int                           `json:"pushedCount"`
		OfflineCount int                           `json:"offlineCount"`
		FailedCount  int                           `json:"failedCount"`
		Results      []teamPolicyKeyProbeBatchItem `json:"results"`
	}
	if err := json.Unmarshal(accepted.Body.Bytes(), &response); err != nil || response.TargetCount != 3 || response.PushedCount != 1 ||
		response.OfflineCount != 1 || response.FailedCount != 1 || len(response.Results) != 3 {
		t.Fatalf("response=%+v err=%v", response, err)
	}
	wantRevisions := map[string]int64{deviceIDs[0]: 1, deviceIDs[1]: 2, deviceIDs[2]: 1}
	var issuedAt int64
	for _, deviceID := range deviceIDs {
		policy, ok := delivered[deviceID]
		if !ok || policy.Revision != wantRevisions[deviceID] || teampolicy.Verify(policy, nextBundle, deviceID, time.Now().UTC()) != nil {
			t.Fatalf("delivered[%s]=%+v ok=%v", deviceID, policy, ok)
		}
		if issuedAt == 0 {
			issuedAt = policy.IssuedAt
		} else if policy.IssuedAt != issuedAt {
			t.Fatalf("batch issuedAt differs: first=%d %s=%d", issuedAt, deviceID, policy.IssuedAt)
		}
	}
	events, err := database.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	assertAuditOutcome(t, events, owner.UserID, "device.trust_policy.key_probe_batch", "denied")
	assertAuditOutcome(t, events, owner.UserID, "device.trust_policy.key_probe_batch", "success")
	perDevice := 0
	for _, event := range events {
		if event.Action != "device.trust_policy.key_probe" || event.Metadata["batch"] != true {
			continue
		}
		perDevice++
		encoded, _ := json.Marshal(event.Metadata)
		if strings.Contains(string(encoded), "signature") || strings.Contains(string(encoded), "keyId") {
			t.Fatalf("batch probe audit leaked signer material: %s", encoded)
		}
	}
	if perDevice != 3 {
		t.Fatalf("per-device probe audits=%d events=%+v", perDevice, events)
	}
}

func TestEnrollmentTokenCreationRequiresTLSAndGrantsCreatorAccess(t *testing.T) {
	database, directory, owner, token := newTrustMutationTest(t)
	handler := enrollmentTokensHandler(slog.Default(), database, directory)

	listed := httptest.NewRecorder()
	handler(listed, trustRequest(http.MethodGet, "/api/v1/enrollment-tokens", "", token, "127.0.0.3"))
	if listed.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", listed.Code, listed.Body.String())
	}
	remoteHTTP := httptest.NewRecorder()
	handler(remoteHTTP, trustRequest(http.MethodPost, "/api/v1/enrollment-tokens", "", token, "203.0.113.30"))
	if remoteHTTP.Code != http.StatusUpgradeRequired {
		t.Fatalf("remote HTTP create status=%d body=%s", remoteHTTP.Code, remoteHTTP.Body.String())
	}
	if tokens, err := database.ListEnrollmentTokens(context.Background()); err != nil || len(tokens) != 0 {
		t.Fatalf("tokens after refused create=%+v err=%v", tokens, err)
	}
	// Signing in is enough: the token can only add a device to this account.
	created := httptest.NewRecorder()
	handler(created, trustRequest(http.MethodPost, "/api/v1/enrollment-tokens", "", token, "127.0.0.3"))
	var payload struct {
		Token      string                `json:"token"`
		Enrollment store.EnrollmentToken `json:"enrollment"`
	}
	if created.Code != http.StatusCreated || created.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(created.Body.Bytes(), &payload) != nil || payload.Token == "" || payload.Enrollment.CreatedBy != owner.UserID {
		t.Fatalf("create status=%d body=%s payload=%+v", created.Code, created.Body.String(), payload)
	}
	device := store.Device{ID: "self-enrolled-mac", Name: "Mac", Platform: "darwin", Version: "test", PublicKey: []byte("self-enrolled-device-key")}
	if enrolled, err := database.AuthorizeDevice(context.Background(), device, payload.Token, false); err != nil || !enrolled {
		t.Fatalf("enroll=%v err=%v", enrolled, err)
	}
	if access, err := database.EffectiveDeviceAccess(context.Background(), owner.UserID, device.ID); err != nil || access.Access != store.AccessControl {
		t.Fatalf("creator access=%+v err=%v", access, err)
	}
	if _, err := database.AuthorizeDevice(context.Background(), store.Device{ID: "second", Name: "Mac", Platform: "darwin", Version: "test", PublicKey: []byte("second-device-key")}, payload.Token, false); err == nil {
		t.Fatal("one-time token was accepted twice")
	}
	events, err := database.ListAudit(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	assertAuditOutcome(t, events, owner.UserID, "enrollment_token.create", "denied")
	assertAuditOutcome(t, events, owner.UserID, "enrollment_token.create", "success")
}

func TestDeviceRevocationRequiresTLSAndRecentAuthentication(t *testing.T) {
	database, directory, owner, token := newTrustMutationTest(t)
	device := store.Device{ID: "step-up-host", Name: "Step-up Host", Platform: "darwin", Version: "test", PublicKey: []byte("step-up-device-key")}
	if _, err := database.AuthorizeDevice(context.Background(), device, "", true); err != nil {
		t.Fatal(err)
	}
	handler := deviceActionHandler(slog.Default(), database, relay.New(""), directory)
	path := "/api/v1/devices/" + device.ID + "/revoke"

	denied := httptest.NewRecorder()
	handler(denied, trustRequest(http.MethodPost, path, "", token, "127.0.0.4"))
	if denied.Code != http.StatusPreconditionRequired {
		t.Fatalf("non-recent revoke status=%d body=%s", denied.Code, denied.Body.String())
	}
	remoteHTTP := httptest.NewRecorder()
	handler(remoteHTTP, trustRequest(http.MethodPost, path, "", token, "203.0.113.40"))
	if remoteHTTP.Code != http.StatusUpgradeRequired {
		t.Fatalf("remote HTTP revoke status=%d body=%s", remoteHTTP.Code, remoteHTTP.Body.String())
	}
	active, err := trustTestDevice(database, device.ID)
	if err != nil || active.Status != "active" {
		t.Fatalf("device mutated before step-up=%+v err=%v", active, err)
	}
	if _, err := directory.MarkRecentAuthentication(token, "127.0.0.4", identity.AuthenticationMethodTOTP); err != nil {
		t.Fatal(err)
	}
	revoked := httptest.NewRecorder()
	handler(revoked, trustRequest(http.MethodPost, path, "", token, "127.0.0.4"))
	if revoked.Code != http.StatusNoContent {
		t.Fatalf("recent revoke status=%d body=%s", revoked.Code, revoked.Body.String())
	}
	item, err := trustTestDevice(database, device.ID)
	if err != nil || item.Status != "revoked" {
		t.Fatalf("revoked device=%+v err=%v", item, err)
	}
	if principal, valid := directory.Principal(token); !valid || principal.UserID != owner.UserID {
		t.Fatalf("device revocation unexpectedly ended the current browser login: principal=%+v valid=%v", principal, valid)
	}
	events, err := database.ListAudit(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	assertAuditOutcome(t, events, owner.UserID, "device.revoke", "denied")
	assertAuditOutcome(t, events, owner.UserID, "device.revoke", "success")
}

func TestTrustMutationLocalDevelopmentKeepsLoopbackBootstrapUsable(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	handler := enrollmentTokensHandler(slog.Default(), database, &fakeIdentity{})
	crossOriginRequest := trustRequest(http.MethodPost, "/api/v1/enrollment-tokens", "", "", "127.0.0.1")
	crossOriginRequest.Header.Set("Origin", "https://attacker.example")
	crossOrigin := httptest.NewRecorder()
	handler(crossOrigin, crossOriginRequest)
	if crossOrigin.Code != http.StatusForbidden {
		t.Fatalf("cross-origin development mutation status=%d body=%s", crossOrigin.Code, crossOrigin.Body.String())
	}
	local := httptest.NewRecorder()
	handler(local, trustRequest(http.MethodPost, "/api/v1/enrollment-tokens", "", "", "127.0.0.1"))
	if local.Code != http.StatusCreated || !strings.Contains(local.Body.String(), `"token"`) {
		t.Fatalf("local development bootstrap status=%d body=%s", local.Code, local.Body.String())
	}
	remote := httptest.NewRecorder()
	handler(remote, trustRequest(http.MethodPost, "/api/v1/enrollment-tokens", "", "", "203.0.113.50"))
	if remote.Code != http.StatusUpgradeRequired {
		t.Fatalf("remote development mutation status=%d body=%s", remote.Code, remote.Body.String())
	}
}

func trustTestDevice(database *store.Store, deviceID string) (store.Device, error) {
	items, err := database.ListDevices(context.Background())
	if err != nil {
		return store.Device{}, err
	}
	for _, item := range items {
		if item.ID == deviceID {
			return item, nil
		}
	}
	return store.Device{}, store.ErrNotFound
}

func assertAuditOutcome(t *testing.T, events []store.AuditEvent, actorID, action, outcome string) {
	t.Helper()
	for _, event := range events {
		if event.ActorID == actorID && event.Action == action && event.Outcome == outcome {
			return
		}
	}
	t.Fatalf("missing audit actor=%q action=%q outcome=%q in %+v", actorID, action, outcome, events)
}
