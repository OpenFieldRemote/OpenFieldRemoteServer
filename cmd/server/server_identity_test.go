package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/serveridentity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestServerIdentityEndpointBindsFreshChallengeOriginAndDatabaseLineage(t *testing.T) {
	now := time.Date(2026, time.July, 28, 11, 0, 0, 0, time.UTC)
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	instance, _, err := database.EnsureInstance(context.Background(), "Pinned Server")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "server-identity.json")
	fingerprint, err := serveridentity.GenerateKey(keyPath, now)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := serveridentity.LoadSigner(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	challenge, _ := serveridentity.NewChallenge()
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787"+serveridentity.AttestationPath+"?challenge="+challenge, nil)
	request.RemoteAddr = "127.0.0.1:43000"
	response := httptest.NewRecorder()
	serverIdentityHandler(signer, nil, nil, database, func() time.Time { return now })(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status=%d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	verified, err := serveridentity.Verify(response.Body.Bytes(), "http://127.0.0.1:8787", challenge, now)
	if err != nil || verified.Fingerprint != fingerprint || verified.InstanceLineageID != instance.LineageID {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
	v2Request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787"+serveridentity.AttestationPath+"?challenge="+challenge+"&version=2", nil)
	v2Request.RemoteAddr = "127.0.0.1:43000"
	v2Response := httptest.NewRecorder()
	serverIdentityHandler(signer, nil, nil, database, func() time.Time { return now })(v2Response, v2Request)
	v2Verified, revision, err := serveridentity.VerifyResponse(v2Response.Body.Bytes(), "http://127.0.0.1:8787", challenge, now, nil)
	if v2Response.Code != http.StatusOK || err != nil || revision != 1 || v2Verified.Fingerprint != fingerprint {
		t.Fatalf("status=%d revision=%d verified=%+v err=%v", v2Response.Code, revision, v2Verified, err)
	}
}

func TestServerIdentityEndpointServesAuthorizedRotationChain(t *testing.T) {
	now := time.Date(2026, time.July, 29, 10, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	database, err := store.Open(filepath.Join(directory, "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	instance, _, err := database.EnsureInstance(context.Background(), "Rotated Server")
	if err != nil {
		t.Fatal(err)
	}
	oldPath := filepath.Join(directory, "old.json")
	newPath := filepath.Join(directory, "new.json")
	if _, err := serveridentity.GenerateKey(oldPath, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := serveridentity.GenerateKey(newPath, now); err != nil {
		t.Fatal(err)
	}
	oldSigner, _ := serveridentity.LoadSigner(oldPath)
	newSigner, _ := serveridentity.LoadSigner(newPath)
	origin := "http://127.0.0.1:8787"
	transition, err := serveridentity.CreateRotation(oldSigner, newSigner, origin, instance.LineageID, 2, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	chain, err := serveridentity.SaveRotationChain(filepath.Join(directory, "chain.json"), "", transition, oldSigner, newSigner)
	if err != nil {
		t.Fatal(err)
	}
	challenge, _ := serveridentity.NewChallenge()
	request := httptest.NewRequest(http.MethodGet, origin+serveridentity.AttestationPath+"?challenge="+challenge+"&version=2", nil)
	request.RemoteAddr = "127.0.0.1:43000"
	response := httptest.NewRecorder()
	serverIdentityHandler(newSigner, chain, nil, database, func() time.Time { return now })(response, request)
	verified, revision, err := serveridentity.VerifyResponse(response.Body.Bytes(), origin, challenge, now, nil)
	if response.Code != http.StatusOK || err != nil || revision != 2 || verified.Fingerprint != newSigner.Fingerprint() {
		t.Fatalf("status=%d revision=%d verified=%+v err=%v body=%s", response.Code, revision, verified, err, response.Body.String())
	}
	v1Response := httptest.NewRecorder()
	v1Request := httptest.NewRequest(http.MethodGet, origin+serveridentity.AttestationPath+"?challenge="+challenge, nil)
	serverIdentityHandler(newSigner, chain, nil, database, func() time.Time { return now })(v1Response, v1Request)
	if _, err := serveridentity.Verify(v1Response.Body.Bytes(), origin, challenge, now); err != nil {
		t.Fatalf("legacy v1 attestation failed after rotation: %v", err)
	}
}

func TestServerIdentityEndpointServesExactRecoveryCheckpoint(t *testing.T) {
	now := time.Date(2026, time.July, 29, 12, 0, 0, 0, time.UTC)
	directory := t.TempDir()
	database, err := store.Open(filepath.Join(directory, "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	instance, _, err := database.EnsureInstance(context.Background(), "Recovered Server")
	if err != nil {
		t.Fatal(err)
	}
	identityPath := filepath.Join(directory, "identity.json")
	rootPath := filepath.Join(directory, "root.json")
	if _, err := serveridentity.GenerateKey(identityPath, now); err != nil {
		t.Fatal(err)
	}
	if _, err := serveridentity.GenerateRecoveryKey(rootPath, now); err != nil {
		t.Fatal(err)
	}
	identity, _ := serveridentity.LoadSigner(identityPath)
	root, _ := serveridentity.LoadRecoverySigner(rootPath)
	origin := "http://127.0.0.1:8787"
	checkpointBytes, err := serveridentity.CreateRecoveryCheckpoint(root, identity, origin, instance.LineageID, 1, 3,
		now.Add(-time.Minute), now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, err := serveridentity.SaveRecoveryCheckpoint(filepath.Join(directory, "checkpoint.json"), "", checkpointBytes)
	if err != nil {
		t.Fatal(err)
	}
	challenge, _ := serveridentity.NewChallenge()
	request := httptest.NewRequest(http.MethodGet, origin+serveridentity.AttestationPath+"?challenge="+challenge+"&version=3", nil)
	response := httptest.NewRecorder()
	serverIdentityHandler(identity, nil, &checkpoint, database, func() time.Time { return now })(response, request)
	verification, revision, echoed, err := serveridentity.VerifyRecoveryResponse(response.Body.Bytes(), origin, challenge, now, checkpoint)
	if response.Code != http.StatusOK || err != nil || revision != 3 || echoed.Sequence != 1 || verification.Fingerprint != identity.Fingerprint() {
		t.Fatalf("status=%d revision=%d checkpoint=%+v verification=%+v err=%v body=%s",
			response.Code, revision, echoed, verification, err, response.Body.String())
	}
}

func TestServerIdentityEndpointFailsClosedWithoutSignerOrExactChallenge(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, _, err := database.EnsureInstance(context.Background(), "Pinned Server"); err != nil {
		t.Fatal(err)
	}
	handler := serverIdentityHandler(nil, nil, nil, database, time.Now)
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787"+serveridentity.AttestationPath, nil)
	response := httptest.NewRecorder()
	handler(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "server_identity_unavailable") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}

	keyPath := filepath.Join(t.TempDir(), "server-identity.json")
	if _, err := serveridentity.GenerateKey(keyPath, time.Now()); err != nil {
		t.Fatal(err)
	}
	signer, _ := serveridentity.LoadSigner(keyPath)
	handler = serverIdentityHandler(signer, nil, nil, database, time.Now)
	for _, target := range []string{
		"http://127.0.0.1:8787" + serveridentity.AttestationPath,
		"http://127.0.0.1:8787" + serveridentity.AttestationPath + "?challenge=bad",
		"http://127.0.0.1:8787" + serveridentity.AttestationPath + "?challenge=" + strings.Repeat("A", 43) + "&extra=1",
	} {
		response = httptest.NewRecorder()
		handler(response, httptest.NewRequest(http.MethodGet, target, nil))
		if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "server_identity_challenge_invalid") {
			t.Fatalf("target=%s status=%d body=%s", target, response.Code, response.Body.String())
		}
	}
	challenge, _ := serveridentity.NewChallenge()
	response = httptest.NewRecorder()
	handler(response, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787"+serveridentity.AttestationPath+"?challenge="+challenge+"&version=3", nil))
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "server_identity_recovery_unavailable") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}
