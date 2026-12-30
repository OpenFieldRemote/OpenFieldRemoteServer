package main

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountretention"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
)

func TestAccountRetentionDisclosureIsExactPublicAccountFact(t *testing.T) {
	database, manager, _, _ := accountInventoryFixture(t)
	defer database.Close()
	manager.recent = identity.RecentAuthenticationInfo{}
	policy := accountretention.Policy{}
	handler := accountRetentionDisclosureHandler(manager, "0.4.223-alpha", policy, func() accountretention.EnforcementStatus {
		return accountretention.InitialEnforcementStatus(policy)
	})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, accountInventoryRequest(manager, "/api/v1/auth/account-data/retention"))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	verified, err := accountretention.Verify(recorder.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if verified.ProductVersion != "0.4.223-alpha" || verified.EntryCount != 9 || verified.ErasureReady || verified.RecoveryWorkflowEnforced || verified.EnforcementState != "disabled" ||
		recorder.Header().Get("Content-Type") != "application/vnd.openfield.account-retention+json; version=3; charset=utf-8" ||
		recorder.Header().Get("X-OpenField-Account-Retention-Policy-Id") != verified.PolicyID ||
		recorder.Header().Get("X-OpenField-Account-Retention-Entries") != "9" ||
		recorder.Header().Get("X-OpenField-Account-Retention-Recovery-Workflow-Enforced") != "false" ||
		recorder.Header().Get("X-OpenField-Account-Retention-Enforcement-State") != "disabled" ||
		recorder.Header().Get("X-OpenField-Account-Retention-Erasure-Ready") != "false" {
		t.Fatalf("verified=%+v headers=%v", verified, recorder.Header())
	}
	digest := sha256.Sum256(recorder.Body.Bytes())
	if recorder.Header().Get("Content-Digest") != "sha-256=:"+base64.StdEncoding.EncodeToString(digest[:])+":" {
		t.Fatal("response digest is not bound")
	}
	for _, forbidden := range []string{manager.principal.UserID, manager.principal.Username, manager.sessions[0].RemoteIP} {
		if strings.Contains(recorder.Body.String(), forbidden) {
			t.Fatalf("public disclosure leaked %q", forbidden)
		}
	}
}

func TestAccountRetentionDisclosurePublishesConfiguredReadyEnforcement(t *testing.T) {
	database, manager, _, _ := accountInventoryFixture(t)
	defer database.Close()
	policy := accountretention.Policy{RecoveryWorkflowRetentionDays: 90}
	attempted := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	status := accountretention.InitialEnforcementStatus(policy)
	status.State, status.LastAttemptAt, status.LastSuccessAt = "ready", &attempted, &attempted
	status.LastDeletedApprovals, status.LastDeletedResets = 2, 1
	recorder := httptest.NewRecorder()
	accountRetentionDisclosureHandler(manager, "0.4.223-alpha", policy, func() accountretention.EnforcementStatus { return status }).
		ServeHTTP(recorder, accountInventoryRequest(manager, "/api/v1/auth/account-data/retention"))
	verified, err := accountretention.Verify(recorder.Body.Bytes())
	if recorder.Code != http.StatusOK || err != nil || !verified.RecoveryWorkflowEnforced || verified.EnforcementState != "ready" ||
		recorder.Header().Get("X-OpenField-Account-Retention-Recovery-Workflow-Enforced") != "true" ||
		recorder.Header().Get("X-OpenField-Account-Retention-Enforcement-State") != "ready" {
		t.Fatalf("status=%d verified=%+v err=%v headers=%v body=%s", recorder.Code, verified, err, recorder.Header(), recorder.Body.String())
	}
}

func TestAccountRetentionDisclosureRejectsUnsafeRequests(t *testing.T) {
	for name, mutate := range map[string]func(*http.Request){
		"cross-origin": func(request *http.Request) { request.Header.Set("Origin", "https://attacker.example") },
		"query":        func(request *http.Request) { request.URL.RawQuery = "unexpected=1" },
		"method":       func(request *http.Request) { request.Method = http.MethodPost },
	} {
		t.Run(name, func(t *testing.T) {
			database, manager, _, _ := accountInventoryFixture(t)
			defer database.Close()
			request := accountInventoryRequest(manager, "/api/v1/auth/account-data/retention")
			mutate(request)
			recorder := httptest.NewRecorder()
			policy := accountretention.Policy{}
			accountRetentionDisclosureHandler(manager, "0.4.223-alpha", policy, func() accountretention.EnforcementStatus {
				return accountretention.InitialEnforcementStatus(policy)
			}).ServeHTTP(recorder, request)
			if recorder.Code == http.StatusOK {
				t.Fatalf("unsafe request passed: headers=%v body=%s", recorder.Header(), recorder.Body.String())
			}
		})
	}
}
