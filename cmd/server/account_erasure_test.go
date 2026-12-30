package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountretention"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func TestAccountErasureHTTPRequiresTwoStrongActorsAndExportsSignedReceipt(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, _, err := database.EnsureInstance(ctx, "Erasure HTTP Test"); err != nil {
		t.Fatal(err)
	}
	owner, _ := identity.DeriveOwnerCredential("erasure http owner password")
	admin, _ := identity.DeriveCredential("user-http-erasure-admin", "http.erasure.admin", "Erasure Admin", "admin", "erasure http admin password")
	memberCredential, _ := identity.DeriveCredential("user-http-erasure-member", "http.erasure.member", "Erasure Member", "member", "erasure http member password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	adminUser, err := database.CreateUser(ctx, admin, false)
	if err != nil {
		t.Fatal(err)
	}
	member, err := database.CreateUser(ctx, memberCredential, false)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, admin, memberCredential})
	if err != nil {
		t.Fatal(err)
	}
	ownerToken, _, _ := directory.Authenticate("erasure http owner password", "127.0.0.1", "Owner")
	adminToken, _, _ := directory.AuthenticateUser(admin.Username, "erasure http admin password", "127.0.0.2", "Admin")
	memberToken, _, _ := directory.AuthenticateUser(member.Username, "erasure http member password", "127.0.0.3", "Member")
	member, err = database.UpdateUserCAS(ctx, member.ID, member.DisplayName, member.Role, true,
		member.DisplayName, member.Role, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if revoked := directory.DisableUser(member.ID); revoked != 1 || directory.Valid(memberToken) {
		t.Fatalf("disable revoked=%d memberValid=%v", revoked, directory.Valid(memberToken))
	}
	privatePath, publicPath := filepath.Join(t.TempDir(), "audit-private.json"), filepath.Join(t.TempDir(), "audit-public.json")
	trust, err := auditexport.GenerateSigningKeyPair(privatePath, publicPath, time.Now().UTC().Truncate(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auditexport.LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	policy := accountretention.Policy{RecoveryWorkflowRetentionDays: accountretention.MinimumRecoveryWorkflowRetentionDays}
	preview, err := database.AccountErasurePreview(ctx, member.ID, policy)
	if err != nil || !preview.ExecutionAvailable {
		t.Fatalf("preview=%+v err=%v", preview, err)
	}
	var mutationMu sync.Mutex
	mux := http.NewServeMux()
	registerTeamRoutes(mux, slog.Default(), database, directory, teamSecurityResetDependencies{
		credentialMutationMu: &mutationMu, accountRetentionPolicy: policy, auditSigner: signer,
	})
	request := func(method, path, body, token, remoteIP string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(body))
		r.RemoteAddr = remoteIP + ":2000"
		r.Header.Set("Origin", "http://127.0.0.1")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	body := `{"stateToken":"` + preview.StateToken + `","confirmUsername":"` + member.Username + `"}`
	if response := request(http.MethodPost, "/api/v1/team/users/"+member.ID+"/erasure-approval", body, ownerToken, "127.0.0.1"); response.Code != http.StatusPreconditionRequired {
		t.Fatalf("missing strong status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, "127.0.0.1", identity.AuthenticationMethodPasskey); err != nil {
		t.Fatal(err)
	}
	preparedResponse := request(http.MethodPost, "/api/v1/team/users/"+member.ID+"/erasure-approval", body, ownerToken, "127.0.0.1")
	var prepared struct {
		Approval store.AccountErasureApproval `json:"approval"`
	}
	if preparedResponse.Code != http.StatusAccepted || json.Unmarshal(preparedResponse.Body.Bytes(), &prepared) != nil || prepared.Approval.Status != "pending" {
		t.Fatalf("prepare status=%d body=%s", preparedResponse.Code, preparedResponse.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, "127.0.0.1", identity.AuthenticationMethodTOTP); err != nil {
		t.Fatal(err)
	}
	applyPath := "/api/v1/team/erasure-approvals/" + prepared.Approval.ID + "/apply"
	if response := request(http.MethodPost, applyPath, body, ownerToken, "127.0.0.1"); response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "distinct_approver_required") {
		t.Fatalf("same actor status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(adminToken, "127.0.0.2", identity.AuthenticationMethodTOTP); err != nil {
		t.Fatal(err)
	}
	appliedResponse := request(http.MethodPost, applyPath, body, adminToken, "127.0.0.2")
	var applied struct {
		Approval         store.AccountErasureApproval `json:"approval"`
		AccountErased    bool                         `json:"accountErased"`
		ReceiptAvailable bool                         `json:"receiptAvailable"`
		ReceiptSHA256    string                       `json:"receiptSha256"`
	}
	if appliedResponse.Code != http.StatusOK || json.Unmarshal(appliedResponse.Body.Bytes(), &applied) != nil ||
		!applied.AccountErased || !applied.ReceiptAvailable || len(applied.ReceiptSHA256) != 64 || applied.Approval.Status != "applied" || applied.Approval.ApprovedBy != adminUser.ID {
		t.Fatalf("apply status=%d body=%s payload=%+v", appliedResponse.Code, appliedResponse.Body.String(), applied)
	}
	if _, err := database.User(ctx, member.ID); err != store.ErrNotFound {
		t.Fatalf("erased user err=%v", err)
	}
	if _, err := directory.MarkRecentAuthentication(adminToken, "127.0.0.2", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	receiptResponse := request(http.MethodGet, "/api/v1/account-erasure-receipts?approvalId="+url.QueryEscape(applied.Approval.ID), "", adminToken, "127.0.0.2")
	if receiptResponse.Code != http.StatusOK || receiptResponse.Header().Get("Content-Digest") == "" || receiptResponse.Header().Get("X-OpenField-Account-Erasure-Receipt-Key-Id") != trust.KeyID {
		t.Fatalf("receipt status=%d headers=%v body=%s", receiptResponse.Code, receiptResponse.Header(), receiptResponse.Body.String())
	}
	verified, err := auditexport.VerifyAccountErasureReceipt(receiptResponse.Body.Bytes(), applied.ReceiptSHA256, []auditexport.TrustKey{trust})
	if err != nil || !verified.DistinctAccounts || verified.ApprovalID != applied.Approval.ID || verified.RowsErased != applied.Approval.RowsToErase {
		t.Fatalf("verified=%+v err=%v", verified, err)
	}
}
