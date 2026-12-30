package main

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/oidcauth"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	openfieldtotp "github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/totp"
)

func TestTeamRoutesRequireRoleAndRecentAuthenticationAndUpdateRuntime(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	owner, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	member, _ := identity.DeriveCredential("user-team-member", "team.member", "Team Member", "member", "member team password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	ownerToken, _, err := directory.Authenticate("correct horse battery staple", "127.0.0.1", "Owner")
	if err != nil {
		t.Fatal(err)
	}
	memberToken, _, err := directory.AuthenticateUser(member.Username, "member team password", "127.0.0.2", "Member")
	if err != nil {
		t.Fatal(err)
	}
	provider, _ := newServerOIDCTestProvider(t)
	oidcClient, err := oidcauth.New(ctx, oidcauth.Config{
		Issuer: provider.URL, ClientID: "openfield-server-test", RedirectURL: "http://127.0.0.1:8787/api/v1/auth/oidc/callback", AllowedSubject: "configured-owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	registerTeamRoutes(mux, slog.Default(), database, directory, teamSecurityResetDependencies{oidcClient: oidcClient})
	request := func(token, method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1000"
		r.Header.Set("Origin", "http://127.0.0.1")
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if response := request(memberToken, http.MethodGet, "/api/v1/team/users", ""); response.Code != http.StatusForbidden {
		t.Fatalf("member list status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(ownerToken, http.MethodPost, "/api/v1/team/invitations", `{"username":"new.member","displayName":"New Member","role":"member"}`); response.Code != http.StatusPreconditionRequired {
		t.Fatalf("non-recent invitation status=%d body=%s", response.Code, response.Body.String())
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, "127.0.0.1", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	createdOIDC := request(ownerToken, http.MethodPost, "/api/v1/team/oidc-subjects", `{"userId":"`+member.UserID+`","subject":"member-stable-subject"}`)
	var oidcPayload struct {
		Mapping store.OIDCSubjectMapping `json:"mapping"`
	}
	if createdOIDC.Code != http.StatusCreated || json.Unmarshal(createdOIDC.Body.Bytes(), &oidcPayload) != nil || oidcPayload.Mapping.UserID != member.UserID || strings.Contains(createdOIDC.Body.String(), "member-stable-subject") {
		t.Fatalf("OIDC create status=%d body=%s mapping=%+v", createdOIDC.Code, createdOIDC.Body.String(), oidcPayload.Mapping)
	}
	listedOIDC := request(ownerToken, http.MethodGet, "/api/v1/team/oidc-subjects", "")
	if listedOIDC.Code != http.StatusOK || !strings.Contains(listedOIDC.Body.String(), oidcPayload.Mapping.SubjectFingerprint) || strings.Contains(listedOIDC.Body.String(), "member-stable-subject") {
		t.Fatalf("OIDC list status=%d body=%s", listedOIDC.Code, listedOIDC.Body.String())
	}
	revokedOIDC := request(ownerToken, http.MethodPost, "/api/v1/team/oidc-subjects/"+oidcPayload.Mapping.ID+"/revoke", "")
	if revokedOIDC.Code != http.StatusOK || directory.Valid(memberToken) {
		t.Fatalf("OIDC revoke status=%d body=%s memberValid=%v", revokedOIDC.Code, revokedOIDC.Body.String(), directory.Valid(memberToken))
	}
	if err := addOwnDevice(ctx, database, owner.UserID, store.Device{ID: "team-scope-host", Name: "Team Scope Host", Platform: "linux", Version: "test", PublicKey: []byte("team-scope-key")}); err != nil {
		t.Fatal(err)
	}
	scope := request(ownerToken, http.MethodPost, "/api/v1/team/users/"+member.UserID+"/devices/team-scope-host", `{"access":"control","expectedAccess":""}`)
	if scope.Code != http.StatusOK || directory.Valid(memberToken) {
		t.Fatalf("scope status=%d body=%s memberValid=%v", scope.Code, scope.Body.String(), directory.Valid(memberToken))
	}
	if ambiguous := request(ownerToken, http.MethodPost, "/api/v1/team/users/"+member.UserID+"/devices/team-scope-host", `{"access":"","expectedAccess":"control"}`); ambiguous.Code != http.StatusBadRequest {
		t.Fatalf("ambiguous remove status=%d body=%s", ambiguous.Code, ambiguous.Body.String())
	}
	memberToken, _, err = directory.AuthenticateUser(member.Username, "member team password", "127.0.0.2", "Member Again")
	if err != nil {
		t.Fatal(err)
	}
	var memberRemoteClosed atomic.Int32
	releaseMemberRemote, ok := directory.BindSession(memberToken, func() { memberRemoteClosed.Add(1) })
	if !ok {
		t.Fatal("member remote session binding was rejected")
	}
	defer releaseMemberRemote()
	unchangedScope := request(ownerToken, http.MethodPost, "/api/v1/team/users/"+member.UserID+"/devices/team-scope-host", `{"access":"control","expectedAccess":"control"}`)
	if unchangedScope.Code != http.StatusOK || !directory.Valid(memberToken) || memberRemoteClosed.Load() != 0 ||
		!strings.Contains(unchangedScope.Body.String(), `"changed":false`) || !strings.Contains(unchangedScope.Body.String(), `"effectiveChanged":false`) || !strings.Contains(unchangedScope.Body.String(), `"sessionsRevoked":0`) {
		t.Fatalf("unchanged scope status=%d body=%s memberValid=%v remoteClosed=%d", unchangedScope.Code, unchangedScope.Body.String(), directory.Valid(memberToken), memberRemoteClosed.Load())
	}
	downgradedScope := request(ownerToken, http.MethodPost, "/api/v1/team/users/"+member.UserID+"/devices/team-scope-host", `{"access":"view","expectedAccess":"control"}`)
	if downgradedScope.Code != http.StatusOK || directory.Valid(memberToken) || memberRemoteClosed.Load() != 1 ||
		!strings.Contains(downgradedScope.Body.String(), `"changed":true`) || !strings.Contains(downgradedScope.Body.String(), `"effectiveChanged":true`) ||
		!strings.Contains(downgradedScope.Body.String(), `"effectiveDevicesChanged":1`) || !strings.Contains(downgradedScope.Body.String(), `"sessionsRevoked":1`) {
		t.Fatalf("downgraded scope status=%d body=%s memberValid=%v remoteClosed=%d", downgradedScope.Code, downgradedScope.Body.String(), directory.Valid(memberToken), memberRemoteClosed.Load())
	}
	if changed, err := database.SetUserDeviceAccessIfChanged(ctx, member.UserID, "team-scope-host", store.AccessControl, owner.UserID); err != nil || !changed {
		t.Fatalf("restore member device scope changed=%v err=%v", changed, err)
	}
	memberToken, _, err = directory.AuthenticateUser(member.Username, "member team password", "127.0.0.2", "Member After Downgrade")
	if err != nil {
		t.Fatal(err)
	}
	group := request(ownerToken, http.MethodPost, "/api/v1/team/groups", `{"name":"Support Hosts","description":"Scoped support devices"}`)
	var groupPayload struct {
		Group store.DeviceGroup `json:"group"`
	}
	if group.Code != http.StatusCreated || json.Unmarshal(group.Body.Bytes(), &groupPayload) != nil || groupPayload.Group.ID == "" || groupPayload.Group.StateToken == "" {
		t.Fatalf("group status=%d body=%s", group.Code, group.Body.String())
	}
	membership := request(ownerToken, http.MethodPost, "/api/v1/team/groups/"+groupPayload.Group.ID+"/devices/team-scope-host",
		`{"member":true,"expectedMember":false,"expectedStateToken":"`+groupPayload.Group.StateToken+`"}`)
	var membershipPayload struct {
		Changed               bool   `json:"changed"`
		EffectiveChanged      bool   `json:"effectiveChanged"`
		EffectiveUsersChanged int    `json:"effectiveUsersChanged"`
		SessionsRevoked       int    `json:"sessionsRevoked"`
		StateToken            string `json:"stateToken"`
	}
	if membership.Code != http.StatusOK || json.Unmarshal(membership.Body.Bytes(), &membershipPayload) != nil || !membershipPayload.Changed || membershipPayload.EffectiveChanged ||
		membershipPayload.EffectiveUsersChanged != 0 || membershipPayload.SessionsRevoked != 0 || membershipPayload.StateToken == "" {
		t.Fatalf("membership status=%d body=%s", membership.Code, membership.Body.String())
	}
	var overlappingRemoteClosed atomic.Int32
	releaseOverlappingRemote, ok := directory.BindSession(memberToken, func() { overlappingRemoteClosed.Add(1) })
	if !ok {
		t.Fatal("overlapping member remote session binding was rejected")
	}
	defer releaseOverlappingRemote()
	groupScope := request(ownerToken, http.MethodPost, "/api/v1/team/users/"+member.UserID+"/groups/"+groupPayload.Group.ID,
		`{"access":"view","expectedAccess":"","expectedGroupStateToken":"`+membershipPayload.StateToken+`"}`)
	var groupScopePayload struct {
		GroupStateToken string `json:"groupStateToken"`
	}
	if groupScope.Code != http.StatusOK || !directory.Valid(memberToken) || overlappingRemoteClosed.Load() != 0 ||
		json.Unmarshal(groupScope.Body.Bytes(), &groupScopePayload) != nil || groupScopePayload.GroupStateToken == "" ||
		!strings.Contains(groupScope.Body.String(), `"changed":true`) || !strings.Contains(groupScope.Body.String(), `"effectiveChanged":false`) ||
		!strings.Contains(groupScope.Body.String(), `"effectiveDevicesChanged":0`) || !strings.Contains(groupScope.Body.String(), `"sessionsRevoked":0`) {
		t.Fatalf("overlapping group scope status=%d body=%s memberValid=%v remoteClosed=%d", groupScope.Code, groupScope.Body.String(), directory.Valid(memberToken), overlappingRemoteClosed.Load())
	}

	concurrent := make(chan *httptest.ResponseRecorder, 2)
	startConcurrent := make(chan struct{})
	var concurrentWait sync.WaitGroup
	for _, body := range []string{
		`{"access":"control","expectedAccess":"view","expectedGroupStateToken":"` + groupScopePayload.GroupStateToken + `"}`,
		`{"access":"","expectedAccess":"view","expectedGroupStateToken":"` + groupScopePayload.GroupStateToken + `","remove":true}`,
	} {
		concurrentWait.Add(1)
		go func(body string) {
			defer concurrentWait.Done()
			<-startConcurrent
			concurrent <- request(ownerToken, http.MethodPost, "/api/v1/team/users/"+member.UserID+"/groups/"+groupPayload.Group.ID, body)
		}(body)
	}
	close(startConcurrent)
	concurrentWait.Wait()
	close(concurrent)
	concurrentSuccesses, concurrentConflicts := 0, 0
	for response := range concurrent {
		switch response.Code {
		case http.StatusOK:
			concurrentSuccesses++
			if !strings.Contains(response.Body.String(), `"changed":true`) || !strings.Contains(response.Body.String(), `"effectiveChanged":false`) ||
				!strings.Contains(response.Body.String(), `"sessionsRevoked":0`) {
				t.Fatalf("concurrent success body=%s", response.Body.String())
			}
		case http.StatusConflict:
			concurrentConflicts++
			if !strings.Contains(response.Body.String(), `"code":"scope_state_changed"`) {
				t.Fatalf("concurrent conflict body=%s", response.Body.String())
			}
		default:
			t.Fatalf("concurrent scope status=%d body=%s", response.Code, response.Body.String())
		}
	}
	if concurrentSuccesses != 1 || concurrentConflicts != 1 || !directory.Valid(memberToken) || overlappingRemoteClosed.Load() != 0 {
		t.Fatalf("concurrent successes=%d conflicts=%d memberValid=%v remoteClosed=%d", concurrentSuccesses, concurrentConflicts, directory.Valid(memberToken), overlappingRemoteClosed.Load())
	}
	authorization := request(ownerToken, http.MethodGet, "/api/v1/team/authorization", "")
	if authorization.Code != http.StatusOK || !strings.Contains(authorization.Body.String(), "team-scope-host") || !strings.Contains(authorization.Body.String(), groupPayload.Group.ID) {
		t.Fatalf("authorization status=%d body=%s", authorization.Code, authorization.Body.String())
	}
	invalidAdmin := request(ownerToken, http.MethodPost, "/api/v1/team/invitations", `{"username":"invalid.admin","displayName":"Invalid Admin","role":"admin","deviceAccess":[{"resourceId":"team-scope-host","access":"view"}]}`)
	if invalidAdmin.Code != http.StatusBadRequest {
		t.Fatalf("admin initial grant status=%d body=%s", invalidAdmin.Code, invalidAdmin.Body.String())
	}
	created := request(ownerToken, http.MethodPost, "/api/v1/team/invitations", `{"username":"new.member","displayName":"New Member","role":"member","deviceAccess":[{"resourceId":"team-scope-host","access":"control"}],"groupAccess":[{"resourceId":"`+groupPayload.Group.ID+`","access":"view"}]}`)
	var invitationPayload struct {
		Secret     string               `json:"secret"`
		InvitePath string               `json:"invitePath"`
		Invitation store.TeamInvitation `json:"invitation"`
	}
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &invitationPayload) != nil || invitationPayload.Secret == "" || !strings.Contains(invitationPayload.InvitePath, "#invite=") ||
		len(invitationPayload.Invitation.DeviceAccess) != 1 || invitationPayload.Invitation.DeviceAccess[0].Access != store.AccessControl || len(invitationPayload.Invitation.GroupAccess) != 1 {
		t.Fatalf("invitation status=%d body=%s", created.Code, created.Body.String())
	}
	listedInvitations := request(ownerToken, http.MethodGet, "/api/v1/team/invitations", "")
	if listedInvitations.Code != http.StatusOK || !strings.Contains(listedInvitations.Body.String(), "team-scope-host") || !strings.Contains(listedInvitations.Body.String(), groupPayload.Group.ID) {
		t.Fatalf("listed invitations status=%d body=%s", listedInvitations.Code, listedInvitations.Body.String())
	}
	staleUserUpdate := request(ownerToken, http.MethodPost, "/api/v1/team/users/"+member.UserID,
		`{"displayName":"Audit Member","role":"auditor","disabled":true,"expectedDisplayName":"Team Member","expectedRole":"admin","expectedDisabled":false,"expectedSecurityResetRequired":false}`)
	if staleUserUpdate.Code != http.StatusConflict || !strings.Contains(staleUserUpdate.Body.String(), `"code":"team_user_changed"`) || !directory.Valid(memberToken) {
		t.Fatalf("stale update status=%d body=%s memberValid=%v", staleUserUpdate.Code, staleUserUpdate.Body.String(), directory.Valid(memberToken))
	}
	updated := request(ownerToken, http.MethodPost, "/api/v1/team/users/"+member.UserID,
		`{"displayName":"Audit Member","role":"auditor","disabled":true,"expectedDisplayName":"Team Member","expectedRole":"member","expectedDisabled":false,"expectedSecurityResetRequired":false}`)
	if updated.Code != http.StatusOK || directory.Valid(memberToken) || !strings.Contains(updated.Body.String(), `"roleChanged":true`) ||
		!strings.Contains(updated.Body.String(), `"statusChanged":true`) || !strings.Contains(updated.Body.String(), `"sessionsRevoked":1`) {
		t.Fatalf("update status=%d body=%s memberValid=%v", updated.Code, updated.Body.String(), directory.Valid(memberToken))
	}
	stored, err := database.User(ctx, member.UserID)
	if err != nil || !stored.Disabled || stored.Role != "auditor" || stored.DisplayName != "Audit Member" {
		t.Fatalf("stored=%+v err=%v", stored, err)
	}
	events, err := database.ListAudit(ctx, 100)
	if err != nil || len(events) < 2 || events[0].ActorID != owner.UserID {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	conflictAudited := false
	for _, event := range events {
		if event.Action == "team.scope.update" && event.Outcome == "conflict" {
			conflictAudited = true
			break
		}
	}
	if !conflictAudited {
		t.Fatalf("scope state conflict was not audited: %+v", events)
	}
}

func TestTeamGroupTopologyRoutesRevokeOnlyEffectiveUsersAndRejectStaleGraph(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	memberOne, _ := identity.DeriveCredential("user-topology-overlap", "topology.overlap", "Topology Overlap", "member", "topology overlap password")
	memberTwo, _ := identity.DeriveCredential("user-topology-effective", "topology.effective", "Topology Effective", "member", "topology effective password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	for _, credential := range []identity.Credential{memberOne, memberTwo} {
		if _, err := database.CreateUser(ctx, credential, false); err != nil {
			t.Fatal(err)
		}
	}
	deviceIDs := []string{"topology-host-a", "topology-host-b"}
	for _, deviceID := range deviceIDs {
		if err := addOwnDevice(ctx, database, owner.UserID, store.Device{ID: deviceID, Name: deviceID, Platform: "linux", Version: "test", PublicKey: []byte("key-" + deviceID)}); err != nil {
			t.Fatal(err)
		}
	}
	group, err := database.CreateDeviceGroup(ctx, "Topology Route Group", "", owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserGroupAccess(ctx, memberOne.UserID, group.ID, store.AccessView, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserGroupAccess(ctx, memberTwo.UserID, group.ID, store.AccessControl, owner.UserID); err != nil {
		t.Fatal(err)
	}
	for _, deviceID := range deviceIDs {
		if err := database.SetUserDeviceAccess(ctx, memberOne.UserID, deviceID, store.AccessView, owner.UserID); err != nil {
			t.Fatal(err)
		}
	}
	if changed, err := database.SetDeviceGroupMembership(ctx, group.ID, deviceIDs[1], owner.UserID, true); err != nil || !changed {
		t.Fatalf("seed second membership changed=%v err=%v", changed, err)
	}

	directory, err := identity.NewDirectory([]identity.Credential{owner, memberOne, memberTwo})
	if err != nil {
		t.Fatal(err)
	}
	ownerToken, _, err := directory.Authenticate("correct horse battery staple", "127.0.0.1", "Owner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := directory.MarkRecentAuthentication(ownerToken, "127.0.0.1", identity.AuthenticationMethodPassword); err != nil {
		t.Fatal(err)
	}
	memberOneToken, _, err := directory.AuthenticateUser(memberOne.Username, "topology overlap password", "127.0.0.2", "Overlap")
	if err != nil {
		t.Fatal(err)
	}
	memberTwoToken, _, err := directory.AuthenticateUser(memberTwo.Username, "topology effective password", "127.0.0.3", "Effective")
	if err != nil {
		t.Fatal(err)
	}
	var memberOneClosed, memberTwoClosed atomic.Int32
	releaseOne, ok := directory.BindSession(memberOneToken, func() { memberOneClosed.Add(1) })
	if !ok {
		t.Fatal("bind overlapping member session")
	}
	defer releaseOne()
	releaseTwo, ok := directory.BindSession(memberTwoToken, func() { memberTwoClosed.Add(1) })
	if !ok {
		t.Fatal("bind effective member session")
	}
	defer releaseTwo()
	mux := http.NewServeMux()
	registerTeamRoutes(mux, slog.Default(), database, directory)
	request := func(path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1000"
		r.Header.Set("Origin", "http://127.0.0.1")
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: ownerToken})
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	token, err := database.DeviceGroupStateToken(ctx, group.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ambiguous := request("/api/v1/team/groups/"+group.ID+"/devices/"+deviceIDs[0], `{"member":true}`); ambiguous.Code != http.StatusBadRequest {
		t.Fatalf("ambiguous membership status=%d body=%s", ambiguous.Code, ambiguous.Body.String())
	}
	added := request("/api/v1/team/groups/"+group.ID+"/devices/"+deviceIDs[0],
		`{"member":true,"expectedMember":false,"expectedStateToken":"`+token+`"}`)
	var addedPayload struct {
		Changed               bool   `json:"changed"`
		EffectiveChanged      bool   `json:"effectiveChanged"`
		EffectiveUsersChanged int    `json:"effectiveUsersChanged"`
		SessionsRevoked       int    `json:"sessionsRevoked"`
		StateToken            string `json:"stateToken"`
	}
	if added.Code != http.StatusOK || json.Unmarshal(added.Body.Bytes(), &addedPayload) != nil || !addedPayload.Changed || !addedPayload.EffectiveChanged ||
		addedPayload.EffectiveUsersChanged != 1 || addedPayload.SessionsRevoked != 1 || addedPayload.StateToken == "" ||
		!directory.Valid(memberOneToken) || directory.Valid(memberTwoToken) || memberOneClosed.Load() != 0 || memberTwoClosed.Load() != 1 {
		t.Fatalf("add membership status=%d body=%s memberOneValid=%v memberTwoValid=%v closed=%d/%d", added.Code, added.Body.String(), directory.Valid(memberOneToken), directory.Valid(memberTwoToken), memberOneClosed.Load(), memberTwoClosed.Load())
	}

	memberTwoToken, _, err = directory.AuthenticateUser(memberTwo.Username, "topology effective password", "127.0.0.3", "Effective Again")
	if err != nil {
		t.Fatal(err)
	}
	var concurrentClosed atomic.Int32
	releaseConcurrent, ok := directory.BindSession(memberTwoToken, func() { concurrentClosed.Add(1) })
	if !ok {
		t.Fatal("bind concurrent effective member session")
	}
	defer releaseConcurrent()
	concurrent := make(chan *httptest.ResponseRecorder, 2)
	start := make(chan struct{})
	var wait sync.WaitGroup
	body := `{"member":false,"expectedMember":true,"expectedStateToken":"` + addedPayload.StateToken + `"}`
	for range []int{0, 1} {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			concurrent <- request("/api/v1/team/groups/"+group.ID+"/devices/"+deviceIDs[0], body)
		}()
	}
	close(start)
	wait.Wait()
	close(concurrent)
	successes, conflicts := 0, 0
	for response := range concurrent {
		switch response.Code {
		case http.StatusOK:
			successes++
			if !strings.Contains(response.Body.String(), `"effectiveUsersChanged":1`) || !strings.Contains(response.Body.String(), `"sessionsRevoked":1`) {
				t.Fatalf("membership concurrent success=%s", response.Body.String())
			}
		case http.StatusConflict:
			conflicts++
			if !strings.Contains(response.Body.String(), `"code":"group_state_changed"`) {
				t.Fatalf("membership concurrent conflict=%s", response.Body.String())
			}
		default:
			t.Fatalf("membership concurrent status=%d body=%s", response.Code, response.Body.String())
		}
	}
	if successes != 1 || conflicts != 1 || directory.Valid(memberTwoToken) || concurrentClosed.Load() != 1 || !directory.Valid(memberOneToken) {
		t.Fatalf("membership concurrent successes=%d conflicts=%d memberOneValid=%v memberTwoValid=%v closed=%d", successes, conflicts, directory.Valid(memberOneToken), directory.Valid(memberTwoToken), concurrentClosed.Load())
	}

	memberTwoToken, _, err = directory.AuthenticateUser(memberTwo.Username, "topology effective password", "127.0.0.3", "Effective Delete")
	if err != nil {
		t.Fatal(err)
	}
	var deleteClosed atomic.Int32
	releaseDelete, ok := directory.BindSession(memberTwoToken, func() { deleteClosed.Add(1) })
	if !ok {
		t.Fatal("bind delete effective member session")
	}
	defer releaseDelete()
	staleToken, err := database.DeviceGroupStateToken(ctx, group.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := database.CreateTeamInvitationWithAccess(ctx, owner.UserID, "topology.pending", "Topology Pending", "member", time.Hour, nil,
		[]store.InvitationAccess{{ResourceID: group.ID, Access: store.AccessView}}); err != nil {
		t.Fatal(err)
	}
	staleDelete := request("/api/v1/team/groups/"+group.ID+"/delete", `{"expectedStateToken":"`+staleToken+`"}`)
	if staleDelete.Code != http.StatusConflict || !strings.Contains(staleDelete.Body.String(), `"code":"group_state_changed"`) ||
		!directory.Valid(memberTwoToken) || deleteClosed.Load() != 0 {
		t.Fatalf("stale delete status=%d body=%s memberValid=%v closed=%d", staleDelete.Code, staleDelete.Body.String(), directory.Valid(memberTwoToken), deleteClosed.Load())
	}
	currentToken, err := database.DeviceGroupStateToken(ctx, group.ID)
	if err != nil {
		t.Fatal(err)
	}
	deleted := request("/api/v1/team/groups/"+group.ID+"/delete", `{"expectedStateToken":"`+currentToken+`"}`)
	if deleted.Code != http.StatusOK || !strings.Contains(deleted.Body.String(), `"changed":true`) ||
		!strings.Contains(deleted.Body.String(), `"effectiveUsersChanged":1`) || !strings.Contains(deleted.Body.String(), `"effectiveDevicesChanged":1`) ||
		!strings.Contains(deleted.Body.String(), `"sessionsRevoked":1`) || !directory.Valid(memberOneToken) || directory.Valid(memberTwoToken) ||
		memberOneClosed.Load() != 0 || deleteClosed.Load() != 1 {
		t.Fatalf("delete status=%d body=%s memberOneValid=%v memberTwoValid=%v closed=%d/%d", deleted.Code, deleted.Body.String(), directory.Valid(memberOneToken), directory.Valid(memberTwoToken), memberOneClosed.Load(), deleteClosed.Load())
	}
	events, err := database.ListAudit(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	membershipConflict, deleteConflict := false, false
	for _, event := range events {
		membershipConflict = membershipConflict || (event.Action == "team.group.membership_update" && event.Outcome == "conflict")
		deleteConflict = deleteConflict || (event.Action == "team.group.delete" && event.Outcome == "conflict")
	}
	if !membershipConflict || !deleteConflict {
		t.Fatalf("missing topology conflict audits membership=%v delete=%v", membershipConflict, deleteConflict)
	}
}

func TestInvitationAcceptanceRequiresTOTPAndReturnsRecoveryCodesOnce(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	owner, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	device := store.Device{ID: "invitation-accept-host", Name: "Invitation Accept Host", Platform: "linux", Version: "test", PublicKey: []byte("invitation-accept-key")}
	if err := addOwnDevice(ctx, database, owner.UserID, device); err != nil {
		t.Fatal(err)
	}
	secret, invitation, err := database.CreateTeamInvitationWithAccess(ctx, owner.UserID, "invite.accepted", "Invite Accepted", "member", time.Hour,
		[]store.InvitationAccess{{ResourceID: device.ID, Access: store.AccessControl}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner})
	if err != nil {
		t.Fatal(err)
	}
	runtime := &totpRuntime{key: testTOTPKey(), available: true, now: time.Now}
	pending := newInvitationEnrollmentStore()
	mux := http.NewServeMux()
	registerInvitationAcceptanceRoutes(mux, slog.Default(), database, directory, runtime, pending, func() string { return "Test Instance" })
	beginRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/invitations/accept/begin",
		strings.NewReader(`{"secret":"`+secret+`","password":"invited member password"}`))
	beginRequest.RemoteAddr = "127.0.0.1:2000"
	beginRequest.Header.Set("Origin", "http://127.0.0.1")
	beginRecorder := httptest.NewRecorder()
	mux.ServeHTTP(beginRecorder, beginRequest)
	var beginPayload struct {
		TOTPSecret string `json:"totpSecret"`
	}
	if beginRecorder.Code != http.StatusOK || json.Unmarshal(beginRecorder.Body.Bytes(), &beginPayload) != nil || beginPayload.TOTPSecret == "" {
		t.Fatalf("begin status=%d body=%s", beginRecorder.Code, beginRecorder.Body.String())
	}
	cookie := cookieNamed(beginRecorder.Result().Cookies(), invitationCookieName)
	if cookie == nil {
		t.Fatalf("begin cookies=%+v", beginRecorder.Result().Cookies())
	}
	totpSecret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(beginPayload.TOTPSecret)
	if err != nil {
		t.Fatal(err)
	}
	code, err := openfieldtotp.Generate(totpSecret, time.Now().UTC(), openfieldtotp.Digits)
	if err != nil {
		t.Fatal(err)
	}
	finishRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/invitations/accept/finish", strings.NewReader(`{"code":"`+code+`"}`))
	finishRequest.RemoteAddr = "127.0.0.1:2000"
	finishRequest.Header.Set("Origin", "http://127.0.0.1")
	finishRequest.AddCookie(cookie)
	finishRecorder := httptest.NewRecorder()
	mux.ServeHTTP(finishRecorder, finishRequest)
	var finishPayload struct {
		User          store.User `json:"user"`
		RecoveryCodes []string   `json:"recoveryCodes"`
	}
	if finishRecorder.Code != http.StatusCreated || json.Unmarshal(finishRecorder.Body.Bytes(), &finishPayload) != nil || len(finishPayload.RecoveryCodes) != 10 || finishPayload.User.Username != invitation.Username {
		t.Fatalf("finish status=%d body=%s", finishRecorder.Code, finishRecorder.Body.String())
	}
	if _, _, err := directory.AuthenticateUser(invitation.Username, "invited member password", "127.0.0.1", "Accepted Member"); err != nil {
		t.Fatalf("accepted runtime login err=%v", err)
	}
	access, err := database.EffectiveDeviceAccess(ctx, finishPayload.User.ID, device.ID)
	if err != nil || access.Access != store.AccessControl || access.Source != "device" {
		t.Fatalf("accepted initial access=%+v err=%v", access, err)
	}
	if _, err := database.TeamInvitationBySecret(ctx, secret); !errors.Is(err, store.ErrInvitationInvalid) {
		t.Fatalf("consumed invitation err=%v", err)
	}
	encodedAudit, _ := json.Marshal(mustAuditEvents(t, database))
	if strings.Contains(string(encodedAudit), secret) || strings.Contains(string(encodedAudit), beginPayload.TOTPSecret) || strings.Contains(string(encodedAudit), finishPayload.RecoveryCodes[0]) {
		t.Fatal("audit leaked invitation or account setup secret")
	}
}

func mustAuditEvents(t *testing.T, database *store.Store) []store.AuditEvent {
	t.Helper()
	events, err := database.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	return events
}

// addOwnDevice adds the device the way signing in on that computer does.
func addOwnDevice(ctx context.Context, database *store.Store, userID string, device store.Device) error {
	token, _, err := database.CreateLoginEnrollmentToken(ctx, userID, "", time.Minute)
	if err != nil {
		return err
	}
	_, err = database.AuthorizeDevice(ctx, device, token, false)
	return err
}
