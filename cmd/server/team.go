package main

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountretention"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/oidcauth"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

type teamSecurityResetDependencies struct {
	runtime                *totpRuntime
	credentialMutationMu   *sync.Mutex
	pendingAuthentications *pendingAuthenticationStore
	totpEnrollments        *totpEnrollmentStore
	oidcClient             *oidcauth.Client
	accountRetentionPolicy accountretention.Policy
	auditSigner            *auditexport.Signer
}

func registerTeamRoutes(mux *http.ServeMux, logger *slog.Logger, database *store.Store, directory *identity.Directory,
	securityResetDependencies ...teamSecurityResetDependencies) {
	var securityReset teamSecurityResetDependencies
	if len(securityResetDependencies) > 0 {
		securityReset = securityResetDependencies[0]
	}
	registerAccountSecurityResetApprovalManagementRoutes(mux, logger, database, directory, securityReset)
	registerAccountErasureManagementRoutes(mux, logger, database, directory, securityReset)
	registerTeamPolicyTemplateRoutes(mux, logger, database, directory)
	mux.HandleFunc("/api/v1/team/users", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if _, allowed := requireConsoleRole(directory, w, r, "owner", "admin"); !allowed {
			return
		}
		users, err := database.ListUsers(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list team users"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"users": users})
	})

	mux.HandleFunc("/api/v1/team/users/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		principal, allowed := requireTeamMutation(directory, w, r)
		if !allowed {
			return
		}
		path := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/team/users/"), "/")
		parts := strings.Split(path, "/")
		if len(parts) == 2 && parts[1] == "security-reset" {
			prepareAccountSecurityReset(w, r, logger, database, directory, securityReset.runtime, principal, parts[0])
			return
		}
		if len(parts) == 2 && parts[1] == "erasure-preview" {
			previewAccountErasure(w, r, logger, database, directory, principal, parts[0], securityReset.accountRetentionPolicy, securityReset.auditSigner != nil)
			return
		}
		if len(parts) == 2 && parts[1] == "erasure-approval" {
			prepareAccountErasure(w, r, logger, database, directory, securityReset, principal, parts[0])
			return
		}
		if len(parts) == 3 && (parts[1] == "devices" || parts[1] == "groups") {
			handleUserScopeMutation(w, r, logger, database, directory, principal, parts[0], parts[1], parts[2])
			return
		}
		if len(parts) != 1 {
			http.NotFound(w, r)
			return
		}
		userID := parts[0]
		if !publicIdentityIDPattern.MatchString(userID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid team user"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		var input struct {
			DisplayName                   string `json:"displayName"`
			Role                          string `json:"role"`
			Disabled                      bool   `json:"disabled"`
			ExpectedDisplayName           string `json:"expectedDisplayName"`
			ExpectedRole                  string `json:"expectedRole"`
			ExpectedDisabled              *bool  `json:"expectedDisabled"`
			ExpectedSecurityResetRequired *bool  `json:"expectedSecurityResetRequired"`
		}
		if decodeJSONBody(r, &input) != nil || input.ExpectedDisabled == nil || input.ExpectedSecurityResetRequired == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid team user settings"})
			return
		}
		// The CAS below binds this check to the actual role in the row.
		if principal.Role != "owner" && input.ExpectedRole == "admin" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "owner_required"})
			return
		}
		updated, err := database.UpdateUserCAS(r.Context(), userID, input.DisplayName, input.Role, input.Disabled,
			input.ExpectedDisplayName, input.ExpectedRole, *input.ExpectedDisabled, *input.ExpectedSecurityResetRequired)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, store.ErrNotFound) {
				status = http.StatusNotFound
			} else if errors.Is(err, store.ErrTeamConflict) {
				recordAudit(logger, database, r, store.AuditEvent{
					ActorType: "user", ActorID: principal.UserID, Action: "team.user.update", TargetType: "user", TargetID: userID, Outcome: "conflict",
					Metadata: map[string]any{"expectedRole": input.ExpectedRole, "expectedDisabled": *input.ExpectedDisabled},
				})
				writeJSON(w, http.StatusConflict, map[string]string{"error": "team user changed", "code": "team_user_changed"})
				return
			}
			writeJSON(w, status, map[string]string{"error": "team user cannot be updated"})
			return
		}
		roleChanged := input.ExpectedRole != updated.Role
		statusChanged := *input.ExpectedDisabled != updated.Disabled
		sessionsRevoked := 0
		if updated.Disabled {
			sessionsRevoked = directory.DisableUser(updated.ID)
		} else if *input.ExpectedDisabled && !updated.SecurityResetRequired {
			credential, credentialErr := database.UserCredentialByUsername(r.Context(), updated.Username)
			if credentialErr != nil || directory.AddCredential(credential) != nil {
				logger.Error("activate team user in identity directory", "user", updated.ID, "error", credentialErr)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "team user saved but runtime activation failed; restart the server"})
				return
			}
		} else if !updated.SecurityResetRequired {
			var updateErr error
			sessionsRevoked, updateErr = directory.UpdatePrincipalWithRevocation(updated.ID, updated.Username, updated.DisplayName, updated.Role)
			if updateErr != nil {
				logger.Error("update team principal in identity directory", "user", updated.ID, "error", updateErr)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "team user saved but runtime update failed; restart the server"})
				return
			}
		}
		recordAudit(logger, database, r, store.AuditEvent{
			ActorType: "user", ActorID: principal.UserID, Action: "team.user.update", TargetType: "user", TargetID: updated.ID, Outcome: "success",
			Metadata: map[string]any{"role": updated.Role, "disabled": updated.Disabled, "securityResetRequired": updated.SecurityResetRequired,
				"roleChanged": roleChanged, "statusChanged": statusChanged, "sessionsRevoked": sessionsRevoked},
		})
		writeJSON(w, http.StatusOK, map[string]any{"user": updated, "transition": map[string]any{
			"roleChanged": roleChanged, "statusChanged": statusChanged, "sessionsRevoked": sessionsRevoked,
		}})
	})

	mux.HandleFunc("/api/v1/team/invitations", func(w http.ResponseWriter, r *http.Request) {
		principal, allowed := requireConsoleRole(directory, w, r, "owner", "admin")
		if !allowed {
			return
		}
		switch r.Method {
		case http.MethodGet:
			items, err := database.ListTeamInvitations(r.Context())
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list team invitations"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"invitations": items})
		case http.MethodPost:
			if !requireTeamMutationForPrincipal(directory, principal, w, r) {
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 32768)
			var input struct {
				Username     string                   `json:"username"`
				DisplayName  string                   `json:"displayName"`
				Role         string                   `json:"role"`
				ExpiresHours int                      `json:"expiresHours"`
				DeviceAccess []store.InvitationAccess `json:"deviceAccess"`
				GroupAccess  []store.InvitationAccess `json:"groupAccess"`
			}
			if decodeJSONBody(r, &input) != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid team invitation"})
				return
			}
			if input.ExpiresHours == 0 {
				input.ExpiresHours = 24
			}
			secret, invitation, err := database.CreateTeamInvitationWithAccess(r.Context(), principal.UserID, input.Username, input.DisplayName, input.Role,
				time.Duration(input.ExpiresHours)*time.Hour, input.DeviceAccess, input.GroupAccess)
			if err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, store.ErrTeamConflict) {
					status = http.StatusConflict
				} else if errors.Is(err, store.ErrAccessDenied) {
					status = http.StatusForbidden
				}
				writeJSON(w, status, map[string]string{"error": "team invitation cannot be created"})
				return
			}
			recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "team.invitation.create", TargetType: "team_invitation", TargetID: invitation.ID, Outcome: "success", Metadata: map[string]any{
				"role": invitation.Role, "deviceGrantCount": len(invitation.DeviceAccess), "groupGrantCount": len(invitation.GroupAccess),
			}})
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusCreated, map[string]any{"invitation": invitation, "secret": secret, "invitePath": "/#invite=" + url.QueryEscape(secret)})
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/api/v1/team/oidc-subjects", func(w http.ResponseWriter, r *http.Request) {
		principal, allowed := requireConsoleRole(directory, w, r, "owner", "admin")
		if !allowed {
			return
		}
		switch r.Method {
		case http.MethodGet:
			items, err := database.ListOIDCSubjectMappings(r.Context())
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list OIDC subject mappings"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"available": securityReset.oidcClient != nil, "mappings": items})
		case http.MethodPost:
			if !requireTeamMutationForPrincipal(directory, principal, w, r) {
				return
			}
			if securityReset.oidcClient == nil {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "OIDC login is not configured"})
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 2048)
			var input struct {
				UserID  string `json:"userId"`
				Subject string `json:"subject"`
			}
			if decodeJSONBody(r, &input) != nil || !publicIdentityIDPattern.MatchString(input.UserID) || securityReset.oidcClient.IsLegacyOwnerSubject(input.Subject) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid OIDC subject mapping"})
				return
			}
			subjectHash, err := securityReset.oidcClient.SubjectHash(input.Subject)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid OIDC subject mapping"})
				return
			}
			item, err := database.CreateOIDCSubjectMapping(r.Context(), principal.UserID, input.UserID, subjectHash[:])
			if err != nil {
				status := http.StatusBadRequest
				if errors.Is(err, store.ErrTeamConflict) {
					status = http.StatusConflict
				} else if errors.Is(err, store.ErrAccessDenied) {
					status = http.StatusForbidden
				}
				writeJSON(w, status, map[string]string{"error": "OIDC subject mapping cannot be created"})
				return
			}
			recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "team.oidc_subject.create",
				TargetType: "account", TargetID: item.UserID, Outcome: "success", Metadata: map[string]any{"mappingId": item.ID}})
			writeJSON(w, http.StatusCreated, map[string]any{"mapping": item})
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/api/v1/team/oidc-subjects/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/revoke") {
			http.NotFound(w, r)
			return
		}
		principal, allowed := requireTeamMutation(directory, w, r)
		if !allowed {
			return
		}
		mappingID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/team/oidc-subjects/"), "/revoke")
		if !publicIdentityIDPattern.MatchString(mappingID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid OIDC subject mapping"})
			return
		}
		item, err := database.DeleteOIDCSubjectMapping(r.Context(), principal.UserID, mappingID)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, store.ErrNotFound) {
				status = http.StatusNotFound
			} else if errors.Is(err, store.ErrAccessDenied) {
				status = http.StatusForbidden
			}
			writeJSON(w, status, map[string]string{"error": "OIDC subject mapping cannot be revoked"})
			return
		}
		revoked := directory.RevokeUserSessions(item.UserID)
		recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "team.oidc_subject.revoke",
			TargetType: "account", TargetID: item.UserID, Outcome: "success", Metadata: map[string]any{"mappingId": item.ID, "sessionsRevoked": revoked}})
		writeJSON(w, http.StatusOK, map[string]any{"mapping": item, "sessionsRevoked": revoked})
	})

	mux.HandleFunc("/api/v1/team/invitations/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/revoke") {
			http.NotFound(w, r)
			return
		}
		principal, allowed := requireTeamMutation(directory, w, r)
		if !allowed {
			return
		}
		invitationID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/team/invitations/"), "/revoke")
		if !publicIdentityIDPattern.MatchString(invitationID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid team invitation"})
			return
		}
		revoked, err := database.RevokeTeamInvitation(r.Context(), invitationID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to revoke team invitation"})
			return
		}
		if !revoked {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "active team invitation not found"})
			return
		}
		recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "team.invitation.revoke", TargetType: "team_invitation", TargetID: invitationID, Outcome: "success"})
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("/api/v1/team/authorization", getOnly(func(w http.ResponseWriter, r *http.Request) {
		if _, allowed := requireConsoleRole(directory, w, r, "owner", "admin"); !allowed {
			return
		}
		authorization, err := database.TeamAuthorization(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to read team authorization"})
			return
		}
		writeJSON(w, http.StatusOK, authorization)
	}))

	mux.HandleFunc("/api/v1/team/groups", func(w http.ResponseWriter, r *http.Request) {
		principal, allowed := requireConsoleRole(directory, w, r, "owner", "admin")
		if !allowed {
			return
		}
		if r.Method == http.MethodGet {
			authorization, err := database.TeamAuthorization(r.Context())
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list device groups"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"groups": authorization.Groups})
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !requireTeamMutationForPrincipal(directory, principal, w, r) {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		var input struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		if decodeJSONBody(r, &input) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid device group"})
			return
		}
		group, err := database.CreateDeviceGroup(r.Context(), input.Name, input.Description, principal.UserID)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, store.ErrTeamConflict) {
				status = http.StatusConflict
			}
			writeJSON(w, status, map[string]string{"error": "device group cannot be created"})
			return
		}
		recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "team.group.create", TargetType: "device_group", TargetID: group.ID, Outcome: "success"})
		writeJSON(w, http.StatusCreated, map[string]any{"group": group})
	})

	mux.HandleFunc("/api/v1/team/groups/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		principal, allowed := requireTeamMutation(directory, w, r)
		if !allowed {
			return
		}
		parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/team/groups/"), "/"), "/")
		if len(parts) == 2 && parts[1] == "delete" && publicIdentityIDPattern.MatchString(parts[0]) {
			r.Body = http.MaxBytesReader(w, r.Body, 2048)
			var input struct {
				ExpectedStateToken string `json:"expectedStateToken"`
			}
			if decodeJSONBody(r, &input) != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid device group deletion"})
				return
			}
			result, err := database.DeleteDeviceGroupCAS(r.Context(), parts[0], input.ExpectedStateToken)
			if errors.Is(err, store.ErrTeamConflict) {
				recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "team.group.delete", TargetType: "device_group", TargetID: parts[0], Outcome: "conflict"})
				writeJSON(w, http.StatusConflict, map[string]string{"error": "device group changed concurrently; refresh before retrying", "code": "group_state_changed"})
				return
			}
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "device group not found"})
				return
			}
			if errors.Is(err, store.ErrTeamValidation) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid device group deletion"})
				return
			}
			if err != nil {
				logger.Error("delete device group", "error", err, "group_id", parts[0])
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "device group cannot be deleted"})
				return
			}
			revoked := revokeAffectedUsers(directory, result.AffectedUserIDs)
			recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "team.group.delete", TargetType: "device_group", TargetID: parts[0], Outcome: "success", Metadata: map[string]any{
				"effectiveChanged": result.EffectiveChanged, "effectiveUsersChanged": result.EffectiveUsersChanged,
				"effectiveDevicesChanged": result.EffectiveDevicesChanged, "sessionsRevoked": revoked,
			}})
			writeJSON(w, http.StatusOK, map[string]any{
				"changed": result.Changed, "effectiveChanged": result.EffectiveChanged,
				"effectiveUsersChanged": result.EffectiveUsersChanged, "effectiveDevicesChanged": result.EffectiveDevicesChanged, "sessionsRevoked": revoked,
			})
			return
		}
		if len(parts) == 3 && parts[1] == "devices" && publicIdentityIDPattern.MatchString(parts[0]) && publicIdentityIDPattern.MatchString(parts[2]) {
			r.Body = http.MaxBytesReader(w, r.Body, 2048)
			var input struct {
				Member             *bool  `json:"member"`
				ExpectedMember     *bool  `json:"expectedMember"`
				ExpectedStateToken string `json:"expectedStateToken"`
			}
			if decodeJSONBody(r, &input) != nil || input.Member == nil || input.ExpectedMember == nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid device group membership"})
				return
			}
			result, err := database.MutateDeviceGroupMembershipCAS(r.Context(), parts[0], parts[2], principal.UserID, input.ExpectedStateToken, *input.ExpectedMember, *input.Member)
			if errors.Is(err, store.ErrTeamConflict) {
				recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "team.group.membership_update", TargetType: "device", TargetID: parts[2], Outcome: "conflict", Metadata: map[string]any{"groupId": parts[0]}})
				writeJSON(w, http.StatusConflict, map[string]string{"error": "device group changed concurrently; refresh before retrying", "code": "group_state_changed"})
				return
			}
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "device group or active device not found"})
				return
			}
			if errors.Is(err, store.ErrAccessDenied) {
				recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "team.group.membership_update", TargetType: "device", TargetID: parts[2], Outcome: "denied", Metadata: map[string]any{"groupId": parts[0]}})
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "only the account that added a device can share it", "code": "not_device_owner"})
				return
			}
			if errors.Is(err, store.ErrTeamValidation) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "device group membership cannot be updated"})
				return
			}
			if err != nil {
				logger.Error("update device group membership", "error", err, "group_id", parts[0], "device_id", parts[2])
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "device group membership cannot be updated"})
				return
			}
			revoked := revokeAffectedUsers(directory, result.AffectedUserIDs)
			recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "team.group.membership_update", TargetType: "device", TargetID: parts[2], Outcome: "success", Metadata: map[string]any{
				"groupId": parts[0], "member": *input.Member, "changed": result.Changed,
				"effectiveChanged": result.EffectiveChanged, "effectiveUsersChanged": result.EffectiveUsersChanged, "sessionsRevoked": revoked,
			}})
			writeJSON(w, http.StatusOK, map[string]any{
				"changed": result.Changed, "effectiveChanged": result.EffectiveChanged,
				"effectiveUsersChanged": result.EffectiveUsersChanged, "sessionsRevoked": revoked, "stateToken": result.StateToken,
			})
			return
		}
		http.NotFound(w, r)
	})
}

func handleUserScopeMutation(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store,
	directory *identity.Directory, principal identity.Principal, userID, resourceType, resourceID string) {
	if !publicIdentityIDPattern.MatchString(userID) || !publicIdentityIDPattern.MatchString(resourceID) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user scope"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	var input struct {
		Access                  string `json:"access"`
		ExpectedAccess          string `json:"expectedAccess"`
		ExpectedGroupStateToken string `json:"expectedGroupStateToken"`
		Remove                  bool   `json:"remove"`
	}
	if decodeJSONBody(r, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user scope"})
		return
	}
	if (input.Remove && input.Access != "") || (!input.Remove && input.Access != store.AccessView && input.Access != store.AccessControl) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user scope"})
		return
	}
	desiredAccess := input.Access
	if input.Remove {
		desiredAccess = ""
	}
	var result store.ScopeMutationResult
	var err error
	if resourceType == "devices" {
		result, err = database.MutateUserDeviceAccessCAS(r.Context(), userID, resourceID, input.ExpectedAccess, desiredAccess, principal.UserID)
	} else {
		result, err = database.MutateUserGroupAccessCAS(r.Context(), userID, resourceID, input.ExpectedAccess, desiredAccess, input.ExpectedGroupStateToken, principal.UserID)
	}
	if err != nil {
		metadata := map[string]any{"userId": userID, "expectedAccess": input.ExpectedAccess, "access": desiredAccess, "removed": input.Remove}
		if errors.Is(err, store.ErrTeamConflict) {
			recordAudit(logger, database, r, store.AuditEvent{
				ActorType: "user", ActorID: principal.UserID, Action: "team.scope.update", TargetType: strings.TrimSuffix(resourceType, "s"), TargetID: resourceID, Outcome: "conflict", Metadata: metadata,
			})
			writeJSON(w, http.StatusConflict, map[string]string{"error": "user scope changed concurrently; refresh before retrying", "code": "scope_state_changed"})
			return
		}
		if errors.Is(err, store.ErrAccessDenied) {
			recordAudit(logger, database, r, store.AuditEvent{
				ActorType: "user", ActorID: principal.UserID, Action: "team.scope.update", TargetType: strings.TrimSuffix(resourceType, "s"), TargetID: resourceID, Outcome: "denied", Metadata: metadata,
			})
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "only the account that added a device can share it", "code": "not_device_owner"})
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "user scope target not found"})
			return
		}
		if errors.Is(err, store.ErrTeamValidation) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "user scope cannot be updated"})
			return
		}
		logger.Error("update user scope", "error", err, "user_id", userID, "resource_type", resourceType, "resource_id", resourceID)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "user scope cannot be updated"})
		return
	}
	revoked := 0
	if result.EffectiveChanged {
		revoked = directory.RevokeUserSessions(userID)
	}
	recordAudit(logger, database, r, store.AuditEvent{
		ActorType: "user", ActorID: principal.UserID, Action: "team.scope.update", TargetType: strings.TrimSuffix(resourceType, "s"), TargetID: resourceID, Outcome: "success",
		Metadata: map[string]any{"userId": userID, "expectedAccess": input.ExpectedAccess, "access": desiredAccess, "removed": input.Remove,
			"changed": result.Changed, "effectiveChanged": result.EffectiveChanged, "effectiveDevicesChanged": result.EffectiveDevicesChanged, "sessionsRevoked": revoked},
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"changed": result.Changed, "effectiveChanged": result.EffectiveChanged,
		"effectiveDevicesChanged": result.EffectiveDevicesChanged, "sessionsRevoked": revoked, "groupStateToken": result.GroupStateToken,
	})
}

func revokeAffectedUsers(directory *identity.Directory, userIDs []string) int {
	revoked := 0
	for _, userID := range userIDs {
		revoked += directory.RevokeUserSessions(userID)
	}
	return revoked
}

func requireTeamMutation(directory *identity.Directory, w http.ResponseWriter, r *http.Request) (identity.Principal, bool) {
	principal, allowed := requireConsoleRole(directory, w, r, "owner", "admin")
	if !allowed || !requireTeamMutationForPrincipal(directory, principal, w, r) {
		return identity.Principal{}, false
	}
	return principal, true
}

func requireTeamMutationForPrincipal(directory *identity.Directory, _ identity.Principal, w http.ResponseWriter, r *http.Request) bool {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return false
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for team changes"})
		return false
	}
	return requireRecentAuthentication(directory, w, r)
}
