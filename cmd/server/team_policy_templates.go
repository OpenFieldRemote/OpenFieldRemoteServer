package main

import (
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

var teamPolicyTemplateIDPattern = regexp.MustCompile(`^policy-template-[A-Za-z0-9_-]{16}$`)

type teamPolicyTemplateInput struct {
	Name                string   `json:"name"`
	Enforced            bool     `json:"enforced"`
	MaxTrustLease       string   `json:"maxTrustLease"`
	MaxSessionDuration  string   `json:"maxSessionDuration"`
	AllowedCapabilities []string `json:"allowedCapabilities"`
}

func registerTeamPolicyTemplateRoutes(mux *http.ServeMux, logger *slog.Logger, database *store.Store, directory *identity.Directory) {
	mux.HandleFunc("/api/v1/team/policy-templates", func(w http.ResponseWriter, r *http.Request) {
		principal, allowed := requireConsoleRole(directory, w, r, "owner", "admin")
		if !allowed {
			return
		}
		switch r.Method {
		case http.MethodGet:
			if r.URL.RawQuery != "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid policy template query"})
				return
			}
			items, err := database.ListTeamPolicyTemplates(r.Context())
			if err != nil {
				logger.Error("list team policy templates", "error", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list policy templates"})
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusOK, map[string]any{"schemaVersion": 1, "maxTemplates": store.MaxTeamPolicyTemplates, "templates": items})
		case http.MethodPost:
			if !requireTeamMutationForPrincipal(directory, principal, w, r) {
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 4096)
			var input teamPolicyTemplateInput
			if decodeJSONBody(r, &input) != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid policy template"})
				return
			}
			item, err := database.CreateTeamPolicyTemplate(r.Context(), input.Name, principal.UserID, input.Enforced,
				input.MaxTrustLease, input.MaxSessionDuration, input.AllowedCapabilities)
			if writeTeamPolicyTemplateError(w, err) {
				return
			}
			recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID,
				Action: "team.policy_template.create", TargetType: "team_policy_template", TargetID: item.ID, Outcome: "success",
				Metadata: map[string]any{"revision": item.Revision, "enforced": item.Enforced, "capabilityCount": len(item.AllowedCapabilities)}})
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusCreated, map[string]any{"schemaVersion": 1, "template": item})
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	mux.HandleFunc("/api/v1/team/policy-templates/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		principal, allowed := requireTeamMutation(directory, w, r)
		if !allowed {
			return
		}
		id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/team/policy-templates/"), "/")
		if !teamPolicyTemplateIDPattern.MatchString(id) || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		var input struct {
			Action              string   `json:"action"`
			ExpectedRevision    int64    `json:"expectedRevision"`
			Name                string   `json:"name"`
			Enforced            bool     `json:"enforced"`
			MaxTrustLease       string   `json:"maxTrustLease"`
			MaxSessionDuration  string   `json:"maxSessionDuration"`
			AllowedCapabilities []string `json:"allowedCapabilities"`
		}
		if decodeJSONBody(r, &input) != nil || (input.Action != "update" && input.Action != "delete") ||
			(input.Action == "delete" && (input.Name != "" || input.Enforced || input.MaxTrustLease != "" || input.MaxSessionDuration != "" || input.AllowedCapabilities != nil)) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid policy template mutation"})
			return
		}
		if input.Action == "delete" {
			err := database.DeleteTeamPolicyTemplate(r.Context(), id, input.ExpectedRevision)
			if writeTeamPolicyTemplateError(w, err) {
				return
			}
			recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID,
				Action: "team.policy_template.delete", TargetType: "team_policy_template", TargetID: id, Outcome: "success",
				Metadata: map[string]any{"expectedRevision": input.ExpectedRevision}})
			writeJSON(w, http.StatusOK, map[string]any{"schemaVersion": 1, "deleted": true, "id": id, "revision": input.ExpectedRevision})
			return
		}
		item, err := database.UpdateTeamPolicyTemplate(r.Context(), id, input.Name, principal.UserID, input.ExpectedRevision,
			input.Enforced, input.MaxTrustLease, input.MaxSessionDuration, input.AllowedCapabilities)
		if writeTeamPolicyTemplateError(w, err) {
			return
		}
		recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID,
			Action: "team.policy_template.update", TargetType: "team_policy_template", TargetID: id, Outcome: "success",
			Metadata: map[string]any{"previousRevision": input.ExpectedRevision, "revision": item.Revision, "enforced": item.Enforced, "capabilityCount": len(item.AllowedCapabilities)}})
		writeJSON(w, http.StatusOK, map[string]any{"schemaVersion": 1, "template": item})
	})
}

func writeTeamPolicyTemplateError(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, store.ErrTeamPolicyTemplate):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "policy template is invalid or the instance limit was reached"})
	case errors.Is(err, store.ErrTeamConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "policy template changed concurrently or its name is already used", "code": "policy_template_changed"})
	case errors.Is(err, store.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy template not found"})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to mutate policy template"})
	}
	return true
}
