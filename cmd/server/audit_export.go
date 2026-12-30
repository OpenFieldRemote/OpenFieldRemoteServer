package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

const (
	auditExportFormatVersion = auditexport.Version
	maxAuditExportBytes      = auditexport.MaxBytes
)

type auditExportDocument struct {
	Format      string               `json:"format"`
	Version     int                  `json:"version"`
	GeneratedAt time.Time            `json:"generatedAt"`
	Instance    auditExportInstance  `json:"instance"`
	Scope       auditExportScope     `json:"scope"`
	Filter      auditExportFilter    `json:"filter"`
	Order       string               `json:"order"`
	EventCount  int                  `json:"eventCount"`
	Truncated   bool                 `json:"truncated"`
	Integrity   auditExportIntegrity `json:"integrity"`
	Events      []store.AuditEvent   `json:"events"`
}

type auditExportInstance struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type auditExportScope struct {
	Mode     string `json:"mode"`
	Redacted bool   `json:"redacted"`
}

type auditExportFilter struct {
	From  *time.Time `json:"from,omitempty"`
	Until time.Time  `json:"until"`
	Limit int        `json:"limit"`
}

type auditExportIntegrity struct {
	Algorithm    string `json:"algorithm"`
	Canonical    string `json:"canonical"`
	EventsSHA256 string `json:"eventsSha256"`
}

func auditExportHandler(logger *slog.Logger, manager consoleIdentity, database *store.Store, signers ...*auditexport.Signer) http.HandlerFunc {
	var signer *auditexport.Signer
	if len(signers) > 0 {
		signer = signers[0]
	}
	return getOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor")
		if !allowed {
			return
		}
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		if !secureRequest(r) && !localRequest(r) {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for audit export"})
			return
		}
		if manager.Enabled() {
			if !requireRecentAuthentication(manager, w, r) {
				return
			}
		} else if !localRequest(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "persistent authentication is required for remote audit export"})
			return
		}

		generatedAt := time.Now().UTC()
		query, err := parseAuditExportQuery(r, generatedAt)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid audit export query"})
			return
		}
		instance, err := database.Instance(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to load audit export instance"})
			return
		}
		scope := auditExportScope{Mode: "global"}
		var result store.AuditExportResult
		if principal.Role == "member" || principal.Role == "auditor" {
			scope = auditExportScope{Mode: "scoped", Redacted: true}
			result, err = database.ExportAuditForUser(r.Context(), principal.UserID, query)
		} else {
			result, err = database.ExportAudit(r.Context(), query)
		}
		if err != nil {
			if errors.Is(err, store.ErrAccessDenied) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "audit export access denied"})
				return
			}
			if errors.Is(err, store.ErrAuditExportQueryInvalid) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid audit export query"})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to export audit events"})
			return
		}
		if manager.Enabled() {
			current, authenticated := consolePrincipal(manager, r)
			if !authenticated || current.UserID != principal.UserID || current.Role != principal.Role {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication changed during audit export"})
				return
			}
			if !requireRecentAuthentication(manager, w, r) {
				return
			}
		}
		document := auditExportDocument{
			Format: auditexport.Format, Version: auditExportFormatVersion, GeneratedAt: generatedAt,
			Instance: auditExportInstance{ID: instance.ID, Name: instance.Name}, Scope: scope,
			Filter: auditExportFilter{From: query.From, Until: *query.Until, Limit: query.Limit},
			Order:  "occurredAtAscending", Truncated: result.Truncated, Events: result.Events,
		}
		body, err := encodeBoundedAuditExport(&document, signer)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "audit export exceeds the safe file limit; narrow the date range"})
			return
		}
		digest := sha256.Sum256(body)
		digestBase64 := base64.StdEncoding.EncodeToString(digest[:])
		filename := "openfield-audit-" + generatedAt.Format("20060102T150405Z") + ".json"
		contentType := "application/vnd.openfield.audit+json; version=1; charset=utf-8"
		if signer != nil {
			filename = "openfield-audit-" + generatedAt.Format("20060102T150405Z") + ".signed.json"
			contentType = "application/vnd.openfield.audit-signed+json; version=1; charset=utf-8"
		}
		metadata := map[string]any{
			"scope": scope.Mode, "eventCount": document.EventCount, "truncated": document.Truncated,
			"from": auditExportTimeMetadata(query.From), "until": query.Until.UTC().Format(time.RFC3339),
			"sha256": hex.EncodeToString(digest[:]), "signed": signer != nil,
		}
		if signer != nil {
			metadata["signatureKeyId"] = signer.KeyID()
		}
		auditEvent := store.AuditEvent{
			ActorType: "user", ActorID: principal.UserID, Action: "audit.export", TargetType: "instance", TargetID: instance.ID, Outcome: "success",
			Metadata: metadata,
			RemoteIP: requestRemoteIP(r),
		}
		if err := database.RecordAudit(r.Context(), auditEvent); err != nil {
			logger.Warn("record required audit export event", "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to record audit export"})
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", filename))
		w.Header().Set("Content-Digest", "sha-256=:"+digestBase64+":")
		w.Header().Set("X-OpenField-Audit-Count", strconv.Itoa(document.EventCount))
		w.Header().Set("X-OpenField-Audit-Truncated", strconv.FormatBool(document.Truncated))
		w.Header().Set("X-OpenField-Audit-Signed", strconv.FormatBool(signer != nil))
		if signer != nil {
			w.Header().Set("X-OpenField-Audit-Key-Id", signer.KeyID())
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

func parseAuditExportQuery(r *http.Request, generatedAt time.Time) (store.AuditExportQuery, error) {
	values := r.URL.Query()
	for key, entries := range values {
		if (key != "from" && key != "until" && key != "limit") || len(entries) != 1 || strings.TrimSpace(entries[0]) == "" {
			return store.AuditExportQuery{}, errors.New("unsupported or repeated audit export query")
		}
	}
	result := store.AuditExportQuery{Limit: store.MaxAuditExportEvents}
	if raw := values.Get("limit"); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > store.MaxAuditExportEvents {
			return store.AuditExportQuery{}, store.ErrAuditExportQueryInvalid
		}
		result.Limit = limit
	}
	parseTime := func(key string) (*time.Time, error) {
		raw := values.Get(key)
		if raw == "" {
			return nil, nil
		}
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return nil, err
		}
		parsed = parsed.UTC()
		return &parsed, nil
	}
	var err error
	if result.From, err = parseTime("from"); err != nil {
		return store.AuditExportQuery{}, err
	}
	if result.Until, err = parseTime("until"); err != nil {
		return store.AuditExportQuery{}, err
	}
	if result.Until == nil {
		until := generatedAt.UTC().Truncate(time.Second).Add(time.Second)
		result.Until = &until
	}
	if result.From != nil && !result.From.Before(*result.Until) {
		return store.AuditExportQuery{}, store.ErrAuditExportQueryInvalid
	}
	return result, nil
}

func encodeBoundedAuditExport(document *auditExportDocument, signers ...*auditexport.Signer) ([]byte, error) {
	var signer *auditexport.Signer
	if len(signers) > 0 {
		signer = signers[0]
	}
	for {
		document.EventCount = len(document.Events)
		eventsJSON, err := json.Marshal(document.Events)
		if err != nil {
			return nil, err
		}
		eventsDigest := sha256.Sum256(eventsJSON)
		document.Integrity = auditExportIntegrity{
			Algorithm: auditexport.IntegrityAlgorithm, Canonical: auditexport.IntegrityCanonical,
			EventsSHA256: hex.EncodeToString(eventsDigest[:]),
		}
		body, err := json.Marshal(document)
		if err != nil {
			return nil, err
		}
		if signer != nil {
			body, err = signer.Wrap(body)
			if err != nil {
				return nil, err
			}
		} else {
			body = append(body, '\n')
		}
		if len(body) <= maxAuditExportBytes {
			return body, nil
		}
		if len(document.Events) <= 1 {
			return nil, errors.New("one audit event exceeds the export byte limit")
		}
		drop := len(document.Events) / 4
		if drop < 1 {
			drop = 1
		}
		document.Events = document.Events[drop:]
		document.Truncated = true
	}
}

func auditExportTimeMetadata(value *time.Time) any {
	if value == nil {
		return nil
	}
	return value.UTC().Format(time.RFC3339)
}

func auditSignatureAlgorithm(signer *auditexport.Signer) string {
	if signer == nil {
		return ""
	}
	return auditexport.SignatureAlgorithm
}

func auditSignatureKeyID(signer *auditexport.Signer) string {
	if signer == nil {
		return ""
	}
	return signer.KeyID()
}
