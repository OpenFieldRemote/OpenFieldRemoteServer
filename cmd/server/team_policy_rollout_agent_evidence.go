package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func teamHostPolicyRolloutAgentEvidenceHandler(logger *slog.Logger, manager consoleIdentity, database *store.Store, signer *auditexport.Signer) http.HandlerFunc {
	return getOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, max-age=0")
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin")
		if !allowed {
			return
		}
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		if !secureRequest(r) && !localRequest(r) {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for rollout Agent evidence"})
			return
		}
		if !manager.Enabled() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "rollout Agent evidence requires the multi-user account system"})
			return
		}
		rolloutID, downloading, err := parseTeamHostPolicyRolloutReceiptQuery(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid rollout Agent evidence query"})
			return
		}
		if !downloading {
			listTeamHostPolicyRolloutAgentEvidence(w, r, logger, database, signer)
			return
		}
		if signer == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signed rollout Agent evidence requires the audit signing key", "code": "rollout_agent_evidence_signing_unavailable"})
			return
		}
		if !requireRecentAuthentication(manager, w, r) {
			return
		}
		evidence, err := database.GetTeamHostPolicyRolloutAgentEvidence(r.Context(), rolloutID)
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrTeamHostPolicyRolloutAgentEvidenceUnavailable) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "rollout Agent evidence is unavailable", "code": "rollout_agent_evidence_unavailable"})
			return
		}
		if err != nil {
			logger.Error("load team Host policy rollout Agent evidence", "rollout_id", rolloutID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to load rollout Agent evidence"})
			return
		}
		instance, err := database.Instance(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to load rollout Agent evidence instance"})
			return
		}
		source := rolloutAgentEvidenceSource(instance.ID, evidence, time.Now().UTC().Truncate(time.Second))
		body, verification, err := signer.SignRolloutAgentEvidence(source)
		if err != nil {
			logger.Error("sign team Host policy rollout Agent evidence", "rollout_id", rolloutID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to sign rollout Agent evidence"})
			return
		}
		current, authenticated := consolePrincipal(manager, r)
		if !authenticated || current.UserID != principal.UserID || current.Role != principal.Role {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication changed during rollout Agent evidence export"})
			return
		}
		if !requireRecentAuthentication(manager, w, r) {
			return
		}
		if err := database.RecordAudit(r.Context(), store.AuditEvent{ActorType: "user", ActorID: principal.UserID,
			Action: "device.trust_policy.rollout.agent_evidence_export", TargetType: "device_policy_rollout", TargetID: rolloutID,
			Outcome: "success", RemoteIP: requestRemoteIP(r), Metadata: map[string]any{
				"approvalId": verification.ApprovalID, "planFileSha256": verification.FileSHA256,
				"policiesSha256": verification.PoliciesSHA256, "revisionsSha256": verification.RevisionsSHA256,
				"targetCount": verification.TargetCount, "matchedCount": verification.MatchedCount,
				"missingCount": verification.MissingCount, "allTargetsMatched": verification.AllTargetsMatched,
				"receiptSha256": verification.FileDigestSHA256, "signatureKeyId": verification.ReceiptSigningKeyID,
				"currentComplianceProven": false, "deliveryEvidenceIncluded": false,
			}}); err != nil {
			logger.Warn("record required rollout Agent evidence export event", "rollout_id", rolloutID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to record rollout Agent evidence export"})
			return
		}
		digest, err := hex.DecodeString(verification.FileDigestSHA256)
		if err != nil || len(digest) != sha256.Size {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "rollout Agent evidence digest is invalid"})
			return
		}
		w.Header().Set("Content-Type", "application/vnd.openfield.team-host-policy-rollout-agent-evidence-bundle-signed+json; version=1; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"openfield-team-host-policy-rollout-%s.agent-evidence.signed.json\"", strings.TrimPrefix(rolloutID, "policy-rollout-")))
		w.Header().Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(digest)+":")
		w.Header().Set("X-OpenField-Rollout-Id", rolloutID)
		w.Header().Set("X-OpenField-Rollout-Agent-Evidence-Key-Id", verification.ReceiptSigningKeyID)
		w.Header().Set("X-OpenField-Agent-Evidence-Matched", strconv.Itoa(verification.MatchedCount))
		w.Header().Set("X-OpenField-Agent-Evidence-Missing", strconv.Itoa(verification.MissingCount))
		w.Header().Set("X-OpenField-Evidence-Scope", "point-in-time-rollout-agent-acceptance")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

type rolloutAgentEvidenceListItem struct {
	Rollout                store.TeamHostPolicyRollout `json:"rollout"`
	AgentEvidenceAvailable bool                        `json:"agentEvidenceAvailable"`
	MatchedCount           int                         `json:"matchedCount"`
	MissingCount           int                         `json:"missingCount"`
	AllTargetsMatched      bool                        `json:"allTargetsMatched"`
}

func listTeamHostPolicyRolloutAgentEvidence(w http.ResponseWriter, r *http.Request, logger *slog.Logger, database *store.Store, signer *auditexport.Signer) {
	rollouts, err := database.ListTerminalTeamHostPolicyRollouts(r.Context())
	if err != nil {
		logger.Error("list team Host policy rollout Agent evidence", "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list rollout Agent evidence"})
		return
	}
	items := make([]rolloutAgentEvidenceListItem, 0, len(rollouts))
	for _, rollout := range rollouts {
		if rollout.Status != "applied" {
			continue
		}
		item := rolloutAgentEvidenceListItem{Rollout: rollout}
		evidence, evidenceErr := database.GetTeamHostPolicyRolloutAgentEvidence(r.Context(), rollout.ID)
		if evidenceErr == nil {
			item.AgentEvidenceAvailable = true
			for _, target := range evidence.Targets {
				if target.EvidenceStatus == "matched" {
					item.MatchedCount++
				} else {
					item.MissingCount++
				}
			}
			item.AllTargetsMatched = item.MissingCount == 0
		} else if !errors.Is(evidenceErr, store.ErrTeamHostPolicyRolloutAgentEvidenceUnavailable) {
			logger.Error("summarize team Host policy rollout Agent evidence", "rollout_id", rollout.ID, "error", evidenceErr)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list rollout Agent evidence"})
			return
		}
		items = append(items, item)
	}
	keyID := ""
	if signer != nil {
		keyID = signer.KeyID()
	}
	writeJSON(w, http.StatusOK, map[string]any{"rollouts": items, "signedEvidence": signer != nil,
		"signatureAlgorithm": auditSignatureAlgorithm(signer), "signatureKeyId": keyID,
		"evidenceScope": "point_in_time_rollout_agent_acceptance", "currentComplianceProven": false,
		"deliveryEvidenceIncluded": false})
}

func rolloutAgentEvidenceSource(instanceID string, evidence store.TeamHostPolicyRolloutAgentEvidence, observedAt time.Time) auditexport.RolloutAgentEvidenceSource {
	rollout := evidence.Rollout
	if observedAt.Before(*rollout.CompletedAt) {
		observedAt = *rollout.CompletedAt
	}
	for _, target := range evidence.Targets {
		if target.Receipt != nil && observedAt.Before(target.Receipt.RecordedAt) {
			observedAt = target.Receipt.RecordedAt
		}
	}
	source := auditexport.RolloutAgentEvidenceSource{InstanceID: instanceID, RolloutID: rollout.ID, ApprovalID: rollout.ApprovalID,
		FileSHA256: rollout.FileSHA256, PoliciesSHA256: rollout.PoliciesSHA256, RevisionsSHA256: rollout.RevisionsSHA256,
		CompletedAt: *rollout.CompletedAt, ObservedAt: observedAt, Targets: make([]auditexport.RolloutAgentEvidenceTargetSource, len(evidence.Targets))}
	for index, target := range evidence.Targets {
		item := auditexport.RolloutAgentEvidenceTargetSource{DeviceID: target.Policy.DeviceID, Enforced: target.Policy.Enforced,
			MaxTrustLease: target.Policy.MaxTrustLease, MaxSessionDuration: target.Policy.MaxSessionDuration,
			AllowedCapabilities: cloneRolloutAgentEvidenceStrings(target.Policy.AllowedCapabilities), PreviousRevision: target.PreviousRevision,
			AppliedRevision: target.AppliedRevision, Changed: target.Changed, EvidenceTiming: target.EvidenceTiming}
		if target.Receipt != nil {
			receipt := target.Receipt
			ack := protocol.TeamTrustPolicyAck{Version: receipt.PolicyVersion, DeviceID: receipt.DeviceID, Revision: receipt.Revision,
				PolicyKeyID: receipt.PolicyKeyID, PolicyExpiresAt: receipt.PolicyExpiresAt.Unix(), EffectiveMaxTrustLease: receipt.EffectiveMaxTrustLease,
				EffectiveMaxSessionDuration: receipt.EffectiveMaxSessionDuration, EffectiveCapabilities: append([]string(nil), receipt.EffectiveCapabilities...),
				State: receipt.State, AcceptedAt: receipt.AcceptedAt.Unix()}
			item.Receipt = &auditexport.AgentPolicyReceiptSource{InstanceID: instanceID, Acknowledgement: ack,
				AgentPublicKey: append([]byte(nil), receipt.AgentPublicKey...), AgentSignature: append([]byte(nil), receipt.AgentSignature...), RecordedAt: receipt.RecordedAt}
		}
		source.Targets[index] = item
	}
	return source
}

func cloneRolloutAgentEvidenceStrings(values []string) []string {
	result := make([]string, len(values))
	copy(result, values)
	return result
}
