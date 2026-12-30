package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func agentTeamHostPolicyAcceptanceReceiptHandler(logger *slog.Logger, manager consoleIdentity, database *store.Store, signer *auditexport.Signer) http.HandlerFunc {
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
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for Agent policy receipts"})
			return
		}
		if !manager.Enabled() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Agent policy receipts require the multi-user account system"})
			return
		}
		if signer == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signed Agent policy receipts require the audit signing key", "code": "agent_policy_receipt_signing_unavailable"})
			return
		}
		if !requireRecentAuthentication(manager, w, r) {
			return
		}
		deviceID, policyKeyID, revision, err := parseAgentPolicyReceiptQuery(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Agent policy receipt query"})
			return
		}
		receipts, err := database.ListDeviceTrustPolicyReceipts(r.Context(), deviceID, 32)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "Agent policy receipt not found"})
			return
		}
		var receipt *store.DeviceTrustPolicyReceipt
		for i := range receipts {
			if receipts[i].PolicyKeyID == policyKeyID && receipts[i].Revision == revision {
				receipt = &receipts[i]
				break
			}
		}
		if receipt == nil || !receipt.PortableEvidenceAvailable {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "portable Agent policy receipt not found"})
			return
		}
		instance, err := database.Instance(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to load Agent policy receipt instance"})
			return
		}
		ack := protocol.TeamTrustPolicyAck{Version: receipt.PolicyVersion, DeviceID: receipt.DeviceID, Revision: receipt.Revision,
			PolicyKeyID: receipt.PolicyKeyID, PolicyExpiresAt: receipt.PolicyExpiresAt.Unix(), EffectiveMaxTrustLease: receipt.EffectiveMaxTrustLease,
			EffectiveMaxSessionDuration: receipt.EffectiveMaxSessionDuration, EffectiveCapabilities: append([]string(nil), receipt.EffectiveCapabilities...),
			State: receipt.State, AcceptedAt: receipt.AcceptedAt.Unix()}
		body, verification, err := signer.SignAgentPolicyReceipt(auditexport.AgentPolicyReceiptSource{InstanceID: instance.ID,
			Acknowledgement: ack, AgentPublicKey: receipt.AgentPublicKey, AgentSignature: receipt.AgentSignature, RecordedAt: receipt.RecordedAt})
		if err != nil {
			logger.Error("sign Agent policy receipt", "device", deviceID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to sign Agent policy receipt"})
			return
		}
		current, authenticated := consolePrincipal(manager, r)
		if !authenticated || current.UserID != principal.UserID || current.Role != principal.Role {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication changed during Agent policy receipt export"})
			return
		}
		if !requireRecentAuthentication(manager, w, r) {
			return
		}
		if err := database.RecordAudit(r.Context(), store.AuditEvent{ActorType: "user", ActorID: principal.UserID,
			Action: "device.trust_policy.agent_receipt_export", TargetType: "device", TargetID: deviceID, Outcome: "success", RemoteIP: requestRemoteIP(r),
			Metadata: map[string]any{"revision": receipt.Revision, "policyKeyId": receipt.PolicyKeyID,
				"receiptSha256": verification.FileDigestSHA256, "signatureKeyId": verification.ReceiptSigningKeyID,
				"agentSignatureVerified": true, "currentComplianceProven": false}}); err != nil {
			logger.Warn("record required Agent policy receipt export event", "device", deviceID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to record Agent policy receipt export"})
			return
		}
		digest, err := hex.DecodeString(verification.FileDigestSHA256)
		if err != nil || len(digest) != sha256.Size {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Agent policy receipt digest is invalid"})
			return
		}
		w.Header().Set("Content-Type", "application/vnd.openfield.agent-team-host-policy-acceptance-receipt-signed+json; version=1; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"openfield-agent-policy-acceptance-%d.receipt.signed.json\"", receipt.Revision))
		w.Header().Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(digest)+":")
		w.Header().Set("X-OpenField-Agent-Policy-Receipt-Key-Id", verification.ReceiptSigningKeyID)
		w.Header().Set("X-OpenField-Agent-Key-Fingerprint", verification.AgentKeyFingerprint)
		w.Header().Set("X-OpenField-Evidence-Scope", "point-in-time-agent-policy-acceptance")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

func parseAgentPolicyReceiptQuery(r *http.Request) (string, string, int64, error) {
	values := r.URL.Query()
	deviceIDs, deviceOK := values["deviceId"]
	keyIDs, keyOK := values["policyKeyId"]
	revisions, revisionOK := values["revision"]
	if len(values) != 3 || !deviceOK || !keyOK || !revisionOK || len(deviceIDs) != 1 || len(keyIDs) != 1 || len(revisions) != 1 ||
		strings.TrimSpace(deviceIDs[0]) == "" || strings.TrimSpace(keyIDs[0]) == "" {
		return "", "", 0, fmt.Errorf("deviceId, policyKeyId and revision are required")
	}
	revision, err := strconv.ParseInt(revisions[0], 10, 64)
	if err != nil || revision < 1 || strconv.FormatInt(revision, 10) != revisions[0] {
		return "", "", 0, fmt.Errorf("revision is invalid")
	}
	return deviceIDs[0], keyIDs[0], revision, nil
}
