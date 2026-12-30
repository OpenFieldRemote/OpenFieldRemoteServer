package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

var errPolicyComplianceObservationUnstable = errors.New("policy state changed during observation")

func teamHostPolicyComplianceObservationHandler(logger *slog.Logger, manager consoleIdentity, database *store.Store, hub *relay.Hub, signer *auditexport.Signer) http.HandlerFunc {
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
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for policy compliance observations"})
			return
		}
		if !manager.Enabled() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy compliance observations require the multi-user account system"})
			return
		}
		download, err := parsePolicyComplianceObservationQuery(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid policy compliance observation query"})
			return
		}
		if download && signer == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signed policy compliance observations require the audit signing key", "code": "policy_compliance_observation_signing_unavailable"})
			return
		}
		if download && !requireRecentAuthentication(manager, w, r) {
			return
		}
		source, err := samplePolicyComplianceObservation(r, database, hub)
		if err != nil {
			logger.Error("sample team Host policy compliance observation", "error", err)
			if errors.Is(err, errPolicyComplianceObservationUnstable) {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "policy state changed during observation; retry", "code": "policy_compliance_observation_unstable"})
			} else {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to sample policy compliance observation"})
			}
			return
		}
		document, err := auditexport.BuildPolicyComplianceObservation(source)
		if err != nil {
			logger.Error("build team Host policy compliance observation", "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to build policy compliance observation"})
			return
		}
		if !download {
			keyID := ""
			if signer != nil {
				keyID = signer.KeyID()
			}
			writeJSON(w, http.StatusOK, map[string]any{"sampleStartedAt": document.SampleStartedAt, "observedAt": document.ObservedAt,
				"validUntil": document.ValidUntil, "summary": document.Summary, "signedObservation": signer != nil,
				"signatureAlgorithm": auditSignatureAlgorithm(signer), "signatureKeyId": keyID,
				"statuses":          []string{"matched", "awaiting_ack", "mismatch", "offline"},
				"trustedTimeProven": false, "remoteAttestationProven": false, "continuedComplianceProven": false})
			return
		}
		body, verification, err := signer.SignPolicyComplianceObservation(source)
		if err != nil {
			logger.Error("sign team Host policy compliance observation", "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to sign policy compliance observation"})
			return
		}
		current, authenticated := consolePrincipal(manager, r)
		if !authenticated || current.UserID != principal.UserID || current.Role != principal.Role {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication changed during policy compliance observation"})
			return
		}
		if !requireRecentAuthentication(manager, w, r) {
			return
		}
		if err := database.RecordAudit(r.Context(), store.AuditEvent{ActorType: "user", ActorID: principal.UserID,
			Action: "device.trust_policy.compliance_observation_export", TargetType: "device_policy", TargetID: "active_fleet",
			Outcome: "success", RemoteIP: requestRemoteIP(r), Metadata: map[string]any{
				"activeDeviceCount": verification.ActiveDeviceCount, "matchedCount": verification.MatchedCount,
				"awaitingAckCount": verification.AwaitingAckCount, "mismatchCount": verification.MismatchCount,
				"offlineCount": verification.OfflineCount, "observedAt": verification.ObservedAt,
				"validUntil": verification.ValidUntil, "observationSha256": verification.FileDigestSHA256,
				"signatureKeyId": verification.ObservationSigningKeyID, "trustedTimeProven": false,
				"remoteAttestationProven": false, "continuedComplianceProven": false,
			}}); err != nil {
			logger.Warn("record required policy compliance observation export event", "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to record policy compliance observation export"})
			return
		}
		digest, err := hex.DecodeString(verification.FileDigestSHA256)
		if err != nil || len(digest) != sha256.Size {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "policy compliance observation digest is invalid"})
			return
		}
		stamp := verification.ObservedAt.UTC().Format("20060102T150405Z")
		w.Header().Set("Content-Type", "application/vnd.openfield.team-host-policy-compliance-observation-signed+json; version=1; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"openfield-team-host-policy-compliance-%s.signed.json\"", stamp))
		w.Header().Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(digest)+":")
		w.Header().Set("X-OpenField-Policy-Compliance-Key-Id", verification.ObservationSigningKeyID)
		w.Header().Set("X-OpenField-Policy-Compliance-Matched", strconv.Itoa(verification.MatchedCount))
		w.Header().Set("X-OpenField-Policy-Compliance-Mismatch", strconv.Itoa(verification.MismatchCount))
		w.Header().Set("X-OpenField-Evidence-Scope", "sampled-current-policy-compliance")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

func parsePolicyComplianceObservationQuery(r *http.Request) (bool, error) {
	query := r.URL.Query()
	if len(query) == 0 {
		return false, nil
	}
	values, ok := query["download"]
	if len(query) != 1 || !ok || len(values) != 1 || values[0] != "1" {
		return false, fmt.Errorf("invalid query")
	}
	return true, nil
}

func samplePolicyComplianceObservation(r *http.Request, database *store.Store, hub *relay.Hub) (auditexport.PolicyComplianceObservationSource, error) {
	started := time.Now().UTC().Truncate(time.Second)
	first, err := database.DeviceTrustPolicyComplianceSnapshot(r.Context())
	if err != nil {
		return auditexport.PolicyComplianceObservationSource{}, err
	}
	current := hub.Devices()
	second, err := database.DeviceTrustPolicyComplianceSnapshot(r.Context())
	if err != nil {
		return auditexport.PolicyComplianceObservationSource{}, err
	}
	if !samePolicyComplianceSnapshots(first, second) {
		return auditexport.PolicyComplianceObservationSource{}, errPolicyComplianceObservationUnstable
	}
	observed := time.Now().UTC().Truncate(time.Second)
	instance, err := database.Instance(r.Context())
	if err != nil {
		return auditexport.PolicyComplianceObservationSource{}, err
	}
	online := make(map[string]relay.DeviceInfo, len(current))
	for _, item := range current {
		if item.Online {
			online[item.ID] = item
		}
	}
	source := auditexport.PolicyComplianceObservationSource{InstanceID: instance.ID, SampleStartedAt: started,
		ObservedAt: observed, ValidUntil: observed.Add(auditexport.MaxPolicyComplianceObservationValidity),
		Targets: make([]auditexport.PolicyComplianceObservationTargetSource, len(second))}
	for index, target := range second {
		policy := target.TeamTrustPolicy
		item := auditexport.PolicyComplianceObservationTargetSource{DeviceID: target.DeviceID, Configured: policy.Configured,
			Enforced: policy.Enforced, MaxTrustLease: policy.MaxTrustLease, MaxSessionDuration: policy.MaxSessionDuration,
			AllowedCapabilities: append([]string(nil), policy.AllowedCapabilities...), Revision: policy.Revision}
		if live, ok := online[target.DeviceID]; ok {
			item.Online = true
			if live.TeamTrustPolicyAck != nil {
				signature, err := base64.RawURLEncoding.DecodeString(live.TeamTrustPolicyAck.Signature)
				if err != nil || len(signature) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(signature) != live.TeamTrustPolicyAck.Signature {
					return auditexport.PolicyComplianceObservationSource{}, fmt.Errorf("current Agent acknowledgement signature encoding is invalid")
				}
				item.Receipt = &auditexport.AgentPolicyReceiptSource{InstanceID: instance.ID, Acknowledgement: *live.TeamTrustPolicyAck,
					AgentPublicKey: append([]byte(nil), target.AgentPublicKey...), AgentSignature: signature, RecordedAt: observed}
			}
		}
		source.Targets[index] = item
	}
	return source, nil
}

func samePolicyComplianceSnapshots(left, right []store.DeviceTrustPolicyComplianceTarget) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		a, b := left[index], right[index]
		if a.DeviceID != b.DeviceID || a.AgentKeyFingerprint != b.AgentKeyFingerprint || !bytes.Equal(a.AgentPublicKey, b.AgentPublicKey) ||
			a.TeamTrustPolicy.DeviceID != b.TeamTrustPolicy.DeviceID || a.TeamTrustPolicy.Configured != b.TeamTrustPolicy.Configured ||
			a.TeamTrustPolicy.Enforced != b.TeamTrustPolicy.Enforced || a.TeamTrustPolicy.MaxTrustLease != b.TeamTrustPolicy.MaxTrustLease ||
			a.TeamTrustPolicy.MaxSessionDuration != b.TeamTrustPolicy.MaxSessionDuration || a.TeamTrustPolicy.Revision != b.TeamTrustPolicy.Revision ||
			!samePolicyComplianceStrings(a.TeamTrustPolicy.AllowedCapabilities, b.TeamTrustPolicy.AllowedCapabilities) {
			return false
		}
	}
	return true
}

func samePolicyComplianceStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
