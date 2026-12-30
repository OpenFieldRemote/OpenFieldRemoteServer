package main

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicy"
)

type deviceTrustPolicyBatchItem struct {
	DeviceID         string                  `json:"deviceId"`
	PreviousRevision int64                   `json:"previousRevision"`
	Changed          bool                    `json:"changed"`
	TeamTrustPolicy  store.DeviceTrustPolicy `json:"teamTrustPolicy"`
	Delivery         string                  `json:"delivery"`
}

func deviceTrustPolicyBatchHandler(logger *slog.Logger, database *store.Store, hub *relay.Hub, manager consoleIdentity) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin")
		if !allowed {
			return
		}
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		if !hub.TeamTrustPolicyEnabled() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signed team trust policies are not configured"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		var input struct {
			Mode                string                               `json:"mode"`
			Targets             []store.DeviceTrustPolicyBatchTarget `json:"targets"`
			Enforced            bool                                 `json:"enforced"`
			MaxTrustLease       string                               `json:"maxTrustLease"`
			MaxSessionDuration  string                               `json:"maxSessionDuration"`
			AllowedCapabilities []string                             `json:"allowedCapabilities"`
		}
		if err := decodeJSONBody(r, &input); err != nil || (input.Mode != "preview" && input.Mode != "apply") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid device trust policy batch"})
			return
		}

		var (
			results []store.DeviceTrustPolicyBatchResult
			err     error
		)
		var ceilings []store.DevicePolicyCeilings
		if input.MaxSessionDuration != "" || input.AllowedCapabilities != nil {
			ceilings = []store.DevicePolicyCeilings{{MaxSessionDuration: input.MaxSessionDuration, AllowedCapabilities: input.AllowedCapabilities}}
		}
		if input.Mode == "preview" {
			results, err = database.PreviewDeviceTrustPolicyBatch(r.Context(), input.Targets, input.Enforced, input.MaxTrustLease, ceilings...)
		} else {
			if !requireTrustMutation(manager, w, r) {
				recordAudit(logger, database, r, store.AuditEvent{
					ActorType: "user", ActorID: principal.UserID, Action: "device.trust_policy.batch_update",
					TargetType: "device_batch", TargetID: "selected", Outcome: "denied",
					Metadata: map[string]any{"targetCount": len(input.Targets)},
				})
				return
			}
			results, err = database.UpdateDeviceTrustPolicyBatch(r.Context(), input.Targets, principal.UserID, input.Enforced, input.MaxTrustLease, ceilings...)
		}
		if err != nil {
			switch {
			case errors.Is(err, store.ErrDeviceTrustPolicyConflict):
				writeJSON(w, http.StatusConflict, map[string]string{"error": "one or more device policy revisions changed; refresh and preview again"})
			case errors.Is(err, store.ErrNotFound):
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "one or more active devices were not found"})
			case errors.Is(err, store.ErrDeviceTrustPolicy):
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "device trust policy batch is invalid"})
			default:
				logger.Error("update device trust policy batch", "mode", input.Mode, "error", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to process device trust policy batch"})
			}
			return
		}

		items := make([]deviceTrustPolicyBatchItem, 0, len(results))
		changedCount := 0
		deliveries := map[string]int{}
		for _, result := range results {
			delivery := "not_attempted"
			if result.Changed {
				changedCount++
			}
			if input.Mode == "apply" {
				delivery = "unchanged"
				if result.Changed {
					delivery = "pushed"
					if err := hub.PushTeamTrustPolicy(r.Context(), result.DeviceID); errors.Is(err, relay.ErrDeviceOffline) {
						delivery = "next_connect"
					} else if err != nil {
						delivery = "retrying"
						logger.Warn("push batch signed team trust policy", "device", result.DeviceID, "revision", result.TeamTrustPolicy.Revision, "error", err)
					}
				}
				recordAudit(logger, database, r, store.AuditEvent{
					ActorType: "user", ActorID: principal.UserID, Action: "device.trust_policy.update",
					TargetType: "device", TargetID: result.DeviceID, Outcome: "success",
					Metadata: map[string]any{
						"batch": true, "enforced": result.TeamTrustPolicy.Enforced,
						"maxTrustLease":       result.TeamTrustPolicy.MaxTrustLease,
						"maxSessionDuration":  result.TeamTrustPolicy.MaxSessionDuration,
						"allowedCapabilities": result.TeamTrustPolicy.AllowedCapabilities,
						"revision":            result.TeamTrustPolicy.Revision, "changed": result.Changed, "delivery": delivery,
					},
				})
			}
			deliveries[delivery]++
			items = append(items, deviceTrustPolicyBatchItem{
				DeviceID: result.DeviceID, PreviousRevision: result.PreviousRevision,
				Changed: result.Changed, TeamTrustPolicy: result.TeamTrustPolicy, Delivery: delivery,
			})
		}
		if input.Mode == "apply" {
			recordAudit(logger, database, r, store.AuditEvent{
				ActorType: "user", ActorID: principal.UserID, Action: "device.trust_policy.batch_update",
				TargetType: "device_batch", TargetID: "selected", Outcome: "success",
				Metadata: map[string]any{
					"targetCount": len(results), "changedCount": changedCount,
					"enforced": input.Enforced, "maxTrustLease": input.MaxTrustLease,
					"maxSessionDuration": input.MaxSessionDuration, "allowedCapabilities": input.AllowedCapabilities,
					"deliveries": deliveries,
				},
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"mode": input.Mode, "targetCount": len(results), "changedCount": changedCount,
			"deliveries": deliveries, "results": items,
		})
	}
}

type teamPolicyKeyProbeBatchItem struct {
	DeviceID string `json:"deviceId"`
	Revision int64  `json:"revision"`
	Delivery string `json:"delivery"`
}

// teamPolicyKeyProbeBatchHandler snapshots and signs the whole exact-revision
// plan before attempting any delivery. The later network phase is deliberately
// per-device and non-atomic: offline probes are not queued and failures do not
// roll back probes already pushed to another Agent.
func teamPolicyKeyProbeBatchHandler(logger *slog.Logger, database *store.Store, hub *relay.Hub, manager consoleIdentity, rotation teamPolicyRotationConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin")
		if !allowed {
			return
		}
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		if !hub.TeamTrustPolicyEnabled() || rotation.nextSigner == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "next team policy signer probe is not configured"})
			return
		}
		if !requireTrustMutation(manager, w, r) {
			recordAudit(logger, database, r, store.AuditEvent{
				ActorType: "user", ActorID: principal.UserID, Action: "device.trust_policy.key_probe_batch",
				TargetType: "device_batch", TargetID: "selected", Outcome: "denied",
			})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		var input struct {
			Targets []store.DeviceTrustPolicyBatchTarget `json:"targets"`
		}
		if err := decodeJSONBody(r, &input); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid team policy key probe batch"})
			return
		}
		policies, err := database.DeviceTrustPolicyBatchSnapshot(r.Context(), input.Targets)
		if err != nil {
			switch {
			case errors.Is(err, store.ErrDeviceTrustPolicyConflict):
				writeJSON(w, http.StatusConflict, map[string]string{"error": "one or more device policy revisions changed; refresh before probing"})
			case errors.Is(err, store.ErrNotFound):
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "one or more active devices were not found"})
			case errors.Is(err, store.ErrDeviceTrustPolicy):
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "team policy key probe batch is invalid"})
			default:
				logger.Error("snapshot team policy key probe batch", "error", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to prepare team policy key probe batch"})
			}
			return
		}
		ttl := rotation.ttl
		if ttl == 0 {
			ttl = teampolicy.DefaultPolicyTTL
		}
		type preparedProbe struct {
			policy   store.DeviceTrustPolicy
			snapshot protocol.TeamTrustPolicy
		}
		prepared := make([]preparedProbe, 0, len(policies))
		now := time.Now().UTC()
		for _, policy := range policies {
			snapshot, err := rotation.nextSigner.Sign(policy.DeviceID, policy.Revision, policy.Enforced, policy.MaxTrustLease, now, ttl, teampolicy.HostCeilings{
				MaxSessionDuration: policy.MaxSessionDuration, AllowedCapabilities: policy.AllowedCapabilities,
			})
			if err != nil {
				logger.Error("sign team policy key probe batch", "device", policy.DeviceID, "revision", policy.Revision, "error", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to sign team policy key probe batch"})
				return
			}
			prepared = append(prepared, preparedProbe{policy: policy, snapshot: snapshot})
		}
		push := rotation.push
		if push == nil {
			push = hub.PushTeamTrustPolicySnapshot
		}
		counts := map[string]int{"pushed": 0, "offline": 0, "failed": 0}
		results := make([]teamPolicyKeyProbeBatchItem, 0, len(prepared))
		for _, probe := range prepared {
			delivery, outcome := "pushed", "success"
			if err := push(probe.policy.DeviceID, &probe.snapshot); errors.Is(err, relay.ErrDeviceOffline) {
				delivery, outcome = "offline", "denied"
			} else if err != nil {
				delivery, outcome = "failed", "denied"
				logger.Warn("deliver team policy key probe batch", "device", probe.policy.DeviceID, "revision", probe.policy.Revision, "error", err)
			}
			counts[delivery]++
			results = append(results, teamPolicyKeyProbeBatchItem{
				DeviceID: probe.policy.DeviceID, Revision: probe.policy.Revision, Delivery: delivery,
			})
			recordAudit(logger, database, r, store.AuditEvent{
				ActorType: "user", ActorID: principal.UserID, Action: "device.trust_policy.key_probe",
				TargetType: "device", TargetID: probe.policy.DeviceID, Outcome: outcome,
				Metadata: map[string]any{"batch": true, "revision": probe.policy.Revision, "delivery": delivery},
			})
		}
		recordAudit(logger, database, r, store.AuditEvent{
			ActorType: "user", ActorID: principal.UserID, Action: "device.trust_policy.key_probe_batch",
			TargetType: "device_batch", TargetID: "selected", Outcome: "success",
			Metadata: map[string]any{
				"targetCount": len(prepared), "pushedCount": counts["pushed"],
				"offlineCount": counts["offline"], "failedCount": counts["failed"],
			},
		})
		writeJSON(w, http.StatusAccepted, map[string]any{
			"targetCount": len(prepared), "pushedCount": counts["pushed"],
			"offlineCount": counts["offline"], "failedCount": counts["failed"], "results": results,
		})
	}
}
