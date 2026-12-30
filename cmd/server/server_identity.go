package main

import (
	"net/http"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/serveridentity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

func serverIdentityHandler(signer *serveridentity.Signer, rotations *serveridentity.RotationChain, recovery *serveridentity.RecoveryCheckpoint, database *store.Store, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if signer == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error": "native Server identity is not configured", "code": "server_identity_unavailable",
			})
			return
		}
		query := r.URL.Query()
		challenges, exact := query["challenge"]
		versions, hasVersion := query["version"]
		validV1 := len(query) == 1 && !hasVersion
		validV2 := len(query) == 2 && hasVersion && len(versions) == 1 && versions[0] == "2"
		validV3 := len(query) == 2 && hasVersion && len(versions) == 1 && versions[0] == "3"
		if !exact || (!validV1 && !validV2 && !validV3) || len(challenges) != 1 || !serveridentity.ValidChallenge(challenges[0]) {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid Server identity challenge", "code": "server_identity_challenge_invalid",
			})
			return
		}
		instance, err := database.Instance(r.Context())
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error": "unable to load Server identity lineage", "code": "server_identity_lineage_unavailable",
			})
			return
		}
		scheme := "http"
		if secureRequest(r) {
			scheme = "https"
		}
		origin := scheme + "://" + r.Host
		var attestation []byte
		if validV3 {
			if recovery == nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{
					"error": "native Server identity recovery is not configured", "code": "server_identity_recovery_unavailable",
				})
				return
			}
			attestation, err = signer.SignRecoveryResponse(*recovery, origin, instance.LineageID, challenges[0], now().UTC())
		} else if validV2 {
			attestation, err = signer.SignResponse(rotations, origin, instance.LineageID, challenges[0], now().UTC())
		} else {
			attestation, err = signer.Sign(origin, instance.LineageID, challenges[0], now().UTC())
		}
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error": "unable to sign Server identity", "code": "server_identity_signing_failed",
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(attestation)
	}
}
