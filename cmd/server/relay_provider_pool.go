package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

const relayProviderPoolResponseSchemaVersion = 1

type relayProviderPoolRuntime interface {
	Snapshot() providerbridge.RelayProviderPoolSnapshot
	Select(providerID string, expectedGeneration uint64) (providerbridge.RelayProviderPoolSnapshot, bool, error)
	Disable()
}

type relayProviderPoolSelectionStore interface {
	CompareAndSwapRelayProviderSelectionWithAudit(
		ctx context.Context,
		availableIDs []string,
		providerID string,
		expectedRevision int64,
		actorID, remoteIP, instanceID string,
	) (store.RelayProviderSelection, bool, error)
}

type relayProviderPoolController struct {
	mu          sync.Mutex
	logger      *slog.Logger
	manager     consoleIdentity
	runtime     relayProviderPoolRuntime
	database    relayProviderPoolSelectionStore
	providerIDs []string
	instanceID  string
}

type relayProviderPoolView struct {
	ProviderID string `json:"providerId"`
	Active     bool   `json:"active"`
}

type relayProviderPoolResponse struct {
	SchemaVersion    int                     `json:"schemaVersion"`
	ActiveProviderID string                  `json:"activeProviderId"`
	Revision         int64                   `json:"revision"`
	Providers        []relayProviderPoolView `json:"providers"`
}

type relayProviderPoolSelectionResponse struct {
	relayProviderPoolResponse
	Changed bool `json:"changed"`
}

type relayProviderPoolSelectionRequest struct {
	ProviderID       string
	ExpectedRevision int64
}

func newRelayProviderPoolController(logger *slog.Logger, manager consoleIdentity, runtime relayProviderPoolRuntime,
	database relayProviderPoolSelectionStore, providerIDs []string, instanceID string,
) *relayProviderPoolController {
	return &relayProviderPoolController{
		logger: logger, manager: manager, runtime: runtime, database: database,
		providerIDs: append([]string(nil), providerIDs...), instanceID: instanceID,
	}
}

func (controller *relayProviderPoolController) statusHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if _, allowed := requireConsoleRole(controller.manager, w, r, "owner", "admin"); !allowed {
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid Relay Provider pool request", "code": "relay_provider_pool_request_invalid",
			})
			return
		}
		controller.mu.Lock()
		defer controller.mu.Unlock()
		response, err := controller.responseLocked()
		if errors.Is(err, errRelayProviderPoolNotConfigured) {
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": "Relay Provider pool is not configured", "code": "relay_provider_pool_not_configured",
			})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "Relay Provider pool is unavailable", "code": "relay_provider_pool_unavailable",
			})
			return
		}
		writeJSON(w, http.StatusOK, response)
	}
}

func (controller *relayProviderPoolController) selectionHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		principal, allowed := requireConsoleRole(controller.manager, w, r, "owner", "admin")
		if !allowed {
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if strings.TrimSpace(r.Header.Get("Origin")) == "" || !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "origin not allowed", "code": "relay_provider_selection_origin",
			})
			return
		}
		if !secureRequest(r) && !localRequest(r) {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{
				"error": "TLS required", "code": "relay_provider_selection_tls_required",
			})
			return
		}
		if controller.manager.Enabled() && !requireRecentAuthentication(controller.manager, w, r) {
			return
		}
		if r.URL.RawQuery != "" || len(r.TransferEncoding) != 0 || r.ContentLength == 0 || r.ContentLength > 256 ||
			r.Header.Get("Content-Type") != "application/json" {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid Relay Provider selection request", "code": "relay_provider_selection_request_invalid",
			})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 256)
		input, err := decodeRelayProviderPoolSelectionRequest(r)
		if err != nil || !providerbridge.ValidRelayProviderPoolID(input.ProviderID) || input.ExpectedRevision < 1 ||
			input.ExpectedRevision > int64(providerbridge.RelayProviderPoolMaximumGeneration) {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid Relay Provider selection request", "code": "relay_provider_selection_request_invalid",
			})
			return
		}

		controller.mu.Lock()
		defer controller.mu.Unlock()
		current, err := controller.responseLocked()
		if errors.Is(err, errRelayProviderPoolNotConfigured) {
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": "Relay Provider pool is not configured", "code": "relay_provider_pool_not_configured",
			})
			return
		}
		if err != nil || controller.database == nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "Relay Provider pool is unavailable", "code": "relay_provider_pool_unavailable",
			})
			return
		}
		if !relayProviderPoolContains(current.Providers, input.ProviderID) {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "Relay Provider selection is unavailable", "code": "relay_provider_selection_unknown",
			})
			return
		}
		if input.ExpectedRevision != current.Revision {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": "Relay Provider selection changed", "code": "relay_provider_selection_conflict", "revision": current.Revision,
			})
			return
		}
		persisted, persistedChanged, err := controller.database.CompareAndSwapRelayProviderSelectionWithAudit(
			r.Context(), controller.providerIDs, input.ProviderID, input.ExpectedRevision,
			principal.UserID, requestRemoteIP(r), controller.instanceID,
		)
		if errors.Is(err, store.ErrRelayProviderSelectionConflict) {
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": "Relay Provider selection changed", "code": "relay_provider_selection_conflict",
			})
			return
		}
		if err != nil {
			if controller.logger != nil {
				controller.logger.Error("persist Relay Provider selection", "error", err)
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "unable to persist Relay Provider selection", "code": "relay_provider_selection_persistence_unavailable",
			})
			return
		}
		snapshot, runtimeChanged, err := controller.runtime.Select(input.ProviderID, uint64(input.ExpectedRevision))
		if err != nil || !validRelayProviderPoolSnapshot(snapshot) || snapshot.ActiveID != persisted.ProviderID ||
			snapshot.Generation != uint64(persisted.Revision) || runtimeChanged != persistedChanged {
			controller.runtime.Disable()
			if controller.logger != nil {
				controller.logger.Error("apply persisted Relay Provider selection", "error", err)
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "Relay Provider pool entered fail-closed state", "code": "relay_provider_selection_apply_failed",
			})
			return
		}
		response, err := relayProviderPoolResponseFromSnapshot(snapshot)
		if err != nil {
			controller.runtime.Disable()
			writeJSON(w, http.StatusInternalServerError, map[string]string{
				"error": "Relay Provider pool entered fail-closed state", "code": "relay_provider_selection_apply_failed",
			})
			return
		}
		writeJSON(w, http.StatusOK, relayProviderPoolSelectionResponse{relayProviderPoolResponse: response, Changed: runtimeChanged})
	}
}

var errRelayProviderPoolNotConfigured = errors.New("Relay Provider pool is not configured")

func (controller *relayProviderPoolController) responseLocked() (relayProviderPoolResponse, error) {
	if controller.runtime == nil || len(controller.providerIDs) == 0 {
		return relayProviderPoolResponse{}, errRelayProviderPoolNotConfigured
	}
	snapshot := controller.runtime.Snapshot()
	if len(snapshot.IDs) != len(controller.providerIDs) {
		return relayProviderPoolResponse{}, errors.New("Relay Provider pool IDs changed")
	}
	for index := range snapshot.IDs {
		if snapshot.IDs[index] != controller.providerIDs[index] {
			return relayProviderPoolResponse{}, errors.New("Relay Provider pool IDs changed")
		}
	}
	return relayProviderPoolResponseFromSnapshot(snapshot)
}

func relayProviderPoolResponseFromSnapshot(snapshot providerbridge.RelayProviderPoolSnapshot) (relayProviderPoolResponse, error) {
	if !validRelayProviderPoolSnapshot(snapshot) {
		return relayProviderPoolResponse{}, errors.New("Relay Provider pool snapshot is invalid")
	}
	providers := make([]relayProviderPoolView, 0, len(snapshot.IDs))
	for _, providerID := range snapshot.IDs {
		providers = append(providers, relayProviderPoolView{ProviderID: providerID, Active: providerID == snapshot.ActiveID})
	}
	return relayProviderPoolResponse{
		SchemaVersion: relayProviderPoolResponseSchemaVersion, ActiveProviderID: snapshot.ActiveID,
		Revision: int64(snapshot.Generation), Providers: providers,
	}, nil
}

func validRelayProviderPoolSnapshot(snapshot providerbridge.RelayProviderPoolSnapshot) bool {
	if !snapshot.Available || !providerbridge.ValidRelayProviderPoolID(snapshot.ActiveID) || snapshot.Generation < 1 ||
		snapshot.Generation > providerbridge.RelayProviderPoolMaximumGeneration || len(snapshot.IDs) < 1 ||
		len(snapshot.IDs) > providerbridge.RelayProviderPoolMaximumEntries {
		return false
	}
	previous, active := "", false
	for _, providerID := range snapshot.IDs {
		if !providerbridge.ValidRelayProviderPoolID(providerID) || providerID <= previous {
			return false
		}
		previous = providerID
		active = active || providerID == snapshot.ActiveID
	}
	return active
}

func relayProviderPoolContains(providers []relayProviderPoolView, providerID string) bool {
	for _, item := range providers {
		if item.ProviderID == providerID {
			return true
		}
	}
	return false
}

func decodeRelayProviderPoolSelectionRequest(r *http.Request) (relayProviderPoolSelectionRequest, error) {
	decoder := json.NewDecoder(r.Body)
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return relayProviderPoolSelectionRequest{}, errors.New("selection body must be an object")
	}
	var input relayProviderPoolSelectionRequest
	seenProvider, seenRevision := false, false
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return relayProviderPoolSelectionRequest{}, err
		}
		key, ok := token.(string)
		if !ok {
			return relayProviderPoolSelectionRequest{}, errors.New("selection field name is invalid")
		}
		switch key {
		case "providerId":
			if seenProvider {
				return relayProviderPoolSelectionRequest{}, errors.New("selection providerId is duplicated")
			}
			seenProvider = true
			if err := decoder.Decode(&input.ProviderID); err != nil {
				return relayProviderPoolSelectionRequest{}, err
			}
		case "expectedRevision":
			if seenRevision {
				return relayProviderPoolSelectionRequest{}, errors.New("selection expectedRevision is duplicated")
			}
			seenRevision = true
			if err := decoder.Decode(&input.ExpectedRevision); err != nil {
				return relayProviderPoolSelectionRequest{}, err
			}
		default:
			return relayProviderPoolSelectionRequest{}, errors.New("selection field is unknown")
		}
	}
	last, err := decoder.Token()
	if err != nil || last != json.Delim('}') || !seenProvider || !seenRevision {
		return relayProviderPoolSelectionRequest{}, errors.New("selection body is incomplete")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return relayProviderPoolSelectionRequest{}, errors.New("selection body contains trailing data")
	}
	return input, nil
}
