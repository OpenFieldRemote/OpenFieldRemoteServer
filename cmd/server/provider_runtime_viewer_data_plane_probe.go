package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turncheck"
)

const (
	relayRuntimeViewerDataPlaneProbeSchemaVersion   = 1
	relayRuntimeViewerDataPlaneProbeMinimumInterval = 5 * time.Minute
	relayRuntimeViewerDataPlaneProbeTimeout         = turncheck.DefaultTimeout
	relayRuntimeViewerDataPlaneReceiptTTL           = 35 * time.Second
	relayRuntimeViewerDataPlaneMaximumPending       = 64
)

var (
	errViewerDataPlaneProbeBusy     = errors.New("Viewer data-plane probe is busy")
	errViewerDataPlaneProbeNotFound = errors.New("Viewer data-plane probe is unavailable")
)

type viewerDataPlaneProbeAudit func(r *http.Request, action, outcome string, metadata map[string]any) error

type viewerDataPlaneProbeRequest struct {
	Action  string
	ProbeID string
	Outcome string
	Stage   string
}

type viewerDataPlaneProbePreparation struct {
	SchemaVersion   int                  `json:"schemaVersion"`
	ProbeID         string               `json:"probeId"`
	Deadline        int64                `json:"deadline"`
	TimeoutSeconds  int                  `json:"timeoutSeconds"`
	OffererServers  []protocol.ICEServer `json:"offererServers"`
	AnswererServers []protocol.ICEServer `json:"answererServers"`
}

type viewerDataPlaneProbeResult struct {
	SchemaVersion int    `json:"schemaVersion"`
	Vantage       string `json:"vantage"`
	Outcome       string `json:"outcome"`
	Stage         string `json:"stage"`
}

type pendingViewerDataPlaneProbe struct {
	binding   [sha256.Size]byte
	expiresAt time.Time
	finish    func()
	timer     *time.Timer
}

type viewerDataPlaneProbeStore struct {
	mu      sync.Mutex
	entries map[[sha256.Size]byte]*pendingViewerDataPlaneProbe
	now     func() time.Time
}

func newViewerDataPlaneProbeStore() *viewerDataPlaneProbeStore {
	return &viewerDataPlaneProbeStore{entries: make(map[[sha256.Size]byte]*pendingViewerDataPlaneProbe), now: time.Now}
}

func viewerDataPlaneProbeBinding(principal identity.Principal, r *http.Request) [sha256.Size]byte {
	return sha256.Sum256([]byte(principal.UserID + "\x00" + consoleSessionToken(r) + "\x00" + requestRemoteIP(r)))
}

func (store *viewerDataPlaneProbeStore) reserve(binding [sha256.Size]byte, expiresAt time.Time, finish func()) (string, error) {
	if store == nil || finish == nil || expiresAt.IsZero() {
		return "", errViewerDataPlaneProbeBusy
	}
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	probeID := base64.RawURLEncoding.EncodeToString(value)
	key := sha256.Sum256([]byte(probeID))
	entry := &pendingViewerDataPlaneProbe{binding: binding, expiresAt: expiresAt, finish: finish}
	duration := time.Until(expiresAt)
	if store.now != nil {
		duration = expiresAt.Sub(store.now())
	}
	if duration < time.Millisecond {
		duration = time.Millisecond
	}

	store.mu.Lock()
	if store.entries == nil {
		store.entries = make(map[[sha256.Size]byte]*pendingViewerDataPlaneProbe)
	}
	if len(store.entries) >= relayRuntimeViewerDataPlaneMaximumPending {
		store.mu.Unlock()
		return "", errViewerDataPlaneProbeBusy
	}
	for _, existing := range store.entries {
		if subtle.ConstantTimeCompare(existing.binding[:], binding[:]) == 1 {
			store.mu.Unlock()
			return "", errViewerDataPlaneProbeBusy
		}
	}
	store.entries[key] = entry
	entry.timer = time.AfterFunc(duration, func() { store.expire(key, entry) })
	store.mu.Unlock()
	return probeID, nil
}

func (store *viewerDataPlaneProbeStore) expire(key [sha256.Size]byte, expected *pendingViewerDataPlaneProbe) {
	if store == nil {
		return
	}
	var finish func()
	store.mu.Lock()
	if store.entries[key] == expected {
		delete(store.entries, key)
		finish = expected.finish
	}
	store.mu.Unlock()
	if finish != nil {
		finish()
	}
}

func (store *viewerDataPlaneProbeStore) cancel(probeID string, binding [sha256.Size]byte) {
	entry, ok := store.take(probeID, binding, false)
	if ok && entry.finish != nil {
		entry.finish()
	}
}

func (store *viewerDataPlaneProbeStore) claim(probeID string, binding [sha256.Size]byte) (func(), error) {
	entry, ok := store.take(probeID, binding, true)
	if !ok {
		return nil, errViewerDataPlaneProbeNotFound
	}
	return entry.finish, nil
}

func (store *viewerDataPlaneProbeStore) take(probeID string, binding [sha256.Size]byte, enforceExpiry bool) (*pendingViewerDataPlaneProbe, bool) {
	key, valid := viewerDataPlaneProbeKey(probeID)
	if store == nil || !valid {
		return nil, false
	}
	store.mu.Lock()
	entry := store.entries[key]
	now := time.Now()
	if store.now != nil {
		now = store.now()
	}
	if entry == nil || subtle.ConstantTimeCompare(entry.binding[:], binding[:]) != 1 {
		store.mu.Unlock()
		return nil, false
	}
	if enforceExpiry && !now.Before(entry.expiresAt) {
		delete(store.entries, key)
		if entry.timer != nil {
			entry.timer.Stop()
		}
		store.mu.Unlock()
		if entry.finish != nil {
			entry.finish()
		}
		return nil, false
	}
	delete(store.entries, key)
	if entry.timer != nil {
		entry.timer.Stop()
	}
	store.mu.Unlock()
	return entry, true
}

func viewerDataPlaneProbeKey(probeID string) ([sha256.Size]byte, bool) {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(probeID)
	if err != nil || len(decoded) != 16 || base64.RawURLEncoding.EncodeToString(decoded) != probeID {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256([]byte(probeID)), true
}

func relayRuntimeViewerDataPlaneProbeHandler(manager consoleIdentity, runtime relayRuntimeAgentDataPlaneProvider,
	store *viewerDataPlaneProbeStore, audit viewerDataPlaneProbeAudit, gate *relayRuntimeProbeGate,
) http.HandlerFunc {
	if store == nil {
		store = newViewerDataPlaneProbeStore()
	}
	if gate == nil {
		gate = &relayRuntimeProbeGate{}
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin")
		if !allowed {
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if strings.TrimSpace(r.Header.Get("Origin")) == "" || !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed", "code": "relay_runtime_viewer_data_plane_probe_origin"})
			return
		}
		if !secureRequest(r) && !localRequest(r) {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS required", "code": "relay_runtime_viewer_data_plane_probe_tls_required"})
			return
		}
		if manager.Enabled() && !requireRecentAuthentication(manager, w, r) {
			return
		}
		if r.URL.RawQuery != "" || len(r.TransferEncoding) != 0 || r.ContentLength <= 0 || r.ContentLength > 512 ||
			r.Header.Get("Content-Type") != "application/json" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Viewer data-plane probe request", "code": "relay_runtime_viewer_data_plane_probe_request_invalid"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 512)
		input, err := decodeViewerDataPlaneProbeRequest(r)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Viewer data-plane probe request", "code": "relay_runtime_viewer_data_plane_probe_request_invalid"})
			return
		}
		binding := viewerDataPlaneProbeBinding(principal, r)
		switch input.Action {
		case "prepare":
			prepareViewerDataPlaneProbe(w, r, runtime, store, audit, gate, binding)
		case "complete":
			completeViewerDataPlaneProbe(w, r, store, audit, binding, input)
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Viewer data-plane probe request", "code": "relay_runtime_viewer_data_plane_probe_request_invalid"})
		}
	}
}

func prepareViewerDataPlaneProbe(w http.ResponseWriter, r *http.Request, runtime relayRuntimeAgentDataPlaneProvider,
	store *viewerDataPlaneProbeStore, audit viewerDataPlaneProbeAudit, gate *relayRuntimeProbeGate, binding [sha256.Size]byte,
) {
	if runtime == nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "Viewer data-plane probe is not configured", "code": "relay_runtime_viewer_data_plane_probe_not_configured"})
		return
	}
	status := runtime.RuntimeStatus()
	if providerbridge.ValidateRelayRuntimeStatus(status) != nil || !status.Configured {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to validate Viewer data-plane probe", "code": "relay_runtime_viewer_data_plane_probe_unavailable"})
		return
	}
	finish, retryAfter, accepted := gate.beginKind("viewer_data_plane", relayRuntimeViewerDataPlaneProbeMinimumInterval)
	if !accepted {
		w.Header().Set("Retry-After", strconv.FormatInt(retryAfter, 10))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Viewer data-plane probe is rate limited", "code": "relay_runtime_viewer_data_plane_probe_rate_limited"})
		return
	}
	var offerer, answerer turncheck.CredentialSnapshot
	issue := func(issuer providerbridge.EndpointICEIssuer) error {
		var issueErr error
		offerer, answerer, issueErr = turncheck.IssuePair(turncheck.EndpointIssuer(issuer), relayRuntimeViewerDataPlaneProbeTimeout)
		return issueErr
	}
	var issueErr error
	if exclusive, ok := runtime.(relayRuntimeAgentDataPlaneExclusiveProvider); ok {
		issueErr = exclusive.WithActiveEndpointIssuer(issue)
	} else {
		issueErr = issue(runtime.ForEndpoint)
	}
	if issueErr != nil {
		finish()
		if audit != nil {
			if err := audit(r, "provider.relay_viewer_data_plane_probe_prepare", "failed", map[string]any{"vantage": "viewer", "stage": "credentials"}); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to persist Viewer data-plane probe preparation", "code": "relay_runtime_viewer_data_plane_probe_audit_unavailable"})
				return
			}
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unable to prepare Viewer data-plane probe", "code": "relay_runtime_viewer_data_plane_probe_credentials"})
		return
	}
	now := time.Now().UTC()
	probeID, err := store.reserve(binding, now.Add(relayRuntimeViewerDataPlaneReceiptTTL), finish)
	if err != nil {
		finish()
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Viewer data-plane probe is busy", "code": "relay_runtime_viewer_data_plane_probe_busy"})
		return
	}
	if audit != nil {
		if err := audit(r, "provider.relay_viewer_data_plane_probe_prepare", "success", map[string]any{"vantage": "viewer", "state": "prepared"}); err != nil {
			store.cancel(probeID, binding)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to persist Viewer data-plane probe preparation", "code": "relay_runtime_viewer_data_plane_probe_audit_unavailable"})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"schemaVersion": relayRuntimeViewerDataPlaneProbeSchemaVersion,
		"preparation": viewerDataPlaneProbePreparation{
			SchemaVersion: relayRuntimeViewerDataPlaneProbeSchemaVersion, ProbeID: probeID,
			Deadline: now.Add(relayRuntimeViewerDataPlaneProbeTimeout).Unix(), TimeoutSeconds: int(relayRuntimeViewerDataPlaneProbeTimeout / time.Second),
			OffererServers: offerer.Servers, AnswererServers: answerer.Servers,
		},
	})
}

func completeViewerDataPlaneProbe(w http.ResponseWriter, r *http.Request, store *viewerDataPlaneProbeStore,
	audit viewerDataPlaneProbeAudit, binding [sha256.Size]byte, input viewerDataPlaneProbeRequest,
) {
	if !validViewerDataPlaneProbeResult(input.Outcome, input.Stage) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Viewer data-plane probe result", "code": "relay_runtime_viewer_data_plane_probe_result_invalid"})
		return
	}
	finish, err := store.claim(input.ProbeID, binding)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "Viewer data-plane probe receipt is unavailable", "code": "relay_runtime_viewer_data_plane_probe_receipt_unavailable"})
		return
	}
	if finish != nil {
		defer finish()
	}
	auditOutcome := "failed"
	if input.Outcome == "passed" {
		auditOutcome = "success"
	} else if input.Outcome == "suppressed" {
		auditOutcome = "suppressed"
	}
	if audit != nil {
		if err := audit(r, "provider.relay_viewer_data_plane_probe", auditOutcome, map[string]any{
			"vantage": "viewer", "outcome": input.Outcome, "stage": input.Stage,
		}); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to persist Viewer data-plane probe result", "code": "relay_runtime_viewer_data_plane_probe_audit_unavailable"})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"schemaVersion": relayRuntimeViewerDataPlaneProbeSchemaVersion,
		"probe":         viewerDataPlaneProbeResult{SchemaVersion: relayRuntimeViewerDataPlaneProbeSchemaVersion, Vantage: "viewer", Outcome: input.Outcome, Stage: input.Stage},
	})
}

func validViewerDataPlaneProbeResult(outcome, stage string) bool {
	switch outcome {
	case "passed":
		return stage == "complete"
	case "failed":
		return stage == "credentials" || stage == "allocation" || stage == "echo"
	case "suppressed":
		return stage == "unsupported" || stage == "busy"
	default:
		return false
	}
}

func decodeViewerDataPlaneProbeRequest(r *http.Request) (viewerDataPlaneProbeRequest, error) {
	decoder := json.NewDecoder(r.Body)
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return viewerDataPlaneProbeRequest{}, errors.New("Viewer data-plane probe body must be an object")
	}
	var input viewerDataPlaneProbeRequest
	seen := make(map[string]bool, 4)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return viewerDataPlaneProbeRequest{}, err
		}
		key, ok := token.(string)
		if !ok || seen[key] {
			return viewerDataPlaneProbeRequest{}, errors.New("Viewer data-plane probe field is invalid")
		}
		seen[key] = true
		switch key {
		case "action":
			err = decoder.Decode(&input.Action)
		case "probeId":
			err = decoder.Decode(&input.ProbeID)
		case "outcome":
			err = decoder.Decode(&input.Outcome)
		case "stage":
			err = decoder.Decode(&input.Stage)
		default:
			return viewerDataPlaneProbeRequest{}, errors.New("Viewer data-plane probe field is unknown")
		}
		if err != nil {
			return viewerDataPlaneProbeRequest{}, err
		}
	}
	last, err := decoder.Token()
	if err != nil || last != json.Delim('}') {
		return viewerDataPlaneProbeRequest{}, errors.New("Viewer data-plane probe body is incomplete")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return viewerDataPlaneProbeRequest{}, errors.New("Viewer data-plane probe body contains trailing data")
	}
	if input.Action == "prepare" {
		if len(seen) != 1 || !seen["action"] || input.ProbeID != "" || input.Outcome != "" || input.Stage != "" {
			return viewerDataPlaneProbeRequest{}, errors.New("Viewer data-plane probe preparation is invalid")
		}
		return input, nil
	}
	if input.Action != "complete" || len(seen) != 4 || !seen["action"] || !seen["probeId"] || !seen["outcome"] || !seen["stage"] {
		return viewerDataPlaneProbeRequest{}, errors.New("Viewer data-plane probe completion is invalid")
	}
	if _, valid := viewerDataPlaneProbeKey(input.ProbeID); !valid {
		return viewerDataPlaneProbeRequest{}, errors.New("Viewer data-plane probe ID is invalid")
	}
	return input, nil
}
