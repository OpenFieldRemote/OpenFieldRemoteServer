package main

import (
	"context"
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

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turncheck"
)

const (
	relayRuntimeViewerMonitorSchemaVersion = 1
	viewerMonitorConsentTTL                = 8 * time.Hour
	viewerMonitorMaximumConsents           = 64
	viewerMonitorMaximumPending            = 64
)

type relayRuntimeViewerMonitorStore interface {
	ReserveRelayViewerMonitorSample(context.Context, int64, store.RelayMonitorConfig) (string, error)
	CompleteRelayViewerMonitorSample(context.Context, string, string, string) error
	RelayViewerMonitorSnapshot(context.Context, int64, store.RelayMonitorConfig, int) (store.RelayViewerMonitorSnapshot, error)
}

type viewerMonitorConsent struct {
	binding   [sha256.Size]byte
	expiresAt time.Time
}

type viewerMonitorConsentStore struct {
	mu      sync.Mutex
	entries map[[sha256.Size]byte]viewerMonitorConsent
	now     func() time.Time
}

func newViewerMonitorConsentStore() *viewerMonitorConsentStore {
	return &viewerMonitorConsentStore{entries: make(map[[sha256.Size]byte]viewerMonitorConsent), now: time.Now}
}

func canonicalViewerMonitorToken(value string) ([sha256.Size]byte, bool) {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256(decoded), true
}

func (s *viewerMonitorConsentStore) clock() time.Time {
	if s != nil && s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

func (s *viewerMonitorConsentStore) issue(binding [sha256.Size]byte) (string, time.Time, error) {
	if s == nil {
		return "", time.Time{}, errors.New("Viewer monitoring consent store is unavailable")
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256(raw)
	now := s.clock()
	expiresAt := now.Add(viewerMonitorConsentTTL)
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, entry := range s.entries {
		if !now.Before(entry.expiresAt) || subtle.ConstantTimeCompare(entry.binding[:], binding[:]) == 1 {
			delete(s.entries, key)
		}
	}
	if len(s.entries) >= viewerMonitorMaximumConsents {
		return "", time.Time{}, errors.New("Viewer monitoring consent capacity reached")
	}
	s.entries[digest] = viewerMonitorConsent{binding: binding, expiresAt: expiresAt}
	return token, expiresAt, nil
}

func (s *viewerMonitorConsentStore) valid(token string, binding [sha256.Size]byte) bool {
	digest, ok := canonicalViewerMonitorToken(token)
	if s == nil || !ok {
		return false
	}
	now := s.clock()
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, exists := s.entries[digest]
	if !exists || !now.Before(entry.expiresAt) || subtle.ConstantTimeCompare(entry.binding[:], binding[:]) != 1 {
		if exists && !now.Before(entry.expiresAt) {
			delete(s.entries, digest)
		}
		return false
	}
	return true
}

func (s *viewerMonitorConsentStore) revoke(token string, binding [sha256.Size]byte) bool {
	digest, ok := canonicalViewerMonitorToken(token)
	if s == nil || !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, exists := s.entries[digest]
	if !exists || subtle.ConstantTimeCompare(entry.binding[:], binding[:]) != 1 {
		return false
	}
	delete(s.entries, digest)
	return true
}

type pendingViewerMonitorProbe struct {
	binding     [sha256.Size]byte
	tokenDigest [sha256.Size]byte
	sampleID    string
	expiresAt   time.Time
	onExpire    func(string)
	timer       *time.Timer
}

type viewerMonitorProbeStore struct {
	mu      sync.Mutex
	entries map[[sha256.Size]byte]*pendingViewerMonitorProbe
	now     func() time.Time
}

func newViewerMonitorProbeStore() *viewerMonitorProbeStore {
	return &viewerMonitorProbeStore{entries: make(map[[sha256.Size]byte]*pendingViewerMonitorProbe), now: time.Now}
}

func (s *viewerMonitorProbeStore) clock() time.Time {
	if s != nil && s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

func (s *viewerMonitorProbeStore) reserve(binding, tokenDigest [sha256.Size]byte, sampleID string, expiresAt time.Time, onExpire func(string)) (string, error) {
	if s == nil || sampleID == "" || onExpire == nil || !expiresAt.After(s.clock()) {
		return "", errors.New("Viewer monitoring probe reservation is invalid")
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	probeID := base64.RawURLEncoding.EncodeToString(raw)
	key := sha256.Sum256([]byte(probeID))
	entry := &pendingViewerMonitorProbe{binding: binding, tokenDigest: tokenDigest, sampleID: sampleID, expiresAt: expiresAt, onExpire: onExpire}
	s.mu.Lock()
	if len(s.entries) >= viewerMonitorMaximumPending {
		s.mu.Unlock()
		return "", errors.New("Viewer monitoring probe capacity reached")
	}
	for _, existing := range s.entries {
		if subtle.ConstantTimeCompare(existing.tokenDigest[:], tokenDigest[:]) == 1 {
			s.mu.Unlock()
			return "", errors.New("Viewer monitoring probe is busy")
		}
	}
	s.entries[key] = entry
	duration := expiresAt.Sub(s.clock())
	if duration < time.Millisecond {
		duration = time.Millisecond
	}
	entry.timer = time.AfterFunc(duration, func() { s.expire(key, entry) })
	s.mu.Unlock()
	return probeID, nil
}

func (s *viewerMonitorProbeStore) expire(key [sha256.Size]byte, expected *pendingViewerMonitorProbe) {
	if s == nil {
		return
	}
	var sampleID string
	var callback func(string)
	s.mu.Lock()
	if s.entries[key] == expected {
		delete(s.entries, key)
		sampleID = expected.sampleID
		callback = expected.onExpire
	}
	s.mu.Unlock()
	if callback != nil {
		callback(sampleID)
	}
}

func (s *viewerMonitorProbeStore) claim(probeID, token string, binding [sha256.Size]byte) (string, error) {
	key, valid := viewerDataPlaneProbeKey(probeID)
	tokenDigest, tokenValid := canonicalViewerMonitorToken(token)
	if s == nil || !valid || !tokenValid {
		return "", errViewerDataPlaneProbeNotFound
	}
	s.mu.Lock()
	entry := s.entries[key]
	now := s.clock()
	if entry == nil || !now.Before(entry.expiresAt) || subtle.ConstantTimeCompare(entry.binding[:], binding[:]) != 1 ||
		subtle.ConstantTimeCompare(entry.tokenDigest[:], tokenDigest[:]) != 1 {
		s.mu.Unlock()
		return "", errViewerDataPlaneProbeNotFound
	}
	delete(s.entries, key)
	if entry.timer != nil {
		entry.timer.Stop()
	}
	s.mu.Unlock()
	return entry.sampleID, nil
}

type viewerMonitorRequest struct {
	Action       string
	ConsentToken string
	ProbeID      string
	Outcome      string
	Stage        string
}

type viewerMonitorConsentResponse struct {
	SchemaVersion int    `json:"schemaVersion"`
	ConsentToken  string `json:"consentToken"`
	ExpiresAt     int64  `json:"expiresAt"`
}

type relayRuntimeViewerMonitorResponse struct {
	SchemaVersion   int                              `json:"schemaVersion"`
	Configured      bool                             `json:"configured"`
	Vantage         string                           `json:"vantage"`
	IntervalSeconds int64                            `json:"intervalSeconds"`
	DailyBudget     int64                            `json:"dailyBudget"`
	SourceRevision  int64                            `json:"sourceRevision"`
	BudgetUsed24H   int64                            `json:"budgetUsed24h"`
	Windows         []store.RelayViewerMonitorWindow `json:"windows"`
	Events          []store.RelayMonitorEvent        `json:"events"`
}

func relayRuntimeViewerMonitorHandler(manager consoleIdentity, runtime relayRuntimeSource, database relayRuntimeViewerMonitorStore,
	config store.RelayMonitorConfig, configured bool,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		_, allowed := requireConsoleRole(manager, w, r, "owner", "admin")
		if !allowed {
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Viewer Relay monitoring request", "code": "relay_runtime_viewer_monitor_request_invalid"})
			return
		}
		response := relayRuntimeViewerMonitorResponse{SchemaVersion: relayRuntimeViewerMonitorSchemaVersion, Configured: configured,
			Vantage: "viewer", Windows: []store.RelayViewerMonitorWindow{}, Events: []store.RelayMonitorEvent{}}
		if !configured {
			writeJSON(w, http.StatusOK, response)
			return
		}
		revision, ok := relayRuntimeMonitorSourceRevision(runtime)
		if !ok || database == nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Viewer Relay monitoring is unavailable", "code": "relay_runtime_viewer_monitor_unavailable"})
			return
		}
		snapshot, err := database.RelayViewerMonitorSnapshot(r.Context(), revision, config, store.RelayMonitorMaximumEvents)
		if err != nil || snapshot.SourceRevision != revision {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Viewer Relay monitoring is unavailable", "code": "relay_runtime_viewer_monitor_unavailable"})
			return
		}
		response.IntervalSeconds = int64(config.Interval / time.Second)
		response.DailyBudget = config.DailyBudget
		response.SourceRevision = revision
		response.BudgetUsed24H = snapshot.BudgetUsed24H
		response.Windows = snapshot.Windows
		response.Events = snapshot.Events
		writeJSON(w, http.StatusOK, response)
	}
}

func relayRuntimeViewerMonitorConsentHandler(manager consoleIdentity, runtime relayRuntimeSource, consents *viewerMonitorConsentStore, configured bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin")
		if !allowed {
			return
		}
		if !validViewerMonitorMutationRequest(w, r) {
			return
		}
		input, err := decodeViewerMonitorRequest(r)
		if err != nil || (input.Action != "activate" && input.Action != "deactivate") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Viewer monitoring consent request", "code": "relay_runtime_viewer_monitor_consent_request_invalid"})
			return
		}
		binding := viewerDataPlaneProbeBinding(principal, r)
		if input.Action == "activate" {
			if input.ConsentToken != "" || input.ProbeID != "" || input.Outcome != "" || input.Stage != "" || !configured {
				writeJSON(w, http.StatusConflict, map[string]string{"error": "Viewer monitoring is not configured", "code": "relay_runtime_viewer_monitor_not_configured"})
				return
			}
			if manager.Enabled() && !requireRecentAuthentication(manager, w, r) {
				return
			}
			if _, ok := relayRuntimeMonitorSourceRevision(runtime); !ok {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Viewer monitoring is unavailable", "code": "relay_runtime_viewer_monitor_unavailable"})
				return
			}
			token, expiresAt, err := consents.issue(binding)
			if err != nil {
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Viewer monitoring consent is busy", "code": "relay_runtime_viewer_monitor_consent_busy"})
				return
			}
			writeJSON(w, http.StatusOK, viewerMonitorConsentResponse{SchemaVersion: relayRuntimeViewerMonitorSchemaVersion, ConsentToken: token, ExpiresAt: expiresAt.Unix()})
			return
		}
		if input.ConsentToken == "" || input.ProbeID != "" || input.Outcome != "" || input.Stage != "" || !consents.revoke(input.ConsentToken, binding) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "Viewer monitoring consent is unavailable", "code": "relay_runtime_viewer_monitor_consent_unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"schemaVersion": relayRuntimeViewerMonitorSchemaVersion, "deactivated": true})
	}
}

func relayRuntimeViewerMonitorProbeHandler(manager consoleIdentity, runtime relayRuntimeAgentDataPlaneProvider, source relayRuntimeSource,
	database relayRuntimeViewerMonitorStore, config store.RelayMonitorConfig, configured bool, consents *viewerMonitorConsentStore, pending *viewerMonitorProbeStore,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin")
		if !allowed {
			return
		}
		if !validViewerMonitorMutationRequest(w, r) {
			return
		}
		input, err := decodeViewerMonitorRequest(r)
		if err != nil || (input.Action != "prepare" && input.Action != "complete") || input.ConsentToken == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Viewer monitoring probe request", "code": "relay_runtime_viewer_monitor_probe_request_invalid"})
			return
		}
		binding := viewerDataPlaneProbeBinding(principal, r)
		if !consents.valid(input.ConsentToken, binding) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "Viewer monitoring consent is unavailable", "code": "relay_runtime_viewer_monitor_consent_unavailable"})
			return
		}
		if !configured || runtime == nil || database == nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "Viewer monitoring is not configured", "code": "relay_runtime_viewer_monitor_not_configured"})
			return
		}
		if input.Action == "prepare" {
			if input.ProbeID != "" || input.Outcome != "" || input.Stage != "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Viewer monitoring probe request", "code": "relay_runtime_viewer_monitor_probe_request_invalid"})
				return
			}
			prepareViewerMonitorProbe(w, r, runtime, source, database, config, pending, binding, input.ConsentToken)
			return
		}
		if input.ProbeID == "" || !validRelayViewerMonitorResult(input.Outcome, input.Stage) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Viewer monitoring result", "code": "relay_runtime_viewer_monitor_result_invalid"})
			return
		}
		sampleID, err := pending.claim(input.ProbeID, input.ConsentToken, binding)
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "Viewer monitoring receipt is unavailable", "code": "relay_runtime_viewer_monitor_receipt_unavailable"})
			return
		}
		if err := database.CompleteRelayViewerMonitorSample(r.Context(), sampleID, input.Outcome, input.Stage); err != nil {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "Viewer monitoring receipt is unavailable", "code": "relay_runtime_viewer_monitor_receipt_unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"schemaVersion": relayRuntimeViewerMonitorSchemaVersion,
			"probe": map[string]any{"schemaVersion": relayRuntimeViewerMonitorSchemaVersion, "vantage": "viewer", "purpose": "periodic", "outcome": input.Outcome, "stage": input.Stage}})
	}
}

func validViewerMonitorMutationRequest(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if strings.TrimSpace(r.Header.Get("Origin")) == "" || !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed", "code": "relay_runtime_viewer_monitor_origin"})
		return false
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS required", "code": "relay_runtime_viewer_monitor_tls_required"})
		return false
	}
	if r.URL.RawQuery != "" || len(r.TransferEncoding) != 0 || r.ContentLength <= 0 || r.ContentLength > 768 || r.Header.Get("Content-Type") != "application/json" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Viewer monitoring request", "code": "relay_runtime_viewer_monitor_request_invalid"})
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 768)
	return true
}

func prepareViewerMonitorProbe(w http.ResponseWriter, r *http.Request, runtime relayRuntimeAgentDataPlaneProvider, source relayRuntimeSource,
	database relayRuntimeViewerMonitorStore, config store.RelayMonitorConfig, pending *viewerMonitorProbeStore, binding [sha256.Size]byte, token string,
) {
	revision, ok := relayRuntimeMonitorSourceRevision(source)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Viewer monitoring is unavailable", "code": "relay_runtime_viewer_monitor_unavailable"})
		return
	}
	sampleID, err := database.ReserveRelayViewerMonitorSample(r.Context(), revision, config)
	if errors.Is(err, store.ErrRelayMonitorInterval) || errors.Is(err, store.ErrRelayMonitorBudgetExhausted) {
		w.Header().Set("Retry-After", strconv.FormatInt(int64(config.Interval/time.Second), 10))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Viewer monitoring budget is unavailable", "code": "relay_runtime_viewer_monitor_budget"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Viewer monitoring is unavailable", "code": "relay_runtime_viewer_monitor_unavailable"})
		return
	}
	complete := func(outcome, stage string) {
		completionContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = database.CompleteRelayViewerMonitorSample(completionContext, sampleID, outcome, stage)
	}
	var offerer, answerer turncheck.CredentialSnapshot
	issue := func(issuer providerbridge.EndpointICEIssuer) error {
		var issueErr error
		offerer, answerer, issueErr = turncheck.IssuePair(turncheck.EndpointIssuer(issuer), relayRuntimeViewerDataPlaneProbeTimeout)
		return issueErr
	}
	if exclusive, exact := runtime.(relayRuntimeMonitorGenerationProvider); exact {
		err = exclusive.WithActiveEndpointIssuerAtGeneration(func(issuer providerbridge.EndpointICEIssuer, generation uint64, _ providerbridge.RelayRuntimeStatus) error {
			if int64(generation) != revision {
				return errors.New("Relay Provider revision changed")
			}
			return issue(issuer)
		})
	} else if exclusive, ok := runtime.(relayRuntimeAgentDataPlaneExclusiveProvider); ok {
		err = exclusive.WithActiveEndpointIssuer(issue)
	} else {
		err = issue(runtime.ForEndpoint)
	}
	if err != nil {
		complete("suppressed", "credentials")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "unable to prepare Viewer monitoring probe", "code": "relay_runtime_viewer_monitor_credentials"})
		return
	}
	now := time.Now().UTC()
	tokenDigest, _ := canonicalViewerMonitorToken(token)
	probeID, err := pending.reserve(binding, tokenDigest, sampleID, now.Add(relayRuntimeViewerDataPlaneReceiptTTL), func(expiredSampleID string) {
		completionContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = database.CompleteRelayViewerMonitorSample(completionContext, expiredSampleID, "suppressed", "interrupted")
	})
	if err != nil {
		complete("suppressed", "busy")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "Viewer monitoring probe is busy", "code": "relay_runtime_viewer_monitor_busy"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"schemaVersion": relayRuntimeViewerMonitorSchemaVersion,
		"preparation": viewerDataPlaneProbePreparation{SchemaVersion: relayRuntimeViewerMonitorSchemaVersion, ProbeID: probeID,
			Deadline: now.Add(relayRuntimeViewerDataPlaneProbeTimeout).Unix(), TimeoutSeconds: int(relayRuntimeViewerDataPlaneProbeTimeout / time.Second),
			OffererServers: offerer.Servers, AnswererServers: answerer.Servers}})
}

func validRelayViewerMonitorResult(outcome, stage string) bool {
	if outcome == "suppressed" && (stage == "local_policy" || stage == "visibility") {
		return true
	}
	return validViewerDataPlaneProbeResult(outcome, stage)
}

func decodeViewerMonitorRequest(r *http.Request) (viewerMonitorRequest, error) {
	decoder := json.NewDecoder(r.Body)
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return viewerMonitorRequest{}, errors.New("Viewer monitoring request must be an object")
	}
	var input viewerMonitorRequest
	seen := make(map[string]bool, 5)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return viewerMonitorRequest{}, err
		}
		key, ok := token.(string)
		if !ok || seen[key] {
			return viewerMonitorRequest{}, errors.New("Viewer monitoring field is invalid")
		}
		seen[key] = true
		switch key {
		case "action":
			err = decoder.Decode(&input.Action)
		case "consentToken":
			err = decoder.Decode(&input.ConsentToken)
		case "probeId":
			err = decoder.Decode(&input.ProbeID)
		case "outcome":
			err = decoder.Decode(&input.Outcome)
		case "stage":
			err = decoder.Decode(&input.Stage)
		default:
			return viewerMonitorRequest{}, errors.New("Viewer monitoring field is unknown")
		}
		if err != nil {
			return viewerMonitorRequest{}, err
		}
	}
	last, err := decoder.Token()
	if err != nil || last != json.Delim('}') {
		return viewerMonitorRequest{}, errors.New("Viewer monitoring request is incomplete")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return viewerMonitorRequest{}, errors.New("Viewer monitoring request has trailing data")
	}
	if !seen["action"] || input.Action == "" {
		return viewerMonitorRequest{}, errors.New("Viewer monitoring action is missing")
	}
	if input.ConsentToken != "" {
		if _, ok := canonicalViewerMonitorToken(input.ConsentToken); !ok {
			return viewerMonitorRequest{}, errors.New("Viewer monitoring token is invalid")
		}
	}
	if input.ProbeID != "" {
		if _, ok := viewerDataPlaneProbeKey(input.ProbeID); !ok {
			return viewerMonitorRequest{}, errors.New("Viewer monitoring probe ID is invalid")
		}
	}
	return input, nil
}
