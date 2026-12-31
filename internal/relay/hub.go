package relay

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/nativeauthscope"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relaylimit"
)

const (
	maxControlPayload = 64 << 10
	maxViewers        = 8
	maxTrickleICE     = 64
	// A batched ICE exchange may arrive before the next network write.
	// Keep the old eight full-sized messages' byte budget.
	viewerControlSlots    = 8 + maxTrickleICE + 1
	maxViewerControlBytes = 8 * maxControlPayload
	maxWebRTCRedials      = 3
	maxICERestarts        = 2
	recoveryRefill        = 25 * time.Second
	assistanceTTL         = 30 * time.Minute
	agentProofTTL         = 30 * time.Second
	viewerProofTTL        = 30 * time.Second
	sessionGrantTTL       = 30 * time.Second
	webRTCRedialGap       = 2 * time.Second
	iceRenewalGap         = time.Minute
	minRenewableICETTL    = 2 * time.Minute
	maxRenewableICETTL    = 25 * time.Hour
	teamPolicyRefresh     = 15 * time.Minute
)

var (
	deviceIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$`)

	ErrUnauthorized          = errors.New("unauthorized")
	ErrInvalidHello          = errors.New("invalid hello message")
	ErrDeviceOffline         = errors.New("device offline")
	ErrTooManyAttempts       = errors.New("too many access attempts")
	ErrViewerLimit           = errors.New("viewer limit reached")
	ErrGrantExpired          = errors.New("assistance grant expired")
	ErrGrantUsed             = errors.New("assistance grant already used")
	ErrHostGrant             = errors.New("host did not authorize session")
	ErrAssistanceDisabled    = errors.New("temporary assistance disabled")
	ErrTrustedAccessDisabled = errors.New("trusted device access disabled")
	ErrAgentProbeBusy        = errors.New("agent data-plane probe already running")
	ErrAgentProbeNotAllowed  = errors.New("agent data-plane probe not allowed by host")
)

type DeviceInfo struct {
	RemotePower        bool                         `json:"remotePower"`
	ID                 string                       `json:"id"`
	Name               string                       `json:"name"`
	Platform           string                       `json:"platform"`
	Version            string                       `json:"version"`
	Width              int                          `json:"width,omitempty"`
	Height             int                          `json:"height,omitempty"`
	Viewers            int                          `json:"viewers"`
	Online             bool                         `json:"online"`
	ConnectedAt        time.Time                    `json:"connectedAt"`
	TeamTrustPolicyAck *protocol.TeamTrustPolicyAck `json:"teamTrustPolicyAck,omitempty"`
}

type AgentIdentity struct {
	DeviceID             string
	Name                 string
	Platform             string
	Version              string
	PublicKey            []byte
	PreviousPublicKey    []byte
	KeyRotationSignature []byte
	Token                string
}

type ViewerIdentity struct {
	ViewerID           string
	ViewerName         string
	PublicKey          []byte
	KeyFingerprint     string
	AuthorizedUntil    time.Time
	NativeOperation    string
	NativeIntentDigest string
	// AccountAccess is the account's device access ("control" or "view")
	// decided by the account authorizer. It is forwarded to the Agent on
	// device_trust requests so the host can admit same-account controllers.
	AccountAccess string
	// RegisteredAt is when the account registered this Viewer key.
	RegisteredAt time.Time
}

// AccountViewerRequest is the authenticated account authorization boundary
// after Viewer possession proof and hello validation, but before device lookup
// or any Agent interaction.
type AccountViewerRequest struct {
	DeviceID           string
	Mode               string
	Authorization      string
	Capabilities       []string
	OfflineAccessLease *protocol.OfflineAccessLease
	Viewer             ViewerIdentity
}

type AccountViewerAuthorizer func(context.Context, AccountViewerRequest) (ViewerIdentity, error)

// AgentAuthorizer backs Agent identity with durable device state. Implementors
// must consume enrollment tokens atomically when accepting a new device.
type AgentAuthorizer interface {
	AuthorizeAgent(context.Context, AgentIdentity) (enrolled bool, err error)
}

// ViewerAuthorizer checks that a browser identity was registered by an
// authenticated account and has not been revoked. The Hub separately verifies
// possession of its Ed25519 private key for every WebSocket connection.
type ViewerAuthorizer interface {
	AuthorizeViewer(context.Context, ViewerIdentity) (ViewerIdentity, error)
}

type RelayEvent struct {
	protocol.SessionMetrics
	Transport                   string
	EndReason                   string
	Action                      string
	DeviceID                    string
	SessionID                   string
	ViewerID                    string
	ViewerName                  string
	Mode                        string
	Authorization               string
	Guest                       bool
	Capabilities                []string
	Outcome                     string
	RemoteAddr                  string
	PolicyRevision              int64
	PolicyKeyID                 string
	PolicyExpiresAt             int64
	PolicyState                 string
	EffectiveMaxTrustLease      string
	PolicyVersion               int
	EffectiveMaxSessionDuration string
	EffectiveCapabilities       []string
	PolicyAcceptedAt            int64
	PolicyAgentPublicKey        []byte
	PolicyAgentSignature        []byte
}

type RelayEventRecorder interface {
	RecordRelayEvent(context.Context, RelayEvent)
}

// SessionICEProvider creates endpoint-specific ICE snapshots. Implementations
// must be safe for concurrent use and must not place endpoint into returned
// usernames or credentials verbatim.
type SessionICEProvider interface {
	AgentDefaults() []protocol.ICEServer
	ForEndpoint(endpoint string, now time.Time) (servers []protocol.ICEServer, expiresAt int64)
}

// SessionICEPairProvider atomically selects one runtime for both sides of a
// WebRTC negotiation. Multi-provider implementations must expose this method
// so a concurrent manual switch cannot mix Agent and Viewer credentials.
type SessionICEPairProvider interface {
	SessionICEProvider
	ForEndpointPair(agentEndpoint, viewerEndpoint string, now time.Time) (
		agentServers []protocol.ICEServer, agentExpiresAt int64,
		viewerServers []protocol.ICEServer, viewerExpiresAt int64,
	)
}

// TeamTrustPolicyProvider supplies independently signed, device-bound policy
// snapshots. Hub is only a delivery path and never interprets or rewrites the
// signed maximum.
type TeamTrustPolicyProvider interface {
	TeamTrustPolicy(context.Context, string, time.Time) (*protocol.TeamTrustPolicy, error)
}

type Hub struct {
	// A revocation cannot miss a connection between durable authorization and registration.
	admission                 sync.RWMutex
	onlineWaiters             map[string]map[chan struct{}]struct{}
	assistLimit, sessionLimit time.Duration
	mu                        sync.RWMutex
	devices                   map[string]*agentSession
	enrollToken               string
	authorizer                AgentAuthorizer
	viewers                   ViewerAuthorizer
	events                    RelayEventRecorder
	iceServers                []protocol.ICEServer
	iceProvider               SessionICEProvider
	localTURN                 SessionTURN
	logger                    atomic.Pointer[slog.Logger]
	teamPolicies              TeamTrustPolicyProvider
	policyRefresh             time.Duration
	failures                  map[string]failureWindow
	now                       func() time.Time
	grantTimeout              time.Duration
	dataPlaneProbes           map[string]*pendingAgentDataPlaneProbe
	limits                    *relaylimit.Manager
	limitAccount              AccountResolver
	// Short-link invites by ID and per-IP redeem failures (assistinvite.go).
	invites          map[string]*assistInvite
	inviteIPFailures map[string]failureWindow
}

type agentSession struct {
	inviteID               string
	controlRequest         bool
	codeIssued             time.Time
	conn                   *protocol.Conn
	id                     string
	name                   string
	codeExpires            time.Time
	codeUsed               bool
	codePending            bool
	assistanceKey          string
	assistanceKeySignature string
	assistanceKeyExpiresAt int64
	capabilities           []string
	assistanceEnabled      bool
	trustedAccessEnabled   bool
	relayMonitoringPolicy  string
	publicKey              ed25519.PublicKey
	platform               string
	version                string
	connectedAt            time.Time
	width                  int
	height                 int
	viewers                map[*viewerSession]struct{}
	pending                map[string]*pendingGrant
	controls               chan []byte
	done                   chan struct{}
	teamTrustPolicy        *protocol.TeamTrustPolicy
	teamTrustPolicyAck     *protocol.TeamTrustPolicyAck
	auditedPolicyReceipts  map[string]struct{}
	closeOnce              sync.Once
	closed                 atomic.Bool
}

type pendingGrant struct {
	sessionID          string
	viewerID           string
	publicKey          string
	authorization      string
	guest              bool
	capabilities       []string
	expiresAt          int64
	nonce              string
	nativeOperation    string
	nativeIntentDigest string
	response           chan grantDecision
}

type grantDecision struct {
	message protocol.Message
	err     error
}

type pendingAgentDataPlaneProbe struct {
	agent    *agentSession
	response chan protocol.RelayDataPlaneProbe
}

type viewerSession struct {
	route                 string
	routeChanges          int
	routeSince            time.Time
	directTime, turnTime  time.Duration
	everDirect            bool
	routeReason           string
	controlCheck          func(context.Context) bool
	controlChecking       bool
	relayDisabled         bool
	endedBy               atomic.Pointer[string]
	queuedControlBytes    atomic.Int64
	conn                  *protocol.Conn
	agent                 *agentSession
	id                    string
	viewerID              string
	name                  string
	publicKey             string
	fingerprint           string
	authorization         string
	guest                 bool
	nativeOperation       string
	nativeIntentDigest    string
	capabilities          []string
	startedAt             time.Time
	frames                chan []byte
	fileOut               chan []byte
	limiter               *relaylimit.Session
	issueTURN             func(time.Time) ([]protocol.ICEServer, []protocol.ICEServer, int64)
	closeTURN             func()
	audioFrames           chan []byte
	controls              chan []byte
	finalControls         chan []byte
	done                  chan struct{}
	closeOnce             sync.Once
	writerActive          atomic.Bool
	control               atomic.Bool
	clipboard             atomic.Bool
	files                 atomic.Bool
	terminal              atomic.Bool
	ports                 atomic.Bool
	audio                 atomic.Bool
	wake                  atomic.Bool
	power                 atomic.Bool
	directOnly            bool // immutable viewer_hello restriction across all ICE epochs
	peerTransport         atomic.Bool
	p2p                   atomic.Bool
	secure                atomic.Bool
	negotiationID         string
	viewerOffered         bool
	agentAnswered         bool
	agentICE              trickleICEState
	redialCount           int
	restartCount          int
	lastRecovery          time.Time
	lastCredentialRenewal time.Time
	iceExpiresAt          int64
	iceRenewAt            int64
	iceRestart            bool
	credentialRenewal     bool
	previousNegotiationID string
}

type trickleICEState struct {
	count int
	ended bool
}

func (state *trickleICEState) accept(message protocol.Message) bool {
	if state.ended {
		return false
	}
	switch message.Type {
	case "webrtc_ice_candidate":
		if state.count >= maxTrickleICE || !protocol.ValidICECandidate(message.ICECandidate) {
			return false
		}
		state.count++
		return true
	case "webrtc_ice_complete":
		if message.ICECandidate != nil {
			return false
		}
		state.ended = true
		return true
	default:
		return false
	}
}

type failureWindow struct {
	count int
	until time.Time
}

func New(enrollToken string) *Hub {
	return &Hub{
		devices:         make(map[string]*agentSession),
		enrollToken:     enrollToken,
		failures:        make(map[string]failureWindow),
		now:             time.Now,
		grantTimeout:    sessionGrantTTL,
		policyRefresh:   teamPolicyRefresh,
		dataPlaneProbes: make(map[string]*pendingAgentDataPlaneProbe),
	}
}

// ProbeAgentRelayDataPlane delivers one credential-bound request to the exact
// currently authenticated Agent socket and waits for a privacy-minimal
// response. Only one request per Agent may be outstanding.
func (h *Hub) ProbeAgentRelayDataPlane(ctx context.Context, deviceID string, probe protocol.RelayDataPlaneProbe) (protocol.RelayDataPlaneProbe, error) {
	if ctx == nil || !deviceIDPattern.MatchString(deviceID) || !protocol.ValidRelayDataPlaneProbeRequest(&probe, h.now().UTC()) {
		return protocol.RelayDataPlaneProbe{}, errors.New("invalid Agent data-plane probe request")
	}
	h.mu.Lock()
	agent := h.devices[deviceID]
	if agent == nil || agent.closed.Load() {
		h.mu.Unlock()
		return protocol.RelayDataPlaneProbe{}, ErrDeviceOffline
	}
	if agent.relayMonitoringPolicy == "off" {
		h.mu.Unlock()
		return protocol.RelayDataPlaneProbe{}, ErrAgentProbeNotAllowed
	}
	if _, exists := h.dataPlaneProbes[probe.RequestID]; exists {
		h.mu.Unlock()
		return protocol.RelayDataPlaneProbe{}, ErrAgentProbeBusy
	}
	for _, pending := range h.dataPlaneProbes {
		if pending.agent == agent {
			h.mu.Unlock()
			return protocol.RelayDataPlaneProbe{}, ErrAgentProbeBusy
		}
	}
	pending := &pendingAgentDataPlaneProbe{agent: agent, response: make(chan protocol.RelayDataPlaneProbe, 1)}
	h.dataPlaneProbes[probe.RequestID] = pending
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		if h.dataPlaneProbes[probe.RequestID] == pending {
			delete(h.dataPlaneProbes, probe.RequestID)
		}
		h.mu.Unlock()
	}()

	agent.enqueueControl(protocol.Message{Type: "relay_data_plane_probe", RelayDataPlaneProbe: &probe})
	select {
	case <-ctx.Done():
		return protocol.RelayDataPlaneProbe{}, ctx.Err()
	case <-agent.done:
		return protocol.RelayDataPlaneProbe{}, ErrDeviceOffline
	case response := <-pending.response:
		return response, nil
	}
}

// RelayMonitoringCandidates returns only online Agents whose Host explicitly
// opted in. Callers must keep these internal scheduling handles out of monitor
// samples, logs, and read-only API responses.
func (h *Hub) RelayMonitoringCandidates() []string {
	h.mu.RLock()
	result := make([]string, 0, len(h.devices))
	for id, agent := range h.devices {
		if agent != nil && !agent.closed.Load() && agent.relayMonitoringPolicy != "off" {
			result = append(result, id)
		}
	}
	h.mu.RUnlock()
	sort.Strings(result)
	return result
}

func (h *Hub) resolveAgentRelayDataPlaneProbe(agent *agentSession, probe *protocol.RelayDataPlaneProbe) {
	if !protocol.ValidRelayDataPlaneProbeResponse(probe) {
		return
	}
	h.mu.Lock()
	pending := h.dataPlaneProbes[probe.RequestID]
	if pending == nil || pending.agent != agent {
		h.mu.Unlock()
		return
	}
	delete(h.dataPlaneProbes, probe.RequestID)
	h.mu.Unlock()
	select {
	case pending.response <- *probe:
	default:
	}
}

// SetTeamTrustPolicyProvider enables signed policy delivery. Agent-side local
// trust anchors remain the enforcement boundary; configuring a provider does
// not make Relay authoritative over host trust.
func (h *Hub) SetTeamTrustPolicyProvider(provider TeamTrustPolicyProvider) {
	h.mu.Lock()
	h.teamPolicies = provider
	h.mu.Unlock()
}

func (h *Hub) TeamTrustPolicyEnabled() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.teamPolicies != nil
}

// PushTeamTrustPolicy asks the configured signer/provider for a fresh snapshot
// and queues it for one currently connected Agent. Offline devices will receive
// the desired revision during their next authenticated hello.
func (h *Hub) PushTeamTrustPolicy(ctx context.Context, deviceID string) error {
	h.mu.RLock()
	provider := h.teamPolicies
	agent := h.devices[deviceID]
	h.mu.RUnlock()
	if provider == nil {
		return errors.New("team trust policy provider is not configured")
	}
	if agent == nil || agent.closed.Load() {
		return ErrDeviceOffline
	}
	policy, err := provider.TeamTrustPolicy(ctx, deviceID, h.now().UTC())
	if err != nil {
		return err
	}
	if policy == nil {
		return errors.New("team trust policy provider returned no snapshot")
	}
	return h.PushTeamTrustPolicySnapshot(deviceID, policy)
}

// PushTeamTrustPolicySnapshot queues one already signed, device-bound policy
// envelope. The Hub performs only structural delivery checks: it never owns a
// team signer and cannot make an untrusted key authoritative to the Agent.
func (h *Hub) PushTeamTrustPolicySnapshot(deviceID string, policy *protocol.TeamTrustPolicy) error {
	if policy == nil || deviceID == "" || policy.DeviceID != deviceID || !validTeamTrustPolicySnapshot(*policy) {
		return errors.New("invalid team trust policy snapshot")
	}
	h.mu.RLock()
	agent := h.devices[deviceID]
	h.mu.RUnlock()
	if agent == nil || agent.closed.Load() {
		return ErrDeviceOffline
	}
	h.setSentTeamTrustPolicy(agent, policy)
	agent.enqueueControl(protocol.Message{Type: "team_trust_policy", TeamTrustPolicy: policy})
	return nil
}

func NewWithAuthorizer(enrollToken string, authorizer AgentAuthorizer) *Hub {
	hub := New(enrollToken)
	hub.authorizer = authorizer
	if viewers, ok := authorizer.(ViewerAuthorizer); ok {
		hub.viewers = viewers
	}
	if recorder, ok := authorizer.(RelayEventRecorder); ok {
		hub.events = recorder
	}
	return hub
}

// SetICEServers configures STUN/TURN candidates sent only after an Agent or
// Viewer has authenticated. The public REST config endpoint never receives
// TURN credentials.
func (h *Hub) SetICEServers(servers []protocol.ICEServer) {
	h.mu.Lock()
	h.iceServers = cloneICEServers(servers)
	h.mu.Unlock()
}

// SetSessionICEProvider enables fresh per-endpoint ICE snapshots. Static
// SetICEServers remains available for backward-compatible deployments, but a
// provider takes precedence once configured.
func (h *Hub) SetSessionICEProvider(provider SessionICEProvider) {
	h.mu.Lock()
	h.iceProvider = provider
	h.mu.Unlock()
}

func (h *Hub) Devices() []DeviceInfo {
	h.mu.RLock()
	defer h.mu.RUnlock()
	items := make([]DeviceInfo, 0, len(h.devices))
	for _, agent := range h.devices {
		items = append(items, DeviceInfo{
			ID:                 agent.id,
			Name:               agent.name,
			Platform:           agent.platform,
			Version:            agent.version,
			Width:              agent.width,
			Height:             agent.height,
			Viewers:            len(agent.viewers),
			Online:             !agent.closed.Load(),
			RemotePower:        !agent.closed.Load() && agent.trustedAccessEnabled && protocol.HasCapability(agent.capabilities, protocol.CapabilityPower),
			ConnectedAt:        agent.connectedAt,
			TeamTrustPolicyAck: cloneTeamTrustPolicyAck(agent.teamTrustPolicyAck),
		})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].Name < items[j].Name
	})
	return items
}

// AgentOnline reports whether the exact device ID currently has an
// authenticated, non-closed Agent transport.
func (h *Hub) AgentOnline(deviceID string) bool {
	h.mu.RLock()
	agent := h.devices[deviceID]
	h.mu.RUnlock()
	return agent != nil && !agent.closed.Load()
}

func (h *Hub) ServeAgent(conn *protocol.Conn) error {
	challengeBytes := make([]byte, 32)
	if _, err := rand.Read(challengeBytes); err != nil {
		return err
	}
	challenge := base64.RawURLEncoding.EncodeToString(challengeBytes)
	deadline := h.now().Add(agentProofTTL)
	if err := conn.WriteJSON(protocol.Message{Type: "agent_challenge", Challenge: challenge, ExpiresAt: deadline.Unix()}); err != nil {
		return err
	}
	if err := conn.SetReadDeadline(deadline); err != nil {
		return err
	}
	var hello protocol.Message
	if err := readControl(conn, &hello); err != nil {
		return err
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	if err := h.validateAgentHello(&hello); err != nil {
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "invalid_agent", Error: "设备握手请求无效"})
		return err
	}
	publicKey, err := decodeAgentProof(challenge, &hello)
	if err != nil {
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "invalid_agent_proof", Error: "设备身份签名无效"})
		return err
	}
	previousPublicKey, rotationSignature, err := decodeAgentRotationProof(&hello, publicKey)
	if err != nil {
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "invalid_agent_rotation", Error: "设备身份轮换证明无效"})
		return err
	}
	if err := validateAssistanceKey(&hello, publicKey); err != nil {
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "invalid_agent_proof", Error: "设备临时授权密钥证明无效"})
		return err
	}
	h.admission.RLock()
	if h.authorizer != nil {
		_, err := h.authorizer.AuthorizeAgent(context.Background(), AgentIdentity{
			DeviceID: hello.DeviceID, Name: hello.Name, Platform: hello.Platform,
			Version: hello.Version, PublicKey: publicKey, PreviousPublicKey: previousPublicKey,
			KeyRotationSignature: rotationSignature, Token: hello.Token,
		})
		if err != nil {
			h.admission.RUnlock()
			code, message := agentAuthorizationResponse(err)
			_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: code, Error: message})
			return fmt.Errorf("authorize device: %w", err)
		}
	}

	agent := &agentSession{
		controlRequest:         hello.ControlRequest,
		conn:                   conn,
		id:                     hello.DeviceID,
		name:                   hello.Name,
		codeIssued:             h.now(),
		codeExpires:            time.Unix(hello.ExpiresAt, 0).UTC(),
		codeUsed:               !hello.AssistanceEnabled,
		assistanceKey:          hello.AssistanceKey,
		assistanceKeySignature: hello.AssistanceKeySignature,
		assistanceKeyExpiresAt: hello.AssistanceKeyExpiresAt,
		capabilities:           append([]string(nil), hello.Capabilities...),
		assistanceEnabled:      hello.AssistanceEnabled,
		trustedAccessEnabled:   hello.TrustedAccessEnabled,
		relayMonitoringPolicy:  hello.RelayMonitoringPolicy,
		publicKey:              append(ed25519.PublicKey(nil), publicKey...),
		platform:               hello.Platform,
		version:                hello.Version,
		connectedAt:            time.Now().UTC(),
		width:                  hello.Width,
		height:                 hello.Height,
		viewers:                make(map[*viewerSession]struct{}),
		pending:                make(map[string]*pendingGrant),
		controls:               make(chan []byte, 128),
		done:                   make(chan struct{}),
	}

	h.mu.Lock()
	previous := h.devices[agent.id]
	h.devices[agent.id] = agent
	h.mu.Unlock()
	h.admission.RUnlock()
	if previous != nil {
		h.disconnectAgent(previous, "device_replaced")
	}
	defer h.removeAgent(agent)

	h.mu.RLock()
	iceServers := cloneICEServers(h.iceServers)
	iceProvider := h.iceProvider
	teamPolicies := h.teamPolicies
	h.mu.RUnlock()
	if iceProvider != nil {
		iceServers = iceProvider.AgentDefaults()
	}
	var teamPolicy *protocol.TeamTrustPolicy
	var teamPolicyErr error
	if teamPolicies != nil {
		teamPolicy, teamPolicyErr = teamPolicies.TeamTrustPolicy(context.Background(), agent.id, h.now().UTC())
		if teamPolicyErr == nil && teamPolicy != nil {
			h.setSentTeamTrustPolicy(agent, teamPolicy)
		}
	}
	h.mu.RLock()
	initialSessions := sessionsForAgentLocked(agent)
	h.mu.RUnlock()
	if err := conn.WriteJSON(protocol.Message{
		Type: "agent_ready", DeviceID: agent.id, PublicKey: hello.PublicKey,
		ExpiresAt: agent.codeExpires.Unix(), Capabilities: append([]string(nil), agent.capabilities...), ICEServers: iceServers,
		AssistanceEnabled: agent.assistanceEnabled, TrustedAccessEnabled: agent.trustedAccessEnabled,
		TeamTrustPolicy: teamPolicy, SessionListIncluded: true, Sessions: initialSessions, Count: len(initialSessions),
	}); err != nil {
		return err
	}
	go agent.writeLoop()
	h.notifyOnline(agent)
	if teamPolicies != nil {
		if teamPolicyErr != nil {
			agent.enqueueControl(protocol.Message{Type: "team_trust_policy_unavailable", ErrorCode: "team_policy_unavailable", Error: "签名团队信任策略暂时不可用"})
		}
		go h.refreshTeamTrustPolicy(agent)
	}
	for {
		kind, payload, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		switch kind {
		case protocol.BinaryMessage:
			sessionID, ciphertext, err := protocol.DecodeSessionPayload(payload)
			if err == nil {
				h.forwardEncryptedFrame(agent, sessionID, ciphertext)
			}
		case protocol.TextMessage:
			if len(payload) > maxControlPayload {
				return protocol.ErrPayloadTooLarge
			}
			var message protocol.Message
			if err := json.Unmarshal(payload, &message); err != nil {
				continue
			}
			switch message.Type {
			case "screen_meta":
				if message.Width <= 0 || message.Height <= 0 {
					continue
				}
				h.mu.Lock()
				if h.devices[agent.id] == agent {
					agent.width, agent.height = message.Width, message.Height
				}
				h.mu.Unlock()
			case "assistance_rotate":
				h.acceptAssistanceRotation(agent, message)
			case "assist_invite":
				h.acceptAssistInvite(agent, message)
			case "access_policy":
				h.updateAccessPolicy(agent, message)
			case "assistance_policy":
				h.updateAssistancePolicy(agent, message.Capabilities)
			case "device_trust_update":
				h.recordDeviceTrustUpdate(agent, message)
			case "team_trust_policy_ack":
				h.acceptTeamTrustPolicyAck(agent, message.TeamTrustPolicyAck)
			case "relay_data_plane_probe_result":
				h.resolveAgentRelayDataPlaneProbe(agent, message.RelayDataPlaneProbe)
			case "session_list_probe":
				if protocol.ValidSessionListProbeID(message.PingID) {
					h.mu.RLock()
					sessions := sessionsForAgentLocked(agent)
					h.mu.RUnlock()
					agent.enqueueControl(protocol.Message{Type: "session_list", Sessions: sessions, Count: len(sessions), PingID: message.PingID})
				}
			case "control_grant":
				h.acceptControlGrant(agent, message)
			case "session_grant", "session_denied":
				h.resolveSessionGrant(agent, message)
			case "disconnect_session":
				h.disconnectViewer(agent, message.SessionID, "host_disconnected")
			case "session_capability_revoke":
				h.revokeSessionCapability(agent, message)
			case "disconnect_all":
				h.disconnectAllViewers(agent, "host_disconnected_all")
			case "webrtc_answer", "webrtc_failed":
				if message.SessionID != "" && len(message.SDP) <= maxControlPayload {
					h.forwardAgentWebRTCSignal(agent, message)
				}
			case "secure_ready", "secure_failed":
				if message.SessionID != "" && len(message.SDP) <= maxControlPayload {
					h.forwardAgentSignal(agent, message)
				}
			case "webrtc_ice_candidate", "webrtc_ice_complete":
				h.forwardAgentICE(agent, message)
			case "secure_session":
				h.forwardAgentSession(agent, message)
			case "secure_liveness":
				h.forwardAgentSession(agent, message)
			case "secure_clipboard":
				h.forwardAgentClipboard(agent, message)
			case "secure_file":
				h.forwardAgentFile(agent, message)
			case "secure_terminal":
				h.forwardAgentTerminal(agent, message)
			case "secure_ports":
				h.forwardAgentPorts(agent, message)
			case "secure_audio":
				h.forwardAgentAudio(agent, message)
			case "capability_event":
				h.recordCapabilityEvent(agent, message)
			}
		}
	}
}

func (h *Hub) refreshTeamTrustPolicy(agent *agentSession) {
	h.mu.RLock()
	interval := h.policyRefresh
	h.mu.RUnlock()
	if interval <= 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-agent.done:
			return
		case <-ticker.C:
			h.mu.RLock()
			provider := h.teamPolicies
			h.mu.RUnlock()
			if provider == nil {
				return
			}
			policy, err := provider.TeamTrustPolicy(context.Background(), agent.id, h.now().UTC())
			if err != nil || policy == nil {
				agent.enqueueControl(protocol.Message{Type: "team_trust_policy_unavailable", ErrorCode: "team_policy_unavailable", Error: "签名团队信任策略暂时不可用"})
				continue
			}
			h.setSentTeamTrustPolicy(agent, policy)
			agent.enqueueControl(protocol.Message{Type: "team_trust_policy", TeamTrustPolicy: policy})
		}
	}
}

func (h *Hub) setSentTeamTrustPolicy(agent *agentSession, policy *protocol.TeamTrustPolicy) {
	if policy == nil {
		return
	}
	h.mu.Lock()
	if h.devices[agent.id] == agent && !agent.closed.Load() {
		clone := *policy
		clone.AllowedCapabilities = append([]string(nil), policy.AllowedCapabilities...)
		agent.teamTrustPolicy = &clone
		agent.teamTrustPolicyAck = nil
	}
	h.mu.Unlock()
}

func (h *Hub) acceptTeamTrustPolicyAck(agent *agentSession, ack *protocol.TeamTrustPolicyAck) {
	if ack == nil {
		return
	}
	now := h.now().UTC()
	h.mu.RLock()
	var sent *protocol.TeamTrustPolicy
	if h.devices[agent.id] == agent && agent.teamTrustPolicy != nil {
		clone := *agent.teamTrustPolicy
		sent = &clone
	}
	publicKey := append(ed25519.PublicKey(nil), agent.publicKey...)
	h.mu.RUnlock()
	wantState := "removed"
	if sent != nil && sent.Enforced {
		wantState = "enforced"
	}
	signature, err := base64.RawURLEncoding.DecodeString(ack.Signature)
	if sent == nil || ack.Version != sent.Version || ack.DeviceID != agent.id || ack.Revision != sent.Revision ||
		ack.PolicyKeyID != sent.KeyID || ack.PolicyExpiresAt != sent.ExpiresAt || ack.State != wantState ||
		!validTeamTrustLease(ack.EffectiveMaxTrustLease) || !validTeamTrustPolicyAckExecution(*ack, *sent) ||
		(sent.Enforced && !teamTrustLeaseAllowed(ack.EffectiveMaxTrustLease, sent.MaxTrustLease)) ||
		ack.AcceptedAt < now.Add(-5*time.Minute).Unix() || ack.AcceptedAt > now.Add(5*time.Minute).Unix() ||
		ack.AcceptedAt >= sent.ExpiresAt || err != nil || len(signature) != ed25519.SignatureSize ||
		base64.RawURLEncoding.EncodeToString(signature) != ack.Signature ||
		!ed25519.Verify(publicKey, protocol.TeamTrustPolicyAckPayload(*ack), signature) {
		agent.enqueueControl(protocol.Message{Type: "error", ErrorCode: "invalid_team_policy_ack", Error: "团队策略执行回执无效"})
		return
	}
	audit := false
	h.mu.Lock()
	if h.devices[agent.id] == agent && agent.teamTrustPolicy != nil &&
		agent.teamTrustPolicy.Revision == sent.Revision && agent.teamTrustPolicy.KeyID == sent.KeyID &&
		agent.teamTrustPolicy.ExpiresAt == sent.ExpiresAt {
		clone := *ack
		clone.EffectiveCapabilities = append([]string(nil), ack.EffectiveCapabilities...)
		agent.teamTrustPolicyAck = &clone
		receiptID := fmt.Sprintf("%d:%s", ack.Revision, ack.PolicyKeyID)
		if agent.auditedPolicyReceipts == nil {
			agent.auditedPolicyReceipts = make(map[string]struct{})
		}
		if _, exists := agent.auditedPolicyReceipts[receiptID]; !exists {
			if len(agent.auditedPolicyReceipts) >= 64 {
				agent.auditedPolicyReceipts = make(map[string]struct{})
			}
			agent.auditedPolicyReceipts[receiptID] = struct{}{}
			audit = true
		}
	}
	h.mu.Unlock()
	if audit {
		h.recordEvent(RelayEvent{
			Action: "device.trust_policy.ack", DeviceID: agent.id, Outcome: "success",
			PolicyRevision: ack.Revision, PolicyKeyID: ack.PolicyKeyID, PolicyExpiresAt: ack.PolicyExpiresAt,
			PolicyState: ack.State, EffectiveMaxTrustLease: ack.EffectiveMaxTrustLease,
			PolicyVersion: ack.Version, EffectiveMaxSessionDuration: ack.EffectiveMaxSessionDuration,
			EffectiveCapabilities: append([]string(nil), ack.EffectiveCapabilities...), PolicyAcceptedAt: ack.AcceptedAt,
			PolicyAgentPublicKey: append([]byte(nil), publicKey...), PolicyAgentSignature: append([]byte(nil), signature...),
		})
	}
}

func validTeamTrustPolicySnapshot(policy protocol.TeamTrustPolicy) bool {
	if policy.Version != 2 || policy.Revision < 1 || policy.IssuedAt <= 0 ||
		policy.ExpiresAt <= policy.IssuedAt || policy.KeyID == "" || policy.Signature == "" ||
		(policy.Enforced && !validTeamTrustLease(policy.MaxTrustLease)) || (!policy.Enforced && policy.MaxTrustLease != "") {
		return false
	}
	if !policy.Enforced {
		return policy.MaxSessionDuration == "" && len(policy.AllowedCapabilities) == 0
	}
	return validTeamSessionDuration(policy.MaxSessionDuration) && validCanonicalCapabilities(policy.AllowedCapabilities, false)
}

func validTeamTrustPolicyAckExecution(ack protocol.TeamTrustPolicyAck, sent protocol.TeamTrustPolicy) bool {
	if ack.Version != 2 || !validTeamSessionDuration(ack.EffectiveMaxSessionDuration) ||
		!validCanonicalCapabilities(ack.EffectiveCapabilities, true) {
		return false
	}
	if !sent.Enforced {
		return true
	}
	if sessionDurationRank(ack.EffectiveMaxSessionDuration) > sessionDurationRank(sent.MaxSessionDuration) {
		return false
	}
	for _, capability := range ack.EffectiveCapabilities {
		if !protocol.HasCapability(sent.AllowedCapabilities, capability) {
			return false
		}
	}
	return true
}

func validCanonicalCapabilities(capabilities []string, allowEmpty bool) bool {
	if len(capabilities) == 0 {
		return allowEmpty
	}
	normalized, valid := protocol.NormalizeCapabilities(capabilities)
	if !valid || len(normalized) != len(capabilities) {
		return false
	}
	for index := range normalized {
		if normalized[index] != capabilities[index] {
			return false
		}
	}
	return true
}

func validTeamSessionDuration(value string) bool {
	return sessionDurationRank(value) != 0
}

func sessionDurationRank(value string) int {
	switch value {
	case "30m":
		return 1
	case "1h":
		return 2
	case "4h":
		return 3
	case "manual":
		return 4
	default:
		return 0
	}
}

func validTeamTrustLease(value string) bool {
	_, ok := teamTrustLeaseRank(value)
	return ok
}

func teamTrustLeaseAllowed(value, maximum string) bool {
	valueRank, valueOK := teamTrustLeaseRank(value)
	maximumRank, maximumOK := teamTrustLeaseRank(maximum)
	return valueOK && maximumOK && valueRank <= maximumRank
}

func teamTrustLeaseRank(value string) (int, bool) {
	switch value {
	case "8h":
		return 1, true
	case "7d":
		return 2, true
	case "30d":
		return 3, true
	case "manual":
		return 4, true
	default:
		return 0, false
	}
}

func cloneTeamTrustPolicyAck(ack *protocol.TeamTrustPolicyAck) *protocol.TeamTrustPolicyAck {
	if ack == nil {
		return nil
	}
	clone := *ack
	clone.EffectiveCapabilities = append([]string(nil), ack.EffectiveCapabilities...)
	return &clone
}

func (h *Hub) recordDeviceTrustUpdate(agent *agentSession, message protocol.Message) {
	if !deviceIDPattern.MatchString(message.ViewerID) {
		return
	}
	action := "device_trust.revoke"
	capabilities := []string(nil)
	if message.Trusted {
		var valid bool
		capabilities, valid = protocol.NormalizeCapabilities(message.Capabilities)
		if !valid || !sameStrings(capabilities, message.Capabilities) {
			return
		}
		action = "device_trust.grant"
	} else if len(message.Capabilities) != 0 {
		return
	}
	h.recordEvent(RelayEvent{
		Action: action, DeviceID: agent.id, ViewerID: message.ViewerID,
		Authorization: protocol.AuthorizationDeviceTrust, Capabilities: capabilities, Outcome: "success",
	})
}

func (h *Hub) resolveSessionGrant(agent *agentSession, message protocol.Message) {
	h.mu.Lock()
	pending := agent.pending[message.SessionID]
	if pending == nil || pending.nonce != message.GrantNonce {
		h.mu.Unlock()
		return
	}
	delete(agent.pending, message.SessionID)
	if pending.authorization == protocol.AuthorizationAssistance {
		agent.codePending = false
		if message.Type != "session_denied" || !retryableAssistanceError(message.ErrorCode) {
			agent.codeUsed = true
		}
	}
	h.mu.Unlock()

	decision := grantDecision{message: message}
	if message.Type == "session_denied" {
		decision.err = ErrHostGrant
	} else {
		capabilities, valid := protocol.NormalizeCapabilities(message.Capabilities)
		signature, signatureErr := base64.RawURLEncoding.DecodeString(message.Signature)
		boundaryValid := false
		if protocol.ValidSessionDataBoundary(message.SessionDataBoundary) {
			boundarySignature, boundarySignatureErr := base64.RawURLEncoding.DecodeString(message.SessionDataBoundary.Signature)
			boundaryValid = boundarySignatureErr == nil &&
				ed25519.Verify(agent.publicKey, protocol.SessionDataBoundaryPayload(message.SessionID, message.DeviceID, *message.SessionDataBoundary), boundarySignature)
		}
		mode := "watch"
		if protocol.HasCapability(capabilities, protocol.CapabilityControl) {
			mode = "control"
		}
		valid = valid && sameStrings(capabilities, message.Capabilities) && capabilitiesSubset(capabilities, pending.capabilities) &&
			message.DeviceID == agent.id && message.ViewerID == pending.viewerID && message.PublicKey == pending.publicKey &&
			message.Authorization == pending.authorization && message.Guest == pending.guest && protocol.ValidAuthorization(message.Authorization) &&
			message.ExpiresAt == pending.expiresAt && message.ExpiresAt > h.now().Unix() && message.Mode == mode &&
			signatureErr == nil && len(signature) == ed25519.SignatureSize &&
			message.NativeOperation == pending.nativeOperation &&
			message.NativeIntentDigest == pending.nativeIntentDigest && boundaryValid &&
			ed25519.Verify(agent.publicKey, protocol.SessionGrantPayloadForMessage(message), signature)
		if !valid {
			decision.err = ErrHostGrant
		} else {
			decision.message.Capabilities = capabilities
		}
	}
	select {
	case pending.response <- decision:
	default:
	}
}

func (h *Hub) ServeViewer(conn *protocol.Conn, remoteAddr string) error {
	return h.serveViewer(conn, remoteAddr, true, nil)
}

// ServeViewerAuthorized requires a subject-aware account decision for the
// requested device, mode, and Viewer key. The callback runs before the Hub
// reveals whether a device is online or starts an Agent grant exchange.
func (h *Hub) ServeViewerAuthorized(conn *protocol.Conn, remoteAddr string, authorize AccountViewerAuthorizer) error {
	if authorize == nil {
		return ErrUnauthorized
	}
	return h.serveViewer(conn, remoteAddr, true, authorize)
}

// ServeGuestViewer admits only a valid Agent-signed assistance invitation.
// It intentionally bypasses account Viewer registration, but not possession
// proof, the one-time assistance code, current Agent state, or Agent approval.
func (h *Hub) ServeGuestViewer(conn *protocol.Conn, remoteAddr string) error {
	return h.serveViewer(conn, remoteAddr, false, nil)
}

func (h *Hub) serveViewer(conn *protocol.Conn, remoteAddr string, accountAuthorized bool, accountAuthorizer AccountViewerAuthorizer) error {
	challengeBytes := make([]byte, 32)
	if _, err := rand.Read(challengeBytes); err != nil {
		return err
	}
	challenge := base64.RawURLEncoding.EncodeToString(challengeBytes)
	deadline := h.now().Add(viewerProofTTL)
	if err := conn.WriteJSON(protocol.Message{Type: "viewer_challenge", Challenge: challenge, ExpiresAt: deadline.Unix()}); err != nil {
		return err
	}
	if err := conn.SetReadDeadline(deadline); err != nil {
		return err
	}
	var hello protocol.Message
	if err := readControl(conn, &hello); err != nil {
		return err
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	if hello.Authorization == "" {
		hello.Authorization = protocol.AuthorizationAssistance
	}
	validCredential := hello.Code == "" && hello.CodeHash == "" && hello.AssistanceViewerKey == "" && hello.AssistanceCiphertext == "" && hello.NativeOperation == "" && hello.NativeIntentDigest == "" &&
		(hello.Authorization == protocol.AuthorizationAssistance || hello.Authorization == protocol.AuthorizationDeviceTrust)
	if hello.Type != "viewer_hello" || !deviceIDPattern.MatchString(hello.DeviceID) || !validCredential {
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "invalid_request", Error: "设备 ID 或访问方式格式不正确"})
		return ErrInvalidHello
	}
	guest := hello.Share != nil
	if !accountAuthorized && !guest {
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "viewer_unauthorized", Error: "需要登录或使用有效的签名协助链接"})
		return ErrUnauthorized
	}
	if guest && hello.Authorization != protocol.AuthorizationAssistance {
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "invalid_share", Error: "签名协助链接仅可用于临时协助"})
		return ErrInvalidHello
	}
	hello.Guest = guest
	hello.ViewerName = strings.TrimSpace(hello.ViewerName)
	if hello.ViewerName == "" {
		if guest {
			hello.ViewerName = "临时协助访客"
		} else {
			hello.ViewerName = "Web 控制台"
		}
	}
	if utf8.RuneCountInString(hello.ViewerName) > 80 {
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "invalid_request", Error: "控制端名称格式不正确"})
		return ErrInvalidHello
	}
	if hello.Mode == "" {
		hello.Mode = "watch"
	}
	if hello.Mode != "watch" && hello.Mode != "control" {
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "invalid_request", Error: "请求的会话权限无效"})
		return ErrInvalidHello
	}
	if len(hello.Capabilities) == 0 {
		hello.Capabilities = protocol.SessionCapabilities(hello.Mode == "control", false)
	} else {
		requested, valid := protocol.NormalizeCapabilities(hello.Capabilities)
		if !valid || !sameStrings(requested, hello.Capabilities) ||
			(hello.Mode == "control") != protocol.HasCapability(requested, protocol.CapabilityControl) {
			_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "invalid_request", Error: "请求的会话能力无效"})
			return ErrInvalidHello
		}
		hello.Capabilities = requested
	}
	if !deviceIDPattern.MatchString(hello.ViewerID) {
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "invalid_request", Error: "控制端 ID 格式不正确"})
		return ErrInvalidHello
	}
	publicKey, err := decodeViewerProof(challenge, &hello)
	if err != nil {
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "invalid_viewer_proof", Error: "控制设备身份签名无效"})
		return err
	}
	viewerIdentity := ViewerIdentity{
		ViewerID: hello.ViewerID, ViewerName: hello.ViewerName, PublicKey: publicKey,
		KeyFingerprint: fingerprintPublicKey(publicKey),
	}
	if guest {
		h.mu.RLock()
		agent := h.devices[hello.DeviceID]
		assistanceDisabled := agent != nil && !agent.assistanceEnabled
		_, valid := h.verifyAssistanceShareLocked(agent, &hello, h.now())
		h.mu.RUnlock()
		if assistanceDisabled {
			_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "assistance_disabled", Error: "被控端已关闭他人远程协助"})
			return ErrAssistanceDisabled
		}
		if !valid {
			_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "invalid_share", Error: "签名协助链接无效、已过期或与当前设备状态不一致"})
			return ErrUnauthorized
		}
	} else if accountAuthorizer != nil || h.viewers != nil {
		var authorized ViewerIdentity
		var err error
		if accountAuthorizer != nil {
			authorized, err = accountAuthorizer(context.Background(), AccountViewerRequest{
				DeviceID: hello.DeviceID, Mode: hello.Mode, Authorization: hello.Authorization,
				Capabilities: append([]string(nil), hello.Capabilities...), OfflineAccessLease: hello.OfflineAccessLease,
				Viewer: viewerIdentity,
			})
		} else {
			authorized, err = h.viewers.AuthorizeViewer(context.Background(), viewerIdentity)
		}
		if err != nil {
			_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "viewer_unauthorized", Error: "控制设备未登记、密钥不匹配或已撤销"})
			return fmt.Errorf("authorize viewer: %w", err)
		}
		if authorized.ViewerID != hello.ViewerID || len(authorized.PublicKey) != ed25519.PublicKeySize || subtle.ConstantTimeCompare(authorized.PublicKey, publicKey) != 1 {
			_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "viewer_unauthorized", Error: "控制设备授权记录不一致"})
			return fmt.Errorf("authorize viewer: %w", ErrUnauthorized)
		}
		if !authorized.AuthorizedUntil.IsZero() && !authorized.AuthorizedUntil.After(h.now()) {
			_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "viewer_unauthorized", Error: "离线账号授权已过期"})
			return fmt.Errorf("authorize viewer: %w", ErrUnauthorized)
		}
		if authorized.KeyFingerprint == "" {
			authorized.KeyFingerprint = fingerprintPublicKey(publicKey)
		}
		viewerIdentity = authorized
		if viewerIdentity.ViewerName != "" {
			hello.ViewerName = viewerIdentity.ViewerName
		}
	}
	hello.PublicKey = base64.RawURLEncoding.EncodeToString(viewerIdentity.PublicKey)

	key := failureKey(remoteAddr, hello.DeviceID)
	if h.isRateLimited(key) {
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "rate_limited", Error: "尝试次数过多，请稍后再试"})
		return ErrTooManyAttempts
	}
	sessionID := newPublicID("session")
	grantNonce, err := newGrantNonce()
	if err != nil {
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "grant_generation_failed", Error: "无法创建临时会话授权"})
		return err
	}

	h.mu.Lock()
	agent := h.devices[hello.DeviceID]
	if agent == nil || agent.closed.Load() {
		h.mu.Unlock()
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "device_offline", Error: "设备当前不在线"})
		return ErrDeviceOffline
	}
	if hello.Authorization == protocol.AuthorizationAssistance && !agent.assistanceEnabled {
		h.mu.Unlock()
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "assistance_disabled", Error: "被控端已关闭他人远程协助"})
		return ErrAssistanceDisabled
	}
	if hello.Authorization == protocol.AuthorizationDeviceTrust && !agent.trustedAccessEnabled {
		h.mu.Unlock()
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "trusted_access_disabled", Error: "被控端已关闭可信设备远程访问"})
		return ErrTrustedAccessDisabled
	}
	if hello.Authorization == protocol.AuthorizationAssistance {
		if guest {
			_, valid := h.verifyAssistanceShareLocked(agent, &hello, h.now())
			if !valid {
				h.mu.Unlock()
				_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "invalid_share", Error: "签名协助链接无效、已过期或与当前设备状态不一致"})
				return ErrUnauthorized
			}
		}
		grantErr := h.verifyAssistanceLocked(agent)
		if grantErr != nil {
			errorCode, errorMessage := grantError(grantErr)
			h.mu.Unlock()
			h.recordEvent(RelayEvent{Action: "session.authorize", DeviceID: hello.DeviceID, ViewerID: hello.ViewerID, ViewerName: hello.ViewerName, Mode: hello.Mode, Authorization: hello.Authorization, Guest: guest, Outcome: "denied", RemoteAddr: remoteAddr})
			_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: errorCode, Error: errorMessage})
			return grantErr
		}
	}
	if len(agent.viewers) >= maxViewers {
		h.mu.Unlock()
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "viewer_limit", Error: "该设备的观看人数已达上限"})
		return ErrViewerLimit
	}
	now := h.now().UTC()
	grantDeadline := now.Add(h.grantTimeout)
	if !viewerIdentity.AuthorizedUntil.IsZero() && viewerIdentity.AuthorizedUntil.Before(grantDeadline) {
		grantDeadline = viewerIdentity.AuthorizedUntil
	}
	if hello.Authorization == protocol.AuthorizationAssistance && h.assistExpiryLocked(agent).Before(grantDeadline) {
		grantDeadline = h.assistExpiryLocked(agent)
	}
	shareCapabilities := agent.capabilities
	if guest {
		shareCapabilities, _ = h.verifyAssistanceShareLocked(agent, &hello, now)
		shareDeadline := time.Unix(hello.Share.ExpiresAt, 0)
		if shareDeadline.Before(grantDeadline) {
			grantDeadline = shareDeadline
		}
	}
	var controlCheck func(context.Context) bool
	if agent.controlRequest && protocol.HasCapability(shareCapabilities, protocol.CapabilityControl) &&
		protocol.HasCapability(agent.capabilities, protocol.CapabilityControl) &&
		(guest || hello.Authorization == protocol.AuthorizationDeviceTrust) {
		controlCheck = controlAuthorizer(hello.DeviceID, viewerIdentity, guest, accountAuthorizer)
	}
	allowControl := hello.Mode == "control" && protocol.HasCapability(agent.capabilities, protocol.CapabilityControl) &&
		protocol.HasCapability(shareCapabilities, protocol.CapabilityControl)
	allowClipboard := protocol.HasCapability(hello.Capabilities, protocol.CapabilityClipboard) &&
		protocol.HasCapability(agent.capabilities, protocol.CapabilityClipboard) &&
		protocol.HasCapability(shareCapabilities, protocol.CapabilityClipboard)
	allowFiles := protocol.HasCapability(hello.Capabilities, protocol.CapabilityFiles) &&
		protocol.HasCapability(agent.capabilities, protocol.CapabilityFiles) &&
		protocol.HasCapability(shareCapabilities, protocol.CapabilityFiles)
	allowTerminal := protocol.HasCapability(hello.Capabilities, protocol.CapabilityTerminal) &&
		protocol.HasCapability(agent.capabilities, protocol.CapabilityTerminal) &&
		protocol.HasCapability(shareCapabilities, protocol.CapabilityTerminal)
	// Port forwarding is an account-scoped native Viewer capability. Signed
	// guest links may request desktop assistance but never become a network
	// pivot, even when the host has enabled an explicit loopback allowlist.
	allowPorts := !guest && protocol.HasCapability(hello.Capabilities, protocol.CapabilityPorts) &&
		protocol.HasCapability(agent.capabilities, protocol.CapabilityPorts) &&
		protocol.HasCapability(shareCapabilities, protocol.CapabilityPorts)
	allowAudio := protocol.HasCapability(hello.Capabilities, protocol.CapabilityAudio) &&
		protocol.HasCapability(agent.capabilities, protocol.CapabilityAudio) &&
		protocol.HasCapability(shareCapabilities, protocol.CapabilityAudio)
	// Wake is an account-scoped native Viewer power action. A bearer guest link
	// never receives it, even when the endpoint has local targets configured.
	allowWake := !guest && protocol.HasCapability(hello.Capabilities, protocol.CapabilityWake) &&
		protocol.HasCapability(agent.capabilities, protocol.CapabilityWake) &&
		protocol.HasCapability(shareCapabilities, protocol.CapabilityWake)
	// Shutdown/restart is a destructive account-scoped action. Guest bearer
	// links never receive it; the account authorizer separately requires
	// control-level device access before this intersection can be reached.
	allowPower := !guest && protocol.HasCapability(hello.Capabilities, protocol.CapabilityPower) &&
		protocol.HasCapability(agent.capabilities, protocol.CapabilityPower) &&
		protocol.HasCapability(shareCapabilities, protocol.CapabilityPower)
	requestedCapabilities := capabilitiesLike(hello.Capabilities, allowControl, allowClipboard, allowFiles, allowTerminal, allowPorts, allowAudio, allowWake, allowPower)
	if len(requestedCapabilities) == 0 {
		h.mu.Unlock()
		if hello.Authorization == protocol.AuthorizationAssistance {
			h.releaseAssistanceReservation(agent)
		}
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "capability_unavailable", Error: "被控端当前未开放请求的设备工具"})
		return ErrHostGrant
	}
	request := protocol.Message{
		Type: "session_request", SessionID: sessionID, DeviceID: agent.id,
		ControlRequest: controlCheck != nil,
		ViewerID:       hello.ViewerID, ViewerName: hello.ViewerName, PublicKey: hello.PublicKey,
		Authorization: hello.Authorization, Guest: guest,
		Mode: modeName(allowControl), Capabilities: append([]string(nil), requestedCapabilities...),
		ExpiresAt: grantDeadline.Unix(), GrantNonce: grantNonce,
		NativeOperation:    viewerIdentity.NativeOperation,
		NativeIntentDigest: viewerIdentity.NativeIntentDigest,
	}
	if !guest && accountAuthorizer != nil && hello.Authorization == protocol.AuthorizationDeviceTrust {
		request.AccountAccess = viewerIdentity.AccountAccess
		if !viewerIdentity.RegisteredAt.IsZero() {
			request.ViewerSince = viewerIdentity.RegisteredAt.Unix()
		}
	}
	if request.NativeIntentDigest != "" && (request.NativeOperation == "" || !nativeauthscope.ValidDigest(request.NativeIntentDigest)) {
		h.mu.Unlock()
		if hello.Authorization == protocol.AuthorizationAssistance {
			h.releaseAssistanceReservation(agent)
		}
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "invalid_native_intent", Error: "浏览器批准的精确意图格式无效"})
		return ErrHostGrant
	}
	if hello.Authorization == protocol.AuthorizationAssistance {
		request.AgentKey = base64.RawURLEncoding.EncodeToString(agent.publicKey)
		request.AssistanceKey = agent.assistanceKey
		request.AssistanceKeySignature = agent.assistanceKeySignature
		request.AssistanceKeyExpiresAt = agent.assistanceKeyExpiresAt
		agent.codePending = true
	}
	h.mu.Unlock()

	if hello.Authorization == protocol.AuthorizationAssistance {
		challengeMessage := request
		challengeMessage.Type = "assistance_challenge"
		if err := conn.WriteJSON(challengeMessage); err != nil {
			h.releaseAssistanceReservation(agent)
			return err
		}
		responseDeadline := grantDeadline
		if viewerDeadline := h.now().Add(viewerProofTTL); viewerDeadline.Before(responseDeadline) {
			responseDeadline = viewerDeadline
		}
		if err := conn.SetReadDeadline(responseDeadline); err != nil {
			h.releaseAssistanceReservation(agent)
			return err
		}
		var response protocol.Message
		if err := readControl(conn, &response); err != nil {
			h.releaseAssistanceReservation(agent)
			return err
		}
		if err := conn.SetReadDeadline(time.Time{}); err != nil {
			h.releaseAssistanceReservation(agent)
			return err
		}
		if !validAssistanceResponse(response, sessionID, grantNonce) {
			h.releaseAssistanceReservation(agent)
			h.mu.Lock()
			h.recordFailureLocked(key)
			h.mu.Unlock()
			_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "invalid_assistance_exchange", Error: "加密协助凭据格式无效"})
			return ErrInvalidHello
		}
		request.AssistanceViewerKey = response.AssistanceViewerKey
		request.AssistanceCiphertext = response.AssistanceCiphertext
		h.mu.Lock()
		if h.devices[agent.id] != agent || agent.closed.Load() || !agent.codePending || agent.codeUsed ||
			agent.assistanceKey != request.AssistanceKey || !h.now().Before(h.assistExpiryLocked(agent)) {
			h.mu.Unlock()
			h.releaseAssistanceReservation(agent)
			_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "host_grant_changed", Error: "被控端协助授权已变化，请重试"})
			return ErrHostGrant
		}
		h.mu.Unlock()
	}

	pending := &pendingGrant{
		sessionID: sessionID, viewerID: hello.ViewerID, publicKey: hello.PublicKey,
		authorization: hello.Authorization, guest: guest,
		capabilities: requestedCapabilities, expiresAt: request.ExpiresAt, nonce: grantNonce,
		nativeOperation:    request.NativeOperation,
		nativeIntentDigest: request.NativeIntentDigest,
		response:           make(chan grantDecision, 1),
	}
	h.mu.Lock()
	if h.devices[agent.id] != agent || agent.closed.Load() ||
		(hello.Authorization == protocol.AuthorizationAssistance && (!agent.codePending || agent.codeUsed)) {
		h.mu.Unlock()
		h.releaseAssistanceReservation(agent)
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "host_grant_changed", Error: "被控端协助授权已变化，请重试"})
		return ErrHostGrant
	}
	agent.pending[sessionID] = pending
	h.mu.Unlock()
	agent.enqueueControl(request)
	wait := h.grantTimeout
	if remaining := grantDeadline.Sub(now); remaining < wait {
		wait = remaining
	}
	if wait <= 0 {
		wait = time.Millisecond
	}
	timer := time.NewTimer(wait)
	var decision grantDecision
	unanswered := false
	select {
	case decision = <-pending.response:
		timer.Stop()
	case <-agent.done:
		timer.Stop()
		decision.err = ErrDeviceOffline
	case <-timer.C:
		decision.err, unanswered = ErrHostGrant, true
	}
	h.mu.Lock()
	if agent.pending[sessionID] == pending {
		delete(agent.pending, sessionID)
	}
	if hello.Authorization == protocol.AuthorizationAssistance && agent.codePending {
		agent.codePending = false
		if decision.message.Type != "session_denied" || !retryableAssistanceError(decision.message.ErrorCode) {
			agent.codeUsed = true
		}
	}
	h.mu.Unlock()
	if decision.err != nil {
		retryableCredential := hello.Authorization == protocol.AuthorizationAssistance &&
			decision.message.Type == "session_denied" && retryableAssistanceError(decision.message.ErrorCode)
		if hello.Authorization == protocol.AuthorizationAssistance && !retryableCredential {
			h.requestAssistanceRotation(agent)
		}
		errorCode, errorMessage := "host_grant_denied", "被控端未授权该会话"
		if decision.message.Type == "session_denied" {
			switch decision.message.ErrorCode {
			case "host_confirmation_denied", "host_confirmation_timeout":
				errorCode, errorMessage = decision.message.ErrorCode, decision.message.Error
			case "invalid_assistance_credential":
				errorCode, errorMessage = "invalid_code", "临时协助码不正确"
				h.mu.Lock()
				h.recordFailureLocked(key)
				h.mu.Unlock()
			case "host_assistance_rate_limited":
				errorCode, errorMessage = "rate_limited", "被控端已暂时锁定协助码校验，请稍后再试"
			}
		}
		if hello.Authorization == protocol.AuthorizationDeviceTrust {
			// A person at the host may have answered. Counting these too keeps
			// one device from filling that screen with requests.
			if unanswered {
				errorCode, errorMessage = protocol.ErrorCodeHostConfirmationTimeout, "等待本机确认超时"
			} else if errorCode != protocol.ErrorCodeHostConfirmationDenied && errorCode != protocol.ErrorCodeHostConfirmationTimeout {
				errorCode, errorMessage = "device_trust_denied", "本控制设备尚未获得被控端免码信任"
			}
			if !errors.Is(decision.err, ErrDeviceOffline) {
				h.mu.Lock()
				h.recordFailureLocked(key)
				h.mu.Unlock()
			}
		}
		if errors.Is(decision.err, ErrDeviceOffline) {
			errorCode, errorMessage = "device_offline", "设备当前不在线"
		}
		h.recordEvent(RelayEvent{Action: "session.authorize", DeviceID: hello.DeviceID, ViewerID: hello.ViewerID, ViewerName: hello.ViewerName, Mode: hello.Mode, Authorization: hello.Authorization, Guest: guest, Outcome: "denied", RemoteAddr: remoteAddr})
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: errorCode, Error: errorMessage})
		return decision.err
	}

	h.mu.Lock()
	// Only an accepted request clears the counter: one that merely reaches the
	// host must not, or refusals would never add up.
	delete(h.failures, key)
	if h.devices[agent.id] != agent || agent.closed.Load() {
		h.mu.Unlock()
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "device_offline", Error: "设备当前不在线"})
		return ErrDeviceOffline
	}
	policyStillAllows := decision.message.Authorization == protocol.AuthorizationAssistance && agent.assistanceEnabled ||
		decision.message.Authorization == protocol.AuthorizationDeviceTrust && agent.trustedAccessEnabled
	accountStillAllows := viewerIdentity.AuthorizedUntil.IsZero() || viewerIdentity.AuthorizedUntil.After(h.now())
	if len(agent.viewers) >= maxViewers || !policyStillAllows || !accountStillAllows || !capabilitiesSubset(decision.message.Capabilities, agent.capabilities) {
		h.mu.Unlock()
		if hello.Authorization == protocol.AuthorizationAssistance {
			h.requestAssistanceRotation(agent)
		}
		_ = conn.WriteJSON(protocol.Message{Type: "error", ErrorCode: "host_grant_changed", Error: "被控端授权策略已变化，请重试"})
		return ErrHostGrant
	}

	viewer := &viewerSession{
		relayDisabled:      h.limits.Config().DisableRelay,
		route:              "relay",
		conn:               conn,
		agent:              agent,
		id:                 sessionID,
		viewerID:           hello.ViewerID,
		directOnly:         hello.Transport == "p2p_only" || h.limits.Config().DisableRelay,
		name:               hello.ViewerName,
		publicKey:          hello.PublicKey,
		fingerprint:        viewerIdentity.KeyFingerprint,
		authorization:      hello.Authorization,
		guest:              guest,
		nativeOperation:    decision.message.NativeOperation,
		nativeIntentDigest: decision.message.NativeIntentDigest,
		capabilities:       append([]string(nil), decision.message.Capabilities...),
		startedAt:          h.now().UTC(),
		frames:             make(chan []byte, 1),
		fileOut:            make(chan []byte, viewerFileSlots),
		audioFrames:        make(chan []byte, 1),
		controls:           make(chan []byte, viewerControlSlots),
		finalControls:      make(chan []byte, 1),
		done:               make(chan struct{}),
	}
	if decision.message.Mode == "watch" && protocol.HasCapability(viewer.capabilities, protocol.CapabilityScreen) {
		viewer.controlCheck = controlCheck
	}
	controlRequest := viewer.controlCheck != nil
	viewer.control.Store(protocol.HasCapability(viewer.capabilities, protocol.CapabilityControl))
	viewer.clipboard.Store(protocol.HasCapability(viewer.capabilities, protocol.CapabilityClipboard))
	viewer.files.Store(protocol.HasCapability(viewer.capabilities, protocol.CapabilityFiles))
	viewer.terminal.Store(protocol.HasCapability(viewer.capabilities, protocol.CapabilityTerminal))
	viewer.ports.Store(protocol.HasCapability(viewer.capabilities, protocol.CapabilityPorts))
	viewer.audio.Store(protocol.HasCapability(viewer.capabilities, protocol.CapabilityAudio))
	viewer.wake.Store(protocol.HasCapability(viewer.capabilities, protocol.CapabilityWake))
	viewer.power.Store(protocol.HasCapability(viewer.capabilities, protocol.CapabilityPower))
	viewer.peerTransport.Store(hasPeerTransportCapability(viewer.capabilities))
	if hasInitialPeerTransportCapability(viewer.capabilities) {
		viewer.negotiationID = newPublicID("neg")
	}
	viewerCapabilities := append([]string(nil), viewer.capabilities...)
	agent.viewers[viewer] = struct{}{}
	viewerCount := len(agent.viewers)
	sessionLimit := h.sessionLimit
	sessions := sessionsForAgentLocked(agent)
	h.mu.Unlock()

	h.recordEvent(RelayEvent{Action: "session.start", DeviceID: agent.id, SessionID: viewer.id, ViewerID: viewer.viewerID, ViewerName: viewer.name, Mode: modeName(viewer.control.Load()), Authorization: viewer.authorization, Guest: viewer.guest, Capabilities: viewerCapabilities, Outcome: "success", RemoteAddr: remoteAddr})
	defer func() {
		h.mu.RLock()
		capabilities := append([]string(nil), viewer.capabilities...)
		metrics := viewer.metricsLocked(h.now())
		h.mu.RUnlock()
		h.recordEvent(RelayEvent{Action: "session.end", SessionMetrics: metrics, Transport: transportName(viewer.p2p.Load()), EndReason: viewer.endReason(), DeviceID: agent.id, SessionID: viewer.id, ViewerID: viewer.viewerID, ViewerName: viewer.name, Mode: modeName(viewer.control.Load()), Authorization: viewer.authorization, Guest: viewer.guest, Capabilities: capabilities, Outcome: "success", RemoteAddr: remoteAddr})
		h.removeViewer(viewer)
	}()
	// The limiter must exist before the writer goroutine reads it.
	relayLimits := h.openRelayLimiter(viewer)
	if viewer.closeTURN != nil {
		defer viewer.closeTURN()
	}
	viewer.writerActive.Store(true)
	go viewer.writeLoop()
	if viewer.relayDisabled {
		go viewer.enforceDirect()
	}
	if sessionLimit > 0 {
		timer := time.AfterFunc(sessionLimit, func() {
			viewer.enqueueFinalControl(protocol.Message{Type: "error", ErrorCode: "session_timeout", Error: "已达到会话时长上限"})
		})
		defer timer.Stop()
	}
	var authorizationExpiry *time.Timer
	if !viewerIdentity.AuthorizedUntil.IsZero() {
		authorizationExpiry = time.AfterFunc(time.Until(viewerIdentity.AuthorizedUntil), viewer.close)
		defer authorizationExpiry.Stop()
	}
	h.mu.RLock()
	var iceServers []protocol.ICEServer
	if hasInitialPeerTransportCapability(viewer.capabilities) {
		iceServers = cloneICEServers(h.iceServers)
	}
	iceProvider := h.iceProvider
	h.mu.RUnlock()
	iceExpiresAt := int64(0)
	iceRenewAt := int64(0)
	if (viewer.directOnly || iceProvider != nil || viewer.issueTURN != nil) && hasInitialPeerTransportCapability(viewer.capabilities) {
		now := h.now().UTC()
		agentICE, agentICEExpiresAt, viewerICE, viewerICEExpiresAt := viewer.iceForNegotiation(iceServers, iceProvider, viewer.negotiationID, now)
		iceServers, iceExpiresAt = viewerICE, viewerICEExpiresAt
		iceRenewAt = credentialRenewAt(now, iceExpiresAt)
		// This message is queued before viewer_ready. The Viewer cannot create an
		// offer until ready arrives, and its later offer is forwarded through this
		// same Agent control queue, so the Agent always sees matching ICE first.
		agent.enqueueControl(protocol.Message{
			Type: "ice_servers", SessionID: viewer.id, NegotiationID: viewer.negotiationID,
			ICEServers: agentICE, ICEExpiresAt: agentICEExpiresAt,
		})
		h.logSessionICE("start", viewer, agentICE, iceServers)
	} else if hasInitialPeerTransportCapability(viewer.capabilities) {
		h.logSessionICE("start_static", viewer, nil, iceServers)
	}
	h.setViewerICESchedule(viewer, viewer.negotiationID, iceExpiresAt, iceRenewAt)
	viewer.enqueueControl(protocol.Message{
		Type: "viewer_ready", FastStart: true, DeviceID: agent.id, Name: agent.name,
		ControlRequest: controlRequest,
		Platform:       agent.platform, Width: agent.width, Height: agent.height,
		Mode: modeName(viewer.control.Load()), Capabilities: viewerCapabilities, Transport: "relay", SessionID: viewer.id,
		NegotiationID: viewer.negotiationID,
		ICEServers:    iceServers, ICEExpiresAt: iceExpiresAt, ICERenewAt: iceRenewAt,
		Authorization: viewer.authorization, Guest: viewer.guest,
		NativeOperation:    viewer.nativeOperation,
		NativeIntentDigest: viewer.nativeIntentDigest,
		ExpiresAt:          decision.message.ExpiresAt, GrantNonce: decision.message.GrantNonce, Signature: decision.message.Signature,
		SessionDataBoundary: decision.message.SessionDataBoundary,
		PublicKey:           base64.RawURLEncoding.EncodeToString(agent.publicKey),
		RelayLimits:         relayLimits,
	})
	agent.enqueueControl(protocol.Message{Type: "viewer_count", Count: viewerCount})
	agent.enqueueControl(protocol.Message{Type: "session_list", Sessions: sessions, Count: viewerCount})

	lastKeyFrameRequest := time.Time{}
	var metadataBudget, approvalBudget sessionBudget
	lastSecureLivenessRequest := time.Time{}
	lastSecureFeedbackRequest := time.Time{}
	lastViewerPing := time.Time{}
	lastTrafficReport := time.Time{}
	viewerNegotiationID := viewer.negotiationID
	viewerOfferSent := false
	viewerICE := trickleICEState{}
	for {
		kind, payload, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		if kind != protocol.TextMessage || len(payload) > maxControlPayload {
			continue
		}
		var message protocol.Message
		if err := json.Unmarshal(payload, &message); err != nil {
			continue
		}
		if viewer.relayDisabled {
			switch message.Type {
			case "secure_file", "secure_control", "secure_clipboard", "secure_terminal", "secure_ports":
				continue
			}
		}
		if message.Type != "secure_file" {
			viewer.limiter.AddRelay(len(payload))
		}
		switch message.Type {
		case "traffic_report":
			viewer.acceptTrafficReport(message, h.now(), &lastTrafficReport)
		case "mode":
			h.mu.Lock()
			allowControl := protocol.HasCapability(viewer.capabilities, protocol.CapabilityControl)
			viewer.control.Store(message.Mode == "control" && allowControl)
			mode := viewer.modeLocked()
			h.mu.Unlock()
			viewer.enqueueControl(mode)
			h.notifyAgentSessions(agent)
		case "secure_hello":
			if !viewer.secure.Load() && message.ViewerKey != "" && message.Signature != "" && len(message.ViewerKey) <= 256 && len(message.Signature) <= 256 {
				agent.enqueueControl(protocol.Message{
					Type: "secure_hello", SessionID: viewer.id, ViewerID: viewer.viewerID,
					ViewerKey: message.ViewerKey, PublicKey: viewer.publicKey, Signature: message.Signature,
				})
			}
		case "secure_control":
			if viewer.secure.Load() && viewer.control.Load() && message.Ciphertext != "" && len(message.Ciphertext) <= maxControlPayload {
				agent.enqueueControl(protocol.Message{Type: "secure_control", SessionID: viewer.id, Ciphertext: message.Ciphertext})
			}
		case "secure_clipboard":
			h.forwardViewerClipboard(viewer, message)
		case "secure_file":
			if viewer.secure.Load() && viewer.files.Load() && message.Ciphertext != "" && len(message.Ciphertext) <= maxControlPayload &&
				!viewer.waitViewerFile(len(payload)) {
				continue
			}
			h.forwardViewerFile(viewer, message)
		case "secure_terminal":
			h.forwardViewerTerminal(viewer, message)
		case "secure_ports":
			h.forwardViewerPorts(viewer, message)
		case "screen_keyframe":
			now := h.now()
			if viewer.secure.Load() && (lastKeyFrameRequest.IsZero() || now.Sub(lastKeyFrameRequest) >= time.Second) {
				lastKeyFrameRequest = now
				agent.enqueueControl(protocol.Message{Type: "screen_keyframe", SessionID: viewer.id})
			}
		case "control_request":
			// The first ICE exchange may have spent the entire metadata burst.
			// Give this small, separately validated envelope its own budget.
			if viewer.secure.Load() && len(message.Ciphertext) > 0 && len(message.Ciphertext) <= 512 && approvalBudget.allow(h.now()) {
				h.mu.RLock()
				available := viewer.controlCheck != nil
				h.mu.RUnlock()
				if available {
					agent.enqueueControl(protocol.Message{Type: "control_request", SessionID: viewer.id, Ciphertext: message.Ciphertext})
				}
			}
		case "secure_session":
			if viewer.secure.Load() && message.Ciphertext != "" && len(message.Ciphertext) <= maxControlPayload && metadataBudget.allow(h.now()) {
				agent.enqueueControl(protocol.Message{Type: "secure_session", SessionID: viewer.id, Ciphertext: message.Ciphertext})
			}
		case "secure_liveness":
			now := h.now()
			if viewer.secure.Load() && message.Ciphertext != "" && len(message.Ciphertext) <= maxControlPayload &&
				(lastSecureLivenessRequest.IsZero() || now.Sub(lastSecureLivenessRequest) >= time.Second) {
				lastSecureLivenessRequest = now
				agent.enqueueControl(protocol.Message{Type: "secure_liveness", SessionID: viewer.id, Ciphertext: message.Ciphertext})
			}
		case "secure_feedback":
			now := h.now()
			if viewer.secure.Load() && message.Ciphertext != "" && len(message.Ciphertext) <= maxControlPayload &&
				(lastSecureFeedbackRequest.IsZero() || now.Sub(lastSecureFeedbackRequest) >= time.Second) {
				lastSecureFeedbackRequest = now
				agent.enqueueControl(protocol.Message{Type: "secure_feedback", SessionID: viewer.id, Ciphertext: message.Ciphertext})
			}
		case "ping":
			now := h.now()
			if protocol.ValidViewerPingID(message.PingID) && message.SentAt > 0 && message.SentAt <= 1<<53-1 &&
				(lastViewerPing.IsZero() || now.Sub(lastViewerPing) >= time.Second) {
				lastViewerPing = now
				viewer.enqueueControl(protocol.Message{Type: "pong", PingID: message.PingID, SentAt: message.SentAt})
			}
		case "webrtc_offer":
			resolvedID, valid := resolveNegotiationID(message.NegotiationID, viewerNegotiationID)
			h.mu.RLock()
			restart := viewer.iceRestart
			credentialRenewal := viewer.credentialRenewal
			previousNegotiationID := viewer.previousNegotiationID
			h.mu.RUnlock()
			restartValid := restart && message.ICERestart && message.CredentialRenewal == credentialRenewal &&
				message.PreviousNegotiationID == previousNegotiationID ||
				!restart && !message.ICERestart && !message.CredentialRenewal && message.PreviousNegotiationID == ""
			if viewer.secure.Load() && viewer.peerTransport.Load() && valid && restartValid && !viewerOfferSent && message.SDP != "" && len(message.SDP) <= maxControlPayload {
				viewerOfferSent = true
				viewerICE = trickleICEState{}
				h.mu.Lock()
				viewer.viewerOffered = viewer.negotiationID == resolvedID
				h.mu.Unlock()
				agent.enqueueControl(protocol.Message{
					Type: "webrtc_offer", SessionID: viewer.id, NegotiationID: resolvedID,
					PreviousNegotiationID: previousNegotiationID, ICERestart: restart,
					CredentialRenewal: credentialRenewal, SDP: message.SDP,
				})
			}
		case "webrtc_ice_candidate":
			resolvedID, valid := resolveNegotiationID(message.NegotiationID, viewerNegotiationID)
			if viewer.secure.Load() && viewer.peerTransport.Load() && viewerOfferSent && valid && viewerICE.accept(message) {
				agent.enqueueControl(protocol.Message{Type: "webrtc_ice_candidate", SessionID: viewer.id, NegotiationID: resolvedID, ICECandidate: message.ICECandidate})
			}
		case "webrtc_ice_complete":
			resolvedID, valid := resolveNegotiationID(message.NegotiationID, viewerNegotiationID)
			if viewer.secure.Load() && viewer.peerTransport.Load() && viewerOfferSent && valid && viewerICE.accept(message) {
				agent.enqueueControl(protocol.Message{Type: "webrtc_ice_complete", SessionID: viewer.id, NegotiationID: resolvedID})
			}
		case "webrtc_prepare":
			if viewer.secure.Load() && viewer.peerTransport.Load() && message.NegotiationID == "" && message.PreviousNegotiationID == "" && !message.ICERestart &&
				message.SDP == "" && message.ICECandidate == nil && (message.Transport == "" || message.Transport == "p2p_only") {
				prepared, ok := h.prepareViewerWebRTC(viewer, message.Transport == "p2p_only")
				if ok {
					viewerNegotiationID = prepared.NegotiationID
					viewerOfferSent = false
					viewerICE = trickleICEState{}
					viewer.enqueueControl(prepared)
				} else {
					viewer.enqueueControl(protocol.Message{Type: "webrtc_failed", ErrorCode: "webrtc_redial_denied", Error: "WebRTC 自动重拨次数或频率已受限"})
				}
			}
		case "webrtc_restart":
			if viewer.secure.Load() && viewer.peerTransport.Load() && protocol.ValidNegotiationID(message.NegotiationID) &&
				message.PreviousNegotiationID == "" && !message.ICERestart && message.SDP == "" && message.ICECandidate == nil {
				prepared, ok := h.prepareViewerICERestart(viewer, message.NegotiationID)
				if ok {
					viewerNegotiationID = prepared.NegotiationID
					viewerOfferSent = false
					viewerICE = trickleICEState{}
					viewer.enqueueControl(prepared)
				} else {
					viewer.enqueueControl(protocol.Message{Type: "webrtc_failed", NegotiationID: message.NegotiationID, ErrorCode: "webrtc_restart_denied", Error: "ICE 自动重启次数、频率或协商状态已受限"})
				}
			}
		case "webrtc_renew":
			if viewer.secure.Load() && viewer.peerTransport.Load() && protocol.ValidNegotiationID(message.NegotiationID) &&
				message.PreviousNegotiationID == "" && !message.ICERestart && !message.CredentialRenewal &&
				message.SDP == "" && message.ICECandidate == nil {
				prepared, ok := h.prepareViewerCredentialRenewal(viewer, message.NegotiationID)
				if ok {
					viewerNegotiationID = prepared.NegotiationID
					viewerOfferSent = false
					viewerICE = trickleICEState{}
					viewer.enqueueControl(prepared)
				} else {
					viewer.enqueueControl(protocol.Message{Type: "webrtc_failed", NegotiationID: message.NegotiationID, ErrorCode: "webrtc_renewal_denied", Error: "TURN 凭据续期时机、频率或协商状态无效"})
				}
			}
		case "transport":
			h.mu.Lock()
			negotiated := viewer.viewerOffered && viewer.agentAnswered
			viewer.selectRouteLocked(h.now(), viewer.secure.Load() && viewer.peerTransport.Load() && negotiated && message.Transport == "webrtc", message.Route, message.Reason)
			h.mu.Unlock()
			viewer.enqueueControl(protocol.Message{Type: "transport", Transport: transportName(viewer.p2p.Load())})
			h.notifyAgentSessions(agent)
		}
	}
}

func (h *Hub) recordEvent(event RelayEvent) {
	if h.events != nil {
		h.events.RecordRelayEvent(context.Background(), event)
	}
}

func (h *Hub) validateAgentHello(message *protocol.Message) error {
	if message.Type != "agent_hello" || !deviceIDPattern.MatchString(message.DeviceID) {
		return ErrInvalidHello
	}
	message.Name = strings.TrimSpace(message.Name)
	if message.Name == "" || len(message.Name) > 80 || message.Code != "" || message.CodeHash != "" {
		return ErrInvalidHello
	}
	key, err := base64.RawURLEncoding.DecodeString(message.AssistanceKey)
	if err != nil || len(key) != 65 || message.AssistanceKeyExpiresAt != message.ExpiresAt {
		return ErrInvalidHello
	}
	if _, err := ecdh.P256().NewPublicKey(key); err != nil {
		return ErrInvalidHello
	}
	keySignature, err := base64.RawURLEncoding.DecodeString(message.AssistanceKeySignature)
	if err != nil || len(keySignature) != ed25519.SignatureSize {
		return ErrInvalidHello
	}
	now := h.now()
	expiresAt := time.Unix(message.ExpiresAt, 0)
	if !expiresAt.After(now) || expiresAt.After(now.Add(assistanceTTL+agentProofTTL)) {
		return ErrInvalidHello
	}
	if h.authorizer == nil && h.enrollToken != "" && !secureEqual(h.enrollToken, message.Token) {
		return ErrUnauthorized
	}
	if len(message.Platform) > 32 || len(message.Version) > 32 {
		return ErrInvalidHello
	}
	if message.RelayMonitoringPolicy == "" {
		message.RelayMonitoringPolicy = "off"
	}
	if !protocol.ValidRelayMonitoringPolicy(message.RelayMonitoringPolicy) {
		return ErrInvalidHello
	}
	capabilities, valid := protocol.NormalizeCapabilities(message.Capabilities)
	if !valid {
		return ErrInvalidHello
	}
	message.Capabilities = capabilities
	return nil
}

func decodeAgentProof(challenge string, message *protocol.Message) ([]byte, error) {
	publicKey, err := base64.RawURLEncoding.DecodeString(message.PublicKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		return nil, ErrUnauthorized
	}
	signature, err := base64.RawURLEncoding.DecodeString(message.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, ErrUnauthorized
	}
	if !ed25519.Verify(ed25519.PublicKey(publicKey), protocol.AgentProofPayload(
		challenge, message.DeviceID, message.PublicKey, message.AssistanceKey, message.AssistanceKeyExpiresAt, message.Capabilities,
		message.AssistanceEnabled, message.TrustedAccessEnabled,
	), signature) {
		return nil, ErrUnauthorized
	}
	return publicKey, nil
}

func decodeAgentRotationProof(message *protocol.Message, publicKey []byte) ([]byte, []byte, error) {
	if message == nil {
		return nil, nil, ErrUnauthorized
	}
	if message.PreviousPublicKey == "" && message.KeyRotationSignature == "" {
		return nil, nil, nil
	}
	if message.PreviousPublicKey == "" || message.KeyRotationSignature == "" {
		return nil, nil, ErrUnauthorized
	}
	previousPublicKey, err := base64.RawURLEncoding.DecodeString(message.PreviousPublicKey)
	if err != nil || len(previousPublicKey) != ed25519.PublicKeySize || bytes.Equal(previousPublicKey, publicKey) {
		return nil, nil, ErrUnauthorized
	}
	signature, err := base64.RawURLEncoding.DecodeString(message.KeyRotationSignature)
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(
		ed25519.PublicKey(previousPublicKey),
		protocol.AgentKeyRotationPayload(message.DeviceID, message.PreviousPublicKey, message.PublicKey),
		signature,
	) {
		return nil, nil, ErrUnauthorized
	}
	return previousPublicKey, signature, nil
}

func validateAssistanceKey(message *protocol.Message, identityKey []byte) error {
	if message == nil || len(identityKey) != ed25519.PublicKeySize || message.AssistanceKeyExpiresAt != message.ExpiresAt {
		return ErrUnauthorized
	}
	key, err := base64.RawURLEncoding.DecodeString(message.AssistanceKey)
	if err != nil || len(key) != 65 {
		return ErrUnauthorized
	}
	if _, err := ecdh.P256().NewPublicKey(key); err != nil {
		return ErrUnauthorized
	}
	signature, err := base64.RawURLEncoding.DecodeString(message.AssistanceKeySignature)
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(
		ed25519.PublicKey(identityKey),
		protocol.AssistanceKeyPayload(message.DeviceID, message.PublicKey, message.AssistanceKey, message.AssistanceKeyExpiresAt),
		signature,
	) {
		return ErrUnauthorized
	}
	return nil
}

func decodeViewerProof(challenge string, message *protocol.Message) ([]byte, error) {
	publicKey, err := base64.RawURLEncoding.DecodeString(message.PublicKey)
	if err != nil || len(publicKey) != ed25519.PublicKeySize {
		return nil, ErrUnauthorized
	}
	signature, err := base64.RawURLEncoding.DecodeString(message.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, ErrUnauthorized
	}
	if !ed25519.Verify(ed25519.PublicKey(publicKey), protocol.ViewerProofPayload(challenge, message.ViewerID, message.PublicKey), signature) {
		return nil, ErrUnauthorized
	}
	return publicKey, nil
}

func fingerprintPublicKey(publicKey []byte) string {
	hash := sha256.Sum256(publicKey)
	return "SHA256:" + base64.RawURLEncoding.EncodeToString(hash[:])
}

// DisconnectDevice immediately closes a currently online device after an
// administrator revokes its durable identity.
func (h *Hub) DisconnectDevice(deviceID, reason string) bool {
	h.admission.Lock()
	defer h.admission.Unlock()
	h.mu.RLock()
	agent := h.devices[deviceID]
	h.mu.RUnlock()
	if agent == nil {
		return false
	}
	h.disconnectAgent(agent, reason)
	return true
}

func (h *Hub) verifyAssistanceLocked(agent *agentSession) error {
	if !agent.assistanceEnabled {
		return ErrAssistanceDisabled
	}
	if !h.now().Before(h.assistExpiryLocked(agent)) {
		return ErrGrantExpired
	}
	if agent.codeUsed || agent.codePending {
		return ErrGrantUsed
	}
	return nil
}

// verifyAssistanceShareLocked binds a bearer invitation to the exact Agent
// connection and current one-time grant. Callers must hold h.mu for reading.
func (h *Hub) verifyAssistanceShareLocked(agent *agentSession, hello *protocol.Message, now time.Time) ([]string, bool) {
	if agent == nil || agent.closed.Load() || !agent.assistanceEnabled || hello == nil || hello.Share == nil || agent.codeUsed ||
		hello.Authorization != protocol.AuthorizationAssistance || hello.Share.ExpiresAt != agent.codeExpires.Unix() {
		return nil, false
	}
	capabilities, valid := protocol.VerifyAssistanceShare(hello.Share, agent.id, agent.publicKey, now)
	if !valid || !sameStrings(capabilities, hello.Share.Capabilities) || !capabilitiesSubset(capabilities, agent.capabilities) {
		return nil, false
	}
	return capabilities, true
}

func grantError(err error) (string, string) {
	switch {
	case errors.Is(err, ErrAssistanceDisabled):
		return "assistance_disabled", "被控端已关闭他人远程协助"
	case errors.Is(err, ErrGrantExpired):
		return "code_expired", "临时协助码已过期，请在被控端刷新"
	case errors.Is(err, ErrGrantUsed):
		return "code_used", "临时协助码已使用，请等待被控端刷新"
	default:
		return "invalid_code", "临时协助码不正确"
	}
}

func retryableAssistanceError(code string) bool {
	return code == "invalid_assistance_credential" || code == "host_assistance_rate_limited"
}

func validAssistanceResponse(message protocol.Message, sessionID, grantNonce string) bool {
	if message.Type != "assistance_response" || message.SessionID != sessionID || message.GrantNonce != grantNonce ||
		message.Code != "" || message.CodeHash != "" || message.AssistanceViewerKey == "" || message.AssistanceCiphertext == "" {
		return false
	}
	viewerKey, err := base64.RawURLEncoding.DecodeString(message.AssistanceViewerKey)
	if err != nil || len(viewerKey) != 65 {
		return false
	}
	if _, err := ecdh.P256().NewPublicKey(viewerKey); err != nil {
		return false
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(message.AssistanceCiphertext)
	return err == nil && len(ciphertext) >= 12+16+4 && len(ciphertext) <= 12+16+32
}

func (h *Hub) releaseAssistanceReservation(agent *agentSession) {
	h.mu.Lock()
	if h.devices[agent.id] == agent && !agent.closed.Load() {
		agent.codePending = false
	}
	h.mu.Unlock()
}

func (h *Hub) requestAssistanceRotation(agent *agentSession) {
	h.mu.Lock()
	if h.devices[agent.id] != agent || agent.closed.Load() || !agent.assistanceEnabled || hasAssistanceViewerLocked(agent) {
		h.mu.Unlock()
		return
	}
	agent.codeUsed = true
	h.mu.Unlock()
	agent.enqueueControl(protocol.Message{Type: "assistance_rotate_required"})
}

func (h *Hub) acceptAssistanceRotation(agent *agentSession, message protocol.Message) {
	message.DeviceID = agent.id
	message.PublicKey = base64.RawURLEncoding.EncodeToString(agent.publicKey)
	capabilities, valid := protocol.NormalizeCapabilities(message.Capabilities)
	now := h.now()
	expiresAt := time.Unix(message.ExpiresAt, 0)
	valid = valid && sameStrings(capabilities, message.Capabilities) && message.Code == "" && message.CodeHash == "" &&
		expiresAt.After(now) && !expiresAt.After(now.Add(assistanceTTL+agentProofTTL))
	valid = valid && validateAssistanceKey(&message, agent.publicKey) == nil

	h.mu.Lock()
	if h.devices[agent.id] != agent || agent.closed.Load() {
		h.mu.Unlock()
		return
	}
	valid = valid && agent.assistanceEnabled && !hasAssistanceViewerLocked(agent) && !agent.codePending && sameStrings(capabilities, agent.capabilities)
	if valid {
		agent.codeIssued = now
		agent.codeExpires = expiresAt.UTC()
		agent.codeUsed = false
		agent.assistanceKey = message.AssistanceKey
		agent.assistanceKeySignature = message.AssistanceKeySignature
		agent.assistanceKeyExpiresAt = message.AssistanceKeyExpiresAt
	}
	h.mu.Unlock()
	if !valid {
		agent.enqueueControl(protocol.Message{Type: "error", ErrorCode: "invalid_assistance_rotation", Error: "新的临时协助码无效或当前仍有活动会话"})
		return
	}
	agent.enqueueControl(protocol.Message{Type: "assistance_ready", ExpiresAt: message.ExpiresAt, Capabilities: capabilities})
}

func (h *Hub) updateAssistancePolicy(agent *agentSession, requested []string) {
	h.mu.RLock()
	assistanceEnabled := agent.assistanceEnabled
	trustedAccessEnabled := agent.trustedAccessEnabled
	h.mu.RUnlock()
	h.updateAccessPolicy(agent, protocol.Message{
		Type: "access_policy", AssistanceEnabled: assistanceEnabled,
		TrustedAccessEnabled: trustedAccessEnabled, Capabilities: requested,
	})
}

func (h *Hub) updateAccessPolicy(agent *agentSession, message protocol.Message) {
	if message.RelayMonitoringPolicy == "" {
		message.RelayMonitoringPolicy = "off"
	}
	if !protocol.ValidRelayMonitoringPolicy(message.RelayMonitoringPolicy) {
		h.recordEvent(RelayEvent{Action: "access.policy", DeviceID: agent.id, Outcome: "denied"})
		agent.enqueueControl(protocol.Message{Type: "error", ErrorCode: "invalid_access_policy", Error: "Relay 健康检查策略无效"})
		return
	}
	requested := message.Capabilities
	capabilities, valid := protocol.NormalizeCapabilities(requested)
	if !valid || !sameStrings(capabilities, requested) {
		h.recordEvent(RelayEvent{Action: "access.policy", DeviceID: agent.id, Outcome: "denied"})
		agent.enqueueControl(protocol.Message{Type: "error", ErrorCode: "invalid_access_policy", Error: "远程访问策略无效"})
		return
	}
	h.mu.Lock()
	if h.devices[agent.id] != agent || agent.closed.Load() {
		h.mu.Unlock()
		return
	}
	wasAssistanceEnabled := agent.assistanceEnabled
	agent.assistanceEnabled = message.AssistanceEnabled
	agent.trustedAccessEnabled = message.TrustedAccessEnabled
	agent.relayMonitoringPolicy = message.RelayMonitoringPolicy
	agent.capabilities = append(agent.capabilities[:0], capabilities...)
	restricted := make([]*viewerSession, 0)
	disconnected := make([]*viewerSession, 0)
	disconnectSet := make(map[*viewerSession]struct{})
	if !agent.assistanceEnabled {
		agent.codeUsed = true
	}
	for viewer := range agent.viewers {
		control := protocol.HasCapability(viewer.capabilities, protocol.CapabilityControl) &&
			protocol.HasCapability(capabilities, protocol.CapabilityControl)
		clipboard := protocol.HasCapability(viewer.capabilities, protocol.CapabilityClipboard) &&
			protocol.HasCapability(capabilities, protocol.CapabilityClipboard)
		files := protocol.HasCapability(viewer.capabilities, protocol.CapabilityFiles) &&
			protocol.HasCapability(capabilities, protocol.CapabilityFiles)
		terminal := protocol.HasCapability(viewer.capabilities, protocol.CapabilityTerminal) &&
			protocol.HasCapability(capabilities, protocol.CapabilityTerminal)
		ports := protocol.HasCapability(viewer.capabilities, protocol.CapabilityPorts) &&
			protocol.HasCapability(capabilities, protocol.CapabilityPorts)
		audio := protocol.HasCapability(viewer.capabilities, protocol.CapabilityAudio) &&
			protocol.HasCapability(capabilities, protocol.CapabilityAudio)
		wake := protocol.HasCapability(viewer.capabilities, protocol.CapabilityWake) &&
			protocol.HasCapability(capabilities, protocol.CapabilityWake)
		power := protocol.HasCapability(viewer.capabilities, protocol.CapabilityPower) &&
			protocol.HasCapability(capabilities, protocol.CapabilityPower)
		next := capabilitiesLike(viewer.capabilities, control, clipboard, files, terminal, ports, audio, wake, power)
		if len(next) == 0 {
			// Fail closed before releasing the Hub lock. close() only stops the
			// socket; an already queued opaque tool message must not pass a stale
			// atomic capability while the Viewer goroutine unwinds.
			viewer.capabilities = nil
			viewer.control.Store(false)
			viewer.clipboard.Store(false)
			viewer.files.Store(false)
			viewer.terminal.Store(false)
			viewer.ports.Store(false)
			viewer.audio.Store(false)
			viewer.wake.Store(false)
			viewer.power.Store(false)
			disconnected = append(disconnected, viewer)
			disconnectSet[viewer] = struct{}{}
			continue
		}
		disableRequests := !protocol.HasCapability(capabilities, protocol.CapabilityControl)
		if !sameStrings(next, viewer.capabilities) || disableRequests && viewer.controlCheck != nil {
			viewer.capabilities = next
			restricted = append(restricted, viewer)
		}
		if disableRequests {
			viewer.controlCheck = nil
		}
		if !control {
			viewer.control.Store(false)
		}
		viewer.clipboard.Store(clipboard)
		viewer.files.Store(files)
		viewer.terminal.Store(terminal)
		viewer.ports.Store(ports)
		viewer.audio.Store(audio)
		viewer.wake.Store(wake)
		viewer.power.Store(power)
	}
	for viewer := range agent.viewers {
		if (!agent.assistanceEnabled && viewer.authorization == protocol.AuthorizationAssistance) ||
			(!agent.trustedAccessEnabled && viewer.authorization == protocol.AuthorizationDeviceTrust) {
			if _, exists := disconnectSet[viewer]; !exists {
				disconnected = append(disconnected, viewer)
				disconnectSet[viewer] = struct{}{}
			}
		}
	}
	h.mu.Unlock()
	agent.enqueueControl(protocol.Message{
		Type: "access_policy", AssistanceEnabled: message.AssistanceEnabled,
		TrustedAccessEnabled: message.TrustedAccessEnabled, Capabilities: append([]string(nil), capabilities...),
	})
	h.recordEvent(RelayEvent{
		Action:       "access.policy",
		DeviceID:     agent.id,
		Capabilities: append([]string(nil), capabilities...),
		Outcome:      "success",
	})
	for _, viewer := range restricted {
		h.mu.RLock()
		mode := viewer.modeLocked()
		h.mu.RUnlock()
		viewer.enqueueControl(mode)
	}
	for _, viewer := range disconnected {
		viewer.enqueueFinalControl(protocol.Message{Type: "error", ErrorCode: "host_policy_disabled", Error: "被控端已关闭当前远程访问方式"})
	}
	if len(restricted) > 0 || len(disconnected) > 0 {
		h.notifyAgentSessions(agent)
	}
	if message.AssistanceEnabled && !wasAssistanceEnabled {
		agent.enqueueControl(protocol.Message{Type: "assistance_rotate_required"})
	}
}

// revokeSessionCapability mirrors an already authoritative Agent-local
// reduction into the gateway. The Relay may only remove a capability from the
// current session and can never use this message to add one or rewrite a
// signed Grant. Agent execution has already failed closed if this delivery is
// delayed or unavailable.
func (h *Hub) revokeSessionCapability(agent *agentSession, message protocol.Message) {
	if message.SessionID == "" || !protocol.ValidRevocableSessionCapability(message.Capability) {
		h.recordEvent(RelayEvent{Action: "session.capability_revoke", DeviceID: agent.id, Outcome: "denied"})
		agent.enqueueControl(protocol.Message{Type: "error", ErrorCode: "invalid_session_capability_revoke", Error: "逐会话能力收回无效"})
		return
	}
	h.mu.Lock()
	if h.devices[agent.id] != agent || agent.closed.Load() {
		h.mu.Unlock()
		return
	}
	var target *viewerSession
	for viewer := range agent.viewers {
		if viewer.id == message.SessionID {
			target = viewer
			break
		}
	}
	if target == nil || !protocol.HasCapability(target.capabilities, message.Capability) || len(target.capabilities) <= 1 {
		h.mu.Unlock()
		h.recordEvent(RelayEvent{
			Action: "session.capability_revoke", DeviceID: agent.id, SessionID: message.SessionID,
			Capabilities: []string{message.Capability}, Outcome: "denied",
		})
		return
	}
	next := make([]string, 0, len(target.capabilities)-1)
	for _, capability := range target.capabilities {
		if capability != message.Capability {
			next = append(next, capability)
		}
	}
	target.capabilities = next
	switch message.Capability {
	case protocol.CapabilityControl:
		target.control.Store(false)
		target.controlCheck = nil
	case protocol.CapabilityClipboard:
		target.clipboard.Store(false)
	case protocol.CapabilityFiles:
		target.files.Store(false)
	case protocol.CapabilityTerminal:
		target.terminal.Store(false)
	case protocol.CapabilityPorts:
		target.ports.Store(false)
	case protocol.CapabilityAudio:
		target.audio.Store(false)
	case protocol.CapabilityWake:
		target.wake.Store(false)
	case protocol.CapabilityPower:
		target.power.Store(false)
	}
	mode := target.modeLocked()
	h.mu.Unlock()

	target.enqueueControl(mode)
	h.notifyAgentSessions(agent)
	h.recordEvent(RelayEvent{
		Action: "session.capability_revoke", DeviceID: agent.id, SessionID: message.SessionID,
		Capabilities: []string{message.Capability}, Outcome: "success",
	})
}

func (h *Hub) notifyAgentSessions(agent *agentSession) {
	h.mu.RLock()
	sessions := sessionsForAgentLocked(agent)
	count := len(sessions)
	h.mu.RUnlock()
	if agent.closed.Load() {
		return
	}
	agent.enqueueControl(protocol.Message{Type: "session_list", Sessions: sessions, Count: count})
}

func sessionsForAgentLocked(agent *agentSession) []protocol.SessionInfo {
	sessions := make([]protocol.SessionInfo, 0, len(agent.viewers))
	for viewer := range agent.viewers {
		sessions = append(sessions, protocol.SessionInfo{
			ID:                 viewer.id,
			ViewerID:           viewer.viewerID,
			ViewerName:         viewer.name,
			ViewerFingerprint:  viewer.fingerprint,
			Mode:               modeName(viewer.control.Load()),
			Capabilities:       append([]string(nil), viewer.capabilities...),
			Authorization:      viewer.authorization,
			Guest:              viewer.guest,
			NativeOperation:    viewer.nativeOperation,
			NativeIntentDigest: viewer.nativeIntentDigest,
			Transport:          transportName(viewer.p2p.Load()),
			Secure:             viewer.secure.Load(),
			StartedAt:          viewer.startedAt.Unix(),
		})
	}
	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].StartedAt == sessions[j].StartedAt {
			return sessions[i].ID < sessions[j].ID
		}
		return sessions[i].StartedAt < sessions[j].StartedAt
	})
	return sessions
}

func hasAssistanceViewerLocked(agent *agentSession) bool {
	for viewer := range agent.viewers {
		if viewer.authorization == protocol.AuthorizationAssistance {
			return true
		}
	}
	return false
}

// DisconnectViewerIdentity closes every active session owned by a revoked
// persistent browser identity.
func (h *Hub) DisconnectViewerIdentity(viewerID, reason string) int {
	h.mu.RLock()
	targets := make([]*viewerSession, 0)
	for _, agent := range h.devices {
		for viewer := range agent.viewers {
			if viewer.viewerID == viewerID {
				targets = append(targets, viewer)
			}
		}
	}
	h.mu.RUnlock()
	for _, viewer := range targets {
		viewer.enqueueFinalControl(protocol.Message{Type: "error", ErrorCode: reason, Error: "控制设备身份已撤销"})
	}
	return len(targets)
}

func (h *Hub) disconnectViewer(agent *agentSession, sessionID, reason string) {
	if sessionID == "" {
		return
	}
	h.mu.RLock()
	var target *viewerSession
	for viewer := range agent.viewers {
		if viewer.id == sessionID {
			target = viewer
			break
		}
	}
	h.mu.RUnlock()
	if target == nil {
		return
	}
	target.enqueueFinalControl(protocol.Message{Type: "error", ErrorCode: reason, Error: "被控端已断开本次远程会话"})
}

func (h *Hub) forwardAgentSignal(agent *agentSession, message protocol.Message) {
	h.mu.RLock()
	var target *viewerSession
	for viewer := range agent.viewers {
		if viewer.id == message.SessionID {
			target = viewer
			break
		}
	}
	h.mu.RUnlock()
	if target == nil {
		return
	}
	if message.Type == "secure_ready" {
		if message.AgentKey == "" || message.PublicKey == "" || message.Signature == "" || len(message.AgentKey) > 256 || len(message.PublicKey) > 256 || len(message.Signature) > 256 {
			return
		}
		target.secure.Store(true)
	}
	target.enqueueControl(protocol.Message{
		Type: message.Type, SessionID: target.id, SDP: message.SDP,
		AgentKey: message.AgentKey, PublicKey: message.PublicKey, Signature: message.Signature,
		Error: message.Error, ErrorCode: message.ErrorCode,
	})
	if message.Type == "secure_ready" {
		h.notifyAgentSessions(agent)
	}
}

func (h *Hub) forwardAgentWebRTCSignal(agent *agentSession, message protocol.Message) {
	h.mu.Lock()
	var target *viewerSession
	for viewer := range agent.viewers {
		if viewer.id == message.SessionID {
			target = viewer
			break
		}
	}
	if target == nil || !target.secure.Load() {
		h.mu.Unlock()
		return
	}
	negotiationID, valid := resolveNegotiationID(message.NegotiationID, target.negotiationID)
	if !valid {
		h.mu.Unlock()
		return
	}
	restart := target.iceRestart
	credentialRenewal := target.credentialRenewal
	previousNegotiationID := target.previousNegotiationID
	switch message.Type {
	case "webrtc_answer":
		if !target.viewerOffered || target.agentAnswered || message.SDP == "" || len(message.SDP) > maxControlPayload {
			h.mu.Unlock()
			return
		}
		target.agentAnswered = true
		if restart {
			target.iceRestart = false
			target.credentialRenewal = false
			target.previousNegotiationID = ""
		}
	case "webrtc_failed":
		if len(message.Error) > 1024 || len(message.ErrorCode) > 128 {
			h.mu.Unlock()
			return
		}
	default:
		h.mu.Unlock()
		return
	}
	h.mu.Unlock()
	target.enqueueControl(protocol.Message{
		Type: message.Type, SessionID: target.id, NegotiationID: negotiationID,
		PreviousNegotiationID: previousNegotiationID, ICERestart: restart,
		CredentialRenewal: credentialRenewal,
		SDP:               message.SDP, Error: message.Error, ErrorCode: message.ErrorCode,
	})
}

func (h *Hub) forwardAgentICE(agent *agentSession, message protocol.Message) {
	h.mu.Lock()
	var target *viewerSession
	for viewer := range agent.viewers {
		if viewer.id == message.SessionID {
			target = viewer
			break
		}
	}
	if target == nil || !target.secure.Load() || !target.agentAnswered {
		h.mu.Unlock()
		return
	}
	negotiationID, valid := resolveNegotiationID(message.NegotiationID, target.negotiationID)
	if !valid || !target.agentICE.accept(message) {
		h.mu.Unlock()
		return
	}
	forward := protocol.Message{Type: message.Type, SessionID: target.id, NegotiationID: negotiationID}
	switch message.Type {
	case "webrtc_ice_candidate":
		forward.ICECandidate = message.ICECandidate
	case "webrtc_ice_complete":
	default:
		h.mu.Unlock()
		return
	}
	h.mu.Unlock()
	target.enqueueControl(forward)
}

func (h *Hub) forwardAgentSession(agent *agentSession, message protocol.Message) {
	if message.Type != "secure_session" && message.Type != "secure_liveness" {
		return
	}
	h.mu.RLock()
	var target *viewerSession
	for viewer := range agent.viewers {
		if viewer.id == message.SessionID {
			target = viewer
			break
		}
	}
	h.mu.RUnlock()
	if target == nil || !target.secure.Load() || message.Ciphertext == "" || len(message.Ciphertext) > maxControlPayload {
		return
	}
	target.enqueueControl(protocol.Message{Type: message.Type, SessionID: target.id, Ciphertext: message.Ciphertext})
}

func (h *Hub) forwardAgentClipboard(agent *agentSession, message protocol.Message) {
	if message.Ciphertext == "" || len(message.Ciphertext) > maxControlPayload {
		return
	}
	h.mu.RLock()
	var target *viewerSession
	for viewer := range agent.viewers {
		if viewer.id == message.SessionID {
			target = viewer
			break
		}
	}
	h.mu.RUnlock()
	if target == nil || target.relayDisabled || !target.secure.Load() || !target.clipboard.Load() {
		return
	}
	target.enqueueControl(protocol.Message{Type: "secure_clipboard", SessionID: target.id, Ciphertext: message.Ciphertext})
}

func (h *Hub) forwardViewerClipboard(viewer *viewerSession, message protocol.Message) {
	if viewer == nil || viewer.agent == nil || !viewer.secure.Load() || !viewer.clipboard.Load() ||
		message.Ciphertext == "" || len(message.Ciphertext) > maxControlPayload {
		return
	}
	viewer.agent.enqueueControl(protocol.Message{Type: "secure_clipboard", SessionID: viewer.id, Ciphertext: message.Ciphertext})
}

func (h *Hub) forwardAgentFile(agent *agentSession, message protocol.Message) {
	if message.Type != "secure_file" ||
		message.Ciphertext == "" || len(message.Ciphertext) > maxControlPayload {
		return
	}
	h.mu.RLock()
	var target *viewerSession
	for viewer := range agent.viewers {
		if viewer.id == message.SessionID {
			target = viewer
			break
		}
	}
	h.mu.RUnlock()
	if target == nil || target.relayDisabled || !target.secure.Load() || !target.files.Load() {
		return
	}
	target.enqueueFile(protocol.Message{Type: message.Type, SessionID: target.id, Ciphertext: message.Ciphertext})
}

func (h *Hub) forwardViewerFile(viewer *viewerSession, message protocol.Message) {
	if viewer == nil || viewer.agent == nil || !viewer.secure.Load() || !viewer.files.Load() ||
		message.Type != "secure_file" ||
		message.Ciphertext == "" || len(message.Ciphertext) > maxControlPayload {
		return
	}
	viewer.agent.enqueueControl(protocol.Message{Type: message.Type, SessionID: viewer.id, Ciphertext: message.Ciphertext})
}

// Terminal frames are opaque AEAD ciphertext. The Relay checks only the
// authoritative session capability and bounded envelope; it never parses,
// logs or retains terminal commands or output.
func (h *Hub) forwardAgentTerminal(agent *agentSession, message protocol.Message) {
	if message.Type != "secure_terminal" || message.Ciphertext == "" || len(message.Ciphertext) > maxControlPayload {
		return
	}
	h.mu.RLock()
	var target *viewerSession
	for viewer := range agent.viewers {
		if viewer.id == message.SessionID {
			target = viewer
			break
		}
	}
	h.mu.RUnlock()
	if target == nil || target.relayDisabled || !target.secure.Load() || !target.terminal.Load() {
		return
	}
	target.enqueueControl(protocol.Message{Type: message.Type, SessionID: target.id, Ciphertext: message.Ciphertext})
}

func (h *Hub) forwardViewerTerminal(viewer *viewerSession, message protocol.Message) {
	if viewer == nil || viewer.agent == nil || !viewer.secure.Load() || !viewer.terminal.Load() ||
		message.Type != "secure_terminal" || message.Ciphertext == "" || len(message.Ciphertext) > maxControlPayload {
		return
	}
	viewer.agent.enqueueControl(protocol.Message{Type: message.Type, SessionID: viewer.id, Ciphertext: message.Ciphertext})
}

// Port frames are opaque AEAD ciphertext. The Relay never receives the
// target loopback port, connection ID, byte stream, or host socket error.
func (h *Hub) forwardAgentPorts(agent *agentSession, message protocol.Message) {
	if message.Type != "secure_ports" || message.Ciphertext == "" || len(message.Ciphertext) > maxControlPayload {
		return
	}
	h.mu.RLock()
	var target *viewerSession
	for viewer := range agent.viewers {
		if viewer.id == message.SessionID {
			target = viewer
			break
		}
	}
	h.mu.RUnlock()
	if target == nil || target.relayDisabled || !target.secure.Load() || !target.ports.Load() {
		return
	}
	target.enqueueControl(protocol.Message{Type: message.Type, SessionID: target.id, Ciphertext: message.Ciphertext})
}

func (h *Hub) forwardViewerPorts(viewer *viewerSession, message protocol.Message) {
	if viewer == nil || viewer.agent == nil || !viewer.secure.Load() || !viewer.ports.Load() ||
		message.Type != "secure_ports" || message.Ciphertext == "" || len(message.Ciphertext) > maxControlPayload {
		return
	}
	viewer.agent.enqueueControl(protocol.Message{Type: message.Type, SessionID: viewer.id, Ciphertext: message.Ciphertext})
}

// Audio frames are opaque Agent-to-Viewer AEAD records. The one-slot queue is
// latest-only: a slow Viewer hears a gap instead of accumulating stale sound
// or forcing an otherwise healthy control session to disconnect.
func (h *Hub) forwardAgentAudio(agent *agentSession, message protocol.Message) {
	if message.Type != "secure_audio" || message.Ciphertext == "" || len(message.Ciphertext) > maxControlPayload {
		return
	}
	h.mu.RLock()
	var target *viewerSession
	for viewer := range agent.viewers {
		if viewer.id == message.SessionID {
			target = viewer
			break
		}
	}
	h.mu.RUnlock()
	if target == nil || target.relayDisabled || !target.secure.Load() || !target.audio.Load() {
		return
	}
	target.enqueueAudio(protocol.Message{Type: message.Type, SessionID: target.id, Ciphertext: message.Ciphertext})
}

func (h *Hub) recordCapabilityEvent(agent *agentSession, message protocol.Message) {
	clipboardAction := message.Action == "clipboard.read" || message.Action == "clipboard.write"
	fileAction := message.Action == "files.list" || message.Action == "files.upload" || message.Action == "files.download" || message.Action == "files.cancel"
	terminalAction := message.Action == "terminal.start" || message.Action == "terminal.stop" ||
		message.Action == "terminal.detach" || message.Action == "terminal.resume"
	portsAction := message.Action == "ports.start" || message.Action == "ports.stop"
	audioAction := message.Action == "audio.start" || message.Action == "audio.stop"
	wakeAction := message.Action == "wake.request"
	powerAction := message.Action == "power.request"
	if (!clipboardAction && !fileAction && !terminalAction && !portsAction && !audioAction && !wakeAction && !powerAction) ||
		(message.Outcome != "success" && message.Outcome != "denied") {
		return
	}
	h.mu.RLock()
	var event *RelayEvent
	for viewer := range agent.viewers {
		if viewer.id == message.SessionID && (clipboardAction && viewer.clipboard.Load() || fileAction && viewer.files.Load() || terminalAction && viewer.terminal.Load() || portsAction && viewer.ports.Load() || audioAction && viewer.audio.Load() || wakeAction && viewer.wake.Load() || powerAction && viewer.power.Load()) {
			event = &RelayEvent{
				Action: message.Action, DeviceID: agent.id, SessionID: viewer.id,
				ViewerID: viewer.viewerID, ViewerName: viewer.name,
				Mode: modeName(viewer.control.Load()), Authorization: viewer.authorization,
				Guest: viewer.guest, Capabilities: append([]string(nil), viewer.capabilities...),
				Outcome: message.Outcome,
			}
			break
		}
	}
	h.mu.RUnlock()
	if event != nil {
		h.recordEvent(*event)
	}
}

func resolveNegotiationID(messageID, activeID string) (string, bool) {
	return activeID, protocol.ValidNegotiationID(messageID) && messageID == activeID
}

func iceEndpoint(role, endpointID, sessionID, negotiationID string) string {
	return role + "\x00" + endpointID + "\x00" + sessionID + "\x00" + negotiationID
}

func sessionICEPair(provider SessionICEProvider, agentEndpoint, viewerEndpoint string, now time.Time) (
	agentServers []protocol.ICEServer, agentExpiresAt int64,
	viewerServers []protocol.ICEServer, viewerExpiresAt int64,
) {
	if provider == nil {
		return nil, 0, nil, 0
	}
	if paired, ok := provider.(SessionICEPairProvider); ok {
		agentServers, agentExpiresAt, viewerServers, viewerExpiresAt = paired.ForEndpointPair(agentEndpoint, viewerEndpoint, now)
		if len(agentServers) == 0 || agentExpiresAt <= 0 || len(viewerServers) == 0 || viewerExpiresAt <= 0 {
			return nil, 0, nil, 0
		}
		return agentServers, agentExpiresAt, viewerServers, viewerExpiresAt
	}
	agentServers, agentExpiresAt = provider.ForEndpoint(agentEndpoint, now)
	viewerServers, viewerExpiresAt = provider.ForEndpoint(viewerEndpoint, now)
	if len(agentServers) == 0 || agentExpiresAt <= 0 || len(viewerServers) == 0 || viewerExpiresAt <= 0 {
		return nil, 0, nil, 0
	}
	return agentServers, agentExpiresAt, viewerServers, viewerExpiresAt
}

// A viewer_hello restriction is session-wide. Use only uncredentialed defaults
// for both peers, even when the provider stores mixed ICE URLs. Never call the
// credential issuer and filter its result after the fact.
func (v *viewerSession) iceForNegotiation(defaults []protocol.ICEServer, provider SessionICEProvider, negotiationID string, now time.Time) (
	agent []protocol.ICEServer, agentExpiry int64, viewer []protocol.ICEServer, viewerExpiry int64,
) {
	if v.directOnly {
		if provider != nil {
			defaults = provider.AgentDefaults()
		}
		stun := directICEServers(defaults)
		return stun, 0, cloneICEServers(stun), 0
	}
	return v.sessionICEPair(provider, iceEndpoint("agent", v.agent.id, v.id, negotiationID),
		iceEndpoint("viewer", v.viewerID, v.id, negotiationID), now)
}

func (h *Hub) prepareViewerWebRTC(viewer *viewerSession, directOnly bool) (protocol.Message, bool) {
	now := h.now().UTC()
	h.mu.Lock()
	if viewer == nil || viewer.agent == nil || h.devices[viewer.agent.id] != viewer.agent ||
		viewer.agent.closed.Load() || !viewer.secure.Load() || viewer.redialCount >= maxWebRTCRedials && now.Sub(viewer.lastRecovery) < recoveryRefill ||
		(!viewer.lastRecovery.IsZero() && now.Sub(viewer.lastRecovery) < webRTCRedialGap) {
		h.mu.Unlock()
		return protocol.Message{}, false
	}
	if _, exists := viewer.agent.viewers[viewer]; !exists {
		h.mu.Unlock()
		return protocol.Message{}, false
	}
	viewer.redialCount++
	viewer.lastRecovery = now
	viewer.negotiationID = newPublicID("neg")
	viewer.viewerOffered = false
	viewer.agentAnswered = false
	viewer.agentICE = trickleICEState{}
	viewer.iceRestart = false
	viewer.credentialRenewal = false
	viewer.previousNegotiationID = ""
	viewer.iceExpiresAt = 0
	viewer.iceRenewAt = 0
	viewer.selectRouteLocked(now, false, "", "")
	negotiationID := viewer.negotiationID
	agent := viewer.agent
	iceServers := cloneICEServers(h.iceServers)
	iceProvider := h.iceProvider
	h.mu.Unlock()

	iceExpiresAt := int64(0)
	iceRenewAt := int64(0)
	if directOnly && !viewer.directOnly {
		// Preserve the existing one-attempt tool preparation protocol.
		iceServers = directICEServers(iceServers)
	} else if viewer.directOnly || iceProvider != nil || viewer.issueTURN != nil {
		agentICE, agentICEExpiresAt, viewerICE, viewerICEExpiresAt := viewer.iceForNegotiation(iceServers, iceProvider, negotiationID, now)
		iceServers, iceExpiresAt = viewerICE, viewerICEExpiresAt
		iceRenewAt = credentialRenewAt(now, iceExpiresAt)
		// The Agent queue is authoritative for ordering. The browser cannot send
		// the new offer until webrtc_prepared arrives after this enqueue.
		agent.enqueueControl(protocol.Message{
			Type: "ice_servers", SessionID: viewer.id, NegotiationID: negotiationID,
			ICEServers: agentICE, ICEExpiresAt: agentICEExpiresAt,
		})
		h.logSessionICE("redial", viewer, agentICE, iceServers)
	}
	h.setViewerICESchedule(viewer, negotiationID, iceExpiresAt, iceRenewAt)
	return protocol.Message{
		Type: "webrtc_prepared", SessionID: viewer.id, NegotiationID: negotiationID,
		ICEServers: iceServers, ICEExpiresAt: iceExpiresAt, ICERenewAt: iceRenewAt,
	}, true
}

// prepareViewerICERestart authorizes a failure-recovery ICE restart. Its
// lifetime count remains separate from healthy credential renewal so a long
// session does not consume recovery capacity merely by staying connected.
func (h *Hub) prepareViewerICERestart(viewer *viewerSession, currentNegotiationID string) (protocol.Message, bool) {
	return h.prepareViewerICETransition(viewer, currentNegotiationID, false)
}

// prepareViewerCredentialRenewal authorizes exactly one healthy in-place ICE
// restart for the current credential snapshot, and only after the Relay-issued
// renewal time. The new epoch immediately receives a new future renewal time,
// which makes duplicate requests for the old snapshot fail without an
// unbounded counter while iceRenewalGap caps even a misconfigured provider.
func (h *Hub) prepareViewerCredentialRenewal(viewer *viewerSession, currentNegotiationID string) (protocol.Message, bool) {
	return h.prepareViewerICETransition(viewer, currentNegotiationID, true)
}

// prepareViewerICETransition performs a standards-based ICE restart without
// replacing the PeerConnection or its DataChannels. A fresh negotiation ID
// scopes every signal epoch, and endpoint-specific TURN credentials are
// queued to the Agent before the Viewer is allowed to create the restart
// offer. Full PeerConnection replacement remains a separately bounded
// fallback when the in-place path cannot recover.
func (h *Hub) prepareViewerICETransition(viewer *viewerSession, currentNegotiationID string, credentialRenewal bool) (protocol.Message, bool) {
	now := h.now().UTC()
	h.mu.Lock()
	if viewer == nil || viewer.agent == nil || h.devices[viewer.agent.id] != viewer.agent ||
		viewer.agent.closed.Load() || !viewer.secure.Load() ||
		viewer.negotiationID != currentNegotiationID || !protocol.ValidNegotiationID(currentNegotiationID) ||
		!viewer.viewerOffered || !viewer.agentAnswered || viewer.iceRestart ||
		(!viewer.lastRecovery.IsZero() && now.Sub(viewer.lastRecovery) < webRTCRedialGap) {
		h.mu.Unlock()
		return protocol.Message{}, false
	}
	if credentialRenewal {
		if viewer.directOnly || h.iceProvider == nil && viewer.issueTURN == nil || viewer.iceExpiresAt <= 0 || viewer.iceRenewAt <= 0 ||
			now.Unix() < viewer.iceRenewAt ||
			(!viewer.lastCredentialRenewal.IsZero() && now.Sub(viewer.lastCredentialRenewal) < iceRenewalGap) {
			h.mu.Unlock()
			return protocol.Message{}, false
		}
	} else if viewer.restartCount >= maxICERestarts && now.Sub(viewer.lastRecovery) < recoveryRefill {
		h.mu.Unlock()
		return protocol.Message{}, false
	}
	if _, exists := viewer.agent.viewers[viewer]; !exists {
		h.mu.Unlock()
		return protocol.Message{}, false
	}
	previousNegotiationID := viewer.negotiationID
	if credentialRenewal {
		viewer.lastCredentialRenewal = now
	} else {
		viewer.restartCount++
	}
	viewer.lastRecovery = now
	viewer.negotiationID = newPublicID("neg")
	viewer.viewerOffered = false
	viewer.agentAnswered = false
	viewer.agentICE = trickleICEState{}
	viewer.iceRestart = true
	viewer.credentialRenewal = credentialRenewal
	viewer.previousNegotiationID = previousNegotiationID
	viewer.iceExpiresAt = 0
	viewer.iceRenewAt = 0
	viewer.selectRouteLocked(now, false, "", "")
	negotiationID := viewer.negotiationID
	agent := viewer.agent
	iceServers := cloneICEServers(h.iceServers)
	agentICEServers := cloneICEServers(h.iceServers)
	iceProvider := h.iceProvider
	h.mu.Unlock()

	agentICE := agentICEServers
	agentICEExpiresAt := int64(0)
	iceExpiresAt := int64(0)
	iceRenewAt := int64(0)
	if viewer.directOnly || iceProvider != nil || viewer.issueTURN != nil {
		agentICE, agentICEExpiresAt, iceServers, iceExpiresAt = viewer.iceForNegotiation(iceServers, iceProvider, negotiationID, now)
		iceRenewAt = credentialRenewAt(now, iceExpiresAt)
	}
	event := "restart"
	if credentialRenewal {
		event = "renewal"
	}
	h.logSessionICE(event, viewer, agentICE, iceServers)
	h.setViewerICESchedule(viewer, negotiationID, iceExpiresAt, iceRenewAt)
	// This control message is always sent: with static ICE it carries the
	// authenticated old/new epoch transition; with dynamic ICE it additionally
	// carries the fresh Agent credential snapshot.
	agent.enqueueControl(protocol.Message{
		Type: "webrtc_restart", SessionID: viewer.id, NegotiationID: negotiationID,
		PreviousNegotiationID: previousNegotiationID, ICERestart: true,
		CredentialRenewal: credentialRenewal,
		ICEServers:        agentICE, ICEExpiresAt: agentICEExpiresAt,
	})
	return protocol.Message{
		Type: "webrtc_restart_ready", SessionID: viewer.id, NegotiationID: negotiationID,
		PreviousNegotiationID: previousNegotiationID, ICERestart: true,
		CredentialRenewal: credentialRenewal,
		ICEServers:        iceServers, ICEExpiresAt: iceExpiresAt, ICERenewAt: iceRenewAt,
	}, true
}

func credentialRenewAt(now time.Time, expiresAt int64) int64 {
	issuedAt := now.UTC().Unix()
	if expiresAt <= issuedAt {
		return 0
	}
	ttlSeconds := expiresAt - issuedAt
	if ttlSeconds < int64(minRenewableICETTL/time.Second) || ttlSeconds > int64(maxRenewableICETTL/time.Second) {
		return 0
	}
	return issuedAt + ttlSeconds*3/4
}

func (h *Hub) setViewerICESchedule(viewer *viewerSession, negotiationID string, expiresAt, renewAt int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if viewer == nil || viewer.negotiationID != negotiationID {
		return
	}
	viewer.iceExpiresAt = expiresAt
	viewer.iceRenewAt = renewAt
}

func (h *Hub) disconnectAllViewers(agent *agentSession, reason string) {
	h.mu.RLock()
	viewers := make([]*viewerSession, 0, len(agent.viewers))
	for viewer := range agent.viewers {
		viewers = append(viewers, viewer)
	}
	h.mu.RUnlock()
	for _, viewer := range viewers {
		viewer.enqueueFinalControl(protocol.Message{Type: "error", ErrorCode: reason, Error: "被控端已断开所有远程会话"})
	}
}

func newPublicID(prefix string) string {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	}
	return prefix + "-" + base64.RawURLEncoding.EncodeToString(raw[:])
}

func newGrantNonce() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func (h *Hub) forwardEncryptedFrame(agent *agentSession, sessionID string, ciphertext []byte) {
	if sessionID == "" || len(ciphertext) == 0 {
		return
	}
	h.mu.RLock()
	var target *viewerSession
	for viewer := range agent.viewers {
		if viewer.id == sessionID {
			target = viewer
			break
		}
	}
	h.mu.RUnlock()
	if target == nil || target.relayDisabled || target.p2p.Load() || !target.secure.Load() {
		return
	}
	frame := append([]byte(nil), ciphertext...)
	select {
	case target.frames <- frame:
	default:
		select {
		case <-target.frames:
		default:
		}
		select {
		case target.frames <- frame:
		default:
		}
	}
}

func (h *Hub) removeAgent(agent *agentSession) {
	h.mu.Lock()
	if h.devices[agent.id] == agent {
		delete(h.devices, agent.id)
	}
	h.mu.Unlock()
	h.disconnectAgent(agent, "device_offline")
}

func (h *Hub) disconnectAgent(agent *agentSession, reason string) {
	if !agent.closed.CompareAndSwap(false, true) {
		return
	}
	h.mu.RLock()
	viewers := make([]*viewerSession, 0, len(agent.viewers))
	for viewer := range agent.viewers {
		viewers = append(viewers, viewer)
	}
	h.mu.RUnlock()
	for _, viewer := range viewers {
		viewer.enqueueFinalControl(protocol.Message{Type: "device_offline", ErrorCode: reason, Error: "被控设备已断开连接"})
	}
	agent.closeTransport()
}

func (h *Hub) removeViewer(viewer *viewerSession) {
	viewer.close()
	h.mu.Lock()
	delete(viewer.agent.viewers, viewer)
	count := len(viewer.agent.viewers)
	sessions := sessionsForAgentLocked(viewer.agent)
	rotate := viewer.agent.codeUsed && !hasAssistanceViewerLocked(viewer.agent)
	h.mu.Unlock()
	if !viewer.agent.closed.Load() {
		viewer.agent.enqueueControl(protocol.Message{Type: "viewer_count", Count: count})
		viewer.agent.enqueueControl(protocol.Message{Type: "session_list", Sessions: sessions, Count: count})
		if rotate {
			h.requestAssistanceRotation(viewer.agent)
		}
	}
}

func (viewer *viewerSession) writeLoop() {
	defer viewer.writerActive.Store(false)
	// Screen frames and file records wait here for their Relay bucket. While
	// one is pending its queue is not read, so the latest-only screen mailbox
	// keeps replacing stale frames and the file queue applies backpressure.
	var pendingFrame, pendingFile []byte
	var frameWake, fileWake <-chan time.Time
	for {
		select {
		case payload := <-viewer.finalControls:
			_ = viewer.conn.WriteMessage(protocol.TextMessage, payload)
			viewer.close()
			return
		default:
		}
		frames, files := viewer.frames, viewer.fileOut
		if pendingFrame != nil {
			frames = nil
		}
		if pendingFile != nil {
			files = nil
		}
		select {
		case <-viewer.done:
			return
		case payload := <-viewer.finalControls:
			_ = viewer.conn.WriteMessage(protocol.TextMessage, payload)
			viewer.close()
			return
		case payload := <-viewer.controls:
			viewer.queuedControlBytes.Add(-int64(len(payload)))
			viewer.limiter.AddRelay(len(payload))
			if err := viewer.conn.WriteMessage(protocol.TextMessage, payload); err != nil {
				viewer.close()
				return
			}
		case frame := <-frames:
			if due := viewer.limiter.ScreenDue(); due > 0 {
				pendingFrame, frameWake = frame, time.After(due)
				continue
			}
			if !viewer.writeFrame(frame) {
				return
			}
		case <-frameWake:
			frame := pendingFrame
			pendingFrame, frameWake = nil, nil
			if !viewer.writeFrame(frame) {
				return
			}
		case payload := <-files:
			if wait := viewer.limiter.ReserveFile(len(payload)); wait > 0 {
				pendingFile, fileWake = payload, time.After(wait)
				continue
			}
			if err := viewer.conn.WriteMessage(protocol.TextMessage, payload); err != nil {
				viewer.close()
				return
			}
		case <-fileWake:
			payload := pendingFile
			pendingFile, fileWake = nil, nil
			if err := viewer.conn.WriteMessage(protocol.TextMessage, payload); err != nil {
				viewer.close()
				return
			}
		case payload := <-viewer.audioFrames:
			viewer.limiter.AddRelay(len(payload))
			if err := viewer.conn.WriteMessage(protocol.TextMessage, payload); err != nil {
				viewer.close()
				return
			}
		}
	}
}

func (viewer *viewerSession) writeFrame(frame []byte) bool {
	viewer.limiter.TakeScreen(len(frame))
	if err := viewer.conn.WriteMessage(protocol.BinaryMessage, frame); err != nil {
		viewer.close()
		return false
	}
	return true
}

func (agent *agentSession) writeLoop() {
	for {
		select {
		case <-agent.done:
			return
		case payload := <-agent.controls:
			if err := agent.conn.WriteMessage(protocol.TextMessage, payload); err != nil {
				agent.closeTransport()
				return
			}
		}
	}
}

func (agent *agentSession) enqueueControl(message protocol.Message) {
	payload, err := json.Marshal(message)
	if err != nil {
		return
	}
	select {
	case agent.controls <- payload:
	case <-agent.done:
	default:
		// A blocked host cannot receive accurate security state. Disconnecting is
		// safer than silently dropping controller/session notifications.
		agent.closeTransport()
	}
}

func (agent *agentSession) closeTransport() {
	agent.closeOnce.Do(func() {
		close(agent.done)
		_ = agent.conn.Close()
	})
}

func (viewer *viewerSession) enqueueControl(message protocol.Message) {
	payload, err := json.Marshal(message)
	if err != nil {
		return
	}
	n := int64(len(payload))
	if viewer.queuedControlBytes.Add(n) > maxViewerControlBytes {
		viewer.queuedControlBytes.Add(-n)
		viewer.close()
		return
	}
	select {
	case viewer.controls <- payload:
	case <-viewer.done:
		viewer.queuedControlBytes.Add(-n)
	default:
		viewer.queuedControlBytes.Add(-n)
		viewer.close()
	}
}

func (viewer *viewerSession) enqueueAudio(message protocol.Message) {
	payload, err := json.Marshal(message)
	if err != nil || viewer.audioFrames == nil {
		return
	}
	select {
	case <-viewer.done:
		return
	default:
	}
	select {
	case viewer.audioFrames <- payload:
		return
	default:
	}
	select {
	case <-viewer.audioFrames:
	default:
	}
	select {
	case viewer.audioFrames <- payload:
	case <-viewer.done:
	default:
	}
}

// enqueueFinalControl revokes routing before this method is called, discards
// any still-buffered opaque content, then gives the writer a bounded chance to
// deliver one fixed diagnostic before transport shutdown. Unit-level sessions
// without a writer retain the historical queue-then-close behavior.
func (viewer *viewerSession) enqueueFinalControl(message protocol.Message) {
	reason := message.ErrorCode
	viewer.endedBy.CompareAndSwap(nil, &reason)
	payload, err := json.Marshal(message)
	if err != nil {
		viewer.close()
		return
	}
	if !viewer.writerActive.Load() || viewer.finalControls == nil {
		viewer.enqueueControl(message)
		viewer.close()
		return
	}
drainControls:
	for {
		select {
		case payload := <-viewer.controls:
			viewer.queuedControlBytes.Add(-int64(len(payload)))
		default:
			break drainControls
		}
	}
drainFrames:
	for {
		select {
		case <-viewer.frames:
		case <-viewer.fileOut:
		default:
			break drainFrames
		}
	}
	select {
	case viewer.finalControls <- payload:
		time.AfterFunc(250*time.Millisecond, viewer.close)
	case <-viewer.done:
	default:
		viewer.close()
	}
}

func (viewer *viewerSession) close() {
	viewer.closeOnce.Do(func() {
		close(viewer.done)
		if viewer.conn != nil {
			_ = viewer.conn.Close()
		}
	})
}

func readControl(conn *protocol.Conn, target *protocol.Message) error {
	kind, payload, err := conn.ReadMessage()
	if err != nil {
		return err
	}
	if kind != protocol.TextMessage || len(payload) > maxControlPayload {
		return ErrInvalidHello
	}
	if err := json.Unmarshal(payload, target); err != nil {
		return ErrInvalidHello
	}
	return nil
}

func transportName(p2p bool) string {
	if p2p {
		return "webrtc"
	}
	return "relay"
}

func cloneICEServers(servers []protocol.ICEServer) []protocol.ICEServer {
	if len(servers) == 0 {
		return nil
	}
	clone := make([]protocol.ICEServer, len(servers))
	for index, server := range servers {
		clone[index] = server
		clone[index].URLs = append([]string(nil), server.URLs...)
	}
	return clone
}

func directICEServers(servers []protocol.ICEServer) []protocol.ICEServer {
	direct := make([]protocol.ICEServer, 0, len(servers))
	for _, server := range servers {
		urls := make([]string, 0, len(server.URLs))
		for _, rawURL := range server.URLs {
			value := strings.ToLower(strings.TrimSpace(rawURL))
			if strings.HasPrefix(value, "stun:") || strings.HasPrefix(value, "stuns:") {
				urls = append(urls, rawURL)
			}
		}
		if len(urls) != 0 {
			direct = append(direct, protocol.ICEServer{URLs: urls})
		}
	}
	return direct
}

func (h *Hub) isRateLimited(key string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	window, ok := h.failures[key]
	if !ok {
		return false
	}
	if time.Now().After(window.until) {
		delete(h.failures, key)
		return false
	}
	return window.count >= 5
}

func (h *Hub) recordFailureLocked(key string) {
	now := time.Now()
	window := h.failures[key]
	if now.After(window.until) {
		window = failureWindow{until: now.Add(time.Minute)}
		dropExpired(h.failures, now)
	}
	window.count++
	h.failures[key] = window
}

// dropExpired keeps many source addresses from filling the memory. Sweeping
// only once the map has grown keeps the cost per entry small.
func dropExpired(windows map[string]failureWindow, now time.Time) {
	if len(windows) < 1024 {
		return
	}
	for key, window := range windows {
		if now.After(window.until) {
			delete(windows, key)
		}
	}
}

func failureKey(remoteAddr, deviceID string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	return host + "|" + deviceID
}

func modeName(control bool) string {
	if control {
		return "control"
	}
	return "watch"
}

func secureEqual(left, right string) bool {
	if len(left) != len(right) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func sameStrings(left, right []string) bool {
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

func capabilitiesLike(existing []string, control, clipboard, files, terminal, ports, audio, wake, power bool) []string {
	if protocol.HasCapability(existing, protocol.CapabilityScreen) {
		return protocol.SessionCapabilities(control, clipboard, files, terminal, ports, audio, wake, power)
	}
	return protocol.DeviceToolCapabilities(files, terminal, ports, wake, power)
}

func hasPeerTransportCapability(capabilities []string) bool {
	return hasInitialPeerTransportCapability(capabilities) ||
		protocol.HasCapability(capabilities, protocol.CapabilityFiles) ||
		protocol.HasCapability(capabilities, protocol.CapabilityTerminal) ||
		protocol.HasCapability(capabilities, protocol.CapabilityPorts)
}

func hasInitialPeerTransportCapability(capabilities []string) bool {
	return protocol.HasCapability(capabilities, protocol.CapabilityScreen)
}

func capabilitiesSubset(candidate, allowed []string) bool {
	for _, capability := range candidate {
		if !protocol.HasCapability(allowed, capability) {
			return false
		}
	}
	return true
}

func IsNormalDisconnect(err error) bool {
	return err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || strings.Contains(fmt.Sprint(err), "use of closed network connection")
}
