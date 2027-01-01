package protocol

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- required by RFC 6455 handshake, not used for security.
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/entrydial"
)

const (
	TextMessage   = 1
	BinaryMessage = 2

	CapabilityScreen    = "screen"
	CapabilityControl   = "control"
	CapabilityClipboard = "clipboard"
	CapabilityFiles     = "files"
	CapabilityTerminal  = "terminal"
	CapabilityPorts     = "ports"
	CapabilityAudio     = "audio"
	CapabilityWake      = "wake"
	CapabilityPower     = "power"

	AuthorizationAssistance  = "assistance"
	AuthorizationDeviceTrust = "device_trust"
	AssistanceShareVersion   = 2

	closeMessage = 8
	pingMessage  = 9
	pongMessage  = 10

	DefaultMaxPayload = 16 << 20
	websocketGUID     = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

const (
	SessionListProbeIntervalSeconds = 10
	SessionListLeaseSeconds         = 35
)

var (
	ErrNotWebSocket    = errors.New("request is not a websocket upgrade")
	ErrPayloadTooLarge = errors.New("websocket payload exceeds limit")
	ErrProtocol        = errors.New("unsupported websocket frame")
	ErrSessionEnvelope = errors.New("invalid encrypted session envelope")
)

// InputEvent is the transport-neutral input schema shared by WebSocket and the
// future WebRTC DataChannel transport. Pointer coordinates are normalized to
// the inclusive range [0, 1].
type InputEvent struct {
	Kind      string   `json:"kind"`
	X         float64  `json:"x,omitempty"`
	Y         float64  `json:"y,omitempty"`
	Button    int      `json:"button,omitempty"`
	DeltaX    float64  `json:"deltaX,omitempty"`
	DeltaY    float64  `json:"deltaY,omitempty"`
	Code      string   `json:"code,omitempty"`
	Key       string   `json:"key,omitempty"`
	Down      bool     `json:"down,omitempty"`
	Text      string   `json:"text,omitempty"`
	Codes     []string `json:"codes,omitempty"`
	RequestID string   `json:"requestId,omitempty"`
}

const (
	MaxInputTextBytes = 1024
	MaxInputTextRunes = 256
)

// SessionInfo is the minimum controller identity that the host agent needs in
// order to make active remote access visible and locally revocable. It carries
// no network address or access credential.
type SessionInfo struct {
	ID                 string   `json:"id"`
	ViewerID           string   `json:"viewerId"`
	ViewerName         string   `json:"viewerName"`
	ViewerFingerprint  string   `json:"viewerFingerprint,omitempty"`
	Mode               string   `json:"mode"`
	Capabilities       []string `json:"capabilities,omitempty"`
	Authorization      string   `json:"authorization"`
	Guest              bool     `json:"guest,omitempty"`
	NativeOperation    string   `json:"nativeOperation,omitempty"`
	NativeIntentDigest string   `json:"nativeIntentDigest,omitempty"`
	Transport          string   `json:"transport"`
	Secure             bool     `json:"secure"`
	StartedAt          int64    `json:"startedAt"`
	// HostObservedAt is assigned only by the Agent when it builds the loopback
	// Host snapshot. It is the local first-admission time used by the process
	// session-duration enforcer; Relay-originated values are always cleared.
	HostObservedAt int64 `json:"hostObservedAt,omitempty"`
	// HostExpiresAt is the finite local enforcement deadline derived from
	// HostObservedAt and the current Host/team ceiling. Zero means the effective
	// local duration is unlimited. It is presentation evidence, not a Grant.
	HostExpiresAt int64 `json:"hostExpiresAt,omitempty"`
	// ScreenActivity is an Agent-local Host projection. Relay-originated values
	// are always cleared before authorization; Agent session-list messages leave
	// it empty, and only the loopback Host status snapshot enriches the field.
	ScreenActivity string `json:"screenActivity,omitempty"`
	// InputExecution is another Agent-local Host projection. It describes only
	// the effective execution gate for a control-capable session; it is never a
	// Relay authorization input and never changes the signed SessionGrant.
	InputExecution string `json:"inputExecution,omitempty"`
	// InputFocus is the Host-owned operator handoff projection for a
	// control-capable session: shared, focused, or waiting. Relay values have no
	// authority and are always cleared before the Host snapshot is enriched.
	InputFocus string `json:"inputFocus,omitempty"`
	// InputFocusRequest is an Agent-local Host approval projection. The only
	// valid value is pending, and it is paired with a bounded expiry. A Viewer
	// request never changes InputFocus, the signed Grant, or an execution gate.
	InputFocusRequest          string `json:"inputFocusRequest,omitempty"`
	InputFocusRequestExpiresAt int64  `json:"inputFocusRequestExpiresAt,omitempty"`
	// InputFocusRequestPolicy is an Agent-local, current-session Host choice.
	// muted means Viewer requests are rejected without changing capabilities,
	// focus, or the input execution gate. Relay values have no authority.
	InputFocusRequestPolicy string `json:"inputFocusRequestPolicy,omitempty"`
}

// DisplayInfo deliberately excludes native display IDs, hardware names and
// serials. Index is an Agent-runtime selector and not a persistent identifier.
type DisplayInfo struct {
	Index  int  `json:"index"`
	Width  int  `json:"width"`
	Height int  `json:"height"`
	Main   bool `json:"main,omitempty"`
}

// TeamTrustPolicy is a Relay-carried but independently signed upper bound for
// host-local trusted Viewer leases. The Agent accepts it only when DeviceID
// matches its own identity and KeyID resolves through a locally pinned trust
// bundle. Enforced=false is an explicit, revisioned policy removal rather than
// an unsigned absence of policy.
type TeamTrustPolicy struct {
	Version             int      `json:"version"`
	DeviceID            string   `json:"deviceId"`
	Revision            int64    `json:"revision"`
	Enforced            bool     `json:"enforced"`
	MaxTrustLease       string   `json:"maxTrustLease,omitempty"`
	MaxSessionDuration  string   `json:"maxSessionDuration,omitempty"`
	AllowedCapabilities []string `json:"allowedCapabilities,omitempty"`
	IssuedAt            int64    `json:"issuedAt"`
	ExpiresAt           int64    `json:"expiresAt"`
	KeyID               string   `json:"keyId"`
	Signature           string   `json:"signature"`
}

// TeamTrustPolicyAck is an Agent-identity-signed receipt for one exact policy
// snapshot. Relay may expose it as online evidence, but it is not a source of
// authorization and is never used to raise a host-local limit.
type TeamTrustPolicyAck struct {
	Version                     int      `json:"version"`
	DeviceID                    string   `json:"deviceId"`
	Revision                    int64    `json:"revision"`
	PolicyKeyID                 string   `json:"policyKeyId"`
	PolicyExpiresAt             int64    `json:"policyExpiresAt"`
	EffectiveMaxTrustLease      string   `json:"effectiveMaxTrustLease"`
	EffectiveMaxSessionDuration string   `json:"effectiveMaxSessionDuration,omitempty"`
	EffectiveCapabilities       []string `json:"effectiveCapabilities,omitempty"`
	State                       string   `json:"state"`
	AcceptedAt                  int64    `json:"acceptedAt"`
	Signature                   string   `json:"signature"`
}

// OfflineAccessLease is a short-lived, independently signed account decision
// that a Viewer may carry to an Agent-owned gateway while the central control
// plane is unavailable. It never creates host trust: the local gateway and
// Agent still require the exact Viewer key in the host-local trust store and
// intersect Capabilities with current host policy.
type OfflineAccessLease struct {
	Version      int      `json:"version"`
	DeviceID     string   `json:"deviceId"`
	ViewerID     string   `json:"viewerId"`
	ViewerKey    string   `json:"viewerKey"`
	Capabilities []string `json:"capabilities"`
	IssuedAt     int64    `json:"issuedAt"`
	ExpiresAt    int64    `json:"expiresAt"`
	KeyID        string   `json:"keyId"`
	Signature    string   `json:"signature"`
}

// AssistanceShare is an Agent-signed, time-limited invitation. The raw
// assistance code is deliberately not included: it is carried beside this
// object only inside a URL fragment. Version 2 also omits a brute-forceable
// code digest so the Relay receives neither the code nor an offline verifier.
type AssistanceShare struct {
	Version      int      `json:"version"`
	DeviceID     string   `json:"deviceId"`
	AgentKey     string   `json:"agentKey"`
	Capabilities []string `json:"capabilities"`
	ExpiresAt    int64    `json:"expiresAt"`
	Nonce        string   `json:"nonce"`
	Signature    string   `json:"signature"`
}

// ICEServer is the browser-compatible subset of WebRTC ICE configuration.
// Credentials are only carried inside authenticated Agent/Viewer sessions.
type ICEServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}

// ICECandidate is the browser-compatible trickle ICE candidate subset. ICE
// candidates can contain private network addresses, so callers must keep them
// inside authenticated session signaling and out of logs and audit records.
type ICECandidate struct {
	Candidate        string  `json:"candidate"`
	SDPMid           *string `json:"sdpMid,omitempty"`
	SDPMLineIndex    *uint16 `json:"sdpMLineIndex,omitempty"`
	UsernameFragment *string `json:"usernameFragment,omitempty"`
}

// Message is the small JSON control protocol. Authenticated full/patch screen
// envelopes are sent as binary WebSocket messages rather than embedded in JSON.
type Message struct {
	Route                   string   `json:"route,omitempty"`
	Reason                  string   `json:"reason,omitempty"`
	Type                    string   `json:"type"`
	DeviceID                string   `json:"deviceId,omitempty"`
	Name                    string   `json:"name,omitempty"`
	Code                    string   `json:"code,omitempty"`
	CodeHash                string   `json:"codeHash,omitempty"`
	Token                   string   `json:"token,omitempty"`
	Challenge               string   `json:"challenge,omitempty"`
	PublicKey               string   `json:"publicKey,omitempty"`
	Signature               string   `json:"signature,omitempty"`
	PreviousPublicKey       string   `json:"previousPublicKey,omitempty"`
	KeyRotationSignature    string   `json:"keyRotationSignature,omitempty"`
	ViewerKey               string   `json:"viewerKey,omitempty"`
	AgentKey                string   `json:"agentKey,omitempty"`
	Ciphertext              string   `json:"ciphertext,omitempty"`
	AssistanceKey           string   `json:"assistanceKey,omitempty"`
	AssistanceKeySignature  string   `json:"assistanceKeySignature,omitempty"`
	AssistanceViewerKey     string   `json:"assistanceViewerKey,omitempty"`
	AssistanceCiphertext    string   `json:"assistanceCiphertext,omitempty"`
	AssistanceKeyExpiresAt  int64    `json:"assistanceKeyExpiresAt,omitempty"`
	Action                  string   `json:"action,omitempty"`
	NativeOperation         string   `json:"nativeOperation,omitempty"`
	NativeIntentDigest      string   `json:"nativeIntentDigest,omitempty"`
	Capability              string   `json:"capability,omitempty"`
	Outcome                 string   `json:"outcome,omitempty"`
	Platform                string   `json:"platform,omitempty"`
	Version                 string   `json:"version,omitempty"`
	Mode                    string   `json:"mode,omitempty"`
	Capabilities            []string `json:"capabilities,omitempty"`
	AssistanceEnabled       bool     `json:"assistanceEnabled,omitempty"`
	TrustedAccessEnabled    bool     `json:"trustedAccessEnabled,omitempty"`
	RelayMonitoringPolicy   string   `json:"relayMonitoringPolicy,omitempty"`
	SessionListIncluded     bool     `json:"sessionListIncluded,omitempty"`
	Transport               string   `json:"transport,omitempty"`
	SDP                     string   `json:"sdp,omitempty"`
	Count                   int      `json:"count,omitempty"`
	Width                   int      `json:"width,omitempty"`
	Height                  int      `json:"height,omitempty"`
	DisplayIndex            int      `json:"displayIndex,omitempty"`
	DisplayEpoch            uint64   `json:"displayEpoch,omitempty"`
	PhoneScreen             string   `json:"phoneScreen,omitempty"`
	StreamPreference        string   `json:"streamPreference,omitempty"`
	ResolutionPreference    string   `json:"resolutionPreference,omitempty"`
	FrameRatePreference     int      `json:"frameRatePreference,omitempty"`
	BandwidthPreferenceKbps int      `json:"bandwidthPreferenceKbps,omitempty"`
	Codec                   string   `json:"codec,omitempty"`
	// Codecs is a native viewer's decoder offer on screen_codec. Its order has
	// no effect. Codec stays H.264 so hosts predating the offer keep working.
	Codecs                []string         `json:"codecs,omitempty"`
	RequestedCodec        string           `json:"requestedCodec,omitempty"`
	CodecReason           string           `json:"codecReason,omitempty"`
	Demand                string           `json:"demand,omitempty"`
	DemandRevision        uint64           `json:"revision,omitempty"`
	ResumeAfterCaptureID  uint64           `json:"resumeAfterCaptureId,omitempty"`
	FeedbackIntervalMs    int              `json:"feedbackIntervalMs,omitempty"`
	ReceivedBytes         int64            `json:"receivedBytes,omitempty"`
	ReceivedFrames        int              `json:"receivedFrames,omitempty"`
	FrameGaps             int              `json:"frameGaps,omitempty"`
	RTTMs                 int              `json:"rttMs,omitempty"`
	LastCaptureID         uint64           `json:"lastCaptureId,omitempty"`
	Error                 string           `json:"error,omitempty"`
	ErrorCode             string           `json:"errorCode,omitempty"`
	Input                 *InputEvent      `json:"input,omitempty"`
	SessionID             string           `json:"sessionId,omitempty"`
	NegotiationID         string           `json:"negotiationId,omitempty"`
	PreviousNegotiationID string           `json:"previousNegotiationId,omitempty"`
	ICERestart            bool             `json:"iceRestart,omitempty"`
	CredentialRenewal     bool             `json:"credentialRenewal,omitempty"`
	GrantNonce            string           `json:"grantNonce,omitempty"`
	Authorization         string           `json:"authorization,omitempty"`
	Trusted               bool             `json:"trusted,omitempty"`
	Guest                 bool             `json:"guest,omitempty"`
	Share                 *AssistanceShare `json:"share,omitempty"`
	// ControlRequest on agent_hello/viewer_ready negotiates the optional
	// in-session approval flow. This flag never grants input permission.
	ControlRequest bool `json:"controlRequest,omitempty"`
	// AssistInvite is sent by an Agent to publish the short-link invite for
	// its current one-time assistance grant (see assistinvite.go).
	AssistInvite *AssistInvite `json:"assistInvite,omitempty"`
	// AccountAccess is set only by the Relay on a session_request of an
	// account-authenticated Viewer: the server's device access decision for
	// that account ("control" or "view"). Viewers cannot supply it.
	AccountAccess string `json:"accountAccess,omitempty"`
	// ViewerSince accompanies AccountAccess: when that Viewer's key was
	// registered (Unix seconds). A host that confirms new devices uses it to
	// admit the ones registered before the user turned that on.
	ViewerSince         int64                `json:"viewerSince,omitempty"`
	PingID              string               `json:"pingId,omitempty"`
	SentAt              int64                `json:"sentAt,omitempty"`
	ViewerID            string               `json:"viewerId,omitempty"`
	ViewerName          string               `json:"viewerName,omitempty"`
	ExpiresAt           int64                `json:"expiresAt,omitempty"`
	ICEExpiresAt        int64                `json:"iceExpiresAt,omitempty"`
	ICERenewAt          int64                `json:"iceRenewAt,omitempty"`
	Sessions            []SessionInfo        `json:"sessions,omitempty"`
	FastStart           bool                 `json:"fastStart,omitempty"`
	ICEServers          []ICEServer          `json:"iceServers,omitempty"`
	ICECandidate        *ICECandidate        `json:"iceCandidate,omitempty"`
	Displays            []DisplayInfo        `json:"displays,omitempty"`
	TeamTrustPolicy     *TeamTrustPolicy     `json:"teamTrustPolicy,omitempty"`
	TeamTrustPolicyAck  *TeamTrustPolicyAck  `json:"teamTrustPolicyAck,omitempty"`
	OfflineAccessLease  *OfflineAccessLease  `json:"offlineAccessLease,omitempty"`
	RelayDataPlaneProbe *RelayDataPlaneProbe `json:"relayDataPlaneProbe,omitempty"`
	SessionDataBoundary *SessionDataBoundary `json:"sessionDataBoundary,omitempty"`
	// RelayLimits is Relay-originated plaintext metadata on viewer_ready. It
	// carries no session content; the Relay enforces the same limits itself.
	RelayLimits *RelayLimits `json:"relayLimits,omitempty"`
	// P2PBytes is a Viewer-reported delta of bytes carried over the direct
	// route since its previous traffic_report. Only used for cost accounting.
	P2PBytes int64 `json:"p2pBytes,omitempty"`
}

// RelayLimits are the per-session Relay rate limits that apply while a
// session's data plane goes through the Relay. Zero means unlimited.
type RelayLimits struct {
	FileBytesPerSecond  int64 `json:"fileBytesPerSecond,omitempty"`
	ScreenBitsPerSecond int64 `json:"screenBitsPerSecond,omitempty"`
	QuotaExceeded       bool  `json:"quotaExceeded,omitempty"`
	SlowDirectSwitch    bool  `json:"slowDirectSwitch,omitempty"`
}

const SessionDataBoundaryVersion = 1

// SessionDataBoundary is an Agent-identity-signed, privacy-minimal declaration
// of data categories that a Viewer could otherwise confuse with an account or
// session setting. It contains no device, account, session or credential
// material; SessionDataBoundaryPayload binds it to one admitted session.
//
// The declaration is evidence about the running Agent build, not a capability:
// neither the Relay nor a Viewer can use it to enable capture or unlock an OS.
type SessionDataBoundary struct {
	Version             int    `json:"version"`
	OSUnlockCredentials string `json:"osUnlockCredentials"`
	MicrophoneCapture   string `json:"microphoneCapture"`
	SystemAudioCapture  string `json:"systemAudioCapture"`
	SessionPreferences  string `json:"sessionPreferences"`
	Mutable             bool   `json:"mutable"`
	Signature           string `json:"signature"`
}

// ValidSessionDataBoundary accepts the only declaration emitted by this
// version. Future behavior changes require a new version and verifier path;
// unknown or partially populated declarations must never be presented as a
// verified privacy promise.
func ValidSessionDataBoundary(boundary *SessionDataBoundary) bool {
	if boundary == nil || boundary.Version != SessionDataBoundaryVersion || boundary.Mutable ||
		boundary.OSUnlockCredentials != "not_collected" || boundary.MicrophoneCapture != "not_implemented" ||
		boundary.SystemAudioCapture != "explicit_host_opt_in" || boundary.SessionPreferences != "viewer_memory_only" {
		return false
	}
	signature, err := base64.RawURLEncoding.DecodeString(boundary.Signature)
	return err == nil && len(signature) == ed25519.SignatureSize
}

// SessionDataBoundaryPayload binds the fixed declaration to one exact Agent
// identity/session decision. It is signed separately from the SessionGrant;
// every session_grant must carry a valid boundary and its signature.
func SessionDataBoundaryPayload(sessionID, deviceID string, boundary SessionDataBoundary) []byte {
	return []byte("openfield-session-data-boundary-v1\n" + sessionID + "\n" + deviceID + "\n" +
		strconv.Itoa(boundary.Version) + "\n" + boundary.OSUnlockCredentials + "\n" + boundary.MicrophoneCapture + "\n" +
		boundary.SystemAudioCapture + "\n" + boundary.SessionPreferences + "\n" + strconv.FormatBool(boundary.Mutable))
}

// RelayDataPlaneProbe is a short-lived Server-to-Agent TURN check envelope.
// Request envelopes contain two independently issued credential snapshots;
// response envelopes contain only one fixed aggregate outcome and stage.
// Candidate addresses and implementation errors are never protocol fields.
type RelayDataPlaneProbe struct {
	Version           int         `json:"version"`
	RequestID         string      `json:"requestId"`
	Purpose           string      `json:"purpose,omitempty"`
	OffererServers    []ICEServer `json:"offererServers,omitempty"`
	OffererExpiresAt  int64       `json:"offererExpiresAt,omitempty"`
	AnswererServers   []ICEServer `json:"answererServers,omitempty"`
	AnswererExpiresAt int64       `json:"answererExpiresAt,omitempty"`
	Deadline          int64       `json:"deadline,omitempty"`
	TimeoutSeconds    int         `json:"timeoutSeconds,omitempty"`
	Outcome           string      `json:"outcome,omitempty"`
	Stage             string      `json:"stage,omitempty"`
}

const RelayDataPlaneProbeVersion = 2

func ValidRelayMonitoringPolicy(value string) bool {
	return value == "off" || value == "low" || value == "standard"
}

// ValidRelayDataPlaneProbeID accepts one canonical 128-bit correlation ID.
func ValidRelayDataPlaneProbeID(value string) bool {
	return ValidSessionListProbeID(value)
}

// ValidRelayDataPlaneProbeRequest applies transport bounds before an Agent
// accepts temporary credentials. Semantic Provider validation is repeated by
// turncheck immediately before either allocation is created.
func ValidRelayDataPlaneProbeRequest(probe *RelayDataPlaneProbe, now time.Time) bool {
	if probe == nil || probe.Version != RelayDataPlaneProbeVersion || !ValidRelayDataPlaneProbeID(probe.RequestID) ||
		(probe.Purpose != "manual" && probe.Purpose != "periodic") ||
		probe.Outcome != "" || probe.Stage != "" || probe.TimeoutSeconds < 5 || probe.TimeoutSeconds > 60 ||
		probe.Deadline <= now.Add(-30*time.Second).Unix() || probe.Deadline > now.Add(90*time.Second).Unix() ||
		probe.OffererExpiresAt <= probe.Deadline || probe.AnswererExpiresAt <= probe.Deadline {
		return false
	}
	return validProbeICEServers(probe.OffererServers) && validProbeICEServers(probe.AnswererServers)
}

// ValidRelayDataPlaneProbeResponse rejects any credential material in an
// Agent response and accepts only the privacy-minimal result vocabulary.
func ValidRelayDataPlaneProbeResponse(probe *RelayDataPlaneProbe) bool {
	if probe == nil || probe.Version != RelayDataPlaneProbeVersion || !ValidRelayDataPlaneProbeID(probe.RequestID) ||
		len(probe.OffererServers) != 0 || probe.OffererExpiresAt != 0 || len(probe.AnswererServers) != 0 ||
		probe.AnswererExpiresAt != 0 || probe.Deadline != 0 || probe.TimeoutSeconds != 0 || probe.Purpose != "" {
		return false
	}
	switch probe.Outcome {
	case "passed":
		return probe.Stage == "complete"
	case "failed":
		return probe.Stage == "credentials" || probe.Stage == "allocation" || probe.Stage == "echo"
	case "suppressed":
		return probe.Stage == "busy" || probe.Stage == "local_policy" || probe.Stage == "local_budget"
	default:
		return false
	}
}

func validProbeICEServers(servers []ICEServer) bool {
	if len(servers) == 0 || len(servers) > 8 {
		return false
	}
	for _, server := range servers {
		if len(server.URLs) == 0 || len(server.URLs) > 8 || server.Username == "" || len(server.Username) > 1024 ||
			server.Credential == "" || len(server.Credential) > 2048 || !utf8.ValidString(server.Username) || !utf8.ValidString(server.Credential) {
			return false
		}
		for _, rawURL := range server.URLs {
			if rawURL == "" || len(rawURL) > 2048 || !utf8.ValidString(rawURL) {
				return false
			}
		}
	}
	return true
}

// ValidNegotiationID validates a Relay-generated opaque WebRTC attempt ID.
// It is intentionally separate from the longer-lived encrypted session ID so
// stale answers and candidates cannot cross a PeerConnection replacement.
func ValidNegotiationID(value string) bool {
	if len(value) < 16 || len(value) > 64 {
		return false
	}
	for _, character := range value {
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' || character == '-' || character == '_' {
			continue
		}
		return false
	}
	return true
}

// ValidSessionListProbeID accepts one canonical 128-bit challenge. The Relay
// echoes it only with a session snapshot generated for the same Agent socket.
func ValidSessionListProbeID(value string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == 16 && base64.RawURLEncoding.EncodeToString(decoded) == value
}

// ValidViewerPingID accepts one canonical 128-bit challenge. A pong carrying
// the exact value proves only that the same Viewer-to-Relay socket answered;
// it does not prove Agent, E2EE peer, media, or operating-system liveness.
func ValidViewerPingID(value string) bool {
	return ValidSessionListProbeID(value)
}

// ValidICECandidate applies a strict, transport-neutral bound before an
// authenticated candidate reaches a WebRTC implementation. End-of-candidates
// is represented by the separate webrtc_ice_complete message type.
func ValidICECandidate(candidate *ICECandidate) bool {
	if candidate == nil || len(candidate.Candidate) == 0 || len(candidate.Candidate) > 4096 ||
		!utf8.ValidString(candidate.Candidate) || !strings.HasPrefix(candidate.Candidate, "candidate:") ||
		hasICEControl(candidate.Candidate) {
		return false
	}
	if candidate.SDPMid != nil && !validICEField(*candidate.SDPMid, 64) {
		return false
	}
	if candidate.SDPMLineIndex != nil && *candidate.SDPMLineIndex > 16 {
		return false
	}
	return candidate.UsernameFragment == nil || validICEField(*candidate.UsernameFragment, 256)
}

func validICEField(value string, max int) bool {
	return value != "" && len(value) <= max && utf8.ValidString(value) && !hasICEControl(value)
}

func hasICEControl(value string) bool {
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return true
		}
	}
	return false
}

// AssistanceCapabilities returns the canonical capability set for the
// current host assistance policy. Screen access is always required; control
// is an explicit additional grant.
func AssistanceCapabilities(allowControl bool) []string {
	return SessionCapabilities(allowControl, false)
}

// SessionCapabilities returns the canonical signed desktop-session capability
// set. Clipboard, files, terminal and ports are independent from
// keyboard/pointer control. Optional values preserve source compatibility:
// indexes 0, 1, 2, 3, 4 and 5 are files, terminal, ports, system audio,
// host-allowlisted Wake-on-LAN and host-authorized power actions.
func SessionCapabilities(allowControl, allowClipboard bool, optional ...bool) []string {
	allowFiles := len(optional) > 0 && optional[0]
	allowTerminal := len(optional) > 1 && optional[1]
	allowPorts := len(optional) > 2 && optional[2]
	allowAudio := len(optional) > 3 && optional[3]
	allowWake := len(optional) > 4 && optional[4]
	allowPower := len(optional) > 5 && optional[5]
	return canonicalCapabilities(true, allowControl, allowClipboard, allowFiles, allowTerminal, allowPorts, allowAudio, allowWake, allowPower)
}

// ToolCapabilities returns the screen-free terminal/port capability set.
// Callers that also need files should use DeviceToolCapabilities.
func ToolCapabilities(allowTerminal, allowPorts bool) []string {
	return DeviceToolCapabilities(false, allowTerminal, allowPorts)
}

// DeviceToolCapabilities returns a screen-free device-tool session. Files,
// terminal, TCP port forwarding, optional host-allowlisted Wake-on-LAN and
// optional host-authorized shutdown/restart
// must not allocate or transmit a desktop capture merely because they use the
// authenticated Viewer/Agent handshake.
func DeviceToolCapabilities(allowFiles, allowTerminal, allowPorts bool, optional ...bool) []string {
	allowWake := len(optional) > 0 && optional[0]
	allowPower := len(optional) > 1 && optional[1]
	return canonicalCapabilities(false, false, false, allowFiles, allowTerminal, allowPorts, false, allowWake, allowPower)
}

func canonicalCapabilities(screen, control, clipboard, files, terminal, ports, audio, wake, power bool) []string {
	capabilities := make([]string, 0, 9)
	if screen {
		capabilities = append(capabilities, CapabilityScreen)
	}
	if control {
		capabilities = append(capabilities, CapabilityControl)
	}
	if clipboard {
		capabilities = append(capabilities, CapabilityClipboard)
	}
	if files {
		capabilities = append(capabilities, CapabilityFiles)
	}
	if terminal {
		capabilities = append(capabilities, CapabilityTerminal)
	}
	if ports {
		capabilities = append(capabilities, CapabilityPorts)
	}
	if audio {
		capabilities = append(capabilities, CapabilityAudio)
	}
	if wake {
		capabilities = append(capabilities, CapabilityWake)
	}
	if power {
		capabilities = append(capabilities, CapabilityPower)
	}
	return capabilities
}

// NormalizeCapabilities validates the currently supported assistance
// capability set and returns it in canonical order for signing and storage.
func NormalizeCapabilities(values []string) ([]string, bool) {
	if len(values) < 1 || len(values) > 9 {
		return nil, false
	}
	screen, control, clipboard, files, terminal, ports, audio, wake, power := false, false, false, false, false, false, false, false, false
	for _, value := range values {
		switch value {
		case CapabilityScreen:
			if screen {
				return nil, false
			}
			screen = true
		case CapabilityControl:
			if control {
				return nil, false
			}
			control = true
		case CapabilityClipboard:
			if clipboard {
				return nil, false
			}
			clipboard = true
		case CapabilityFiles:
			if files {
				return nil, false
			}
			files = true
		case CapabilityTerminal:
			if terminal {
				return nil, false
			}
			terminal = true
		case CapabilityPorts:
			if ports {
				return nil, false
			}
			ports = true
		case CapabilityAudio:
			if audio {
				return nil, false
			}
			audio = true
		case CapabilityWake:
			if wake {
				return nil, false
			}
			wake = true
		case CapabilityPower:
			if power {
				return nil, false
			}
			power = true
		default:
			return nil, false
		}
	}
	// Desktop-derived capabilities require screen. Terminal and ports are also
	// valid as standalone device tools so a CLI tool does not start capture.
	if !screen && (control || clipboard || audio || (!files && !terminal && !ports && !wake && !power)) {
		return nil, false
	}
	return canonicalCapabilities(screen, control, clipboard, files, terminal, ports, audio, wake, power), true
}

func HasCapability(values []string, capability string) bool {
	for _, value := range values {
		if value == capability {
			return true
		}
	}
	return false
}

// ValidRevocableSessionCapability is the closed set a Host may permanently
// remove from one active session without ending its remaining capabilities.
// Screen is deliberately excluded: the reversible per-Viewer screen pause is
// the safe non-disconnect control for desktop visibility.
func ValidRevocableSessionCapability(value string) bool {
	switch value {
	case CapabilityControl, CapabilityClipboard, CapabilityFiles, CapabilityTerminal,
		CapabilityPorts, CapabilityAudio, CapabilityWake, CapabilityPower:
		return true
	default:
		return false
	}
}

var sessionEnvelopeMagic = [4]byte{'O', 'F', 'S', '1'}

// EncodeSessionPayload wraps an opaque encrypted payload with the target
// session ID. Relay can route it without learning the frame plaintext.
func EncodeSessionPayload(sessionID string, payload []byte) ([]byte, error) {
	if sessionID == "" || len(sessionID) > 255 || len(payload) == 0 {
		return nil, ErrSessionEnvelope
	}
	envelope := make([]byte, 5+len(sessionID)+len(payload))
	copy(envelope[:4], sessionEnvelopeMagic[:])
	envelope[4] = byte(len(sessionID))
	copy(envelope[5:], sessionID)
	copy(envelope[5+len(sessionID):], payload)
	return envelope, nil
}

func DecodeSessionPayload(envelope []byte) (sessionID string, payload []byte, err error) {
	if len(envelope) < 7 || string(envelope[:4]) != string(sessionEnvelopeMagic[:]) {
		return "", nil, ErrSessionEnvelope
	}
	idLength := int(envelope[4])
	if idLength == 0 || len(envelope) <= 5+idLength {
		return "", nil, ErrSessionEnvelope
	}
	return string(envelope[5 : 5+idLength]), envelope[5+idLength:], nil
}

// ValidInput applies the same narrow input allowlist to both the Relay
// WebSocket path and the peer-to-peer WebRTC DataChannel path.
func ValidInput(input *InputEvent) bool {
	if input == nil {
		return false
	}
	switch input.Kind {
	case "pointer_move", "pointer_down", "pointer_up":
		return input.RequestID == "" && len(input.Codes) == 0 && input.X >= 0 && input.X <= 1 && input.Y >= 0 && input.Y <= 1 && input.Button >= 0 && input.Button <= 4
	case "wheel":
		return input.RequestID == "" && len(input.Codes) == 0 && input.DeltaX >= -2000 && input.DeltaX <= 2000 && input.DeltaY >= -2000 && input.DeltaY <= 2000
	case "pointer_click":
		return input.X >= 0 && input.X <= 1 && input.Y >= 0 && input.Y <= 1 && input.Button >= 0 && input.Button <= 4 &&
			input.DeltaX == 0 && input.DeltaY == 0 && input.Code == "" && input.Key == "" && !input.Down && input.Text == "" && len(input.Codes) == 0 &&
			ValidInputRequestID(input.RequestID)
	case "wheel_step":
		return input.X == 0 && input.Y == 0 && input.Button == 0 && input.DeltaX == 0 && (input.DeltaY == -120 || input.DeltaY == 120) &&
			input.Code == "" && input.Key == "" && !input.Down && input.Text == "" && len(input.Codes) == 0 && ValidInputRequestID(input.RequestID)
	case "key":
		return input.RequestID == "" && len(input.Codes) == 0 && ValidKeyboardCode(input.Code) && len(input.Key) <= 16 && input.Text == ""
	case "key_chord":
		return input.X == 0 && input.Y == 0 && input.Button == 0 && input.DeltaX == 0 && input.DeltaY == 0 &&
			input.Code == "" && input.Key == "" && !input.Down && input.Text == "" && ValidKeyChord(input.Codes) &&
			(input.RequestID == "" || ValidInputRequestID(input.RequestID))
	case "text":
		return input.X == 0 && input.Y == 0 && input.Button == 0 && input.DeltaX == 0 && input.DeltaY == 0 &&
			input.Code == "" && input.Key == "" && !input.Down && len(input.Codes) == 0 && ValidInputText(input.Text) &&
			(input.RequestID == "" || ValidInputRequestID(input.RequestID))
	default:
		return false
	}
}

// ValidInputRequestID accepts a canonical 128-bit base64url nonce. It is only
// carried by explicit text, atomic-chord, atomic-click, and fixed wheel-step
// actions so the Agent can return an encrypted execution receipt without
// acknowledging every pointer movement or exposing input content in metadata.
func ValidInputRequestID(value string) bool {
	if len(value) != 22 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(raw) == 16 && base64.RawURLEncoding.EncodeToString(raw) == value
}

// ValidKeyChord accepts one bounded physical shortcut: one to four distinct
// modifier classes followed by exactly one non-modifier key. Keeping the whole
// chord in one authenticated input command lets the Agent release a partially
// injected sequence without exposing a general macro or command surface.
func ValidKeyChord(codes []string) bool {
	if len(codes) < 2 || len(codes) > 5 {
		return false
	}
	seenModifiers := make(map[string]struct{}, len(codes)-1)
	for _, code := range codes[:len(codes)-1] {
		modifier := keyboardModifierClass(code)
		if modifier == "" {
			return false
		}
		if _, exists := seenModifiers[modifier]; exists {
			return false
		}
		seenModifiers[modifier] = struct{}{}
	}
	primary := codes[len(codes)-1]
	return ValidKeyboardCode(primary) && keyboardModifierClass(primary) == ""
}

func keyboardModifierClass(code string) string {
	switch code {
	case "ShiftLeft", "ShiftRight":
		return "shift"
	case "ControlLeft", "ControlRight":
		return "control"
	case "AltLeft", "AltRight":
		return "alt"
	case "MetaLeft", "MetaRight":
		return "meta"
	default:
		return ""
	}
}

// ValidInputText accepts only one bounded committed text fragment. It preserves
// the Viewer's Unicode code points exactly (including combining marks and ZWJ)
// while keeping Enter, Tab and other control actions on the physical-key path.
func ValidInputText(text string) bool {
	if text == "" || len(text) > MaxInputTextBytes || !utf8.ValidString(text) || utf8.RuneCountInString(text) > MaxInputTextRunes {
		return false
	}
	for _, value := range text {
		if unicode.IsControl(value) || unicode.Is(unicode.Zl, value) || unicode.Is(unicode.Zp, value) {
			return false
		}
	}
	return true
}

// ValidKeyboardCode keeps the remote input surface to physical DOM codes that
// every native adapter can map without interpreting arbitrary text as a local
// command. Committed IME/mobile text uses the separate bounded text event.
func ValidKeyboardCode(code string) bool {
	if len(code) == 4 && strings.HasPrefix(code, "Key") && code[3] >= 'A' && code[3] <= 'Z' {
		return true
	}
	if len(code) == 6 && strings.HasPrefix(code, "Digit") && code[5] >= '0' && code[5] <= '9' {
		return true
	}
	if len(code) == 7 && strings.HasPrefix(code, "Numpad") && code[6] >= '0' && code[6] <= '9' {
		return true
	}
	switch code {
	case "Backquote", "Minus", "Equal", "BracketLeft", "BracketRight", "Backslash",
		"Semicolon", "Quote", "Comma", "Period", "Slash",
		"Enter", "NumpadEnter", "Tab", "Space", "Backspace", "Delete", "Escape",
		"Insert", "Home", "End", "PageUp", "PageDown",
		"ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown",
		"ShiftLeft", "ShiftRight", "ControlLeft", "ControlRight",
		"AltLeft", "AltRight", "MetaLeft", "MetaRight", "CapsLock",
		"F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9", "F10", "F11", "F12",
		"NumpadAdd", "NumpadSubtract", "NumpadMultiply", "NumpadDivide", "NumpadDecimal":
		return true
	default:
		return false
	}
}

func ValidAssistanceCode(code string) bool {
	if len(code) < 4 || len(code) > 32 {
		return false
	}
	for _, char := range code {
		if (char < '0' || char > '9') && (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && char != '-' {
			return false
		}
	}
	return true
}

// AgentProofPayload is the canonical message signed by an Agent's Ed25519
// identity key. The relay-generated challenge makes every proof single-use.
func AgentProofPayload(challenge, deviceID, publicKey, assistanceKey string, assistanceKeyExpiresAt int64, capabilities []string, assistanceEnabled, trustedAccessEnabled bool) []byte {
	return []byte("openfield-agent-proof-v5\n" + challenge + "\n" + deviceID + "\n" + publicKey + "\n" + assistanceKey + "\n" + strconv.FormatInt(assistanceKeyExpiresAt, 10) + "\n" + strings.Join(capabilities, ",") + "\n" + strconv.FormatBool(assistanceEnabled) + "\n" + strconv.FormatBool(trustedAccessEnabled))
}

// TeamTrustPolicyAckPayload is domain-separated from Agent hello, grants,
// audit exports and policy signatures. Signature itself is deliberately
// excluded from the canonical fields.
func TeamTrustPolicyAckPayload(ack TeamTrustPolicyAck) []byte {
	fields := []string{
		strconv.Itoa(ack.Version), ack.DeviceID, strconv.FormatInt(ack.Revision, 10), ack.PolicyKeyID,
		strconv.FormatInt(ack.PolicyExpiresAt, 10), ack.EffectiveMaxTrustLease,
		ack.EffectiveMaxSessionDuration, strings.Join(ack.EffectiveCapabilities, "\n"),
		ack.State, strconv.FormatInt(ack.AcceptedAt, 10),
	}
	payload := []byte("openfield-team-host-policy-ack-v2\x00")
	for _, field := range fields {
		length := make([]byte, 8)
		binary.BigEndian.PutUint64(length, uint64(len(field)))
		payload = append(payload, length...)
		payload = append(payload, field...)
	}
	return payload
}

// SessionGrantPayload is signed by the Agent after it locally verifies either
// a one-time assistance code or a host-persisted Viewer trust record. It binds
// the authorization method and admission decision to exactly one Viewer,
// Relay session, capability set, expiration and nonce.
func SessionGrantPayload(sessionID, deviceID, viewerID, viewerPublicKey, authorization string, guest bool, capabilities []string, expiresAt int64, nonce string) []byte {
	return []byte("openfield-session-grant-v3\n" + sessionID + "\n" + deviceID + "\n" + viewerID + "\n" + viewerPublicKey + "\n" + authorization + "\n" + strconv.FormatBool(guest) + "\n" + strings.Join(capabilities, ",") + "\n" + strconv.FormatInt(expiresAt, 10) + "\n" + nonce)
}

// NativeSessionGrantPayload is used only when the Server injected an exact
// browser-approved native operation. Ordinary sessions use the v3 payload.
func NativeSessionGrantPayload(sessionID, deviceID, viewerID, viewerPublicKey, authorization string, guest bool, capabilities []string, expiresAt int64, nonce, nativeOperation string) []byte {
	return []byte("openfield-session-grant-v4\n" + sessionID + "\n" + deviceID + "\n" + viewerID + "\n" + viewerPublicKey + "\n" + authorization + "\n" + strconv.FormatBool(guest) + "\n" + strings.Join(capabilities, ",") + "\n" + strconv.FormatInt(expiresAt, 10) + "\n" + nonce + "\n" + nativeOperation)
}

// NativeIntentSessionGrantPayload additionally binds the privacy-preserving
// digest of the exact browser-reviewed device/object intent.
func NativeIntentSessionGrantPayload(sessionID, deviceID, viewerID, viewerPublicKey, authorization string, guest bool, capabilities []string, expiresAt int64, nonce, nativeOperation, nativeIntentDigest string) []byte {
	return []byte("openfield-session-grant-v5\n" + sessionID + "\n" + deviceID + "\n" + viewerID + "\n" + viewerPublicKey + "\n" + authorization + "\n" + strconv.FormatBool(guest) + "\n" + strings.Join(capabilities, ",") + "\n" + strconv.FormatInt(expiresAt, 10) + "\n" + nonce + "\n" + nativeOperation + "\n" + nativeIntentDigest)
}

func SessionGrantPayloadForMessage(message Message) []byte {
	if message.NativeIntentDigest != "" {
		return NativeIntentSessionGrantPayload(message.SessionID, message.DeviceID, message.ViewerID, message.PublicKey,
			message.Authorization, message.Guest, message.Capabilities, message.ExpiresAt, message.GrantNonce, message.NativeOperation, message.NativeIntentDigest)
	}
	if message.NativeOperation != "" {
		return NativeSessionGrantPayload(message.SessionID, message.DeviceID, message.ViewerID, message.PublicKey,
			message.Authorization, message.Guest, message.Capabilities, message.ExpiresAt, message.GrantNonce, message.NativeOperation)
	}
	return SessionGrantPayload(message.SessionID, message.DeviceID, message.ViewerID, message.PublicKey,
		message.Authorization, message.Guest, message.Capabilities, message.ExpiresAt, message.GrantNonce)
}

func AssistanceSharePayload(share AssistanceShare) []byte {
	return []byte("openfield-assistance-share-v2\n" + strconv.Itoa(share.Version) + "\n" + share.DeviceID + "\n" + share.AgentKey + "\n" + strings.Join(share.Capabilities, ",") + "\n" + strconv.FormatInt(share.ExpiresAt, 10) + "\n" + share.Nonce)
}

// VerifyAssistanceShare verifies the invitation against the currently online
// Agent key. The code is checked only by the Agent after an ECDH-sealed
// exchange; the Relay receives no code digest that it could brute-force.
func VerifyAssistanceShare(share *AssistanceShare, deviceID string, agentKey ed25519.PublicKey, now time.Time) ([]string, bool) {
	if share == nil || share.Version != AssistanceShareVersion || share.DeviceID != deviceID ||
		share.ExpiresAt <= now.Unix() || len(agentKey) != ed25519.PublicKeySize {
		return nil, false
	}
	capabilities, valid := NormalizeCapabilities(share.Capabilities)
	if !valid || !sameCapabilityOrder(capabilities, share.Capabilities) {
		return nil, false
	}
	encodedAgentKey, err := base64.RawURLEncoding.DecodeString(share.AgentKey)
	if err != nil || len(encodedAgentKey) != ed25519.PublicKeySize || subtle.ConstantTimeCompare(encodedAgentKey, agentKey) != 1 {
		return nil, false
	}
	nonce, err := base64.RawURLEncoding.DecodeString(share.Nonce)
	if err != nil || len(nonce) != 24 {
		return nil, false
	}
	signature, err := base64.RawURLEncoding.DecodeString(share.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(agentKey, AssistanceSharePayload(*share), signature) {
		return nil, false
	}
	return capabilities, true
}

// AssistanceKeyPayload lets a Viewer verify that the ephemeral P-256 key used
// to seal its assistance code belongs to the expected persistent Agent.
func AssistanceKeyPayload(deviceID, identityKey, assistanceKey string, expiresAt int64) []byte {
	return []byte("openfield-assistance-key-v1\n" + deviceID + "\n" + identityKey + "\n" + assistanceKey + "\n" + strconv.FormatInt(expiresAt, 10))
}

// AssistanceCodeAAD binds the sealed code to the exact Viewer identity,
// Relay session, authorization source, requested capabilities and Agent key.
func AssistanceCodeAAD(message Message) []byte {
	if message.NativeIntentDigest != "" {
		return []byte("openfield-assistance-code-v3\n" + message.SessionID + "\n" + message.DeviceID + "\n" +
			message.ViewerID + "\n" + message.PublicKey + "\n" + message.Authorization + "\n" +
			strconv.FormatBool(message.Guest) + "\n" + message.Mode + "\n" + strings.Join(message.Capabilities, ",") + "\n" +
			message.GrantNonce + "\n" + message.AssistanceKey + "\n" + strconv.FormatInt(message.AssistanceKeyExpiresAt, 10) + "\n" + message.NativeOperation + "\n" + message.NativeIntentDigest)
	}
	if message.NativeOperation != "" {
		return []byte("openfield-assistance-code-v2\n" + message.SessionID + "\n" + message.DeviceID + "\n" +
			message.ViewerID + "\n" + message.PublicKey + "\n" + message.Authorization + "\n" +
			strconv.FormatBool(message.Guest) + "\n" + message.Mode + "\n" + strings.Join(message.Capabilities, ",") + "\n" +
			message.GrantNonce + "\n" + message.AssistanceKey + "\n" + strconv.FormatInt(message.AssistanceKeyExpiresAt, 10) + "\n" + message.NativeOperation)
	}
	return []byte("openfield-assistance-code-v1\n" + message.SessionID + "\n" + message.DeviceID + "\n" +
		message.ViewerID + "\n" + message.PublicKey + "\n" + message.Authorization + "\n" +
		strconv.FormatBool(message.Guest) + "\n" + message.Mode + "\n" + strings.Join(message.Capabilities, ",") + "\n" +
		message.GrantNonce + "\n" + message.AssistanceKey + "\n" + strconv.FormatInt(message.AssistanceKeyExpiresAt, 10))
}

func sameCapabilityOrder(left, right []string) bool {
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

func ValidAuthorization(value string) bool {
	return value == AuthorizationAssistance || value == AuthorizationDeviceTrust
}

// ViewerEnrollmentPayload is signed by a browser's persistent Ed25519 key
// while an authenticated account registers that control-device identity.
func ViewerEnrollmentPayload(viewerID, viewerName, publicKey string) []byte {
	return []byte("openfield-viewer-enrollment-v1\n" + viewerID + "\n" + viewerName + "\n" + publicKey)
}

// AgentKeyRotationPayload is a durable continuity certificate. The previous
// Agent identity authorizes exactly one replacement key for the same stable
// device ID. The new key must still prove possession against the Relay's
// per-connection challenge, so this certificate alone cannot authenticate.
func AgentKeyRotationPayload(deviceID, previousPublicKey, publicKey string) []byte {
	return []byte("openfield-agent-key-rotation-v1\n" + deviceID + "\n" + previousPublicKey + "\n" + publicKey)
}

// ViewerProofPayload proves possession of a registered browser identity on
// every WebSocket connection. The Relay challenge prevents network replay.
func ViewerProofPayload(challenge, viewerID, publicKey string) []byte {
	return []byte("openfield-viewer-proof-v1\n" + challenge + "\n" + viewerID + "\n" + publicKey)
}

// ViewerSessionKeyPayload binds the browser's persistent identity to its
// ephemeral ECDH key and the exact authorized target session.
func ViewerSessionKeyPayload(sessionID, deviceID, viewerID, publicKey, viewerKey string) []byte {
	return []byte("openfield-viewer-session-key-v1\n" + sessionID + "\n" + deviceID + "\n" + viewerID + "\n" + publicKey + "\n" + viewerKey)
}

// Conn is a minimal RFC 6455 connection. It intentionally supports complete,
// uncompressed text and binary messages only; control frames are handled.
type Conn struct {
	raw          net.Conn
	reader       *bufio.Reader
	writeMu      sync.Mutex
	writeMasked  bool
	expectMasked bool
	maxPayload   int64
	closeSent    bool
	closed       sync.Once
}

func NewConn(raw net.Conn, reader *bufio.Reader, writeMasked, expectMasked bool) *Conn {
	if reader == nil {
		reader = bufio.NewReader(raw)
	}
	return &Conn{
		raw:          raw,
		reader:       reader,
		writeMasked:  writeMasked,
		expectMasked: expectMasked,
		maxPayload:   DefaultMaxPayload,
	}
}

func (c *Conn) SetMaxPayload(n int64) {
	if n > 0 {
		c.maxPayload = n
	}
}

func (c *Conn) SetReadDeadline(t time.Time) error  { return c.raw.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.raw.SetWriteDeadline(t) }

func (c *Conn) ReadMessage() (int, []byte, error) {
	for {
		header := make([]byte, 2)
		if _, err := io.ReadFull(c.reader, header); err != nil {
			return 0, nil, err
		}

		fin := header[0]&0x80 != 0
		opcode := int(header[0] & 0x0f)
		masked := header[1]&0x80 != 0
		if !fin || header[0]&0x70 != 0 || masked != c.expectMasked {
			return 0, nil, ErrProtocol
		}

		length := int64(header[1] & 0x7f)
		switch length {
		case 126:
			buf := make([]byte, 2)
			if _, err := io.ReadFull(c.reader, buf); err != nil {
				return 0, nil, err
			}
			length = int64(binary.BigEndian.Uint16(buf))
		case 127:
			buf := make([]byte, 8)
			if _, err := io.ReadFull(c.reader, buf); err != nil {
				return 0, nil, err
			}
			value := binary.BigEndian.Uint64(buf)
			if value > uint64(c.maxPayload) {
				return 0, nil, ErrPayloadTooLarge
			}
			length = int64(value)
		}
		if length < 0 || length > c.maxPayload {
			return 0, nil, ErrPayloadTooLarge
		}
		if opcode >= closeMessage && length > 125 {
			return 0, nil, ErrProtocol
		}

		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(c.reader, mask[:]); err != nil {
				return 0, nil, err
			}
		}
		payload := make([]byte, int(length))
		if _, err := io.ReadFull(c.reader, payload); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}

		switch opcode {
		case TextMessage, BinaryMessage:
			return opcode, payload, nil
		case pingMessage:
			if err := c.writeFrame(pongMessage, payload); err != nil {
				return 0, nil, err
			}
		case pongMessage:
			continue
		case closeMessage:
			c.writeMu.Lock()
			closeSent := c.closeSent
			c.writeMu.Unlock()
			if !closeSent {
				_ = c.writeFrame(closeMessage, payload)
			}
			return 0, nil, io.EOF
		default:
			return 0, nil, ErrProtocol
		}
	}
}

func (c *Conn) ReadJSON(v any) error {
	kind, payload, err := c.ReadMessage()
	if err != nil {
		return err
	}
	if kind != TextMessage {
		return fmt.Errorf("expected text message, got opcode %d", kind)
	}
	return json.Unmarshal(payload, v)
}

func (c *Conn) WriteJSON(v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.WriteMessage(TextMessage, payload)
}

func (c *Conn) WriteMessage(kind int, payload []byte) error {
	if kind != TextMessage && kind != BinaryMessage {
		return ErrProtocol
	}
	return c.writeFrame(kind, payload)
}

func (c *Conn) writeFrame(kind int, payload []byte) error {
	if int64(len(payload)) > c.maxPayload {
		return ErrPayloadTooLarge
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	header := make([]byte, 0, 14)
	header = append(header, 0x80|byte(kind))
	maskBit := byte(0)
	if c.writeMasked {
		maskBit = 0x80
	}
	switch n := len(payload); {
	case n < 126:
		header = append(header, maskBit|byte(n))
	case n <= 65535:
		header = append(header, maskBit|126, byte(n>>8), byte(n))
	default:
		header = append(header, maskBit|127)
		buf := make([]byte, 8)
		binary.BigEndian.PutUint64(buf, uint64(n))
		header = append(header, buf...)
	}

	framePayload := payload
	if c.writeMasked {
		var mask [4]byte
		if _, err := rand.Read(mask[:]); err != nil {
			return err
		}
		header = append(header, mask[:]...)
		framePayload = make([]byte, len(payload))
		for i := range payload {
			framePayload[i] = payload[i] ^ mask[i%4]
		}
	}
	if err := writeAll(c.raw, header); err != nil {
		return err
	}
	if err := writeAll(c.raw, framePayload); err != nil {
		return err
	}
	if kind == closeMessage {
		c.closeSent = true
	}
	return nil
}

// CloseWebSocket performs the RFC 6455 closing handshake before closing the
// transport. Callers must set bounded read and write deadlines first. Normal
// session shutdown continues to use Close so revoke and process shutdown can
// never block on an unresponsive peer.
func (c *Conn) CloseWebSocket() error {
	if err := c.writeFrame(closeMessage, []byte{0x03, 0xe8}); err != nil {
		_ = c.Close()
		return err
	}
	_, _, readErr := c.ReadMessage()
	closeErr := c.Close()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return readErr
	}
	return closeErr
}

func (c *Conn) Close() error {
	var err error
	c.closed.Do(func() {
		// Closing the raw transport first is intentional. A peer that stopped
		// reading may have a writer blocked while holding writeMu; attempting a
		// WebSocket close frame here would deadlock shutdown and session revoke.
		err = c.raw.Close()
	})
	return err
}

func Upgrade(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	if !headerContains(r.Header, "Connection", "upgrade") || !headerContains(r.Header, "Upgrade", "websocket") {
		return nil, ErrNotWebSocket
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		return nil, fmt.Errorf("unsupported websocket version")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		return nil, fmt.Errorf("missing websocket key")
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		return nil, fmt.Errorf("response writer does not support hijacking")
	}
	raw, rw, err := hijacker.Hijack()
	if err != nil {
		return nil, err
	}
	accept := websocketAccept(key)
	response := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := rw.WriteString(response); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return NewConn(raw, rw.Reader, false, true), nil
}

func Dial(ctx context.Context, rawURL string, headers http.Header) (*Conn, error) {
	return DialWithRootCAs(ctx, rawURL, headers, nil)
}

// UpgradeError reports a server that answered but refused the WebSocket.
type UpgradeError struct{ Status string }

func (e *UpgradeError) Error() string { return "websocket handshake failed: " + e.Status }

// DialWithRootCAs opens a host or viewer signaling connection. A nil
// pool selects system trust. The timeout covers the upgrade as well as TLS.
func DialWithRootCAs(ctx context.Context, rawURL string, headers http.Header, rootCAs *x509.CertPool) (*Conn, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return nil, fmt.Errorf("unsupported websocket scheme %q", u.Scheme)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var raw net.Conn
	if u.Scheme == "wss" {
		var authority string
		raw, authority, err = entrydial.Dial(ctx, u.Host, rootCAs)
		if err == nil && authority != u.Host {
			// Only the hard-coded official browser entry can win as an alias.
			if headers.Get("Origin") == "https://"+u.Host {
				headers = headers.Clone()
				headers.Set("Origin", "https://"+authority)
			}
			u.Host = authority
		}
	} else {
		port := u.Port()
		if port == "" {
			port = "80"
		}
		raw, err = (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	}
	if err != nil {
		return nil, err
	}

	// DialContext only covers the TCP/TLS handshake. A stalled HTTP upgrade
	// must not leave a cancelled controller or host waiting for the peer.
	stopCancel := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stopCancel()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		_ = raw.Close()
		return nil, err
	}
	key := base64.StdEncoding.EncodeToString(nonce)
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}

	var request strings.Builder
	fmt.Fprintf(&request, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n", path, u.Host, key)
	for name, values := range headers {
		for _, value := range values {
			fmt.Fprintf(&request, "%s: %s\r\n", name, value)
		}
	}
	request.WriteString("\r\n")
	if err := writeAll(raw, []byte(request.String())); err != nil {
		_ = raw.Close()
		return nil, err
	}

	reader := bufio.NewReader(raw)
	req := &http.Request{Method: http.MethodGet, URL: u}
	response, err := http.ReadResponse(reader, req)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusSwitchingProtocols {
		_ = raw.Close()
		return nil, &UpgradeError{response.Status}
	}
	if response.Header.Get("Sec-WebSocket-Accept") != websocketAccept(key) {
		_ = raw.Close()
		return nil, fmt.Errorf("invalid websocket accept value")
	}
	if !stopCancel() {
		_ = raw.Close()
		return nil, ctx.Err()
	}
	return NewConn(raw, reader, true, false), nil
}

func websocketAccept(key string) string {
	h := sha1.New() // #nosec G401 -- mandated by RFC 6455.
	_, _ = h.Write([]byte(key + websocketGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContains(header http.Header, name, value string) bool {
	for _, item := range header.Values(name) {
		for _, token := range strings.Split(item, ",") {
			if strings.EqualFold(strings.TrimSpace(token), value) {
				return true
			}
		}
	}
	return false
}

func writeAll(writer io.Writer, payload []byte) error {
	for len(payload) > 0 {
		n, err := writer.Write(payload)
		if err != nil {
			return err
		}
		payload = payload[n:]
	}
	return nil
}
