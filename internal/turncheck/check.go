// Package turncheck verifies that a TURN REST deployment can carry a real
// WebRTC DataChannel without exposing credentials or network addresses.
package turncheck

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/rtcnet"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turnauth"
	provider "github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
	"github.com/pion/logging"
	"github.com/pion/webrtc/v4"
)

const (
	DefaultTimeout = 20 * time.Second
	MinTimeout     = 5 * time.Second
	MaxTimeout     = 60 * time.Second
)

const (
	FailureStageCredentials = "credentials"
	FailureStageAllocation  = "allocation"
	FailureStageEcho        = "echo"
)

// EndpointIssuer returns endpoint-scoped ICE servers and their Unix expiry.
// The callback is allowed to keep its signing secret or Provider runtime
// behind its own boundary; CheckWithIssuer never logs or returns the material.
type EndpointIssuer func(endpoint string, now time.Time) ([]protocol.ICEServer, int64)

// CredentialSnapshot is temporary TURN material for exactly one side of a
// relay-only check. Callers must treat it as a secret and must never log,
// audit, or persist it. It may cross a trust boundary only through an explicit
// short-lived endpoint flow, such as the same-origin Viewer probe, where the
// browser itself is the network vantage under test.
type CredentialSnapshot struct {
	Servers   []protocol.ICEServer
	ExpiresAt int64
}

type checkError struct {
	stage string
	err   error
}

func (err *checkError) Error() string { return err.err.Error() }
func (err *checkError) Unwrap() error { return err.err }

func stageError(stage string, err error) error {
	if err == nil {
		return nil
	}
	return &checkError{stage: stage, err: err}
}

// FailureStage maps internal errors to a fixed, non-identifying stage. It must
// be used instead of exposing the underlying Pion, URL, or network error.
func FailureStage(err error) string {
	var staged *checkError
	if errors.As(err, &staged) {
		switch staged.stage {
		case FailureStageCredentials, FailureStageAllocation, FailureStageEcho:
			return staged.stage
		}
	}
	return FailureStageAllocation
}

// Result contains only aggregate evidence. Candidate addresses, temporary
// usernames, credentials, and the echoed challenge are deliberately omitted.
type Result struct {
	Status        string `json:"status"`
	Path          string `json:"path"`
	Transport     string `json:"transport"`
	ElapsedMillis int64  `json:"elapsedMillis"`
}

// Check creates two endpoint-specific TURN REST credentials, forces two Pion
// PeerConnections to relay-only ICE, opens a DataChannel, and verifies a random
// binary challenge echoed through it.
func Check(parent context.Context, turnURL, sharedSecret string, timeout time.Duration) (Result, error) {
	transport, err := validateURL(turnURL)
	if err != nil {
		return Result{}, err
	}
	if timeout < MinTimeout || timeout > MaxTimeout {
		return Result{}, fmt.Errorf("TURN check timeout must be between %s and %s", MinTimeout, MaxTimeout)
	}
	provider, err := turnauth.New([]protocol.ICEServer{{URLs: []string{turnURL}}}, sharedSecret, turnauth.DefaultTTL)
	if err != nil {
		return Result{}, fmt.Errorf("invalid TURN REST configuration: %w", err)
	}
	return checkWithIssuer(parent, provider.ForEndpoint, timeout, transport)
}

// CheckWithIssuer obtains two independently scoped credentials from a runtime
// issuer, forces both endpoints through relay candidates, and verifies a
// random binary echo. The returned aggregate never contains Provider output,
// candidate addresses, credentials, endpoint labels, or the challenge.
func CheckWithIssuer(parent context.Context, issuer EndpointIssuer, timeout time.Duration) (Result, error) {
	return checkWithIssuer(parent, issuer, timeout, "relay")
}

func checkWithIssuer(parent context.Context, issuer EndpointIssuer, timeout time.Duration, transport string) (Result, error) {
	if timeout < MinTimeout || timeout > MaxTimeout {
		return Result{}, fmt.Errorf("TURN check timeout must be between %s and %s", MinTimeout, MaxTimeout)
	}
	started := time.Now()
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	offererSnapshot, answererSnapshot, err := IssuePair(issuer, timeout)
	if err != nil {
		return Result{}, err
	}
	deadline, _ := ctx.Deadline()
	remaining := time.Until(deadline)
	if remaining < MinTimeout {
		return Result{}, stageError(FailureStageAllocation, errors.New("TURN check deadline expired during credential issuance"))
	}
	return checkWithSnapshotsAt(ctx, offererSnapshot, answererSnapshot, remaining, transport, started)
}

// IssuePair obtains and validates the two independent credential snapshots
// needed by a remote Agent check. It performs no network allocation.
func IssuePair(issuer EndpointIssuer, timeout time.Duration) (CredentialSnapshot, CredentialSnapshot, error) {
	if issuer == nil {
		return CredentialSnapshot{}, CredentialSnapshot{}, stageError(FailureStageCredentials, errors.New("TURN credential issuer is unavailable"))
	}
	if timeout < MinTimeout || timeout > MaxTimeout {
		return CredentialSnapshot{}, CredentialSnapshot{}, fmt.Errorf("TURN check timeout must be between %s and %s", MinTimeout, MaxTimeout)
	}
	offerer, err := issueSnapshot(issuer, "check-offerer", timeout)
	if err != nil {
		return CredentialSnapshot{}, CredentialSnapshot{}, stageError(FailureStageCredentials, err)
	}
	answerer, err := issueSnapshot(issuer, "check-answerer", timeout)
	if err != nil {
		return CredentialSnapshot{}, CredentialSnapshot{}, stageError(FailureStageCredentials, err)
	}
	if snapshotsShareCredential(offerer, answerer) {
		return CredentialSnapshot{}, CredentialSnapshot{}, stageError(FailureStageCredentials, errors.New("TURN check endpoints received shared credentials"))
	}
	return offerer, answerer, nil
}

// CheckWithSnapshots performs the allocation and echo from the caller's
// network location using already issued credentials. This is the Agent-side
// entry point; it never renews credentials or contacts a Provider directly.
func CheckWithSnapshots(parent context.Context, offerer, answerer CredentialSnapshot, timeout time.Duration) (Result, error) {
	return checkWithSnapshotsAt(parent, offerer, answerer, timeout, "relay", time.Now())
}

func checkWithSnapshotsAt(parent context.Context, offererSnapshot, answererSnapshot CredentialSnapshot, timeout time.Duration, transport string, started time.Time) (Result, error) {
	if timeout < MinTimeout || timeout > MaxTimeout {
		return Result{}, fmt.Errorf("TURN check timeout must be between %s and %s", MinTimeout, MaxTimeout)
	}
	if snapshotsShareCredential(offererSnapshot, answererSnapshot) {
		return Result{}, stageError(FailureStageCredentials, errors.New("TURN check endpoints received shared credentials"))
	}

	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	result := Result{Status: "passed", Path: "turn-relay", Transport: transport}
	loggerFactory := logging.NewDefaultLoggerFactory()
	loggerFactory.Writer = io.Discard
	loggerFactory.DefaultLogLevel = logging.LogLevelDisabled
	loggerFactory.ScopeLevels = map[string]logging.LogLevel{}
	settingEngine := webrtc.SettingEngine{LoggerFactory: loggerFactory}

	offererConfig, err := snapshotConfiguration(offererSnapshot, "remote-check-offerer", timeout)
	if err != nil {
		return Result{}, stageError(FailureStageCredentials, err)
	}
	answererConfig, err := snapshotConfiguration(answererSnapshot, "remote-check-answerer", timeout)
	if err != nil {
		return Result{}, stageError(FailureStageCredentials, err)
	}
	dialer := rtcnet.NewTURN("", nil)
	dialer.Register(offererConfig.ICEServers)
	dialer.Register(answererConfig.ICEServers)
	dialer.Bind(&settingEngine)
	api := webrtc.NewAPI(webrtc.WithSettingEngine(settingEngine))
	offerer, err := api.NewPeerConnection(offererConfig)
	if err != nil {
		return Result{}, stageError(FailureStageAllocation, fmt.Errorf("create offerer: %w", err))
	}
	defer offerer.Close()
	answerer, err := api.NewPeerConnection(answererConfig)
	if err != nil {
		return Result{}, stageError(FailureStageAllocation, fmt.Errorf("create answerer: %w", err))
	}
	defer answerer.Close()

	failure := make(chan error, 2)
	watchFailure := func(side string, peer *webrtc.PeerConnection) {
		peer.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
			if state == webrtc.PeerConnectionStateFailed {
				select {
				case failure <- fmt.Errorf("%s peer connection failed", side):
				default:
				}
			}
		})
	}
	watchFailure("offerer", offerer)
	watchFailure("answerer", answerer)

	opened := make(chan struct{}, 1)
	echoed := make(chan []byte, 1)
	channel, err := offerer.CreateDataChannel("openfield-turn-check", nil)
	if err != nil {
		return Result{}, stageError(FailureStageAllocation, fmt.Errorf("create check DataChannel: %w", err))
	}
	channel.OnOpen(func() {
		select {
		case opened <- struct{}{}:
		default:
		}
	})
	channel.OnMessage(func(message webrtc.DataChannelMessage) {
		if message.IsString {
			return
		}
		copyOfMessage := append([]byte(nil), message.Data...)
		select {
		case echoed <- copyOfMessage:
		default:
		}
	})
	answerer.OnDataChannel(func(remote *webrtc.DataChannel) {
		if remote.Label() != "openfield-turn-check" {
			_ = remote.Close()
			return
		}
		remote.OnMessage(func(message webrtc.DataChannelMessage) {
			if !message.IsString {
				_ = remote.Send(message.Data)
			}
		})
	})

	if err := exchangeDescriptions(ctx, offerer, answerer, failure); err != nil {
		return Result{}, stageError(FailureStageAllocation, err)
	}
	if err := await(ctx, failure, opened, "open DataChannel"); err != nil {
		return Result{}, stageError(FailureStageAllocation, err)
	}
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		return Result{}, stageError(FailureStageEcho, fmt.Errorf("generate check challenge: %w", err))
	}
	if err := channel.Send(challenge); err != nil {
		return Result{}, stageError(FailureStageEcho, fmt.Errorf("send check challenge: %w", err))
	}
	var response []byte
	select {
	case <-ctx.Done():
		return Result{}, stageError(FailureStageEcho, fmt.Errorf("TURN relay check timed out while waiting for echo: %w", ctx.Err()))
	case err := <-failure:
		return Result{}, stageError(FailureStageEcho, err)
	case response = <-echoed:
	}
	if !equalBytes(challenge, response) {
		return Result{}, stageError(FailureStageEcho, errors.New("TURN relay returned an invalid echo"))
	}
	if err := verifyRelayPair(offerer); err != nil {
		return Result{}, stageError(FailureStageAllocation, err)
	}
	if err := verifyRelayPair(answerer); err != nil {
		return Result{}, stageError(FailureStageAllocation, err)
	}
	result.ElapsedMillis = time.Since(started).Milliseconds()
	return result, nil
}

func validateURL(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) || len(raw) > 2048 {
		return "", errors.New("TURN URL must be a non-empty trimmed URI")
	}
	parsed, err := url.ParseRequestURI(raw)
	if err != nil {
		return "", errors.New("TURN URL is invalid")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "turn" && scheme != "turns" {
		return "", errors.New("TURN URL must use turn: or turns:")
	}
	endpoint := parsed.Opaque
	if endpoint == "" {
		endpoint = parsed.Host
	}
	if endpoint == "" || strings.ContainsAny(endpoint, "@/\\") || parsed.User != nil || parsed.Fragment != "" {
		return "", errors.New("TURN URL must not contain credentials, paths, or fragments")
	}
	query := parsed.Query()
	if len(query) > 1 {
		return "", errors.New("TURN URL only supports the transport query parameter")
	}
	values, hasTransport := query["transport"]
	if len(query) == 1 && !hasTransport {
		return "", errors.New("TURN URL only supports the transport query parameter")
	}
	transport := "udp"
	if hasTransport {
		if len(values) != 1 || (values[0] != "udp" && values[0] != "tcp") {
			return "", errors.New("TURN transport must be udp or tcp")
		}
		transport = values[0]
	}
	if scheme == "turns" {
		transport = "tls/" + transport
	}
	return transport, nil
}

func issueSnapshot(issuer EndpointIssuer, label string, timeout time.Duration) (CredentialSnapshot, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return CredentialSnapshot{}, fmt.Errorf("generate endpoint nonce: %w", err)
	}
	endpoint := "viewer\x00turn-data-plane-check\x00" + label + "-" + base64.RawURLEncoding.EncodeToString(nonce)
	now := time.Now().UTC()
	servers, expiresAt := issuer(endpoint, now)
	if err := validateIssuedServers(endpoint, now, expiresAt, servers, timeout); err != nil {
		return CredentialSnapshot{}, errors.New("issue endpoint TURN credential")
	}
	return CredentialSnapshot{Servers: cloneServers(servers), ExpiresAt: expiresAt}, nil
}

func snapshotConfiguration(snapshot CredentialSnapshot, label string, timeout time.Duration) (webrtc.Configuration, error) {
	now := time.Now().UTC()
	if err := validateIssuedServers(label, now, snapshot.ExpiresAt, snapshot.Servers, timeout); err != nil {
		return webrtc.Configuration{}, errors.New("validate endpoint TURN credential")
	}
	servers := snapshot.Servers
	iceServers := make([]webrtc.ICEServer, len(servers))
	for index, server := range servers {
		iceServers[index] = webrtc.ICEServer{
			URLs: append([]string(nil), server.URLs...), Username: server.Username, Credential: server.Credential,
		}
	}
	return webrtc.Configuration{
		ICEServers:         iceServers,
		ICETransportPolicy: webrtc.ICETransportPolicyRelay,
	}, nil
}

func cloneServers(servers []protocol.ICEServer) []protocol.ICEServer {
	cloned := make([]protocol.ICEServer, len(servers))
	for index, server := range servers {
		cloned[index] = protocol.ICEServer{
			URLs: append([]string(nil), server.URLs...), Username: server.Username, Credential: server.Credential,
		}
	}
	return cloned
}

func snapshotsShareCredential(left, right CredentialSnapshot) bool {
	for _, leftServer := range left.Servers {
		for _, rightServer := range right.Servers {
			if leftServer.Username == rightServer.Username && leftServer.Credential == rightServer.Credential {
				return true
			}
		}
	}
	return false
}

func validateIssuedServers(endpoint string, now time.Time, expiresAt int64, servers []protocol.ICEServer, timeout time.Duration) error {
	digest := sha256.Sum256([]byte(endpoint))
	request := provider.RelayRequest{
		SchemaVersion: provider.SchemaVersion,
		Role:          provider.RelayRoleViewer,
		EndpointRef:   "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(digest[:]),
		RequestedAt:   now,
	}
	result := provider.RelayResult{
		SchemaVersion: provider.SchemaVersion,
		Servers:       make([]provider.ICEServer, len(servers)),
		ExpiresAt:     time.Unix(expiresAt, 0).UTC(),
	}
	for index, server := range servers {
		result.Servers[index] = provider.ICEServer{
			URLs: append([]string(nil), server.URLs...), Username: server.Username, Credential: server.Credential,
		}
	}
	if err := provider.ValidateRelayResult(request, result); err != nil || !result.ExpiresAt.After(now.Add(timeout)) {
		return errors.New("issued TURN credentials are invalid or expire before the check can finish")
	}
	return nil
}

func exchangeDescriptions(ctx context.Context, offerer, answerer *webrtc.PeerConnection, failure <-chan error) error {
	offer, err := offerer.CreateOffer(nil)
	if err != nil {
		return fmt.Errorf("create offer: %w", err)
	}
	offerGathered := webrtc.GatheringCompletePromise(offerer)
	if err := offerer.SetLocalDescription(offer); err != nil {
		return fmt.Errorf("set local offer: %w", err)
	}
	if err := await(ctx, failure, offerGathered, "gather offer relay candidate"); err != nil {
		return err
	}
	if offerer.LocalDescription() == nil {
		return errors.New("offer description is unavailable")
	}
	if err := answerer.SetRemoteDescription(*offerer.LocalDescription()); err != nil {
		return fmt.Errorf("set remote offer: %w", err)
	}
	answer, err := answerer.CreateAnswer(nil)
	if err != nil {
		return fmt.Errorf("create answer: %w", err)
	}
	answerGathered := webrtc.GatheringCompletePromise(answerer)
	if err := answerer.SetLocalDescription(answer); err != nil {
		return fmt.Errorf("set local answer: %w", err)
	}
	if err := await(ctx, failure, answerGathered, "gather answer relay candidate"); err != nil {
		return err
	}
	if answerer.LocalDescription() == nil {
		return errors.New("answer description is unavailable")
	}
	if err := offerer.SetRemoteDescription(*answerer.LocalDescription()); err != nil {
		return fmt.Errorf("set remote answer: %w", err)
	}
	return nil
}

func await(ctx context.Context, failure <-chan error, ready <-chan struct{}, stage string) error {
	select {
	case <-ctx.Done():
		return fmt.Errorf("TURN relay check timed out while waiting to %s: %w", stage, ctx.Err())
	case err := <-failure:
		return err
	case <-ready:
		return nil
	}
}

func verifyRelayPair(peer *webrtc.PeerConnection) error {
	if peer.SCTP() == nil || peer.SCTP().Transport() == nil || peer.SCTP().Transport().ICETransport() == nil {
		return errors.New("selected ICE transport is unavailable")
	}
	pair, err := peer.SCTP().Transport().ICETransport().GetSelectedCandidatePair()
	if err != nil {
		return errors.New("selected ICE candidate pair is unavailable")
	}
	if pair == nil || pair.Local == nil || pair.Remote == nil ||
		pair.Local.Typ != webrtc.ICECandidateTypeRelay || pair.Remote.Typ != webrtc.ICECandidateTypeRelay {
		return errors.New("selected ICE candidate pair is not relay-only")
	}
	return nil
}

func equalBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for index := range left {
		difference |= left[index] ^ right[index]
	}
	return difference == 0
}
