package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountretention"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditarchive"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/deploymentsecret"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/nativeauthhandoff"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/nativeauthscope"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/oidcauth"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/operationsnotify"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providersidecar"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/proxytrust"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relaypoolconfig"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/securitynotify"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/securityreview"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/serveridentity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/serviceboundary"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/serviceintegration"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicy"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicyplan"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turnauth"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turncheck"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/webui"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

const version = "0.7.30"

const sessionCookieName = "openfield_session"

const accountContextHeader = "X-OpenField-Account-Context"

var publicIdentityIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$`)

type consoleIdentity interface {
	Enabled() bool
	Authenticate(password, remoteAddr, sessionName string) (string, time.Time, error)
	BeginPasswordAuthentication(password, remoteAddr, sessionName string) (identity.PendingAuthentication, error)
	AuthenticateExternal(remoteAddr, sessionName string, verifier func() (bool, error)) (string, time.Time, error)
	BeginExternalAuthentication(remoteAddr, sessionName string, verifier func() (bool, error)) (identity.PendingAuthentication, error)
	CompletePrimaryAuthentication(pending identity.PendingAuthentication, remoteAddr string) (string, time.Time, error)
	CompletePendingAuthentication(pending identity.PendingAuthentication, remoteAddr string, verifier func() (bool, error)) (string, time.Time, error)
	Reauthenticate(password, remoteAddr string) error
	ReauthenticateExternal(remoteAddr string, verifier func() (bool, error)) error
	ReauthenticateAdditionalFactor(remoteAddr string, verifier func() (bool, error)) error
	MarkRecentAuthentication(token, remoteAddr, method string) (identity.RecentAuthenticationInfo, error)
	RecentAuthentication(token, remoteAddr string) identity.RecentAuthenticationInfo
	PreparePasswordChangeAfterReauthentication(token, newPassword, remoteAddr string) (identity.Credential, uint64, error)
	Valid(token string) bool
	BindSession(token string, onRevoke func()) (release func(), ok bool)
	Revoke(token string)
	Sessions(currentToken string) []identity.SessionInfo
	RenameSession(sessionID, name string) (bool, error)
	RevokeSession(sessionID string) bool
	RevokeOthers(currentToken string) int
	RevokeAll() int
}

type relayRuntimeSource interface {
	relay.SessionICEProvider
	RuntimeStatus() providerbridge.RelayRuntimeStatus
	RuntimeProbe() providerbridge.RelayRuntimeProbeResult
}

type storeAgentAuthorizer struct {
	database            *store.Store
	allowOpenEnrollment bool
	logger              *slog.Logger
	teamPolicySigner    *teampolicy.Signer
	teamPolicyTTL       time.Duration
}

type teamPolicyRotationConfig struct {
	nextSigner *teampolicy.Signer
	ttl        time.Duration
	push       func(string, *protocol.TeamTrustPolicy) error
}

func (a *storeAgentAuthorizer) AuthorizeAgent(ctx context.Context, agent relay.AgentIdentity) (bool, error) {
	device := store.Device{
		ID: agent.DeviceID, Name: agent.Name, Platform: agent.Platform,
		Version: agent.Version, PublicKey: agent.PublicKey,
	}
	action := "device.connect"
	var enrolled bool
	var err error
	if len(agent.PreviousPublicKey) != 0 || len(agent.KeyRotationSignature) != 0 {
		enrolled, err = a.database.AuthorizeDeviceKeyRotation(ctx, device, agent.PreviousPublicKey, agent.KeyRotationSignature)
		action = "device.key.rotate"
	} else {
		enrolled, err = a.database.AuthorizeDevice(ctx, device, agent.Token, a.allowOpenEnrollment)
		if enrolled {
			action = "device.enroll"
		}
	}
	if err != nil && action == "device.connect" && errors.Is(err, store.ErrEnrollmentDenied) {
		action = "device.enroll"
	}
	outcome := "success"
	if err != nil {
		outcome = "denied"
	}
	if auditErr := a.database.RecordAudit(ctx, store.AuditEvent{
		ActorType: "device", ActorID: agent.DeviceID, Action: action,
		TargetType: "device", TargetID: agent.DeviceID, Outcome: outcome,
	}); auditErr != nil {
		a.logger.Warn("record agent audit event", "error", auditErr)
	}
	if err == nil {
		return enrolled, nil
	}
	code := relay.AgentAuthorizationServiceUnavailable
	switch {
	case errors.Is(err, store.ErrEnrollmentDenied):
		if action == "device.key.rotate" {
			code = relay.AgentAuthorizationRotationDenied
		} else {
			code = relay.AgentAuthorizationEnrollmentDenied
		}
	case errors.Is(err, store.ErrDeviceRevoked):
		code = relay.AgentAuthorizationDeviceRevoked
	case errors.Is(err, store.ErrDeviceKeyMismatch):
		if action == "device.key.rotate" {
			code = relay.AgentAuthorizationRotationDenied
		} else {
			code = relay.AgentAuthorizationKeyMismatch
		}
	}
	return false, relay.NewAgentAuthorizationError(code, err)
}

func (a *storeAgentAuthorizer) AuthorizeViewer(ctx context.Context, viewer relay.ViewerIdentity) (relay.ViewerIdentity, error) {
	stored, err := a.database.AuthorizeViewerIdentity(ctx, viewer.ViewerID, viewer.PublicKey)
	outcome := "success"
	if err != nil {
		outcome = "denied"
	}
	if auditErr := a.database.RecordAudit(ctx, store.AuditEvent{
		ActorType: "viewer", ActorID: viewer.ViewerID, Action: "viewer_identity.connect",
		TargetType: "viewer_identity", TargetID: viewer.ViewerID, Outcome: outcome,
	}); auditErr != nil {
		a.logger.Warn("record viewer identity audit event", "error", auditErr)
	}
	if err != nil {
		return relay.ViewerIdentity{}, err
	}
	return relay.ViewerIdentity{
		ViewerID: stored.ID, ViewerName: stored.Name, PublicKey: stored.PublicKey,
		KeyFingerprint: stored.KeyFingerprint,
	}, nil
}

func (a *storeAgentAuthorizer) RecordRelayEvent(ctx context.Context, event relay.RelayEvent) {
	if event.Action == "session.start" && event.Outcome == "success" {
		if err := a.database.MarkDeviceConnected(ctx, event.DeviceID); err != nil {
			a.logger.Warn("record device recent use", "device", event.DeviceID, "error", err)
		}
	}
	if event.Action == "device.trust_policy.ack" && event.Outcome == "success" {
		_, err := a.database.RecordDeviceTrustPolicyReceipt(ctx, store.DeviceTrustPolicyReceipt{
			DeviceID: event.DeviceID, PolicyKeyID: event.PolicyKeyID, Revision: event.PolicyRevision,
			PolicyExpiresAt: time.Unix(event.PolicyExpiresAt, 0).UTC(),
			State:           event.PolicyState, EffectiveMaxTrustLease: event.EffectiveMaxTrustLease,
			PolicyVersion: event.PolicyVersion, EffectiveMaxSessionDuration: event.EffectiveMaxSessionDuration,
			EffectiveCapabilities: append([]string(nil), event.EffectiveCapabilities...),
			AcceptedAt:            time.Unix(event.PolicyAcceptedAt, 0).UTC(),
			AgentPublicKey:        append([]byte(nil), event.PolicyAgentPublicKey...),
			AgentSignature:        append([]byte(nil), event.PolicyAgentSignature...),
		})
		if err != nil {
			a.logger.Warn("record device trust policy signer receipt", "device", event.DeviceID, "error", err)
		}
	}
	metadata := map[string]any{}
	if event.Route != "" {
		metadata["route"] = event.Route
		metadata["routeChanges"] = event.RouteChanges
		metadata["duration"] = event.Duration
		metadata["bytes"] = event.Bytes
		metadata["everDirect"] = event.EverDirect
		metadata["directSeconds"] = event.DirectSeconds
		metadata["turnSeconds"] = event.TURNSeconds
		if event.RouteReason != "" {
			metadata["routeReason"] = event.RouteReason
		}
	}
	if event.Transport != "" {
		metadata["transport"] = event.Transport
	}
	if event.EndReason != "" {
		metadata["endReason"] = event.EndReason
	}
	if event.SessionID != "" {
		metadata["sessionId"] = event.SessionID
	}
	if event.ViewerID != "" {
		metadata["viewerId"] = event.ViewerID
	}
	if event.ViewerName != "" {
		metadata["viewerName"] = event.ViewerName
	}
	if event.Mode != "" {
		metadata["mode"] = event.Mode
	}
	if event.Authorization != "" {
		metadata["authorization"] = event.Authorization
	}
	if event.Guest {
		metadata["guest"] = true
	}
	if len(event.Capabilities) > 0 {
		metadata["capabilities"] = append([]string(nil), event.Capabilities...)
	}
	if event.PolicyRevision > 0 {
		metadata["revision"] = event.PolicyRevision
	}
	if event.PolicyState != "" {
		metadata["state"] = event.PolicyState
	}
	if event.EffectiveMaxTrustLease != "" {
		metadata["effectiveMaxTrustLease"] = event.EffectiveMaxTrustLease
	}
	if event.PolicyVersion > 0 {
		metadata["policyVersion"] = event.PolicyVersion
	}
	if event.EffectiveMaxSessionDuration != "" {
		metadata["effectiveMaxSessionDuration"] = event.EffectiveMaxSessionDuration
	}
	if len(event.EffectiveCapabilities) > 0 {
		metadata["effectiveCapabilities"] = append([]string(nil), event.EffectiveCapabilities...)
	}
	actorType, actorID := "viewer", event.ViewerID
	if actorID == "" {
		actorType, actorID = "device", event.DeviceID
	}
	if err := a.database.RecordAudit(ctx, store.AuditEvent{
		ActorType: actorType, ActorID: actorID, Action: event.Action,
		TargetType: "device", TargetID: event.DeviceID, Outcome: event.Outcome,
		RemoteIP: remoteIP(event.RemoteAddr), Metadata: metadata,
	}); err != nil {
		a.logger.Warn("record relay audit event", "action", event.Action, "error", err)
	}
}

func (a *storeAgentAuthorizer) TeamTrustPolicy(ctx context.Context, deviceID string, now time.Time) (*protocol.TeamTrustPolicy, error) {
	if a.teamPolicySigner == nil {
		return nil, errors.New("team policy signer is not configured")
	}
	desired, err := a.database.DeviceTrustPolicy(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	policy, err := a.teamPolicySigner.Sign(deviceID, desired.Revision, desired.Enforced, desired.MaxTrustLease, now, a.teamPolicyTTL, teampolicy.HostCeilings{
		MaxSessionDuration: desired.MaxSessionDuration, AllowedCapabilities: desired.AllowedCapabilities,
	})
	if err != nil {
		return nil, err
	}
	return &policy, nil
}

func teamPolicySignatureAlgorithm(signer *teampolicy.Signer) string {
	if signer == nil {
		return ""
	}
	return teampolicy.SignatureAlgorithm
}

func teamPolicySignatureKeyID(signer *teampolicy.Signer) string {
	if signer == nil {
		return ""
	}
	return signer.KeyID()
}

func teamPolicyPublicConfig(active, next *teampolicy.Signer, ttl time.Duration) map[string]any {
	return map[string]any{
		"configured": active != nil, "signatureAlgorithm": teamPolicySignatureAlgorithm(active),
		"policyVersion":  teampolicy.PolicyVersion,
		"signatureKeyId": teamPolicySignatureKeyID(active), "activeKeyId": teamPolicySignatureKeyID(active),
		"nextKeyId": teamPolicySignatureKeyID(next), "rotationProbeConfigured": next != nil,
		"ttlSeconds": int64(ttl / time.Second), "batchMaxTargets": store.MaxDeviceTrustPolicyBatchTargets,
	}
}

type controlPlanePublicConfiguration struct {
	Mode               string `json:"mode"`
	Database           string `json:"database"`
	WriterCoordination string `json:"writerCoordination"`
	HighAvailability   bool   `json:"highAvailability"`
}

func controlPlanePublicConfig() controlPlanePublicConfiguration {
	return controlPlanePublicConfiguration{
		Mode: "single-relay", Database: "sqlite",
		WriterCoordination: "exclusive-process-lock", HighAvailability: false,
	}
}

// lockedServerStore owns the process-lifetime writer lock and the SQLite
// handle acquired behind it. The lock is deliberately taken before Open so a
// second Relay cannot migrate, create, or write the shared database.
type lockedServerStore struct {
	lock     *store.DatabaseLock
	database *store.Store
}

func openLockedServerStore(databasePath string) (*lockedServerStore, error) {
	lock, err := store.AcquireServerLock(databasePath)
	if err != nil {
		return nil, fmt.Errorf("lock persistent store: %w", err)
	}
	if err := protectUpgrade(databasePath, os.Getenv("OPENFIELD_BACKUP_PASSWORD_FILE"), version); err != nil {
		return nil, errors.Join(fmt.Errorf("pre-upgrade backup: %w", err), lock.Close())
	}
	database, err := store.Open(databasePath)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("open persistent store: %w", err), lock.Close())
	}
	return &lockedServerStore{lock: lock, database: database}, nil
}

func (s *lockedServerStore) Close() error {
	if s == nil {
		return nil
	}
	var databaseErr, lockErr error
	if s.database != nil {
		databaseErr = s.database.Close()
		s.database = nil
	}
	if s.lock != nil {
		lockErr = s.lock.Close()
		s.lock = nil
	}
	return errors.Join(databaseErr, lockErr)
}

func main() {
	if runRestoreCommand(os.Args[1:]) {
		return
	}
	if len(os.Args) > 1 {
		os.Exit(runInfoCommand(os.Args[1:], os.Stdout, os.Stderr))
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	address := envOr("OPENFIELD_ADDR", "127.0.0.1:8787")
	tlsConfiguration, tlsEnabled, err := loadServerTLSConfiguration(
		os.Getenv("OPENFIELD_TLS_CERT_FILE"), os.Getenv("OPENFIELD_TLS_KEY_FILE"),
	)
	if err != nil {
		logger.Error("invalid Server TLS configuration", "error", err)
		os.Exit(2)
	}
	if os.Getenv("OPENFIELD_TLS_SELF_SIGNED") == "1" {
		if tlsEnabled {
			logger.Info("OPENFIELD_TLS_SELF_SIGNED ignored: OPENFIELD_TLS_CERT_FILE/OPENFIELD_TLS_KEY_FILE are configured")
		} else {
			var uncovered []string
			tlsConfiguration, uncovered, err = loadOrCreateSelfSignedTLS(envOr("OPENFIELD_DATA_DIR", "data"), os.Getenv("OPENFIELD_TLS_HOSTS"), time.Now())
			if err != nil {
				logger.Error("initialize self-signed Server TLS", "error", err)
				os.Exit(2)
			}
			tlsEnabled = true
			logger.Info("serving HTTPS with the persisted self-signed certificate",
				"fingerprint_sha256", serverFingerprint(nil, tlsConfiguration))
			if len(uncovered) > 0 {
				logger.Warn("the existing self-signed certificate does not cover some OPENFIELD_TLS_HOSTS entries; it is never regenerated automatically because clients pin it",
					"hosts", strings.Join(uncovered, ","))
			}
		}
	}
	relayMonitorConfig, relayMonitorConfigured, err := relayRuntimeMonitorConfigFromEnvironment()
	if err != nil {
		logger.Error("invalid Relay Provider monitoring configuration", "error", err)
		os.Exit(2)
	}
	accountRetentionPolicy, err := accountretention.ParsePolicy(os.Getenv("OPENFIELD_ACCOUNT_RECOVERY_WORKFLOW_RETENTION_DAYS"))
	if err != nil {
		logger.Error("invalid account recovery workflow retention configuration", "error", err)
		os.Exit(2)
	}
	bootstrapSecrets, err := resolveServerBootstrapSecrets(
		os.Getenv("OPENFIELD_ENROLL_TOKEN"), os.Getenv("OPENFIELD_ENROLL_TOKEN_FILE"),
	)
	if err != nil {
		logger.Error("invalid Server bootstrap secret source", "error", err)
		os.Exit(2)
	}
	enrollToken := bootstrapSecrets.enrollmentToken
	smtpEnvironment, err := smtpConfigFromEnvironment()
	if err != nil {
		logger.Error("invalid SMTP configuration", "error", err)
		os.Exit(2)
	}
	mailLog := os.Getenv("OPENFIELD_MAIL_LOG") == "1"
	if mailLog {
		logger.Warn("OPENFIELD_MAIL_LOG=1: login codes are written to the server log when SMTP is not configured; use only for test deployments")
	}
	iceServers, err := parseICEServers(os.Getenv("OPENFIELD_ICE_SERVERS"))
	if err != nil {
		logger.Error("invalid OPENFIELD_ICE_SERVERS", "error", err)
		os.Exit(2)
	}
	stunListen := os.Getenv("OPENFIELD_STUN_LISTEN")
	stunPublic := os.Getenv("OPENFIELD_STUN_PUBLIC")
	if stunListen != "" || stunPublic != "" {
		iceServers, err = withLocalSTUN(iceServers, stunListen, stunPublic)
		if err != nil {
			logger.Error("invalid OPENFIELD_STUN_LISTEN/OPENFIELD_STUN_PUBLIC configuration", "error", err)
			os.Exit(2)
		}
	}
	turnSharedSecret, err := resolveTURNSharedSecret(
		os.Getenv("OPENFIELD_TURN_SHARED_SECRET"),
		os.Getenv("OPENFIELD_TURN_SHARED_SECRET_FILE"),
	)
	if err != nil {
		logger.Error("invalid TURN shared secret source", "error", err)
		os.Exit(2)
	}
	turnBundlePath := os.Getenv("OPENFIELD_TURN_SHARED_SECRET_BUNDLE_FILE")
	if turnBundlePath != "" && turnSharedSecret != "" {
		logger.Error("invalid TURN shared secret source", "error", "set only one direct/single-file source or OPENFIELD_TURN_SHARED_SECRET_BUNDLE_FILE")
		os.Exit(2)
	}
	turnTTLRaw := os.Getenv("OPENFIELD_TURN_CREDENTIAL_TTL")
	turnProvider, turnTTL, embeddedTURN, err := configureTURN(iceServers, turnSharedSecret, turnBundlePath, turnTTLRaw, tlsConfiguration)
	if err != nil {
		logger.Error("invalid short-lived TURN credential configuration", "error", err)
		os.Exit(2)
	}
	relayPoolPath := os.Getenv("OPENFIELD_RELAY_PROVIDER_POOL_FILE")
	var relayPoolDocument relaypoolconfig.Document
	relayPoolSidecars := make(map[string]*providersidecar.RelayProvider)
	if relayPoolPath != "" {
		relayPoolDocument, err = relaypoolconfig.LoadFile(relayPoolPath)
		if err != nil {
			logger.Error("initialize Relay Provider pool", "error", err)
			os.Exit(2)
		}
		for _, entry := range relayPoolDocument.Providers {
			if entry.Kind == relaypoolconfig.KindBuiltIn {
				continue
			}
			runtime, loadErr := providersidecar.LoadRelayProvider(entry.ManifestPath, entry.TrustKeyPath)
			if loadErr != nil {
				logger.Error("initialize Relay Provider pool sidecar", "error", loadErr)
				os.Exit(2)
			}
			relayPoolSidecars[entry.ProviderID] = runtime
		}
		if err := validateRelayProviderPoolDeployment(relayPoolDocument, len(iceServers) > 0, turnProvider != nil); err != nil {
			logger.Error("invalid Relay Provider pool configuration", "error", err)
			os.Exit(2)
		}
		logger.Info("Relay Provider pool configured", "providers", len(relayPoolDocument.Providers))
	}
	var serverIdentitySigner *serveridentity.Signer
	var serverIdentityRotations *serveridentity.RotationChain
	var serverIdentityRecovery *serveridentity.RecoveryCheckpoint
	if serverIdentityKeyPath := os.Getenv("OPENFIELD_SERVER_IDENTITY_KEY_FILE"); serverIdentityKeyPath != "" {
		serverIdentitySigner, err = serveridentity.LoadSigner(serverIdentityKeyPath)
		if err != nil {
			logger.Error("initialize Server identity signer", "error", err)
			os.Exit(2)
		}
		logger.Info("pinned native Server identity configured", "algorithm", serveridentity.Algorithm, "fingerprint", serverIdentitySigner.Fingerprint())
	}
	if serverIdentityRotationPath := os.Getenv("OPENFIELD_SERVER_IDENTITY_ROTATION_FILE"); serverIdentityRotationPath != "" {
		if serverIdentitySigner == nil {
			logger.Error("initialize Server identity rotations", "error", "OPENFIELD_SERVER_IDENTITY_KEY_FILE is required")
			os.Exit(2)
		}
		serverIdentityRotations, err = serveridentity.LoadRotationChain(serverIdentityRotationPath, serverIdentitySigner)
		if err != nil {
			logger.Error("initialize Server identity rotations", "error", err)
			os.Exit(2)
		}
		logger.Info("native Server identity rotation chain configured", "revision", serverIdentityRotations.Revision(),
			"origin", serverIdentityRotations.Origin(), "instance_lineage_id", serverIdentityRotations.InstanceLineageID())
	}
	if recoveryPath := os.Getenv("OPENFIELD_SERVER_IDENTITY_RECOVERY_CHECKPOINT_FILE"); recoveryPath != "" {
		if serverIdentitySigner == nil {
			logger.Error("initialize Server identity recovery checkpoint", "error", "OPENFIELD_SERVER_IDENTITY_KEY_FILE is required")
			os.Exit(2)
		}
		checkpoint, loadErr := serveridentity.LoadRecoveryCheckpoint(recoveryPath)
		if loadErr != nil {
			logger.Error("load native Server identity recovery checkpoint", "error", loadErr)
			os.Exit(2)
		}
		if loadErr = checkpoint.Current(time.Now().UTC()); loadErr != nil {
			logger.Error("validate native Server identity recovery checkpoint window", "error", loadErr)
			os.Exit(2)
		}
		if loadErr = checkpoint.MatchesSigner(serverIdentitySigner); loadErr != nil {
			logger.Error("validate native Server identity recovery checkpoint key", "error", loadErr)
			os.Exit(2)
		}
		if serverIdentityRotations != nil && (checkpoint.IdentityRevision != serverIdentityRotations.Revision() ||
			checkpoint.Origin != serverIdentityRotations.Origin() || checkpoint.InstanceLineageID != serverIdentityRotations.InstanceLineageID()) {
			logger.Error("validate native Server identity recovery checkpoint", "error", "checkpoint does not match the configured rotation chain")
			os.Exit(2)
		}
		serverIdentityRecovery = &checkpoint
		logger.Info("native Server identity recovery checkpoint configured", "sequence", checkpoint.Sequence,
			"identity_revision", checkpoint.IdentityRevision, "origin", checkpoint.Origin,
			"instance_lineage_id", checkpoint.InstanceLineageID, "expires_at", time.Unix(checkpoint.ExpiresAt, 0).UTC())
	}
	var auditSigner *auditexport.Signer
	if auditSigningKeyPath := os.Getenv("OPENFIELD_AUDIT_SIGNING_KEY_FILE"); auditSigningKeyPath != "" {
		auditSigner, err = auditexport.LoadSigner(auditSigningKeyPath)
		if err != nil {
			logger.Error("initialize audit export signer", "error", err)
			os.Exit(2)
		}
		logger.Info("signed audit exports configured", "algorithm", auditexport.SignatureAlgorithm, "key_id", auditSigner.KeyID())
	}
	auditArchiveDirectory, auditArchiveInterval, err := configureAuditArchive(
		os.Getenv("OPENFIELD_AUDIT_ARCHIVE_DIR"), os.Getenv("OPENFIELD_AUDIT_ARCHIVE_INTERVAL"), auditSigner,
	)
	if err != nil {
		logger.Error("invalid continuous audit archive configuration", "error", err)
		os.Exit(2)
	}
	auditCheckpointConfig, err := configureAuditCheckpoint(
		os.Getenv("OPENFIELD_AUDIT_CHECKPOINT_URL"), os.Getenv("OPENFIELD_AUDIT_CHECKPOINT_TOKEN_FILE"),
		os.Getenv("OPENFIELD_AUDIT_CHECKPOINT_CA_FILE"), auditArchiveDirectory,
	)
	if err != nil {
		logger.Error("invalid audit checkpoint configuration", "error", err)
		os.Exit(2)
	}
	var auditCheckpointPublisher *auditarchive.HTTPSCheckpointPublisher
	if auditCheckpointConfig.endpoint != "" {
		auditCheckpointPublisher, err = auditarchive.NewHTTPSCheckpointPublisher(
			auditCheckpointConfig.endpoint, auditCheckpointConfig.tokenFile, auditCheckpointConfig.caFile,
		)
		if err != nil {
			logger.Error("initialize audit checkpoint publisher", "error", err)
			os.Exit(2)
		}
		defer auditCheckpointPublisher.CloseIdleConnections()
	}
	auditReplicaConfig, err := configureAuditReplica(
		os.Getenv("OPENFIELD_AUDIT_ARCHIVE_REPLICA_URL"), os.Getenv("OPENFIELD_AUDIT_ARCHIVE_REPLICA_TOKEN_FILE"),
		os.Getenv("OPENFIELD_AUDIT_ARCHIVE_REPLICA_CA_FILE"), os.Getenv("OPENFIELD_AUDIT_ARCHIVE_REPLICA_STATE_FILE"),
		auditArchiveDirectory,
	)
	if err != nil {
		logger.Error("invalid audit archive replica configuration", "error", err)
		os.Exit(2)
	}
	var auditReplicaPublisher *auditarchive.HTTPSArchiveReplicaPublisher
	if auditReplicaConfig.endpoint != "" {
		auditReplicaPublisher, err = auditarchive.NewHTTPSArchiveReplicaPublisher(
			auditReplicaConfig.endpoint, auditReplicaConfig.tokenFile, auditReplicaConfig.caFile,
		)
		if err != nil {
			logger.Error("initialize audit archive replica publisher", "error", err)
			os.Exit(2)
		}
		defer auditReplicaPublisher.CloseIdleConnections()
	}
	securityNotificationConfig, err := configureSecurityNotificationWebhook(
		os.Getenv("OPENFIELD_SECURITY_WEBHOOK_URL"), os.Getenv("OPENFIELD_SECURITY_WEBHOOK_TOKEN_FILE"),
		os.Getenv("OPENFIELD_SECURITY_WEBHOOK_CA_FILE"),
	)
	if err != nil {
		logger.Error("invalid security notification webhook configuration", "error", err)
		os.Exit(2)
	}
	sidecarManifest, sidecarTrust, err := configureSecurityNotificationSidecar(
		os.Getenv("OPENFIELD_NOTIFICATION_PROVIDER_MANIFEST"), os.Getenv("OPENFIELD_NOTIFICATION_PROVIDER_TRUST_KEY"), securityNotificationConfig,
	)
	if err != nil {
		logger.Error("invalid security notification Provider configuration", "error", err)
		os.Exit(2)
	}
	var securityNotificationPublisher securityNotificationRuntime
	securityNotificationMode := ""
	if securityNotificationConfig.endpoint != "" {
		webhookPublisher, publisherErr := securitynotify.NewHTTPSPublisher(
			securityNotificationConfig.endpoint, securityNotificationConfig.tokenFile, securityNotificationConfig.caFile,
		)
		if publisherErr != nil {
			logger.Error("initialize security notification webhook", "error", publisherErr)
			os.Exit(2)
		}
		securityNotificationPublisher = webhookPublisher
		securityNotificationMode = securitynotify.Mode
		defer webhookPublisher.CloseIdleConnections()
	} else if sidecarManifest != "" {
		securityNotificationPublisher, err = providersidecar.LoadNotificationProvider(sidecarManifest, sidecarTrust)
		if err != nil {
			logger.Error("initialize security notification Provider sidecar", "error", err)
			os.Exit(2)
		}
		securityNotificationMode = providersidecar.Mode
	}
	operationsNotificationConfig, err := configureOperationsNotificationWebhook(
		os.Getenv("OPENFIELD_RELAY_OPERATIONS_WEBHOOK_URL"), os.Getenv("OPENFIELD_RELAY_OPERATIONS_WEBHOOK_TOKEN_FILE"),
		os.Getenv("OPENFIELD_RELAY_OPERATIONS_WEBHOOK_CA_FILE"),
	)
	if err != nil {
		logger.Error("invalid Relay operations notification webhook configuration", "error", err)
		os.Exit(2)
	}
	operationsSidecarManifest, operationsSidecarTrust, err := configureOperationsNotificationSidecar(
		os.Getenv("OPENFIELD_OPERATIONS_NOTIFICATION_PROVIDER_MANIFEST"), os.Getenv("OPENFIELD_OPERATIONS_NOTIFICATION_PROVIDER_TRUST_KEY"),
		operationsNotificationConfig,
	)
	if err != nil {
		logger.Error("invalid Relay operations notification Provider configuration", "error", err)
		os.Exit(2)
	}
	operationsNotificationConfigured := operationsNotificationConfig.endpoint != "" || operationsSidecarManifest != ""
	if operationsNotificationConfigured && !relayMonitorConfigured {
		logger.Error("Relay operations notifications require Relay Provider monitoring")
		os.Exit(2)
	}
	var operationsNotificationPublisher operationsNotificationRuntime
	operationsNotificationMode := ""
	if operationsNotificationConfig.endpoint != "" {
		webhookPublisher, publisherErr := operationsnotify.NewHTTPSPublisher(
			operationsNotificationConfig.endpoint, operationsNotificationConfig.tokenFile, operationsNotificationConfig.caFile,
		)
		if publisherErr != nil {
			logger.Error("initialize Relay operations notification webhook", "error", publisherErr)
			os.Exit(2)
		}
		operationsNotificationPublisher = webhookPublisher
		operationsNotificationMode = operationsnotify.Mode
		defer webhookPublisher.CloseIdleConnections()
	} else if operationsSidecarManifest != "" {
		operationsNotificationPublisher, err = providersidecar.LoadOperationsNotificationProvider(operationsSidecarManifest, operationsSidecarTrust)
		if err != nil {
			logger.Error("initialize Relay operations notification Provider sidecar", "error", err)
			os.Exit(2)
		}
		operationsNotificationMode = providersidecar.Mode
	}
	var teamPolicySigner *teampolicy.Signer
	var teamPolicyNextSigner *teampolicy.Signer
	teamPolicyTTL := teampolicy.DefaultPolicyTTL
	if raw := os.Getenv("OPENFIELD_TEAM_POLICY_TTL"); raw != "" {
		teamPolicyTTL, err = time.ParseDuration(raw)
		if err != nil || teamPolicyTTL < teampolicy.MinPolicyTTL || teamPolicyTTL > teampolicy.MaxPolicyTTL {
			logger.Error("invalid OPENFIELD_TEAM_POLICY_TTL", "minimum", teampolicy.MinPolicyTTL, "maximum", teampolicy.MaxPolicyTTL)
			os.Exit(2)
		}
	}
	if teamPolicySigningKeyPath := os.Getenv("OPENFIELD_TEAM_POLICY_SIGNING_KEY_FILE"); teamPolicySigningKeyPath != "" {
		teamPolicySigner, err = teampolicy.LoadSigner(teamPolicySigningKeyPath)
		if err != nil {
			logger.Error("initialize team policy signer", "error", err)
			os.Exit(2)
		}
		logger.Info("signed team trust policies configured", "algorithm", teampolicy.SignatureAlgorithm, "key_id", teamPolicySigner.KeyID(), "ttl", teamPolicyTTL)
	} else if os.Getenv("OPENFIELD_TEAM_POLICY_TTL") != "" {
		logger.Error("OPENFIELD_TEAM_POLICY_TTL requires OPENFIELD_TEAM_POLICY_SIGNING_KEY_FILE")
		os.Exit(2)
	}
	if nextSigningKeyPath := os.Getenv("OPENFIELD_TEAM_POLICY_NEXT_SIGNING_KEY_FILE"); nextSigningKeyPath != "" {
		if teamPolicySigner == nil {
			logger.Error("OPENFIELD_TEAM_POLICY_NEXT_SIGNING_KEY_FILE requires OPENFIELD_TEAM_POLICY_SIGNING_KEY_FILE")
			os.Exit(2)
		}
		teamPolicyNextSigner, err = teampolicy.LoadSigner(nextSigningKeyPath)
		if err != nil {
			logger.Error("initialize next team policy signer", "error", err)
			os.Exit(2)
		}
		if teamPolicyNextSigner.KeyID() == teamPolicySigner.KeyID() {
			logger.Error("next team policy signer must differ from active signer")
			os.Exit(2)
		}
		logger.Info("team trust policy signer rotation probe configured", "algorithm", teampolicy.SignatureAlgorithm, "next_key_id", teamPolicyNextSigner.KeyID())
	}
	teamHostPolicyPlanSignaturePolicy, err := loadTeamHostPolicyPlanSignaturePolicy(os.Getenv("OPENFIELD_TEAM_HOST_POLICY_PLAN_TRUST_KEY_FILES"))
	if err != nil {
		logger.Error("initialize team Host policy plan signature trust", "error", err)
		os.Exit(2)
	}
	if teamHostPolicyPlanSignaturePolicy.Enabled() {
		if teamPolicySigner == nil {
			logger.Error("OPENFIELD_TEAM_HOST_POLICY_PLAN_TRUST_KEY_FILES requires OPENFIELD_TEAM_POLICY_SIGNING_KEY_FILE")
			os.Exit(2)
		}
		logger.Info("signed team Host policy plans required", "algorithm", teampolicyplan.SignatureAlgorithm,
			"trusted_key_count", len(teamHostPolicyPlanSignaturePolicy.trusted))
	}
	offlineAccessTTL := teampolicy.DefaultOfflineAccessTTL
	if raw := os.Getenv("OPENFIELD_OFFLINE_ACCESS_TTL"); raw != "" {
		offlineAccessTTL, err = time.ParseDuration(raw)
		if err != nil || offlineAccessTTL < teampolicy.MinOfflineAccessTTL || offlineAccessTTL > teampolicy.MaxOfflineAccessTTL {
			logger.Error("invalid OPENFIELD_OFFLINE_ACCESS_TTL", "minimum", teampolicy.MinOfflineAccessTTL, "maximum", teampolicy.MaxOfflineAccessTTL)
			os.Exit(2)
		}
		if teamPolicySigner == nil {
			logger.Error("OPENFIELD_OFFLINE_ACCESS_TTL requires OPENFIELD_TEAM_POLICY_SIGNING_KEY_FILE")
			os.Exit(2)
		}
	}
	trustedProxies, err := proxytrust.Parse(os.Getenv("OPENFIELD_TRUSTED_PROXIES"))
	if err != nil {
		logger.Error("invalid OPENFIELD_TRUSTED_PROXIES", "error", err)
		os.Exit(2)
	}
	if trustedProxies.Count() > 0 {
		logger.Info("trusted reverse proxies configured", "ranges", trustedProxies.Count())
	}
	databasePath := envOr("OPENFIELD_DATABASE", filepath.Join(envOr("OPENFIELD_DATA_DIR", "data"), "openfield.db"))
	databasePath, err = store.ResolveDatabasePath(databasePath)
	if err != nil {
		logger.Error("resolve persistent store", "path", databasePath, "error", err)
		os.Exit(2)
	}
	persistentStore, err := openLockedServerStore(databasePath)
	if err != nil {
		logger.Error("initialize persistent store", "path", databasePath, "error", err)
		os.Exit(2)
	}
	defer persistentStore.Close()
	database := persistentStore.database
	instance, instanceCreated, err := database.EnsureInstance(context.Background(), envOr("OPENFIELD_INSTANCE_NAME", "OpenFieldRemote"))
	if err != nil {
		logger.Error("initialize instance", "error", err)
		os.Exit(2)
	}
	accountRetentionWorker := newAccountRetentionWorker(database, accountRetentionPolicy, logger)
	if accountRetentionPolicy.RecoveryWorkflowEnabled() {
		if err := accountRetentionWorker.RunOnce(context.Background()); err != nil {
			logger.Error("initial account recovery workflow retention failed", "error", err)
			os.Exit(2)
		}
		status := accountRetentionWorker.Status()
		logger.Info("account recovery workflow retention ready", "retention_days", accountRetentionPolicy.RecoveryWorkflowRetentionDays,
			"interval", accountretention.EnforcementInterval, "deleted_approvals", status.LastDeletedApprovals, "deleted_resets", status.LastDeletedResets,
			"policy_id", accountretention.PolicyID(accountRetentionPolicy))
	}
	if serverIdentityRotations != nil && serverIdentityRotations.InstanceLineageID() != instance.LineageID {
		logger.Error("initialize Server identity rotations", "error", "rotation chain does not match the active database lineage",
			"chain_instance_lineage_id", serverIdentityRotations.InstanceLineageID(), "database_instance_lineage_id", instance.LineageID)
		os.Exit(2)
	}
	if serverIdentityRecovery != nil && serverIdentityRecovery.InstanceLineageID != instance.LineageID {
		logger.Error("native Server identity recovery checkpoint database lineage mismatch",
			"checkpoint_instance_lineage_id", serverIdentityRecovery.InstanceLineageID, "database_instance_lineage_id", instance.LineageID)
		os.Exit(2)
	}
	ownerEmail := os.Getenv("OPENFIELD_OWNER_EMAIL")
	if ownerEmail != "" {
		var valid bool
		ownerEmail, valid = identity.LoginEmail(ownerEmail)
		if !valid {
			logger.Error("invalid OPENFIELD_OWNER_EMAIL")
			os.Exit(2)
		}
	}
	// Fresh installations require /admin/setup unless the owner is
	// provisioned explicitly or log-only demo mode is enabled.
	credential, credentialErr := database.OwnerCredential(context.Background())
	switch {
	case credentialErr == nil:
		if !database.OwnerEmailMatches(context.Background(), ownerEmail, credential.Username) {
			logger.Error("OPENFIELD_OWNER_EMAIL does not match persisted owner, refusing to reassign account")
			os.Exit(2)
		}
	case errors.Is(credentialErr, store.ErrNotFound):
		logger.Info("no owner account yet", "owner_email_configured", ownerEmail != "")
	default:
		err = credentialErr
	}
	var identityManager *identity.Directory
	if err == nil {
		var credentials []identity.Credential
		credentials, err = database.ActiveUserCredentials(context.Background())
		if err == nil {
			identityManager, err = identity.NewDirectory(credentials)
		}
	}
	if err != nil {
		logger.Error("invalid local account configuration", "error", err)
		os.Exit(2)
	}
	identityManager.RequireAuthentication()
	totpRuntime, err := newTOTPRuntime(os.Getenv("OPENFIELD_TOTP_KEY"), database)
	if err != nil {
		logger.Error("initialize owner TOTP", "error", err)
		os.Exit(2)
	}
	defer totpRuntime.close()
	if _, err := database.EnsureBootstrapEnrollment(context.Background(), enrollToken, 30*24*time.Hour); err != nil {
		logger.Error("initialize one-time enrollment token", "error", err)
		os.Exit(2)
	}
	// Phase 1 signs in with email codes only; OIDC is not offered.
	var oidcClient *oidcauth.Client
	var securityNotificationDescriptor *provider.Descriptor
	if securityNotificationPublisher != nil {
		descriptor := securityNotificationPublisher.ProviderDescriptor()
		securityNotificationDescriptor = &descriptor
	}
	var operationsNotificationDescriptor *provider.Descriptor
	if operationsNotificationPublisher != nil {
		descriptor := operationsNotificationPublisher.ProviderDescriptor()
		operationsNotificationDescriptor = &descriptor
	}
	relaySidecarDescriptors := make([]provider.Descriptor, 0, len(relayPoolSidecars))
	for _, entry := range relayPoolDocument.Providers {
		if runtime := relayPoolSidecars[entry.ProviderID]; runtime != nil {
			relaySidecarDescriptors = append(relaySidecarDescriptors, runtime.ProviderDescriptor())
		}
	}
	providerRegistry, err := configuredProviderRegistry(
		oidcClient != nil,
		len(iceServers) > 0,
		turnProvider != nil,
		relaySidecarDescriptors,
		securityNotificationDescriptor,
		operationsNotificationDescriptor,
	)
	if err != nil {
		logger.Error("initialize provider registry", "error", err)
		os.Exit(2)
	}
	allowOpenEnrollment := enrollToken == "" && !identityManager.Enabled()
	if allowOpenEnrollment {
		logger.Warn("agent enrollment is open; use only for local development")
	} else if enrollToken == "" {
		logger.Info("new Agent enrollment requires a one-time token created in the authenticated console")
	}
	if instanceCreated {
		_ = database.RecordAudit(context.Background(), store.AuditEvent{
			ActorType: "system", ActorID: "bootstrap", Action: "instance.initialize",
			TargetType: "instance", TargetID: instance.ID, Outcome: "success",
		})
	}
	var securityNotificationDispatcher *securitynotify.Dispatcher
	securityNotificationEndpointID := ""
	if securityNotificationPublisher != nil {
		securityNotificationEndpointID = securityNotificationPublisher.EndpointID()
		if _, _, err := database.EnsureSecurityNotificationCursor(context.Background(), securityNotificationEndpointID); err != nil {
			logger.Error("initialize security notification delivery state", "error", err)
			os.Exit(2)
		}
		securityNotificationDispatcher, err = securitynotify.NewDispatcher(
			database, securityNotificationPublisher, securityNotificationEndpointID, instance.ID,
		)
		if err != nil {
			logger.Error("initialize security notification dispatcher", "error", err)
			os.Exit(2)
		}
		logger.Info("privacy-minimum security notifications configured", "provider_id", securityNotificationPublisher.ProviderDescriptor().ID)
	}
	var operationsNotificationDispatcher *operationsnotify.Dispatcher
	operationsNotificationEndpointID := ""
	if operationsNotificationPublisher != nil {
		operationsNotificationEndpointID = operationsNotificationPublisher.EndpointID()
		if _, _, err := database.EnsureRelayOperationsCursor(context.Background(), operationsNotificationEndpointID); err != nil {
			logger.Error("initialize Relay operations notification delivery state", "error", err)
			os.Exit(2)
		}
		operationsNotificationDispatcher, err = operationsnotify.NewDispatcher(
			database, operationsNotificationPublisher, operationsNotificationEndpointID, instance.ID,
		)
		if err != nil {
			logger.Error("initialize Relay operations notification dispatcher", "error", err)
			os.Exit(2)
		}
		logger.Info("privacy-minimum Relay operations notifications configured", "provider_id", operationsNotificationPublisher.ProviderDescriptor().ID)
	}
	var auditArchiver *auditarchive.Archiver
	var auditReplicaCursor *auditarchive.ArchiveReplicaCursor
	if auditArchiveDirectory != "" {
		auditArchiver, err = auditarchive.Open(auditArchiveDirectory, database, auditSigner, time.Now)
		if err != nil {
			logger.Error("initialize continuous audit archive", "error", err)
			os.Exit(2)
		}
		if auditReplicaPublisher != nil {
			auditReplicaCursor, err = auditarchive.OpenArchiveReplicaCursor(
				auditReplicaConfig.stateFile, auditReplicaPublisher.EndpointID(), instance.ID, time.Now,
			)
			if err != nil {
				logger.Error("initialize audit archive replica cursor", "error", err)
				os.Exit(2)
			}
			defer auditReplicaCursor.Close()
			if err := auditArchiver.SetArchiveReplicaPublisher(auditReplicaPublisher, auditReplicaCursor); err != nil {
				logger.Error("attach audit archive replica publisher", "error", err)
				os.Exit(2)
			}
		}
		if auditCheckpointPublisher != nil {
			if err := auditArchiver.SetCheckpointPublisher(auditCheckpointPublisher); err != nil {
				logger.Error("attach audit checkpoint publisher", "error", err)
				os.Exit(2)
			}
		}
		if err := database.RecordAudit(context.Background(), store.AuditEvent{
			ActorType: "system", ActorID: "relay", Action: "audit.archive.start",
			TargetType: "instance", TargetID: instance.ID, Outcome: "success",
			Metadata: map[string]any{"mode": auditarchive.Mode, "intervalSeconds": int64(auditArchiveInterval / time.Second),
				"replicaConfigured": auditReplicaPublisher != nil, "checkpointConfigured": auditCheckpointPublisher != nil},
		}); err != nil {
			logger.Error("record audit archive start", "error", err)
			os.Exit(2)
		}
		if err := auditArchiver.CatchUp(context.Background()); err != nil {
			logger.Error("perform initial audit archive catch-up", "error", err)
			os.Exit(2)
		}
		archiveStatus := auditArchiver.Status()
		logger.Info("continuous signed audit archive ready", "mode", auditarchive.Mode,
			"interval", auditArchiveInterval, "last_sequence", archiveStatus.LastSequence,
			"head_sha256", archiveStatus.LastFileSHA256, "key_id", archiveStatus.LastSigningKeyID,
			"replica_state", archiveStatus.Replica.State,
			"checkpoint_state", archiveStatus.Checkpoint.State)
	}

	authorizer := &storeAgentAuthorizer{
		database: database, allowOpenEnrollment: allowOpenEnrollment, logger: logger,
		teamPolicySigner: teamPolicySigner, teamPolicyTTL: teamPolicyTTL,
	}
	hub := relay.NewWithAuthorizer(enrollToken, authorizer)
	if teamPolicySigner != nil {
		hub.SetTeamTrustPolicyProvider(authorizer)
	}
	var relayProviderRuntime relayRuntimeSource
	var relayProviderPool *providerbridge.RelayProviderPool
	hub.SetLogger(logger)
	if embeddedTURN != nil {
		embeddedTURN.SetLogger(logger)
		hub.SetICEServers(iceServers)
		hub.SetLocalTURN(embeddedTURN)
	} else if len(relayPoolDocument.Providers) > 0 {
		poolEntries := make([]providerbridge.RelayProviderPoolEntry, 0, len(relayPoolDocument.Providers))
		for _, entry := range relayPoolDocument.Providers {
			var adapter *providerbridge.SessionICEAdapter
			var runtimeErr error
			switch entry.Kind {
			case relaypoolconfig.KindBuiltIn:
				adapter, runtimeErr = configuredRelayRuntime(turnProvider)
			case relaypoolconfig.KindSignedSidecar:
				adapter, runtimeErr = providerbridge.NewSessionICEAdapterWithObserver(
					relayPoolSidecars[entry.ProviderID], relayProviderCircuitObserver(logger),
				)
			}
			if runtimeErr != nil || adapter == nil {
				logger.Error("initialize Relay Provider pool runtime", "error", runtimeErr)
				os.Exit(2)
			}
			poolEntries = append(poolEntries, providerbridge.RelayProviderPoolEntry{ID: entry.ProviderID, Runtime: adapter})
		}
		selection, selectionErr := database.EnsureRelayProviderSelection(
			context.Background(), relaypoolconfig.SortedProviderIDs(relayPoolDocument), relayPoolDocument.DefaultProviderID,
		)
		if selectionErr != nil {
			logger.Error("load persisted Relay Provider pool selection", "error", selectionErr)
			os.Exit(2)
		}
		var runtimeErr error
		relayProviderPool, runtimeErr = providerbridge.NewRelayProviderPoolAtGeneration(
			poolEntries, selection.ProviderID, uint64(selection.Revision),
		)
		if runtimeErr != nil {
			logger.Error("initialize Relay Provider pool selection", "error", runtimeErr)
			os.Exit(2)
		}
		relayProviderRuntime = relayProviderPool
		hub.SetSessionICEProvider(relayProviderRuntime)
	} else if turnProvider != nil {
		var runtimeErr error
		relayProviderRuntime, runtimeErr = configuredRelayRuntime(turnProvider)
		if runtimeErr != nil {
			logger.Error("initialize relay Provider SDK runtime", "error", runtimeErr)
			os.Exit(2)
		}
		hub.SetSessionICEProvider(relayProviderRuntime)
		logger.Info("WebRTC ICE servers configured", "count", len(iceServers), "turn_credentials", "short_lived", "credential_ttl", turnTTL)
	} else {
		hub.SetICEServers(iceServers)
		if len(iceServers) > 0 {
			logger.Info("WebRTC ICE servers configured", "count", len(iceServers), "turn_credentials", "static_or_none")
		}
	}
	if relayMonitorConfigured {
		if relayProviderRuntime == nil {
			logger.Error("Relay Provider monitoring requires a dynamic Relay Provider runtime")
			os.Exit(2)
		}
		logger.Info("Relay Provider monitoring configured", "interval", relayMonitorConfig.Interval,
			"daily_budget", relayMonitorConfig.DailyBudget, "slo_target_bps", relayMonitorConfig.SLOTargetBPS)
	}
	var credentialMutationMu sync.Mutex
	pendingAuthentications := newPendingAuthenticationStore()
	nativeAuthenticationHandoffs := nativeauthhandoff.NewStore()
	nativeAuthenticationScopes := nativeauthscope.NewStore()
	if !identityManager.ObserveSessionRemovals(nativeAuthenticationScopes.RevokeHash) {
		logger.Error("initialize native authentication scope lifecycle")
		os.Exit(2)
	}
	totpEnrollments := newTOTPEnrollmentStore()
	securityResetEnrollments := newSecurityResetEnrollmentStore()
	securityReviewSigner, err := securityreview.NewSigner()
	if err != nil {
		logger.Error("initialize account security review checkpoints", "error", err)
		os.Exit(2)
	}
	currentInstanceName := func() string {
		if current, err := database.Instance(context.Background()); err == nil {
			return current.Name
		}
		return instance.Name
	}
	emailAuth, err := newEmailAuthService(context.Background(), database, identityManager, logger, ownerEmail, smtpEnvironment, mailLog,
		currentInstanceName, func(r *http.Request, action, actorID, outcome string, metadata map[string]any) {
			recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: actorID, Action: action,
				TargetType: "instance", TargetID: instance.ID, Outcome: outcome, Metadata: metadata})
		})
	if err != nil {
		logger.Error("initialize email-code login", "error", err)
		os.Exit(2)
	}
	if emailAuth.reviewer, err = reviewAccountFromEnvironment(ownerEmail); err != nil {
		logger.Error("configure the app review account", "error", err)
		os.Exit(2)
	}
	if err := emailAuth.resumeMail(context.Background()); err != nil {
		logger.Warn("mail queue recovery unavailable, pending mail retained for next restart")
	}
	if !emailAuth.mailAvailable(context.Background()) {
		logger.Warn("mail delivery is not configured; set OPENFIELD_SMTP_* (or the admin console SMTP settings) so users can receive login codes")
	}
	mux := http.NewServeMux()
	emailAuth.registerRoutes(mux)
	mux.HandleFunc("/api/v1/account/tools", emailAuth.toolOrderHandler)
	mux.HandleFunc("/api/v1/account/devices/", emailAuth.personalDeviceHandler(logger, hub))
	mux.HandleFunc("/api/v1/account/history", connectionHistoryHandler(identityManager, database, hub))
	if serverIdentitySigner == nil {
		serverIdentitySigner, err = loadDefaultSigner(filepath.Dir(databasePath))
		if err != nil {
			logger.Error("load instance signing identity", "error", err)
			os.Exit(2)
		}
	}
	fingerprint := serverFingerprint(serverIdentitySigner, tlsConfiguration)
	clients := clientCatalog{db: database, directory: identityManager, signer: serverIdentitySigner, chain: serverIdentityRotations,
		path: filepath.Join(filepath.Dir(databasePath), "downloads"), lineage: instance.LineageID, fingerprint: fingerprint, publicOrigin: strings.TrimSuffix(os.Getenv("OPENFIELD_PUBLIC_ORIGIN"), "/")}
	clients.register(mux)
	mux.HandleFunc("/api/v1/server-info", getOnly(serverInfoHandler(emailAuth, fingerprint, currentInstanceName)))
	mux.HandleFunc(serveridentity.AttestationPath, getOnly(serverIdentityHandler(serverIdentitySigner, serverIdentityRotations, serverIdentityRecovery, database, time.Now)))
	mux.HandleFunc("/healthz", getOnly(func(w http.ResponseWriter, _ *http.Request) {
		statusCode := http.StatusOK
		payload := map[string]any{"status": "ok", "version": version, "instanceId": instance.ID}
		if auditArchiver != nil {
			archiveStatus := auditArchiver.Status()
			payload["auditArchive"] = archiveStatus.State
			if archiveStatus.Checkpoint.Configured {
				payload["auditCheckpoint"] = archiveStatus.Checkpoint.State
			}
			if archiveStatus.Replica.Configured {
				payload["auditArchiveReplica"] = archiveStatus.Replica.State
			}
			if archiveStatus.State == "degraded" {
				statusCode = http.StatusServiceUnavailable
				payload["status"] = "degraded"
			}
		}
		if securityNotificationPublisher != nil {
			status := securityNotificationPublicStatus(context.Background(), database, securityNotificationEndpointID, securityNotificationMode)
			payload["securityNotifications"] = status["state"]
		}
		writeJSON(w, statusCode, payload)
	}))
	mux.HandleFunc("/api/v1/config", getOnly(func(w http.ResponseWriter, r *http.Request) {
		currentInstance := instance
		if loaded, err := database.Instance(r.Context()); err == nil {
			currentInstance = loaded
		}
		principal, authenticated := consolePrincipal(identityManager, r)
		principalUserID := ""
		if authenticated {
			principalUserID = principal.UserID
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"version":                version,
			"secureTransport":        secureRequest(r),
			"enrollmentProtected":    !allowOpenEnrollment,
			"authenticationRequired": identityManager.Enabled(),
			"authenticated":          authenticated,
			"accountContext":         accountContextProof(principal, identityManager.Enabled() && authenticated),
			"principal":              principal,
			"passkey":                passkeyConfig(r, database, principalUserID),
			"oidc":                   oidcConfig(oidcClient),
			"emailLogin":             emailAuth.publicConfig(r.Context()),
			"totp":                   totpRuntime.publicConfig(r.Context(), database, principalUserID),
			"proxy":                  proxyConfig(r),
			"ice": map[string]any{
				"configured": len(iceServers) > 0 || embeddedTURN != nil, "shortLivedTURNCredentials": turnProvider != nil || embeddedTURN != nil,
				"credentialTTLSeconds": int64(turnTTL / time.Second), "onlineSecretRotation": turnBundlePath != "",
			},
			"audit": map[string]any{
				"signedExports": auditSigner != nil, "signatureAlgorithm": auditSignatureAlgorithm(auditSigner),
				"signatureKeyId": auditSignatureKeyID(auditSigner),
				"archive":        auditArchivePublicStatus(auditArchiver, auditArchiveInterval),
			},
			"securityNotifications":       securityNotificationPublicStatus(r.Context(), database, securityNotificationEndpointID, securityNotificationMode),
			"operationsNotifications":     operationsNotificationPublicStatus(r.Context(), database, operationsNotificationEndpointID, operationsNotificationMode),
			"teamTrustPolicy":             teamPolicyPublicConfig(teamPolicySigner, teamPolicyNextSigner, teamPolicyTTL),
			"teamHostPolicyPlanSignature": teamHostPolicyPlanSignaturePolicy.publicConfig(),
			"offlineAccountAccess": map[string]any{
				"available": teamPolicySigner != nil, "ttlSeconds": int64(offlineAccessTTL / time.Second),
				"maxStaleAuthorizationSeconds": int64(offlineAccessTTL / time.Second),
			},
			"controlPlane":        controlPlanePublicConfig(),
			"serviceBoundary":     accountServiceBoundaryPublicConfig(identityManager),
			"serviceIntegrations": accountServiceIntegrationPublicConfig(providerRegistry),
			"instance":            currentInstance,
		})
	}))
	mux.HandleFunc("/api/v1/auth/session", getOnly(authSessionStatusHandler(identityManager)))
	sessionAudit := func(r *http.Request, action, targetID, outcome string, metadata map[string]any) {
		recordAudit(logger, database, r, store.AuditEvent{
			ActorType: "user", ActorID: consoleActorID(identityManager, r), Action: action,
			TargetType: "login_session", TargetID: targetID, Outcome: outcome, Metadata: metadata,
		})
	}
	sessionHandler := revokeResumeTokensOnSignOutEverywhere(
		authSessionsHandler(identityManager, nativeAuthenticationScopes, sessionAudit), identityManager, database)
	mux.HandleFunc("/api/v1/auth/sessions", sessionHandler)
	mux.HandleFunc("/api/v1/auth/sessions/", sessionHandler)
	relayRuntimeProbeGate := &relayRuntimeProbeGate{}
	viewerDataPlaneProbeStore := newViewerDataPlaneProbeStore()
	viewerMonitorConsents := newViewerMonitorConsentStore()
	viewerMonitorProbes := newViewerMonitorProbeStore()
	relayPoolController := newRelayProviderPoolController(
		logger, identityManager, relayProviderPool, database,
		relaypoolconfig.SortedProviderIDs(relayPoolDocument), instance.ID,
	)
	mux.HandleFunc("/api/v1/auth/providers/relay-pool", relayPoolController.statusHandler())
	mux.HandleFunc("/api/v1/auth/providers/relay-pool/selection", relayPoolController.selectionHandler())
	mux.HandleFunc("/api/v1/auth/providers/relay-runtime", relayRuntimeStatusHandler(identityManager, relayProviderRuntime))
	mux.HandleFunc("/api/v1/auth/providers/relay-runtime/monitoring", relayRuntimeMonitorHandler(
		identityManager, relayProviderRuntime, database, relayMonitorConfig, relayMonitorConfigured,
	))
	mux.HandleFunc("/api/v1/auth/providers/relay-runtime/agent-monitoring", relayRuntimeAgentMonitorHandler(
		identityManager, relayProviderRuntime, hub, database, relayMonitorConfig, relayMonitorConfigured,
	))
	mux.HandleFunc("/api/v1/auth/providers/relay-runtime/viewer-monitoring", relayRuntimeViewerMonitorHandler(
		identityManager, relayProviderRuntime, database, relayMonitorConfig, relayMonitorConfigured,
	))
	mux.HandleFunc("/api/v1/auth/providers/relay-runtime/viewer-monitoring/consents", relayRuntimeViewerMonitorConsentHandler(
		identityManager, relayProviderRuntime, viewerMonitorConsents, relayMonitorConfigured,
	))
	mux.HandleFunc("/api/v1/auth/providers/relay-runtime/viewer-monitoring/probes", relayRuntimeViewerMonitorProbeHandler(
		identityManager, relayProviderRuntime, relayProviderRuntime, database, relayMonitorConfig, relayMonitorConfigured, viewerMonitorConsents, viewerMonitorProbes,
	))
	mux.HandleFunc("/api/v1/auth/providers/relay-runtime/monitor-alerts", relayRuntimeMonitorAlertHandler(
		identityManager, relayProviderRuntime, database, relayMonitorConfig, relayMonitorConfigured,
	))
	mux.HandleFunc("/api/v1/auth/providers/relay-runtime/operations-notifications", relayRuntimeOperationsNotificationHandler(
		identityManager, database, operationsNotificationEndpointID, operationsNotificationMode,
	))
	mux.HandleFunc("/api/v1/auth/providers/relay-runtime/probe-history", relayRuntimeProbeHistoryHandler(identityManager, database))
	mux.HandleFunc("/api/v1/auth/providers/relay-runtime/probes", relayRuntimeProbeHandlerWithGate(identityManager, relayProviderRuntime,
		func(r *http.Request, outcome string, metadata map[string]any) error {
			return recordRequiredAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: consoleActorID(identityManager, r),
				Action: "provider.relay_probe", TargetType: "instance", TargetID: instance.ID, Outcome: outcome, Metadata: metadata})
		}, relayRuntimeProbeGate))
	mux.HandleFunc("/api/v1/auth/providers/relay-runtime/data-plane-probes", relayRuntimeDataPlaneProbeHandler(identityManager, relayProviderRuntime,
		turncheck.CheckWithIssuer, func(r *http.Request, outcome string, metadata map[string]any) error {
			return recordRequiredAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: consoleActorID(identityManager, r),
				Action: "provider.relay_data_plane_probe", TargetType: "instance", TargetID: instance.ID, Outcome: outcome, Metadata: metadata})
		}, relayRuntimeProbeGate))
	mux.HandleFunc("/api/v1/auth/providers/relay-runtime/agent-data-plane-probes", relayRuntimeAgentDataPlaneProbeHandler(identityManager, relayProviderRuntime,
		hub, func(r *http.Request, deviceID, outcome string, metadata map[string]any) error {
			return recordRequiredAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: consoleActorID(identityManager, r),
				Action: "provider.relay_agent_data_plane_probe", TargetType: "device", TargetID: deviceID, Outcome: outcome, Metadata: metadata})
		}, relayRuntimeProbeGate))
	mux.HandleFunc("/api/v1/auth/providers/relay-runtime/viewer-data-plane-probes", relayRuntimeViewerDataPlaneProbeHandler(identityManager, relayProviderRuntime,
		viewerDataPlaneProbeStore, func(r *http.Request, action, outcome string, metadata map[string]any) error {
			return recordRequiredAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: consoleActorID(identityManager, r),
				Action: action, TargetType: "instance", TargetID: instance.ID, Outcome: outcome, Metadata: metadata})
		}, relayRuntimeProbeGate))
	mux.HandleFunc("/api/v1/auth/security-overview", accountSecurityOverviewHandler(identityManager, database, totpRuntime.available))
	mux.HandleFunc("/api/v1/auth/security-activity", accountSecurityActivityHandler(identityManager, database))
	mux.HandleFunc("/api/v1/auth/security-review", accountSecurityReviewHandler(identityManager, database, securityReviewSigner, logger))
	mux.HandleFunc("/api/v1/auth/remote-activity", remoteActivityHandler(identityManager, database))
	mux.HandleFunc("/api/v1/auth/account-inventory/export", accountInventoryExportHandler(logger, identityManager, database, nativeAuthenticationScopes, version, auditSigner))
	mux.HandleFunc("/api/v1/auth/account-data/export", accountDataExportHandler(logger, identityManager, database, nativeAuthenticationScopes, version, auditSigner))
	mux.HandleFunc("/api/v1/auth/account-data/retention", accountRetentionDisclosureHandler(identityManager, version, accountRetentionPolicy, accountRetentionWorker.Status))
	nativeHandoffAudit := func(r *http.Request, userID, outcome string, metadata map[string]any) {
		recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: userID,
			Action: "auth.native_handoff", TargetType: "account", TargetID: userID, Outcome: outcome, Metadata: metadata})
	}
	nativeScopeAudit := func(r *http.Request, operation, outcome, reason string) {
		actorID := consoleActorID(identityManager, r)
		recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: actorID,
			Action: "auth.native_scope", TargetType: "account", TargetID: actorID, Outcome: outcome,
			Metadata: map[string]any{"operation": operation, "reason": reason}})
	}
	nativeHandoffHandler := nativeAuthenticationHandoffHandler(identityManager, nativeAuthenticationHandoffs, nativeAuthenticationScopes, nativeHandoffAudit)
	mux.HandleFunc("/api/v1/auth/native-handoffs", nativeHandoffHandler)
	mux.HandleFunc("/api/v1/auth/native-handoffs/", nativeHandoffHandler)
	registerTeamRoutes(mux, logger, database, identityManager, teamSecurityResetDependencies{
		runtime: totpRuntime, credentialMutationMu: &credentialMutationMu,
		pendingAuthentications: pendingAuthentications, totpEnrollments: totpEnrollments, oidcClient: oidcClient,
		accountRetentionPolicy: accountRetentionPolicy, auditSigner: auditSigner,
	})
	registerSecurityResetRoutes(mux, logger, database, identityManager, totpRuntime, securityResetEnrollments,
		pendingAuthentications, totpEnrollments, &credentialMutationMu, func() string {
			if current, err := database.Instance(context.Background()); err == nil {
				return current.Name
			}
			return instance.Name
		})
	mux.HandleFunc("/api/v1/auth/logout", postOnly(func(w http.ResponseWriter, r *http.Request) {
		actorID := consoleActorID(identityManager, r)
		wasAuthenticated := consoleAuthenticated(identityManager, r) && sameOrigin(r)
		if sameOrigin(r) {
			emailAuth.forgetBrowser(w, r)
		}
		logoutLocalAdmin(w, r, identityManager)
		outcome := "denied"
		if wasAuthenticated {
			outcome = "success"
		}
		recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: actorID, Action: "auth.logout", TargetType: "instance", TargetID: instance.ID, Outcome: outcome})
	}))
	mux.HandleFunc("/api/v1/instance", postOnly(func(w http.ResponseWriter, r *http.Request) {
		principal, allowed := requireConsoleRole(identityManager, w, r, "owner")
		if !allowed {
			return
		}
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2048)
		var input struct {
			Name string `json:"name"`
		}
		if err := decodeJSONBody(r, &input); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid instance settings"})
			return
		}
		input.Name = strings.TrimSpace(input.Name)
		if !store.ValidInstanceName(input.Name) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "instance name must contain 1 to 80 characters"})
			return
		}
		updated, err := database.UpdateInstanceName(r.Context(), input.Name)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to update instance"})
			return
		}
		recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "instance.update", TargetType: "instance", TargetID: instance.ID, Outcome: "success", Metadata: map[string]any{"field": "name"}})
		writeJSON(w, http.StatusOK, map[string]any{"instance": updated})
	}))
	mux.HandleFunc("/api/v1/devices", devicesHandler(identityManager, database, hub))
	mux.HandleFunc("/api/v1/admin/devices", adminDevicesHandler(identityManager, database, hub))
	mux.HandleFunc("/api/v1/device-trust-policy-batches", deviceTrustPolicyBatchHandler(logger, database, hub, identityManager))
	mux.HandleFunc("/api/v1/team-host-policy-plan", teamHostPolicyPlanHandler(logger, database, hub, identityManager, teamHostPolicyPlanSignaturePolicy))
	mux.HandleFunc("/api/v1/team-host-policy-plan-approvals", teamHostPolicyPlanApprovalHandler(logger, database, hub, identityManager, teamHostPolicyPlanSignaturePolicy))
	mux.HandleFunc("/api/v1/team-host-policy-rollouts", teamHostPolicyRolloutHandler(logger, database, hub, identityManager, teamHostPolicyPlanSignaturePolicy))
	mux.HandleFunc("/api/v1/team-host-policy-rollout-receipts", teamHostPolicyRolloutReceiptHandler(logger, identityManager, database, auditSigner))
	mux.HandleFunc("/api/v1/agent-team-host-policy-acceptance-receipts", agentTeamHostPolicyAcceptanceReceiptHandler(logger, identityManager, database, auditSigner))
	mux.HandleFunc("/api/v1/team-host-policy-rollout-agent-evidence-bundles", teamHostPolicyRolloutAgentEvidenceHandler(logger, identityManager, database, auditSigner))
	mux.HandleFunc("/api/v1/team-host-policy-compliance-observations", teamHostPolicyComplianceObservationHandler(logger, identityManager, database, hub, auditSigner))
	mux.HandleFunc("/api/v1/team-host-policy-plan-approval-receipts", teamHostPolicyPlanApprovalReceiptHandler(logger, identityManager, database, auditSigner))
	mux.HandleFunc("/api/v1/account-security-reset-approval-receipts", accountSecurityResetApprovalReceiptHandler(logger, identityManager, database, auditSigner))
	mux.HandleFunc("/api/v1/team-policy-key-probes", teamPolicyKeyProbeBatchHandler(logger, database, hub, identityManager, teamPolicyRotationConfig{nextSigner: teamPolicyNextSigner, ttl: teamPolicyTTL}))
	mux.HandleFunc("/api/v1/devices/", emailAuth.serializeHostLogin(deviceActionHandler(logger, database, hub, identityManager, teamPolicyRotationConfig{nextSigner: teamPolicyNextSigner, ttl: teamPolicyTTL})))
	mux.HandleFunc("/api/v1/viewer-identities", viewerIdentitiesHandler(logger, database, identityManager))
	mux.HandleFunc("/api/v1/viewer-identities/", viewerIdentityActionsHandler(logger, database, hub, identityManager))
	mux.HandleFunc("/api/v1/offline-access-leases", offlineAccessLeaseHandler(logger, database, identityManager, teamPolicySigner, offlineAccessTTL))
	mux.HandleFunc("/api/v1/enrollment-tokens", emailAuth.serializeHostLogin(enrollmentTokensHandler(logger, database, identityManager)))
	mux.HandleFunc("/api/v1/audit", auditHandler(identityManager, database))
	mux.HandleFunc("/api/v1/audit/export", auditExportHandler(logger, identityManager, database, auditSigner))
	mux.HandleFunc("/ws/agent", getOnly(func(w http.ResponseWriter, r *http.Request) {
		serveSocket(w, r, logger, "agent", hub.ServeAgent)
	}))
	mux.HandleFunc("/ws/viewer", getOnly(func(w http.ResponseWriter, r *http.Request) {
		if !sameOrigin(r) {
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
		token := consoleSessionToken(r)
		principal, authenticated := consolePrincipal(identityManager, r)
		nativeScope, nativeScoped := nativeOperationScope(r)
		if r.URL.Query().Get("watch") == "online" {
			if !authenticated || nativeScoped || !identityManager.Enabled() {
				writeJSON(w, 401, map[string]string{"error": "authentication_required"})
				return
			}
			serveSocket(w, r, logger, "presence", func(c *protocol.Conn) error {
				return serveOnlineWatch(database, identityManager, hub, c, principal.UserID, token)
			})
			return
		}
		var authorize relay.AccountViewerAuthorizer
		if identityManager.Enabled() && authenticated {
			authorize = func(ctx context.Context, request relay.AccountViewerRequest) (relay.ViewerIdentity, error) {
				var viewer relay.ViewerIdentity
				var access store.DeviceAccess
				var err error
				if !identityManager.Valid(token) || (nativeScoped && !nativeViewerRequestAllowed(r, request)) {
					err = store.ErrAccessDenied
				} else {
					viewer, access, err = authorizeAccountViewer(ctx, database, principal.UserID, request)
					if err == nil && nativeScoped {
						viewer.NativeOperation = nativeScope.Operation
						viewer.NativeIntentDigest = nativeScope.Digest
						// A browser-approved one-off operation keeps the host's
						// own trust decision; it never gets account auto-accept.
						viewer.AccountAccess = ""
					}
				}
				outcome := "success"
				if err != nil {
					outcome = "denied"
				}
				metadata := map[string]any{"viewerId": request.Viewer.ViewerID, "mode": request.Mode}
				if nativeScoped {
					metadata["nativeOperation"] = nativeScope.Operation
					metadata["nativeScopeEnforced"] = true
					metadata["nativeIntentBound"] = true
				}
				if access.Access != "" {
					metadata["access"], metadata["source"] = access.Access, access.Source
					if access.SourceID != "" {
						metadata["sourceId"] = access.SourceID
					}
				}
				recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "viewer.authorize", TargetType: "device", TargetID: request.DeviceID, Outcome: outcome, Metadata: metadata})
				return viewer, err
			}
		}
		serveSocket(w, r, logger, "viewer", func(conn *protocol.Conn) error {
			return serveScopedViewerConnection(identityManager, hub, conn, requestRemoteIP(r), token, authorize)
		})
	}))
	registerRelayLimitRoutes(mux, logger, identityManager, database, hub)
	mux.HandleFunc("/api/v1/assist/redeem", assistRedeemHandler(hub))
	mux.HandleFunc("/api/v1/assist/fixed", fixedAccessHandler(hub))
	mux.HandleFunc("/a/", assistPageHandler(hub))
	console := &adminConsole{auth: emailAuth, hub: hub, databasePath: databasePath, tls: tlsConfiguration, stun: stunPublic, setupCode: os.Getenv("OPENFIELD_SETUP_CODE")}
	if err := console.register(mux); err != nil {
		logger.Error("initialize admin console", "error", err)
		os.Exit(2)
	}
	mux.HandleFunc("/api/v1/admin/overview", getOnly(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !identityManager.Enabled() {
			http.Error(w, "authentication required", http.StatusForbidden)
			return
		}
		if _, allowed := requireConsoleRole(identityManager, w, r, "owner", "admin"); !allowed {
			return
		}
		devices := hub.Devices()
		viewers := 0
		for _, device := range devices {
			viewers += device.Viewers
		}
		writeJSON(w, http.StatusOK, map[string]any{"version": version, "online": len(devices), "viewers": viewers, "stun": stunListen != "", "iceServers": len(iceServers), "https": secureRequest(r)})
	}))
	mux.Handle("/", webui.Handler())

	server := &http.Server{
		Addr: address,
		Handler: trustedProxyMiddleware(trustedProxies, securityHeaders(
			deviceEntryMiddleware(os.Getenv("OPENFIELD_DEVICE_ENTRY_HOST"), os.Getenv("OPENFIELD_WEBSITE_URL"),
				nativeOperationScopeMiddleware(identityManager, nativeAuthenticationScopes, nativeScopeAudit, accountContextBinding(identityManager, mux))))),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
		TLSConfig:         tlsConfiguration,
	}
	if embeddedTURN != nil {
		if err := embeddedTURN.Start(); err != nil {
			logger.Error("bind embedded TURN", "error", err)
			os.Exit(2)
		}
		defer embeddedTURN.Close()
		logger.Info("embedded TURN listening", "credential_ttl", turnTTL)
	}
	if stunListen != "" {
		udp, listenErr := net.ListenPacket("udp", stunListen)
		if listenErr != nil {
			logger.Error("bind OpenFieldRemote STUN", "error", listenErr)
			os.Exit(2)
		}
		defer udp.Close()
		go func() {
			if err := serveBinding(udp); err != nil && !errors.Is(err, net.ErrClosed) {
				logger.Error("STUN listener failed", "error", err)
				os.Exit(1)
			}
		}()
	}
	backgroundContext, stopBackground := context.WithCancel(context.Background())
	defer stopBackground()
	go (&teamHostPolicyRolloutWorker{database: database, pusher: hub, logger: logger, interval: teamHostPolicyRolloutInterval}).Run(backgroundContext)
	if accountRetentionPolicy.RecoveryWorkflowEnabled() {
		go accountRetentionWorker.Run(backgroundContext)
	}
	if auditArchiver != nil {
		go auditArchiver.Run(backgroundContext, auditArchiveInterval, func(err error) {
			logger.Error("continuous audit archive degraded", "error", err)
		})
	}
	if securityNotificationDispatcher != nil {
		go func() {
			if err := securityNotificationDispatcher.Run(backgroundContext); err != nil && backgroundContext.Err() == nil {
				logger.Error("security notification worker stopped", "error", err)
			}
		}()
	}
	if operationsNotificationDispatcher != nil {
		go func() {
			if err := operationsNotificationDispatcher.Run(backgroundContext); err != nil && backgroundContext.Err() == nil {
				logger.Error("Relay operations notification worker stopped", "error", err)
			}
		}()
	}
	if relayMonitorConfigured {
		monitor := &relayRuntimeMonitor{
			runtime: relayProviderRuntime, database: database, config: relayMonitorConfig,
			gate: relayRuntimeProbeGate, check: turncheck.CheckWithIssuer, logger: logger,
		}
		go monitor.Run(backgroundContext)
		agentMonitor := &relayRuntimeAgentMonitor{
			runtime: relayProviderRuntime, hub: hub, database: database, config: relayMonitorConfig, logger: logger,
		}
		go agentMonitor.Run(backgroundContext)
	}

	go func() {
		transport := "http"
		if tlsEnabled {
			transport = "https"
		}
		logger.Info("OpenFieldRemote relay listening", "address", address, "transport", transport, "version", version)
		var serveErr error
		if tlsEnabled {
			serveErr = server.ListenAndServeTLS("", "")
		} else {
			serveErr = server.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			logger.Error("server stopped", "error", serveErr)
			os.Exit(1)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	stopBackground()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		logger.Error("graceful shutdown failed", "error", err)
	}
	if auditArchiver != nil {
		archiveContext, archiveCancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer archiveCancel()
		if err := auditArchiver.CatchUp(archiveContext); err != nil {
			logger.Error("final audit archive catch-up failed", "error", err)
		}
	}
}

func loadServerTLSConfiguration(certificateFile, privateKeyFile string) (*tls.Config, bool, error) {
	certificateSet := strings.TrimSpace(certificateFile) != ""
	privateKeySet := strings.TrimSpace(privateKeyFile) != ""
	if certificateSet != privateKeySet {
		return nil, false, errors.New("OPENFIELD_TLS_CERT_FILE and OPENFIELD_TLS_KEY_FILE must be configured together")
	}
	if !certificateSet {
		return nil, false, nil
	}
	certificate, err := auditarchive.LoadCheckpointReceiverTLSCertificate(certificateFile, privateKeyFile)
	if err != nil {
		return nil, false, errors.New("Server TLS certificate or owner-private key cannot be loaded")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
	}, true, nil
}

func accountServiceBoundaryPublicConfig(manager consoleIdentity) serviceboundary.Manifest {
	return serviceboundary.Server(manager != nil && manager.Enabled())
}

func accountServiceIntegrationPublicConfig(registry provider.Registry) serviceintegration.Manifest {
	return serviceintegration.FromProviderRegistry(registry)
}

func configuredProviderRegistry(oidc, ice, dynamicTURN bool, relaySidecars []provider.Descriptor,
	securityNotification, operationsNotification *provider.Descriptor,
) (provider.Registry, error) {
	descriptors := make([]provider.Descriptor, 0, 5+len(relaySidecars))
	if oidc {
		descriptors = append(descriptors, provider.Descriptor{
			SchemaVersion: provider.SchemaVersion, ID: "openfield.oidc", ProtocolVersion: 1,
			Classes: []provider.Class{provider.ClassIdentity},
		})
	}
	if ice {
		descriptors = append(descriptors, provider.Descriptor{
			SchemaVersion: provider.SchemaVersion, ID: "openfield.ice-config", ProtocolVersion: 1,
			Classes: []provider.Class{provider.ClassRelay},
		})
	}
	if dynamicTURN {
		descriptors = append(descriptors, turnProviderDescriptor())
	}
	descriptors = append(descriptors, relaySidecars...)
	if securityNotification != nil {
		descriptors = append(descriptors, *securityNotification)
	}
	if operationsNotification != nil {
		descriptors = append(descriptors, *operationsNotification)
	}
	return provider.NewRegistry(descriptors...)
}

func turnProviderDescriptor() provider.Descriptor {
	return provider.Descriptor{
		SchemaVersion: provider.SchemaVersion, ID: "openfield.turn-rest", ProtocolVersion: 1,
		Classes: []provider.Class{provider.ClassRelay},
	}
}

func configuredRelayRuntime(source relay.SessionICEProvider) (*providerbridge.SessionICEAdapter, error) {
	runtime, err := providerbridge.NewRelayRuntime(turnProviderDescriptor(), source)
	if err != nil {
		return nil, err
	}
	return providerbridge.NewSessionICEAdapter(runtime)
}

func relayProviderCircuitObserver(logger *slog.Logger) providerbridge.RelayCircuitObserver {
	return func(event providerbridge.RelayCircuitEvent) {
		if logger == nil || !event.Valid() {
			return
		}
		attributes := []any{"operation", event.Operation, "state", event.State, "reason", event.Reason}
		if event.CooldownSeconds > 0 {
			attributes = append(attributes, "cooldown_seconds", event.CooldownSeconds)
		}
		if event.State == providerbridge.RelayCircuitOpen {
			logger.Warn("external Relay Provider circuit changed", attributes...)
			return
		}
		logger.Info("external Relay Provider circuit changed", attributes...)
	}
}

type auditArchiveStatusProvider interface {
	Status() auditarchive.Status
}

func auditArchivePublicStatus(archiver auditArchiveStatusProvider, interval time.Duration) map[string]any {
	if archiver == nil {
		return map[string]any{"configured": false, "state": "disabled"}
	}
	// A nil *auditarchive.Archiver stored in the status-provider interface is
	// non-nil at the interface level. Treat that production call shape as the
	// disabled feature instead of publishing a contradictory configured=true,
	// state=disabled projection that strict clients must reject.
	if concrete, ok := archiver.(*auditarchive.Archiver); ok && concrete == nil {
		return map[string]any{"configured": false, "state": "disabled"}
	}
	status := archiver.Status()
	result := map[string]any{
		"configured": true, "mode": auditarchive.Mode, "state": status.State,
		"intervalSeconds": int64(interval / time.Second), "lastSequence": status.LastSequence,
		"lastFileSha256": status.LastFileSHA256, "lastSigningKeyId": status.LastSigningKeyID,
		"replica":    auditReplicaPublicStatus(status.Replica),
		"checkpoint": auditCheckpointPublicStatus(status.Checkpoint),
	}
	if !status.LastSuccessAt.IsZero() {
		result["lastSuccessAt"] = status.LastSuccessAt.UTC().Format(time.RFC3339)
	}
	if status.LastErrorCode != "" {
		result["lastErrorCode"] = status.LastErrorCode
	}
	return result
}

func auditReplicaPublicStatus(status auditarchive.ArchiveReplicaStatus) map[string]any {
	if !status.Configured {
		return map[string]any{"configured": false, "state": "disabled"}
	}
	result := map[string]any{
		"configured": true, "mode": auditarchive.ArchiveReplicaMode, "state": status.State,
		"lastSequence": status.LastSequence, "lastHeadSha256": status.LastHeadSHA256,
	}
	if !status.LastSuccessAt.IsZero() {
		result["lastSuccessAt"] = status.LastSuccessAt.UTC().Format(time.RFC3339)
	}
	if status.LastErrorCode != "" {
		result["lastErrorCode"] = status.LastErrorCode
	}
	return result
}

func auditCheckpointPublicStatus(status auditarchive.CheckpointStatus) map[string]any {
	if !status.Configured {
		return map[string]any{"configured": false, "state": "disabled"}
	}
	result := map[string]any{
		"configured": true, "mode": auditarchive.CheckpointMode, "state": status.State,
		"lastSequence": status.LastSequence, "lastHeadSha256": status.LastHeadSHA256,
	}
	if !status.LastSuccessAt.IsZero() {
		result["lastSuccessAt"] = status.LastSuccessAt.UTC().Format(time.RFC3339)
	}
	if status.LastErrorCode != "" {
		result["lastErrorCode"] = status.LastErrorCode
	}
	return result
}

func securityNotificationPublicStatus(ctx context.Context, database interface {
	SecurityNotificationCursor(context.Context, string) (store.SecurityNotificationCursor, error)
}, endpointID, mode string) map[string]any {
	if mode == "" {
		return map[string]any{"configured": false, "state": "disabled"}
	}
	result := map[string]any{
		"configured": true, "mode": mode, "state": "starting",
	}
	if database == nil || endpointID == "" {
		return result
	}
	cursor, err := database.SecurityNotificationCursor(ctx, endpointID)
	if err != nil {
		// Database details are intentionally not projected. Startup creates the
		// cursor synchronously, so this state normally exists only during tests
		// or a transient store failure.
		return result
	}
	result["state"] = "ready"
	if cursor.ConsecutiveFailures > 0 {
		result["state"] = "retrying"
	}
	if cursor.LastSuccessAt != nil {
		result["lastSuccessAt"] = cursor.LastSuccessAt.UTC().Format(time.RFC3339)
	}
	if cursor.LastErrorCode != "" {
		result["lastErrorCode"] = cursor.LastErrorCode
	}
	return result
}

func configureAuditArchive(directoryRaw, intervalRaw string, signer *auditexport.Signer) (string, time.Duration, error) {
	directory := strings.TrimSpace(directoryRaw)
	interval, err := auditarchive.ParseInterval(intervalRaw)
	if err != nil {
		return "", 0, err
	}
	if directory == "" && strings.TrimSpace(intervalRaw) != "" {
		return "", 0, errors.New("OPENFIELD_AUDIT_ARCHIVE_INTERVAL requires OPENFIELD_AUDIT_ARCHIVE_DIR")
	}
	if directory != "" && signer == nil {
		return "", 0, errors.New("OPENFIELD_AUDIT_ARCHIVE_DIR requires OPENFIELD_AUDIT_SIGNING_KEY_FILE")
	}
	return directory, interval, nil
}

type auditCheckpointConfiguration struct {
	endpoint  string
	tokenFile string
	caFile    string
}

type securityNotificationConfiguration struct {
	endpoint  string
	tokenFile string
	caFile    string
}

type operationsNotificationConfiguration struct {
	endpoint  string
	tokenFile string
	caFile    string
}

type securityNotificationRuntime interface {
	provider.NotificationProvider
	EndpointID() string
}

type operationsNotificationRuntime interface {
	provider.OperationsNotificationProvider
	EndpointID() string
}

func configureSecurityNotificationWebhook(endpoint, tokenFile, caFile string) (securityNotificationConfiguration, error) {
	configured := endpoint != "" || tokenFile != "" || caFile != ""
	if !configured {
		return securityNotificationConfiguration{}, nil
	}
	if endpoint == "" || tokenFile == "" {
		return securityNotificationConfiguration{}, errors.New("OPENFIELD_SECURITY_WEBHOOK_URL and OPENFIELD_SECURITY_WEBHOOK_TOKEN_FILE must be configured together")
	}
	return securityNotificationConfiguration{endpoint: endpoint, tokenFile: tokenFile, caFile: caFile}, nil
}

func configureSecurityNotificationSidecar(manifest, trustKey string, webhook securityNotificationConfiguration) (string, string, error) {
	configured := manifest != "" || trustKey != ""
	if !configured {
		return "", "", nil
	}
	if manifest == "" || trustKey == "" {
		return "", "", errors.New("OPENFIELD_NOTIFICATION_PROVIDER_MANIFEST and OPENFIELD_NOTIFICATION_PROVIDER_TRUST_KEY must be configured together")
	}
	if !filepath.IsAbs(manifest) || !filepath.IsAbs(trustKey) || filepath.Clean(manifest) != manifest || filepath.Clean(trustKey) != trustKey {
		return "", "", errors.New("notification Provider manifest and trust-key paths must be absolute and clean")
	}
	if webhook.endpoint != "" || webhook.tokenFile != "" || webhook.caFile != "" {
		return "", "", errors.New("notification Provider sidecar and security webhook are mutually exclusive")
	}
	return manifest, trustKey, nil
}

func configureOperationsNotificationWebhook(endpoint, tokenFile, caFile string) (operationsNotificationConfiguration, error) {
	configured := endpoint != "" || tokenFile != "" || caFile != ""
	if !configured {
		return operationsNotificationConfiguration{}, nil
	}
	if endpoint == "" || tokenFile == "" {
		return operationsNotificationConfiguration{}, errors.New("OPENFIELD_RELAY_OPERATIONS_WEBHOOK_URL and OPENFIELD_RELAY_OPERATIONS_WEBHOOK_TOKEN_FILE must be configured together")
	}
	return operationsNotificationConfiguration{endpoint: endpoint, tokenFile: tokenFile, caFile: caFile}, nil
}

func configureOperationsNotificationSidecar(manifest, trustKey string, webhook operationsNotificationConfiguration) (string, string, error) {
	configured := manifest != "" || trustKey != ""
	if !configured {
		return "", "", nil
	}
	if manifest == "" || trustKey == "" {
		return "", "", errors.New("OPENFIELD_OPERATIONS_NOTIFICATION_PROVIDER_MANIFEST and OPENFIELD_OPERATIONS_NOTIFICATION_PROVIDER_TRUST_KEY must be configured together")
	}
	if !filepath.IsAbs(manifest) || !filepath.IsAbs(trustKey) || filepath.Clean(manifest) != manifest || filepath.Clean(trustKey) != trustKey {
		return "", "", errors.New("operations notification Provider manifest and trust-key paths must be absolute and clean")
	}
	if webhook.endpoint != "" || webhook.tokenFile != "" || webhook.caFile != "" {
		return "", "", errors.New("operations notification Provider sidecar and webhook are mutually exclusive")
	}
	return manifest, trustKey, nil
}

func validateRelayProviderPoolDeployment(document relaypoolconfig.Document, iceConfigured, dynamicTURNConfigured bool) error {
	if err := relaypoolconfig.Validate(document); err != nil {
		return err
	}
	hasBuiltIn := false
	for _, entry := range document.Providers {
		hasBuiltIn = hasBuiltIn || entry.Kind == relaypoolconfig.KindBuiltIn
	}
	if hasBuiltIn && !dynamicTURNConfigured {
		return errors.New("built_in requires short-lived TURN configuration")
	}
	if !hasBuiltIn && (iceConfigured || dynamicTURNConfigured) {
		return errors.New("unused built-in ICE/TURN configuration is not allowed")
	}
	return nil
}

func configureAuditCheckpoint(endpoint, tokenFile, caFile, archiveDirectory string) (auditCheckpointConfiguration, error) {
	configured := endpoint != "" || tokenFile != "" || caFile != ""
	if !configured {
		return auditCheckpointConfiguration{}, nil
	}
	if archiveDirectory == "" {
		return auditCheckpointConfiguration{}, errors.New("audit checkpoint publishing requires OPENFIELD_AUDIT_ARCHIVE_DIR")
	}
	if endpoint == "" || tokenFile == "" {
		return auditCheckpointConfiguration{}, errors.New("OPENFIELD_AUDIT_CHECKPOINT_URL and OPENFIELD_AUDIT_CHECKPOINT_TOKEN_FILE must be configured together")
	}
	return auditCheckpointConfiguration{endpoint: endpoint, tokenFile: tokenFile, caFile: caFile}, nil
}

type auditReplicaConfiguration struct {
	endpoint  string
	tokenFile string
	caFile    string
	stateFile string
}

func configureAuditReplica(endpoint, tokenFile, caFile, stateFile, archiveDirectory string) (auditReplicaConfiguration, error) {
	configured := endpoint != "" || tokenFile != "" || caFile != "" || stateFile != ""
	if !configured {
		return auditReplicaConfiguration{}, nil
	}
	if archiveDirectory == "" {
		return auditReplicaConfiguration{}, errors.New("audit archive replication requires OPENFIELD_AUDIT_ARCHIVE_DIR")
	}
	if endpoint == "" || tokenFile == "" || stateFile == "" {
		return auditReplicaConfiguration{}, errors.New("OPENFIELD_AUDIT_ARCHIVE_REPLICA_URL, OPENFIELD_AUDIT_ARCHIVE_REPLICA_TOKEN_FILE, and OPENFIELD_AUDIT_ARCHIVE_REPLICA_STATE_FILE must be configured together")
	}
	return auditReplicaConfiguration{endpoint: endpoint, tokenFile: tokenFile, caFile: caFile, stateFile: stateFile}, nil
}

type persistentDeviceView struct {
	SortOrder        int32      `json:"sortOrder"`
	Revision         int64      `json:"revision"`
	CanRemove        bool       `json:"canRemove"`
	RemotePower      bool       `json:"remotePower"`
	ControllerName   string     `json:"controllerName,omitempty"`
	ControlStartedAt *time.Time `json:"controlStartedAt,omitempty"`
	store.Device
	AccountAccess              string                           `json:"accountAccess"`
	IdentityKey                string                           `json:"identityKey"`
	IdentityKeyRotations       []deviceKeyRotationView          `json:"identityKeyRotations,omitempty"`
	Online                     bool                             `json:"online"`
	Viewers                    int                              `json:"viewers"`
	ConnectedAt                *time.Time                       `json:"connectedAt,omitempty"`
	Width                      int                              `json:"width,omitempty"`
	Height                     int                              `json:"height,omitempty"`
	TeamTrustPolicy            store.DeviceTrustPolicy          `json:"teamTrustPolicy"`
	TeamTrustPolicyAck         *protocol.TeamTrustPolicyAck     `json:"teamTrustPolicyAck,omitempty"`
	TeamTrustPolicyKeyReceipts []store.DeviceTrustPolicyReceipt `json:"teamTrustPolicyKeyReceipts,omitempty"`
}

type deviceKeyRotationView struct {
	PreviousKey string    `json:"previousKey"`
	PublicKey   string    `json:"publicKey"`
	Signature   string    `json:"signature"`
	RotatedAt   time.Time `json:"rotatedAt"`
}

type viewerIdentityView struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	PublicKey      string     `json:"publicKey"`
	KeyFingerprint string     `json:"keyFingerprint"`
	Status         string     `json:"status"`
	CreatedAt      time.Time  `json:"createdAt"`
	LastSeenAt     time.Time  `json:"lastSeenAt"`
	RevokedAt      *time.Time `json:"revokedAt,omitempty"`
}

func newViewerIdentityView(item store.ViewerIdentity) viewerIdentityView {
	return viewerIdentityView{
		ID: item.ID, Name: item.Name, PublicKey: base64.RawURLEncoding.EncodeToString(item.PublicKey),
		KeyFingerprint: item.KeyFingerprint, Status: item.Status,
		CreatedAt: item.CreatedAt, LastSeenAt: item.LastSeenAt, RevokedAt: item.RevokedAt,
	}
}

// persistentDeviceViews lists every device on the server, for the admin console.
func persistentDeviceViews(ctx context.Context, database *store.Store, hub *relay.Hub) ([]persistentDeviceView, error) {
	return deviceViews(ctx, database, hub, "", true)
}

// persistentDeviceViewsForPrincipal lists the devices this account added or
// was granted. The role never widens it: on a shared server (the official
// service included) the owner must not see or reach other accounts' devices.
func persistentDeviceViewsForPrincipal(ctx context.Context, database *store.Store, hub *relay.Hub, principal identity.Principal) ([]persistentDeviceView, error) {
	return deviceViews(ctx, database, hub, principal.UserID, principal.UserID == "development")
}

func deviceViews(ctx context.Context, database *store.Store, hub *relay.Hub, userID string, manage bool) ([]persistentDeviceView, error) {
	devices, err := database.DeviceDirectory(ctx, userID, manage)
	if err != nil {
		return nil, err
	}
	online := make(map[string]relay.DeviceInfo)
	for _, item := range hub.Devices() {
		online[item.ID] = item
	}
	items := make([]persistentDeviceView, 0, len(devices))
	for _, device := range devices {
		view := persistentDeviceViewFor(device.Device, online[device.ID])
		view.AccountAccess = device.Access
		view.SortOrder, view.Revision = device.SortOrder, device.Revision
		view.CanRemove = device.Owned && device.Status == "active"
		view.RemotePower = view.Online && device.Access == store.AccessControl && online[device.ID].RemotePower
		view.TeamTrustPolicy = device.Policy
		view.TeamTrustPolicyKeyReceipts = device.Receipts
		view.IdentityKeyRotations = rotationViews(device.Rotations)
		items = append(items, view)
	}
	return items, nil
}

func persistentDeviceViewFor(device store.Device, current relay.DeviceInfo) persistentDeviceView {
	view := persistentDeviceView{Device: device, IdentityKey: base64.RawURLEncoding.EncodeToString(device.PublicKey)}
	if current.ID == device.ID {
		view.Online, view.Viewers = current.Online, current.Viewers
		view.ConnectedAt = &current.ConnectedAt
		view.Width, view.Height = current.Width, current.Height
		view.TeamTrustPolicyAck = current.TeamTrustPolicyAck
	}
	return view
}

func persistentDeviceViewWithRotations(ctx context.Context, database *store.Store, device store.Device, current relay.DeviceInfo) (persistentDeviceView, error) {
	view := persistentDeviceViewFor(device, current)
	policy, err := database.DeviceTrustPolicy(ctx, device.ID)
	if err != nil {
		return persistentDeviceView{}, err
	}
	view.TeamTrustPolicy = policy
	receipts, err := database.ListDeviceTrustPolicyReceipts(ctx, device.ID, 32)
	if err != nil {
		return persistentDeviceView{}, err
	}
	view.TeamTrustPolicyKeyReceipts = receipts
	rotations, err := database.ListDeviceKeyRotations(ctx, device.ID, 32)
	if err != nil {
		return persistentDeviceView{}, err
	}
	view.IdentityKeyRotations = rotationViews(rotations)
	return view, nil
}

func rotationViews(rotations []store.DeviceKeyRotation) []deviceKeyRotationView {
	views := make([]deviceKeyRotationView, 0, len(rotations))
	for _, rotation := range rotations {
		views = append(views, deviceKeyRotationView{
			PreviousKey: base64.RawURLEncoding.EncodeToString(rotation.PreviousPublicKey),
			PublicKey:   base64.RawURLEncoding.EncodeToString(rotation.PublicKey),
			Signature:   base64.RawURLEncoding.EncodeToString(rotation.Signature),
			RotatedAt:   rotation.RotatedAt,
		})
	}
	return views
}

func deviceActionHandler(logger *slog.Logger, database *store.Store, hub *relay.Hub, identityManager consoleIdentity, rotationOptions ...teamPolicyRotationConfig) http.HandlerFunc {
	rotation := teamPolicyRotationConfig{ttl: teampolicy.DefaultPolicyTTL}
	if len(rotationOptions) > 0 {
		rotation = rotationOptions[0]
		if rotation.ttl == 0 {
			rotation.ttl = teampolicy.DefaultPolicyTTL
		}
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		principal, allowed := requireConsoleRole(identityManager, w, r, "owner", "admin")
		if !allowed {
			return
		}
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		path := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/devices/"), "/")
		parts := strings.Split(path, "/")
		if len(parts) != 2 || !publicIdentityIDPattern.MatchString(parts[0]) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid device action"})
			return
		}
		deviceID, action := parts[0], parts[1]
		switch action {
		case "revoke":
			if !requireTrustMutation(identityManager, w, r) {
				recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "device.revoke", TargetType: "device", TargetID: deviceID, Outcome: "denied"})
				return
			}
			logins, err := database.RevokeHost(r.Context(), deviceID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to revoke device"})
				return
			}
			if errors.Is(err, store.ErrNotFound) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "active device not found"})
				return
			}
			if directory, ok := identityManager.(*identity.Directory); ok {
				for _, login := range logins {
					directory.RevokeHostLogin(login.UserID, login.LoginID)
				}
			}
			hub.DisconnectDevice(deviceID, "device_revoked")
			recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: principal.UserID, Action: "device.revoke", TargetType: "device", TargetID: deviceID, Outcome: "success"})
			w.WriteHeader(http.StatusNoContent)
		case "settings":
			r.Body = http.MaxBytesReader(w, r.Body, 4096)
			var input store.DeviceSettings
			if err := decodeJSONBody(r, &input); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid device settings"})
				return
			}
			updated, err := database.UpdateDeviceSettings(r.Context(), deviceID, input)
			if err != nil {
				switch {
				case errors.Is(err, store.ErrNotFound):
					writeJSON(w, http.StatusNotFound, map[string]string{"error": "device not found"})
					return
				case errors.Is(err, store.ErrDeviceSettings):
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "device settings are invalid"})
					return
				default:
					logger.Error("update device settings", "device", deviceID, "error", err)
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to update device settings"})
					return
				}
			}
			var current relay.DeviceInfo
			for _, item := range hub.Devices() {
				if item.ID == deviceID {
					current = item
					break
				}
			}
			recordAudit(logger, database, r, store.AuditEvent{
				ActorType: "user", ActorID: principal.UserID, Action: "device.settings.update",
				TargetType: "device", TargetID: deviceID, Outcome: "success",
				Metadata: map[string]any{"fields": []string{"alias", "group", "notes", "favorite"}},
			})
			view, err := persistentDeviceViewWithRotations(r.Context(), database, updated, current)
			if err != nil {
				logger.Error("read device key rotation history", "device", deviceID, "error", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to read updated device"})
				return
			}
			view.AccountAccess = store.AccessControl
			writeJSON(w, http.StatusOK, map[string]any{"device": view})
		case "trust-policy":
			if !hub.TeamTrustPolicyEnabled() {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "signed team trust policies are not configured"})
				return
			}
			if !requireTrustMutation(identityManager, w, r) {
				recordAudit(logger, database, r, store.AuditEvent{
					ActorType: "user", ActorID: principal.UserID, Action: "device.trust_policy.update",
					TargetType: "device", TargetID: deviceID, Outcome: "denied",
				})
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 1024)
			var input struct {
				Enforced            bool     `json:"enforced"`
				MaxTrustLease       string   `json:"maxTrustLease"`
				MaxSessionDuration  string   `json:"maxSessionDuration"`
				AllowedCapabilities []string `json:"allowedCapabilities"`
			}
			if err := decodeJSONBody(r, &input); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid device trust policy"})
				return
			}
			var ceilings []store.DevicePolicyCeilings
			if input.MaxSessionDuration != "" || input.AllowedCapabilities != nil {
				ceilings = []store.DevicePolicyCeilings{{MaxSessionDuration: input.MaxSessionDuration, AllowedCapabilities: input.AllowedCapabilities}}
			}
			policy, changed, err := database.UpdateDeviceTrustPolicy(r.Context(), deviceID, principal.UserID, input.Enforced, input.MaxTrustLease, ceilings...)
			if err != nil {
				switch {
				case errors.Is(err, store.ErrNotFound):
					writeJSON(w, http.StatusNotFound, map[string]string{"error": "active device not found"})
				case errors.Is(err, store.ErrDeviceTrustPolicy):
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": "device trust policy is invalid"})
				default:
					logger.Error("update device trust policy", "device", deviceID, "error", err)
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to update device trust policy"})
				}
				return
			}
			delivery := "unchanged"
			if changed {
				delivery = "pushed"
				if err := hub.PushTeamTrustPolicy(r.Context(), deviceID); errors.Is(err, relay.ErrDeviceOffline) {
					delivery = "next_connect"
				} else if err != nil {
					delivery = "retrying"
					logger.Warn("push signed team trust policy", "device", deviceID, "revision", policy.Revision, "error", err)
				}
			}
			recordAudit(logger, database, r, store.AuditEvent{
				ActorType: "user", ActorID: principal.UserID, Action: "device.trust_policy.update",
				TargetType: "device", TargetID: deviceID, Outcome: "success",
				Metadata: map[string]any{
					"enforced": policy.Enforced, "maxTrustLease": policy.MaxTrustLease,
					"maxSessionDuration": policy.MaxSessionDuration, "allowedCapabilities": policy.AllowedCapabilities,
					"revision": policy.Revision, "changed": changed, "delivery": delivery,
				},
			})
			writeJSON(w, http.StatusOK, map[string]any{"teamTrustPolicy": policy, "changed": changed, "delivery": delivery})
		case "trust-policy-key-probe":
			if !hub.TeamTrustPolicyEnabled() || rotation.nextSigner == nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "next team policy signer probe is not configured"})
				return
			}
			if !requireTrustMutation(identityManager, w, r) {
				recordAudit(logger, database, r, store.AuditEvent{
					ActorType: "user", ActorID: principal.UserID, Action: "device.trust_policy.key_probe",
					TargetType: "device", TargetID: deviceID, Outcome: "denied",
				})
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 256)
			var input struct{}
			if err := decodeJSONBody(r, &input); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid team policy key probe"})
				return
			}
			desired, err := database.DeviceTrustPolicy(r.Context(), deviceID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					writeJSON(w, http.StatusNotFound, map[string]string{"error": "device not found"})
				} else {
					logger.Error("read team trust policy for signer probe", "device", deviceID, "error", err)
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to prepare team policy key probe"})
				}
				return
			}
			snapshot, err := rotation.nextSigner.Sign(deviceID, desired.Revision, desired.Enforced, desired.MaxTrustLease, time.Now().UTC(), rotation.ttl, teampolicy.HostCeilings{
				MaxSessionDuration: desired.MaxSessionDuration, AllowedCapabilities: desired.AllowedCapabilities,
			})
			if err != nil {
				logger.Error("sign team trust policy key probe", "device", deviceID, "error", err)
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to sign team policy key probe"})
				return
			}
			push := rotation.push
			if push == nil {
				push = hub.PushTeamTrustPolicySnapshot
			}
			if err := push(deviceID, &snapshot); err != nil {
				status := http.StatusInternalServerError
				message := "unable to deliver team policy key probe"
				if errors.Is(err, relay.ErrDeviceOffline) {
					status, message = http.StatusConflict, "device must be online for a signer key probe"
				}
				recordAudit(logger, database, r, store.AuditEvent{
					ActorType: "user", ActorID: principal.UserID, Action: "device.trust_policy.key_probe",
					TargetType: "device", TargetID: deviceID, Outcome: "denied",
					Metadata: map[string]any{"revision": desired.Revision, "delivery": "failed"},
				})
				writeJSON(w, status, map[string]string{"error": message})
				return
			}
			recordAudit(logger, database, r, store.AuditEvent{
				ActorType: "user", ActorID: principal.UserID, Action: "device.trust_policy.key_probe",
				TargetType: "device", TargetID: deviceID, Outcome: "success",
				Metadata: map[string]any{"revision": desired.Revision, "delivery": "pushed"},
			})
			writeJSON(w, http.StatusAccepted, map[string]any{"pushed": true, "revision": desired.Revision})
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}
}

func recordAudit(logger *slog.Logger, database *store.Store, r *http.Request, event store.AuditEvent) {
	_ = recordRequiredAudit(logger, database, r, event)
}

func recordRequiredAudit(logger *slog.Logger, database *store.Store, r *http.Request, event store.AuditEvent) error {
	event.RemoteIP = requestRemoteIP(r)
	if err := database.RecordAudit(r.Context(), event); err != nil {
		logger.Warn("record audit event", "action", event.Action, "error", err)
		return err
	}
	return nil
}

func auditHandler(manager consoleIdentity, database *store.Store) http.HandlerFunc {
	return getOnly(func(w http.ResponseWriter, r *http.Request) {
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor")
		if !allowed {
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		var events []store.AuditEvent
		var err error
		scoped := principal.Role == "member" || principal.Role == "auditor"
		if scoped {
			events, err = database.ListAuditForUser(r.Context(), principal.UserID, limit)
		} else {
			events, err = database.ListAudit(r.Context(), limit)
		}
		if err != nil {
			if errors.Is(err, store.ErrAccessDenied) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "audit access denied"})
				return
			}
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to list audit events"})
			return
		}
		mode := "global"
		if scoped {
			mode = "scoped"
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": events, "scope": map[string]any{"mode": mode, "redacted": scoped}})
	})
}

func serveSocket(w http.ResponseWriter, r *http.Request, logger *slog.Logger, kind string, serve func(*protocol.Conn) error) {
	conn, err := protocol.Upgrade(w, r)
	if err != nil {
		http.Error(w, "websocket upgrade failed", http.StatusBadRequest)
		return
	}
	defer conn.Close()
	if err := serve(conn); err != nil && !relay.IsNormalDisconnect(err) {
		logger.Warn("websocket session ended", "kind", kind, "remote", requestRemoteIP(r), "error", err)
	}
}

type viewerSocketRelay interface {
	ServeViewer(*protocol.Conn, string) error
	ServeGuestViewer(*protocol.Conn, string) error
}

type scopedViewerSocketRelay interface {
	viewerSocketRelay
	ServeViewerAuthorized(*protocol.Conn, string, relay.AccountViewerAuthorizer) error
}

func serveViewerConnection(manager consoleIdentity, hub viewerSocketRelay, conn *protocol.Conn, remoteAddr, token string) error {
	if !manager.Enabled() {
		return hub.ServeViewer(conn, remoteAddr)
	}
	if token != "" && manager.Valid(token) {
		release, ok := manager.BindSession(token, func() { _ = conn.Close() })
		if !ok {
			return identity.ErrInvalidCredentials
		}
		defer release()
		return hub.ServeViewer(conn, remoteAddr)
	}
	return hub.ServeGuestViewer(conn, remoteAddr)
}

func serveScopedViewerConnection(manager consoleIdentity, hub scopedViewerSocketRelay, conn *protocol.Conn, remoteAddr, token string, authorize relay.AccountViewerAuthorizer) error {
	if !manager.Enabled() {
		return hub.ServeViewer(conn, remoteAddr)
	}
	if token != "" && manager.Valid(token) {
		if authorize == nil {
			return identity.ErrInvalidCredentials
		}
		release, ok := manager.BindSession(token, func() { _ = conn.Close() })
		if !ok {
			return identity.ErrInvalidCredentials
		}
		defer release()
		return hub.ServeViewerAuthorized(conn, remoteAddr, authorize)
	}
	return hub.ServeGuestViewer(conn, remoteAddr)
}

func authorizeAccountViewer(ctx context.Context, database *store.Store, userID string, request relay.AccountViewerRequest) (relay.ViewerIdentity, store.DeviceAccess, error) {
	user, err := database.User(ctx, userID)
	if err != nil || user.Disabled || user.SecurityResetRequired || user.Role == "auditor" {
		return relay.ViewerIdentity{}, store.DeviceAccess{}, store.ErrAccessDenied
	}
	access, err := database.EffectiveDeviceAccess(ctx, userID, request.DeviceID)
	if err != nil {
		return relay.ViewerIdentity{}, store.DeviceAccess{}, err
	}
	if (request.Mode == "control" || protocol.HasCapability(request.Capabilities, protocol.CapabilityPower)) && access.Access != store.AccessControl {
		return relay.ViewerIdentity{}, access, store.ErrAccessDenied
	}
	if !accountCapabilitiesAllow(access.Access, request.Capabilities) {
		return relay.ViewerIdentity{}, access, store.ErrAccessDenied
	}
	viewer, err := database.AuthorizeViewerIdentityForUser(ctx, userID, request.Viewer.ViewerID, request.Viewer.PublicKey)
	if err != nil {
		return relay.ViewerIdentity{}, access, err
	}
	// AccountAccess lets the host admit a same-account controller without a
	// code (flow A): the key is registered to this user, not revoked, and the
	// user's effective access to the device is reported as is.
	return relay.ViewerIdentity{
		ViewerID: viewer.ID, ViewerName: viewer.Name, PublicKey: viewer.PublicKey, KeyFingerprint: viewer.KeyFingerprint,
		AccountAccess: access.Access, RegisteredAt: viewer.CreatedAt,
	}, access, nil
}

type offlineAccessLeaseRequest struct {
	DeviceID  string `json:"deviceId"`
	ViewerID  string `json:"viewerId"`
	PublicKey string `json:"publicKey"`
}

func offlineAccessLeaseHandler(logger *slog.Logger, database *store.Store, manager consoleIdentity, signer *teampolicy.Signer, ttl time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member")
		if !allowed {
			return
		}
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		if signer == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "offline account access is not configured"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2048)
		var input offlineAccessLeaseRequest
		if err := decodeJSONBody(r, &input); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid offline access lease request"})
			return
		}
		lease, access, err := issueOfflineAccessLease(r.Context(), database, principal.UserID, input, signer, ttl, time.Now())
		outcome := "success"
		if err != nil {
			outcome = "denied"
		}
		metadata := map[string]any{"viewerId": input.ViewerID}
		if access.Access != "" {
			metadata["access"] = access.Access
		}
		recordAudit(logger, database, r, store.AuditEvent{
			ActorType: "user", ActorID: principal.UserID, Action: "offline_access.issue",
			TargetType: "device", TargetID: input.DeviceID, Outcome: outcome, Metadata: metadata,
		})
		if err != nil {
			status := http.StatusForbidden
			if errors.Is(err, teampolicy.ErrInvalidOfflineAccess) {
				status = http.StatusBadRequest
			}
			writeJSON(w, status, map[string]string{"error": "offline access lease denied"})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{"lease": lease})
	}
}

func issueOfflineAccessLease(ctx context.Context, database *store.Store, userID string, input offlineAccessLeaseRequest, signer *teampolicy.Signer, ttl time.Duration, now time.Time) (protocol.OfflineAccessLease, store.DeviceAccess, error) {
	publicKey, err := base64.RawURLEncoding.DecodeString(input.PublicKey)
	if err != nil || len(publicKey) != 32 || base64.RawURLEncoding.EncodeToString(publicKey) != input.PublicKey ||
		!publicIdentityIDPattern.MatchString(input.DeviceID) || !publicIdentityIDPattern.MatchString(input.ViewerID) {
		return protocol.OfflineAccessLease{}, store.DeviceAccess{}, teampolicy.ErrInvalidOfflineAccess
	}
	viewer, access, err := authorizeAccountViewer(ctx, database, userID, relay.AccountViewerRequest{
		DeviceID: input.DeviceID, Mode: "watch",
		Viewer: relay.ViewerIdentity{ViewerID: input.ViewerID, PublicKey: publicKey},
	})
	if err != nil {
		return protocol.OfflineAccessLease{}, access, err
	}
	capabilities := offlineAccountCapabilities(access.Access)
	lease, err := signer.SignOfflineAccess(input.DeviceID, viewer.ViewerID, input.PublicKey, capabilities, now, ttl)
	return lease, access, err
}

func offlineAccountCapabilities(access string) []string {
	if access == store.AccessControl {
		return protocol.SessionCapabilities(true, true, true, true, true, true, true, true)
	}
	// View access is intentionally observational: display pixels and system
	// audio are permitted, while clipboard, files, terminal, ports, wake and
	// power remain control-level mutations.
	return protocol.SessionCapabilities(false, false, false, false, false, true)
}

func accountCapabilitiesAllow(access string, requested []string) bool {
	allowed := make(map[string]struct{})
	for _, capability := range offlineAccountCapabilities(access) {
		allowed[capability] = struct{}{}
	}
	for _, capability := range requested {
		if _, ok := allowed[capability]; !ok {
			return false
		}
	}
	return true
}

func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	expectedScheme := "http"
	if secureRequest(r) {
		expectedScheme = "https"
	}
	return strings.EqualFold(u.Scheme, expectedScheme) && strings.EqualFold(u.Host, r.Host)
}

type sessionAuditFunc func(r *http.Request, action, targetID, outcome string, metadata map[string]any)

type authSessionView struct {
	identity.SessionInfo
	NativeScope *nativeauthscope.SessionSummary `json:"nativeScope,omitempty"`
}

func authSessionViews(items []identity.SessionInfo, scopes *nativeauthscope.Store) []authSessionView {
	result := make([]authSessionView, 0, len(items))
	for _, item := range items {
		view := authSessionView{SessionInfo: item}
		if summary, ok := scopes.SummaryForSession(item.ID); ok {
			view.NativeScope = &summary
		}
		result = append(result, view)
	}
	return result
}

func authSessionsHandler(manager consoleIdentity, scopes *nativeauthscope.Store, audit sessionAuditFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !requireConsoleAuth(manager, w, r) {
			return
		}
		basePath := "/api/v1/auth/sessions"
		path := strings.Trim(strings.TrimPrefix(r.URL.Path, basePath), "/")
		token := consoleSessionToken(r)
		if path == "" {
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", http.MethodGet)
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"sessions": authSessionViews(manager.Sessions(token), scopes)})
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		if path == "revoke-others" {
			otherSessionIDs := make([]string, 0)
			for _, item := range manager.Sessions(token) {
				if !item.Current {
					otherSessionIDs = append(otherSessionIDs, item.ID)
				}
			}
			count := manager.RevokeOthers(token)
			for _, sessionID := range otherSessionIDs {
				scopes.RevokeSession(sessionID)
			}
			if audit != nil {
				audit(r, "auth.sessions_revoke_others", "others", "success", map[string]any{"count": count})
			}
			writeJSON(w, http.StatusOK, map[string]any{"revoked": count})
			return
		}
		parts := strings.Split(path, "/")
		if len(parts) != 2 || !publicIdentityIDPattern.MatchString(parts[0]) || (parts[1] != "rename" && parts[1] != "revoke") {
			http.NotFound(w, r)
			return
		}
		sessionID, action := parts[0], parts[1]
		if action == "rename" {
			r.Body = http.MaxBytesReader(w, r.Body, 2048)
			var input struct {
				Name string `json:"name"`
			}
			if err := decodeJSONBody(r, &input); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid login session settings"})
				return
			}
			var renamed bool
			var err error
			if scoped, ok := manager.(interface {
				RenameSessionForToken(string, string, string) (bool, error)
			}); ok {
				renamed, err = scoped.RenameSessionForToken(token, sessionID, input.Name)
			} else {
				renamed, err = manager.RenameSession(sessionID, input.Name)
			}
			if err != nil {
				if audit != nil {
					audit(r, "auth.session_rename", sessionID, "denied", map[string]any{"reason": "invalid_name"})
				}
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			if !renamed {
				if audit != nil {
					audit(r, "auth.session_rename", sessionID, "denied", nil)
				}
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "login session not found"})
				return
			}
			if audit != nil {
				audit(r, "auth.session_rename", sessionID, "success", map[string]any{"field": "name"})
			}
			writeJSON(w, http.StatusOK, map[string]any{"renamed": true})
			return
		}

		current := false
		for _, item := range manager.Sessions(token) {
			if item.ID == sessionID {
				current = item.Current
				break
			}
		}
		revoked := false
		if scoped, ok := manager.(interface {
			RevokeSessionForToken(string, string) bool
		}); ok {
			revoked = scoped.RevokeSessionForToken(token, sessionID)
		} else {
			revoked = manager.RevokeSession(sessionID)
		}
		if !revoked {
			if audit != nil {
				audit(r, "auth.session_revoke", sessionID, "denied", nil)
			}
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "login session not found"})
			return
		}
		scopes.RevokeSession(sessionID)
		if current {
			clearSessionCookie(w, r)
		}
		if audit != nil {
			audit(r, "auth.session_revoke", sessionID, "success", map[string]any{"current": current})
		}
		writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "reauthenticate": current})
	}
}

func consoleSessionToken(r *http.Request) string {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}

func authPasswordHandler(manager consoleIdentity, database *store.Store, credentialMutationMu *sync.Mutex, logger *slog.Logger, instanceID string) http.HandlerFunc {
	if logger == nil {
		logger = slog.Default()
	}
	return func(w http.ResponseWriter, r *http.Request) {
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor")
		if !allowed {
			return
		}
		actorID := principal.UserID
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		if !secureRequest(r) && !localRequest(r) {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for remote password changes"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		var input struct {
			NewPassword string `json:"newPassword"`
		}
		if err := decodeJSONBody(r, &input); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid password change request"})
			return
		}
		if credentialMutationMu == nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "credential mutation lock is unavailable"})
			return
		}
		credentialMutationMu.Lock()
		defer credentialMutationMu.Unlock()
		credential, credentialVersion, err := manager.PreparePasswordChangeAfterReauthentication(
			consoleSessionToken(r), input.NewPassword, requestRemoteIP(r),
		)
		if err != nil {
			outcome := "denied"
			status := http.StatusBadRequest
			message := "new password does not meet policy"
			switch {
			case errors.Is(err, identity.ErrRecentAuthenticationRequired):
				status, message = http.StatusPreconditionRequired, "recent authentication required"
			case errors.Is(err, identity.ErrRateLimited):
				outcome, status, message = "rate_limited", http.StatusTooManyRequests, "too many password attempts"
				w.Header().Set("Retry-After", "300")
			case errors.Is(err, identity.ErrPasswordUnchanged):
				message = "new password must differ from current password"
			}
			recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: actorID, Action: "auth.password_change", TargetType: "instance", TargetID: instanceID, Outcome: outcome})
			writeJSON(w, status, map[string]string{"error": message})
			return
		}
		if credential.UserID != actorID {
			logger.Error("password change principal mismatch", "actor", actorID)
			writeJSON(w, http.StatusConflict, map[string]string{"error": "login session changed; sign in again"})
			return
		}
		if err := database.UpdateUserCredential(r.Context(), credential); err != nil {
			logger.Error("persist user password change", "user", actorID, "error", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to update password"})
			return
		}
		applier, ok := manager.(interface {
			ApplyCredential(identity.Credential, uint64) error
		})
		if !ok {
			logger.Error("activate user password change unsupported", "user", actorID)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "password activation is unavailable"})
			return
		}
		if err := applier.ApplyCredential(credential, credentialVersion); err != nil {
			logger.Error("activate user password change", "user", actorID, "error", err)
			writeJSON(w, http.StatusConflict, map[string]string{"error": "credential changed concurrently; sign in again"})
			return
		}
		clearSessionCookie(w, r)
		recordAudit(logger, database, r, store.AuditEvent{ActorType: "user", ActorID: actorID, Action: "auth.password_change", TargetType: "instance", TargetID: instanceID, Outcome: "success"})
		writeJSON(w, http.StatusOK, map[string]any{"changed": true, "reauthenticate": true})
	}
}

type recoveryCodeStore interface {
	UserRecoveryCodeStatus(context.Context, string) (store.RecoveryCodeStatus, error)
	UserTOTPStatus(context.Context, string) (store.OwnerTOTP, error)
	ReplaceUserRecoveryCodes(context.Context, string) ([]string, store.RecoveryCodeStatus, error)
	ConsumeUserRecoveryCode(context.Context, string, string) (bool, error)
	RevokeUserRecoveryCodes(context.Context, string) (int, error)
}

type recoveryCodesAuditFunc func(r *http.Request, action, outcome string, metadata map[string]any)

func authRecoveryCodesHandler(manager consoleIdentity, database recoveryCodeStore, credentialMutationMu *sync.Mutex, audit recoveryCodesAuditFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		principal, allowed := requireConsoleRole(manager, w, r, "owner", "admin", "member", "auditor")
		if !allowed {
			return
		}
		userID := principal.UserID
		basePath := "/api/v1/auth/recovery-codes"
		path := strings.Trim(strings.TrimPrefix(r.URL.Path, basePath), "/")
		if path == "" && r.Method == http.MethodGet {
			status, err := database.UserRecoveryCodeStatus(r.Context(), userID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to read recovery code status"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"recoveryCodes": status})
			return
		}
		if !sameOrigin(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
			return
		}
		if !secureRequest(r) && !localRequest(r) {
			writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for recovery code changes"})
			return
		}
		if (path != "rotate" || r.Method != http.MethodPost) && (path != "" || r.Method != http.MethodDelete) {
			if path == "" {
				w.Header().Set("Allow", http.MethodGet+", "+http.MethodDelete)
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			http.NotFound(w, r)
			return
		}
		if credentialMutationMu == nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "credential mutation lock is unavailable"})
			return
		}
		credentialMutationMu.Lock()
		defer credentialMutationMu.Unlock()
		action := "auth.recovery_codes_rotate"
		if r.Method == http.MethodDelete {
			action = "auth.recovery_codes_revoke"
		}
		if !manager.RecentAuthentication(consoleSessionToken(r), requestRemoteIP(r)).Recent {
			if audit != nil {
				audit(r, action, "denied", map[string]any{"reason": "recent_authentication_required"})
			}
			requireRecentAuthentication(manager, w, r)
			return
		}
		if r.Method == http.MethodDelete {
			totpStatus, err := database.UserTOTPStatus(r.Context(), userID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to read TOTP status"})
				return
			}
			if totpStatus.Configured {
				if audit != nil {
					audit(r, action, "denied", map[string]any{"reason": "recovery_codes_required_for_totp"})
				}
				writeJSON(w, http.StatusConflict, map[string]string{
					"error": "recovery codes cannot be removed while TOTP is enabled; rotate them instead",
					"code":  "recovery_codes_required_for_totp",
				})
				return
			}
			count, err := database.RevokeUserRecoveryCodes(r.Context(), userID)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to revoke recovery codes"})
				return
			}
			if audit != nil {
				audit(r, action, "success", map[string]any{"count": count})
			}
			writeJSON(w, http.StatusOK, map[string]any{"revoked": count})
			return
		}
		codes, status, err := database.ReplaceUserRecoveryCodes(r.Context(), userID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to replace recovery codes"})
			return
		}
		if audit != nil {
			audit(r, action, "success", map[string]any{"count": len(codes)})
		}
		writeJSON(w, http.StatusOK, map[string]any{"codes": codes, "recoveryCodes": status})
	}
}

type usernameRecoveryAuthentication interface {
	AuthenticateExternalForUsername(username, remoteAddr, sessionName string, verifier func(userID string) (bool, error)) (string, time.Time, string, error)
}

func loginWithRecoveryCode(w http.ResponseWriter, r *http.Request, manager consoleIdentity, database recoveryCodeStore, audit ...func(string)) {
	loginUserWithRecoveryCode(w, r, manager, database, nil, audit...)
}

func loginUserWithRecoveryCode(w http.ResponseWriter, r *http.Request, manager consoleIdentity, database recoveryCodeStore,
	userAudit func(userID, outcome string), audit ...func(string)) {
	w.Header().Set("Cache-Control", "no-store")
	actorUserID := "unknown"
	recordOutcome := func(outcome string) {
		if userAudit != nil {
			userAudit(actorUserID, outcome)
		}
		for _, callback := range audit {
			if callback != nil {
				callback(outcome)
			}
		}
	}
	if !manager.Enabled() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "local authentication is disabled"})
		return
	}
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for remote login"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var input struct {
		Username   string `json:"username"`
		Code       string `json:"code"`
		ClientName string `json:"clientName"`
	}
	if err := decodeJSONBody(r, &input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid recovery login request"})
		return
	}
	username := strings.TrimSpace(input.Username)
	if username == "" {
		username = "local-admin"
	}
	var token string
	var expiresAt time.Time
	var err error
	if directory, ok := manager.(usernameRecoveryAuthentication); ok {
		var authenticatedUserID string
		token, expiresAt, authenticatedUserID, err = directory.AuthenticateExternalForUsername(username, requestRemoteIP(r), input.ClientName, func(userID string) (bool, error) {
			return database.ConsumeUserRecoveryCode(r.Context(), userID, input.Code)
		})
		if authenticatedUserID != "" {
			actorUserID = authenticatedUserID
		}
	} else if strings.EqualFold(username, "local-admin") {
		actorUserID = "owner"
		token, expiresAt, err = manager.AuthenticateExternal(requestRemoteIP(r), input.ClientName, func() (bool, error) {
			return database.ConsumeUserRecoveryCode(r.Context(), "owner", input.Code)
		})
	} else {
		err = identity.ErrInvalidCredentials
	}
	if err != nil {
		switch {
		case errors.Is(err, identity.ErrInvalidSessionName):
			recordOutcome("denied")
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid login session name"})
		case errors.Is(err, identity.ErrRateLimited):
			recordOutcome("rate_limited")
			w.Header().Set("Retry-After", "300")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many login attempts"})
		case errors.Is(err, identity.ErrInvalidCredentials):
			recordOutcome("denied")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		case errors.Is(err, identity.ErrCredentialChanged):
			recordOutcome("denied")
			writeJSON(w, http.StatusConflict, map[string]string{"error": "account credential changed; try another recovery code"})
		default:
			recordOutcome("error")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to verify recovery code"})
		}
		return
	}
	recordOutcome("success")
	setSessionCookie(w, r, token, expiresAt)
	responseUsername := username
	if provider, ok := manager.(consolePrincipalProvider); ok {
		if principal, valid := provider.Principal(token); valid {
			responseUsername = principal.Username
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "user": responseUsername, "expiresAt": expiresAt, "method": "recovery_code"})
}

func loginLocalAdmin(w http.ResponseWriter, r *http.Request, manager consoleIdentity, audit ...func(string)) {
	loginLocalAdminWithPolicy(w, r, manager, false, nil, audit...)
}

func loginLocalAdminWithPolicy(w http.ResponseWriter, r *http.Request, manager consoleIdentity, requireTOTP bool,
	pending *pendingAuthenticationStore, audit ...func(string)) {
	loginLocalAdminWithPolicyResolver(w, r, manager, staticTOTPPolicy(requireTOTP), pending, audit...)
}

func loginLocalAdminWithPolicyResolver(w http.ResponseWriter, r *http.Request, manager consoleIdentity,
	resolvePolicy totpPolicyResolver, pending *pendingAuthenticationStore, audit ...func(string)) {
	loginWithPolicyResolver(w, r, manager, resolvePolicy, pending, nil, audit...)
}

func loginUserWithPolicyResolver(w http.ResponseWriter, r *http.Request, manager consoleIdentity,
	resolvePolicy totpPolicyResolver, pending *pendingAuthenticationStore, audit func(userID, outcome string)) {
	loginWithPolicyResolver(w, r, manager, resolvePolicy, pending, audit)
}

type usernamePasswordAuthentication interface {
	BeginPasswordAuthenticationForUser(username, password, remoteAddr, sessionName string) (identity.PendingAuthentication, error)
}

func loginWithPolicyResolver(w http.ResponseWriter, r *http.Request, manager consoleIdentity,
	resolvePolicy totpPolicyResolver, pending *pendingAuthenticationStore, userAudit func(userID, outcome string), audit ...func(string)) {
	w.Header().Set("Cache-Control", "no-store")
	actorUserID := "unknown"
	recordOutcome := func(outcome string) {
		if userAudit != nil {
			userAudit(actorUserID, outcome)
		}
		for _, callback := range audit {
			if callback != nil {
				callback(outcome)
			}
		}
	}
	if !manager.Enabled() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "local authentication is disabled"})
		return
	}
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return
	}
	if !secureRequest(r) && !localRequest(r) {
		writeJSON(w, http.StatusUpgradeRequired, map[string]string{"error": "TLS is required for remote login"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var input struct {
		Username   string `json:"username"`
		Password   string `json:"password"`
		ClientName string `json:"clientName"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid login request"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid login request"})
		return
	}
	username := strings.TrimSpace(input.Username)
	if username == "" {
		username = "local-admin"
	}
	var proof identity.PendingAuthentication
	var err error
	directory, usernameAware := manager.(usernamePasswordAuthentication)
	if usernameAware {
		proof, err = directory.BeginPasswordAuthenticationForUser(username, input.Password, requestRemoteIP(r), input.ClientName)
	} else if strings.EqualFold(username, "local-admin") {
		proof, err = manager.BeginPasswordAuthentication(input.Password, requestRemoteIP(r), input.ClientName)
	} else {
		err = identity.ErrInvalidCredentials
	}
	if err != nil {
		writePasswordLoginError(w, err, recordOutcome)
		return
	}
	authenticatedUserID := proof.UserID()
	// consoleIdentity predates the multi-user directory. Keep the legacy owner
	// adapter working when it returns a zero-value proof, while requiring every
	// username-aware implementation to identify the authenticated subject.
	if authenticatedUserID == "" && !usernameAware && strings.EqualFold(username, "local-admin") {
		authenticatedUserID = "owner"
	}
	actorUserID = authenticatedUserID
	if resolvePolicy == nil {
		recordOutcome("error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "authentication policy is unavailable"})
		return
	}
	requireTOTP, releasePolicy, err := resolvePolicy(r.Context(), authenticatedUserID)
	if err != nil || releasePolicy == nil {
		recordOutcome("error")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to read authentication policy"})
		return
	}
	defer releasePolicy()
	if authenticatedUserID != "owner" && !requireTOTP {
		recordOutcome("denied")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "account setup is incomplete", "code": "account_setup_incomplete"})
		return
	}
	if requireTOTP {
		if pending == nil {
			recordOutcome("error")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "additional authentication is unavailable"})
			return
		}
		transaction, expiresAt, err := pending.begin(proof, identity.AuthenticationMethodPassword)
		if err != nil {
			recordOutcome("error")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to initialize additional authentication"})
			return
		}
		setMFACookie(w, r, transaction, expiresAt)
		recordOutcome("mfa_required")
		writeJSON(w, http.StatusAccepted, map[string]any{
			"authenticated": false, "mfaRequired": true, "method": "totp", "expiresAt": expiresAt,
		})
		return
	}
	token, expiresAt, err := manager.CompletePrimaryAuthentication(proof, requestRemoteIP(r))
	if err != nil {
		writePasswordLoginError(w, err, recordOutcome)
		return
	}
	recordOutcome("success")
	setSessionCookie(w, r, token, expiresAt)
	responseUsername := username
	if provider, ok := manager.(consolePrincipalProvider); ok {
		if principal, valid := provider.Principal(token); valid {
			responseUsername = principal.Username
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "user": responseUsername, "expiresAt": expiresAt})
}

func authSessionStatusHandler(manager consoleIdentity) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, authenticated := consolePrincipal(manager, r)
		writeJSON(w, http.StatusOK, map[string]any{
			"required":      manager.Enabled(),
			"authenticated": authenticated,
			"user":          principal.Username,
			"principal":     principal,
		})
	}
}

func writePasswordLoginError(w http.ResponseWriter, err error, recordOutcome func(string)) {
	if errors.Is(err, identity.ErrInvalidSessionName) {
		recordOutcome("denied")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid login session name"})
		return
	}
	if errors.Is(err, identity.ErrRateLimited) {
		recordOutcome("rate_limited")
		w.Header().Set("Retry-After", "300")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many login attempts"})
		return
	}
	recordOutcome("denied")
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
}

func setSessionCookie(w http.ResponseWriter, r *http.Request, token string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: token, Path: "/",
		Expires: expiresAt, MaxAge: int(time.Until(expiresAt).Seconds()),
		HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode,
	})
}

func logoutLocalAdmin(w http.ResponseWriter, r *http.Request, manager consoleIdentity) {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin not allowed"})
		return
	}
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		manager.Revoke(cookie.Value)
	}
	clearSessionCookie(w, r)
	w.WriteHeader(http.StatusNoContent)
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: "", Path: "/",
		Expires: time.Unix(1, 0), MaxAge: -1,
		HttpOnly: true, Secure: secureRequest(r), SameSite: http.SameSiteStrictMode,
	})
}

func decodeJSONBody(r *http.Request, target any) error {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request body must contain one JSON value")
	}
	return nil
}

func requireConsoleAuth(manager consoleIdentity, w http.ResponseWriter, r *http.Request) bool {
	if consoleAuthenticated(manager, r) {
		return true
	}
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
	return false
}

func requireConsoleRole(manager consoleIdentity, w http.ResponseWriter, r *http.Request, roles ...string) (identity.Principal, bool) {
	principal, authenticated := consolePrincipal(manager, r)
	if !authenticated {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return identity.Principal{}, false
	}
	for _, role := range roles {
		if principal.Role == role {
			return principal, true
		}
	}
	writeJSON(w, http.StatusForbidden, map[string]string{"error": "insufficient role"})
	return identity.Principal{}, false
}

func consoleAuthenticated(manager consoleIdentity, r *http.Request) bool {
	_, authenticated := consolePrincipal(manager, r)
	return authenticated
}

type consolePrincipalProvider interface {
	Principal(string) (identity.Principal, bool)
}

func consolePrincipal(manager consoleIdentity, r *http.Request) (identity.Principal, bool) {
	if !manager.Enabled() {
		return identity.Principal{UserID: "development", Username: "local-development", DisplayName: "本地开发模式", Role: "owner"}, true
	}
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil {
		return identity.Principal{}, false
	}
	if provider, ok := manager.(consolePrincipalProvider); ok {
		return provider.Principal(cookie.Value)
	}
	if manager.Valid(cookie.Value) {
		return identity.Principal{UserID: "owner", Username: "local-admin", DisplayName: "本地所有者", Role: "owner"}, true
	}
	return identity.Principal{}, false
}

// accountContextProof is an opaque, versioned adoption token for one exact
// authenticated principal and login session. It is not a credential: the
// browser only compares the value returned by /api/v1/config with the value on
// later same-origin API responses. Keeping user, role and session identifiers
// behind a digest avoids copying them into every response header or proxy log.
func accountContextProof(principal identity.Principal, authenticated bool) string {
	if !authenticated || principal.UserID == "" || principal.SessionID == "" || principal.Role == "" {
		return ""
	}
	digest := sha256.Sum256([]byte("openfield-account-context-v1\n" + principal.UserID + "\n" + principal.SessionID + "\n" + principal.Role))
	return "v1." + base64.RawURLEncoding.EncodeToString(digest[:])
}

// accountContextBinding gives Web clients a server-authoritative response
// binding and rejects an explicitly supplied stale binding before an API
// handler can read or mutate account state. The request header remains optional
// for native clients that use an isolated cookie jar; the Web client always
// supplies it after adopting /api/v1/config.
func accountContextBinding(manager consoleIdentity, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/v1/") || !manager.Enabled() {
			next.ServeHTTP(w, r)
			return
		}
		principal, authenticated := consolePrincipal(manager, r)
		proof := accountContextProof(principal, authenticated)
		if proof == "" {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set(accountContextHeader, proof)
		w.Header().Set("Cache-Control", "no-store")
		expected := r.Header.Get(accountContextHeader)
		if expected != "" && (len(expected) != len(proof) || subtle.ConstantTimeCompare([]byte(expected), []byte(proof)) != 1) {
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": "account context changed",
				"code":  "account_context_changed",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func consoleActorID(manager consoleIdentity, r *http.Request) string {
	principal, ok := consolePrincipal(manager, r)
	if !ok || principal.UserID == "" {
		return "unknown"
	}
	return principal.UserID
}

func remoteIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil {
		return host
	}
	return remoteAddr
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; connect-src 'self' ws: wss:; img-src 'self' blob: data:; style-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		if secureRequest(r) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		slog.Error("write json response", "error", err)
	}
}

func getOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next(w, r)
	}
}

func postOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next(w, r)
	}
}

func requireUnauthenticatedLoopbackAddress(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("an unauthenticated development Server requires one explicit numeric loopback host and port")
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || !ip.IsLoopback() {
		return errors.New("an unauthenticated development Server may listen only on an explicit numeric loopback address")
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || strconv.FormatUint(portNumber, 10) != port {
		return errors.New("an unauthenticated development Server requires one canonical numeric port")
	}
	return nil
}

func envOr(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

type serverBootstrapSecrets struct {
	enrollmentToken string
}

func resolveServerBootstrapSecrets(enrollmentToken, enrollmentTokenFile string) (serverBootstrapSecrets, error) {
	token, err := deploymentsecret.Resolve("OPENFIELD_ENROLL_TOKEN", enrollmentToken, enrollmentTokenFile, 1024)
	if err != nil {
		return serverBootstrapSecrets{}, err
	}
	return serverBootstrapSecrets{enrollmentToken: token}, nil
}

func parseICEServers(raw string) ([]protocol.ICEServer, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 64<<10 {
		return nil, errors.New("ICE configuration exceeds 64 KiB")
	}
	var servers []protocol.ICEServer
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&servers); err != nil {
		return nil, err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("ICE configuration must contain one JSON array")
	}
	if len(servers) > 8 {
		return nil, errors.New("at most 8 ICE servers are allowed")
	}
	totalURLs := 0
	for serverIndex := range servers {
		server := &servers[serverIndex]
		if len(server.URLs) == 0 || len(server.URLs) > 8 {
			return nil, fmt.Errorf("ICE server %d must contain 1..8 URLs", serverIndex)
		}
		if len(server.Username) > 256 || len(server.Credential) > 1024 {
			return nil, fmt.Errorf("ICE server %d credentials are too long", serverIndex)
		}
		for urlIndex, value := range server.URLs {
			if value != strings.TrimSpace(value) || len(value) > 2048 {
				return nil, fmt.Errorf("ICE server %d URL %d is invalid", serverIndex, urlIndex)
			}
			scheme, rest, found := strings.Cut(value, ":")
			switch strings.ToLower(scheme) {
			case "stun", "stuns", "turn", "turns":
			default:
				return nil, fmt.Errorf("ICE server %d URL %d has unsupported scheme", serverIndex, urlIndex)
			}
			if !found || strings.TrimSpace(rest) == "" {
				return nil, fmt.Errorf("ICE server %d URL %d is incomplete", serverIndex, urlIndex)
			}
			totalURLs++
		}
	}
	if totalURLs > 16 {
		return nil, errors.New("at most 16 ICE URLs are allowed")
	}
	return servers, nil
}

func parseTURNCredentialTTL(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return turnauth.DefaultTTL, nil
	}
	ttl, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("parse TURN credential TTL: %w", err)
	}
	if ttl < turnauth.MinTTL || ttl > turnauth.MaxTTL {
		return 0, fmt.Errorf("TURN credential TTL must be between %s and %s", turnauth.MinTTL, turnauth.MaxTTL)
	}
	return ttl, nil
}

func resolveTURNSharedSecret(direct, path string) (string, error) {
	if direct != "" && path != "" {
		return "", errors.New("set only one of OPENFIELD_TURN_SHARED_SECRET and OPENFIELD_TURN_SHARED_SECRET_FILE")
	}
	if path == "" {
		return direct, nil
	}
	return turnauth.ReadSharedSecretFile(path)
}

func configureSessionICE(servers []protocol.ICEServer, sharedSecret, bundlePath, ttlRaw string) (relay.SessionICEProvider, time.Duration, error) {
	if sharedSecret != "" && bundlePath != "" {
		return nil, 0, errors.New("set only one single-secret TURN source or OPENFIELD_TURN_SHARED_SECRET_BUNDLE_FILE")
	}
	if sharedSecret == "" && bundlePath == "" {
		if strings.TrimSpace(ttlRaw) != "" {
			return nil, 0, errors.New("OPENFIELD_TURN_CREDENTIAL_TTL requires a TURN shared secret source")
		}
		return nil, 0, nil
	}
	ttl, err := parseTURNCredentialTTL(ttlRaw)
	if err != nil {
		return nil, 0, err
	}
	var provider relay.SessionICEProvider
	if bundlePath != "" {
		provider, err = turnauth.NewBundleProvider(servers, bundlePath, ttl)
	} else {
		provider, err = turnauth.New(servers, sharedSecret, ttl)
	}
	if err != nil {
		return nil, 0, err
	}
	return provider, ttl, nil
}

func init() {
	if len(version) == 0 {
		panic(fmt.Errorf("version must not be empty"))
	}
}
