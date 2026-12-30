package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditarchive"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/nativeauthscope"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/passkey"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/providerbridge"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relaypoolconfig"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/serviceboundary"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/serviceintegration"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/teampolicy"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/turnauth"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

func TestRelayProviderCircuitObserverIsPrivacyBounded(t *testing.T) {
	var output strings.Builder
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	observer := relayProviderCircuitObserver(logger)
	observer(providerbridge.RelayCircuitEvent{
		Operation: providerbridge.RelayCircuitIssue,
		State:     providerbridge.RelayCircuitOpen, Reason: providerbridge.RelayCircuitFailureThresholdReached, CooldownSeconds: 30,
	})
	observer(providerbridge.RelayCircuitEvent{
		Operation: providerbridge.RelayCircuitIssue,
		State:     providerbridge.RelayCircuitClosed, Reason: providerbridge.RelayCircuitProbeSucceeded,
	})
	observer(providerbridge.RelayCircuitEvent{
		Operation: "private-session", State: "private-session", Reason: "credential", CooldownSeconds: 999,
	})
	logged := output.String()
	for _, expected := range []string{
		`"msg":"external Relay Provider circuit changed"`, `"state":"open"`, `"reason":"failure_threshold"`,
		`"operation":"issue"`, `"cooldown_seconds":30`, `"state":"closed"`, `"reason":"probe_succeeded"`,
	} {
		if !strings.Contains(logged, expected) {
			t.Fatalf("circuit log missing %q: %s", expected, logged)
		}
	}
	for _, forbidden := range []string{"provider-id", "manifest", "endpoint", "credential", "private-session"} {
		if strings.Contains(logged, forbidden) {
			t.Fatalf("circuit log leaked %q: %s", forbidden, logged)
		}
	}
}

const (
	serverStoreHelperMode = "OPENFIELD_TEST_SERVER_STORE_HELPER"
	serverStoreHelperPath = "OPENFIELD_TEST_SERVER_STORE_PATH"
)

type fixedAuditArchiveStatus struct {
	status auditarchive.Status
}

func (status fixedAuditArchiveStatus) Status() auditarchive.Status { return status.status }

func TestConfigureAuditArchiveFailsClosedAndUsesBoundedInterval(t *testing.T) {
	directory, interval, err := configureAuditArchive("", "", nil)
	if err != nil || directory != "" || interval != auditarchive.DefaultInterval {
		t.Fatalf("disabled directory=%q interval=%v err=%v", directory, interval, err)
	}
	for _, test := range []struct {
		directory string
		interval  string
		signer    *auditexport.Signer
		contains  string
	}{
		{interval: "1m", contains: "requires OPENFIELD_AUDIT_ARCHIVE_DIR"},
		{directory: "/private/archive", contains: "requires OPENFIELD_AUDIT_SIGNING_KEY_FILE"},
		{directory: "/private/archive", interval: "59s", signer: &auditexport.Signer{}, contains: "between"},
	} {
		if _, _, err := configureAuditArchive(test.directory, test.interval, test.signer); err == nil || !strings.Contains(err.Error(), test.contains) {
			t.Fatalf("configure (%q, %q) err=%v", test.directory, test.interval, err)
		}
	}
	directory, interval, err = configureAuditArchive("  /private/archive  ", "1m", &auditexport.Signer{})
	if err != nil || directory != "/private/archive" || interval != time.Minute {
		t.Fatalf("configured directory=%q interval=%v err=%v", directory, interval, err)
	}
	status := auditArchivePublicStatus(nil, interval)
	if status["configured"] != false || status["state"] != "disabled" {
		t.Fatalf("disabled public status=%+v", status)
	}
	var disabledArchiver *auditarchive.Archiver
	status = auditArchivePublicStatus(disabledArchiver, interval)
	if status["configured"] != false || status["state"] != "disabled" || len(status) != 2 {
		t.Fatalf("typed-nil disabled public status=%+v", status)
	}
	now := time.Date(2026, 7, 24, 12, 0, 0, 0, time.UTC)
	status = auditArchivePublicStatus(fixedAuditArchiveStatus{auditarchive.Status{
		Configured: true, Mode: auditarchive.Mode, State: "degraded", LastSequence: 42,
		LastFileSHA256: strings.Repeat("a", 64), LastSigningKeyID: "ed25519-" + strings.Repeat("B", 43),
		LastSuccessAt: now, LastErrorCode: "checkpoint_publish_failed",
		Replica: auditarchive.ArchiveReplicaStatus{Configured: true, Mode: auditarchive.ArchiveReplicaMode, State: "degraded",
			LastSequence: 40, LastHeadSHA256: strings.Repeat("c", 64), LastSuccessAt: now.Add(-2 * time.Minute),
			LastErrorCode: "replica_publish_failed"},
		Checkpoint: auditarchive.CheckpointStatus{Configured: true, Mode: auditarchive.CheckpointMode, State: "degraded",
			LastSequence: 41, LastHeadSHA256: strings.Repeat("b", 64), LastSuccessAt: now.Add(-time.Minute),
			LastErrorCode: "checkpoint_publish_failed"},
	}}, interval)
	if status["configured"] != true || status["state"] != "degraded" || status["lastSequence"] != int64(42) ||
		status["lastFileSha256"] != strings.Repeat("a", 64) || status["lastSuccessAt"] != now.Format(time.RFC3339) ||
		status["lastErrorCode"] != "checkpoint_publish_failed" {
		t.Fatalf("degraded public status=%+v", status)
	}
	checkpoint, ok := status["checkpoint"].(map[string]any)
	if !ok || checkpoint["configured"] != true || checkpoint["state"] != "degraded" ||
		checkpoint["lastSequence"] != int64(41) || checkpoint["lastHeadSha256"] != strings.Repeat("b", 64) ||
		checkpoint["lastErrorCode"] != "checkpoint_publish_failed" {
		t.Fatalf("public checkpoint status=%+v", checkpoint)
	}
	replica, ok := status["replica"].(map[string]any)
	if !ok || replica["configured"] != true || replica["state"] != "degraded" ||
		replica["lastSequence"] != int64(40) || replica["lastHeadSha256"] != strings.Repeat("c", 64) ||
		replica["lastErrorCode"] != "replica_publish_failed" {
		t.Fatalf("public replica status=%+v", replica)
	}
	if _, leaked := status["directory"]; leaked {
		t.Fatalf("public archive status leaked its directory: %+v", status)
	}
	for _, secretField := range []string{"endpoint", "url", "tokenFile", "caFile", "stateFile"} {
		if _, leaked := replica[secretField]; leaked {
			t.Fatalf("public replica status leaked %s: %+v", secretField, replica)
		}
	}
}

func TestConfigureAuditCheckpointRequiresACompleteArchiveBackedConfiguration(t *testing.T) {
	if config, err := configureAuditCheckpoint("", "", "", ""); err != nil || config.endpoint != "" {
		t.Fatalf("disabled config=%+v err=%v", config, err)
	}
	for name, test := range map[string]struct {
		endpoint string
		token    string
		ca       string
		archive  string
		contains string
	}{
		"no archive": {endpoint: "https://checkpoint.example/v1", token: "/secure/token", contains: "requires OPENFIELD_AUDIT_ARCHIVE_DIR"},
		"url only":   {endpoint: "https://checkpoint.example/v1", archive: "/archive", contains: "must be configured together"},
		"token only": {token: "/secure/token", archive: "/archive", contains: "must be configured together"},
		"ca only":    {ca: "/secure/ca.pem", archive: "/archive", contains: "must be configured together"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := configureAuditCheckpoint(test.endpoint, test.token, test.ca, test.archive); err == nil || !strings.Contains(err.Error(), test.contains) {
				t.Fatalf("config err=%v", err)
			}
		})
	}
	configured, err := configureAuditCheckpoint("https://checkpoint.example/v1", "/secure/token", "/secure/ca.pem", "/archive")
	if err != nil || configured.endpoint != "https://checkpoint.example/v1" || configured.tokenFile != "/secure/token" || configured.caFile != "/secure/ca.pem" {
		t.Fatalf("configured=%+v err=%v", configured, err)
	}
}

func TestConfigureAndProjectSecurityNotificationWebhookWithoutSecrets(t *testing.T) {
	if config, err := configureSecurityNotificationWebhook("", "", ""); err != nil || config.endpoint != "" {
		t.Fatalf("disabled config=%+v err=%v", config, err)
	}
	for _, test := range []struct {
		endpoint string
		token    string
		ca       string
	}{
		{endpoint: "https://notify.example/v1"},
		{token: "/secure/token"},
		{ca: "/secure/ca.pem"},
		{endpoint: "https://notify.example/v1", ca: "/secure/ca.pem"},
	} {
		if _, err := configureSecurityNotificationWebhook(test.endpoint, test.token, test.ca); err == nil || !strings.Contains(err.Error(), "must be configured together") {
			t.Fatalf("partial config=%+v err=%v", test, err)
		}
	}
	configured, err := configureSecurityNotificationWebhook("https://notify.example/v1", "/secure/token", "/secure/ca.pem")
	if err != nil || configured.endpoint == "" || configured.tokenFile == "" || configured.caFile == "" {
		t.Fatalf("configured=%+v err=%v", configured, err)
	}

	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	disabled := securityNotificationPublicStatus(ctx, database, "", "")
	if disabled["configured"] != false || disabled["state"] != "disabled" || len(disabled) != 2 {
		t.Fatalf("disabled=%+v", disabled)
	}
	endpointID := strings.Repeat("a", 64)
	starting := securityNotificationPublicStatus(ctx, database, endpointID, "privacy-minimum-https-webhook")
	if starting["configured"] != true || starting["state"] != "starting" {
		t.Fatalf("starting=%+v", starting)
	}
	cursor, _, err := database.EnsureSecurityNotificationCursor(ctx, endpointID)
	if err != nil {
		t.Fatal(err)
	}
	ready := securityNotificationPublicStatus(ctx, database, endpointID, "privacy-minimum-https-webhook")
	if ready["state"] != "ready" || ready["mode"] != "privacy-minimum-https-webhook" {
		t.Fatalf("ready=%+v", ready)
	}
	nextAttempt := time.Now().UTC().Add(time.Minute)
	if _, err := database.RecordSecurityNotificationFailure(ctx, endpointID, cursor.AuditSequence, "receiver-rejected", nextAttempt); err != nil {
		t.Fatal(err)
	}
	retrying := securityNotificationPublicStatus(ctx, database, endpointID, "privacy-minimum-https-webhook")
	if retrying["state"] != "retrying" || retrying["lastErrorCode"] != "receiver-rejected" {
		t.Fatalf("retrying=%+v", retrying)
	}
	for _, forbidden := range []string{"endpoint", "endpointId", "url", "token", "tokenFile", "caFile", "auditSequence", "consecutiveFailures", "nextAttemptAt", "pseudonymKey"} {
		if _, exists := retrying[forbidden]; exists {
			t.Fatalf("status exposed %q: %+v", forbidden, retrying)
		}
	}
}

func TestConfigureSecurityNotificationSidecarIsCompleteAndExclusive(t *testing.T) {
	if manifest, trust, err := configureSecurityNotificationSidecar("", "", securityNotificationConfiguration{}); err != nil || manifest != "" || trust != "" {
		t.Fatalf("disabled manifest=%q trust=%q err=%v", manifest, trust, err)
	}
	for _, partial := range [][2]string{{"/provider/manifest.json", ""}, {"", "/provider/trust.json"}} {
		if _, _, err := configureSecurityNotificationSidecar(partial[0], partial[1], securityNotificationConfiguration{}); err == nil || !strings.Contains(err.Error(), "configured together") {
			t.Fatalf("partial=%q err=%v", partial, err)
		}
	}
	webhook := securityNotificationConfiguration{endpoint: "https://notify.example/v1", tokenFile: "/secure/token"}
	if _, _, err := configureSecurityNotificationSidecar("/provider/manifest.json", "/provider/trust.json", webhook); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("mixed provider err=%v", err)
	}
	manifest, trust, err := configureSecurityNotificationSidecar("/provider/manifest.json", "/provider/trust.json", securityNotificationConfiguration{})
	if err != nil || manifest != "/provider/manifest.json" || trust != "/provider/trust.json" {
		t.Fatalf("configured manifest=%q trust=%q err=%v", manifest, trust, err)
	}
}

func TestConfigureOperationsNotificationWebhookAndSidecarAreCompleteAndExclusive(t *testing.T) {
	if config, err := configureOperationsNotificationWebhook("", "", ""); err != nil || config.endpoint != "" {
		t.Fatalf("disabled config=%+v err=%v", config, err)
	}
	for _, test := range []struct{ endpoint, token, ca string }{
		{endpoint: "https://operations.example/v1"},
		{token: "/secure/token"},
		{ca: "/secure/ca.pem"},
		{endpoint: "https://operations.example/v1", ca: "/secure/ca.pem"},
	} {
		if _, err := configureOperationsNotificationWebhook(test.endpoint, test.token, test.ca); err == nil || !strings.Contains(err.Error(), "configured together") {
			t.Fatalf("partial config=%+v err=%v", test, err)
		}
	}
	webhook, err := configureOperationsNotificationWebhook("https://operations.example/v1", "/secure/token", "/secure/ca.pem")
	if err != nil || webhook.endpoint == "" || webhook.tokenFile == "" || webhook.caFile == "" {
		t.Fatalf("webhook=%+v err=%v", webhook, err)
	}
	for _, partial := range [][2]string{{"/provider/operations.json", ""}, {"", "/provider/trust.json"}} {
		if _, _, err := configureOperationsNotificationSidecar(partial[0], partial[1], operationsNotificationConfiguration{}); err == nil || !strings.Contains(err.Error(), "configured together") {
			t.Fatalf("partial sidecar=%q err=%v", partial, err)
		}
	}
	if _, _, err := configureOperationsNotificationSidecar("relative.json", "/provider/trust.json", operationsNotificationConfiguration{}); err == nil || !strings.Contains(err.Error(), "absolute and clean") {
		t.Fatalf("relative sidecar err=%v", err)
	}
	if _, _, err := configureOperationsNotificationSidecar("/provider/operations.json", "/provider/trust.json", webhook); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("mixed operations providers err=%v", err)
	}
	manifest, trust, err := configureOperationsNotificationSidecar("/provider/operations.json", "/provider/trust.json", operationsNotificationConfiguration{})
	if err != nil || manifest != "/provider/operations.json" || trust != "/provider/trust.json" {
		t.Fatalf("sidecar manifest=%q trust=%q err=%v", manifest, trust, err)
	}
}

func TestRelayProviderPoolDeploymentCompatibilityIsExplicit(t *testing.T) {
	root := t.TempDir()
	builtIn := relaypoolconfig.Document{
		Format: relaypoolconfig.Format, Version: relaypoolconfig.Version, DefaultProviderID: "primary",
		Providers: []relaypoolconfig.Entry{{ProviderID: "primary", Kind: relaypoolconfig.KindBuiltIn}},
	}
	sidecarOnly := relaypoolconfig.Document{
		Format: relaypoolconfig.Format, Version: relaypoolconfig.Version, DefaultProviderID: "standby",
		Providers: []relaypoolconfig.Entry{{
			ProviderID: "standby", Kind: relaypoolconfig.KindSignedSidecar,
			ManifestPath: filepath.Join(root, "manifest.json"), TrustKeyPath: filepath.Join(root, "trust.json"),
		}},
	}
	if err := validateRelayProviderPoolDeployment(builtIn, true, true); err != nil {
		t.Fatal(err)
	}
	if err := validateRelayProviderPoolDeployment(builtIn, true, false); err == nil || !strings.Contains(err.Error(), "requires short-lived TURN") {
		t.Fatalf("built-in without dynamic TURN err=%v", err)
	}
	if err := validateRelayProviderPoolDeployment(sidecarOnly, false, false); err != nil {
		t.Fatal(err)
	}
	for _, configured := range [][2]bool{{true, false}, {false, true}, {true, true}} {
		if err := validateRelayProviderPoolDeployment(sidecarOnly, configured[0], configured[1]); err == nil || !strings.Contains(err.Error(), "unused built-in") {
			t.Fatalf("sidecar-only with built-in config=%+v err=%v", configured, err)
		}
	}
}

func TestConfigureAuditReplicaRequiresIndependentCursorAndArchive(t *testing.T) {
	if config, err := configureAuditReplica("", "", "", "", ""); err != nil || config.endpoint != "" {
		t.Fatalf("disabled config=%+v err=%v", config, err)
	}
	for name, test := range map[string]struct {
		endpoint, token, ca, state, archive, contains string
	}{
		"no archive": {endpoint: "https://replica.example/v1/archive-segments", token: "/secure/token", state: "/state/cursor.json", contains: "requires OPENFIELD_AUDIT_ARCHIVE_DIR"},
		"url only":   {endpoint: "https://replica.example/v1/archive-segments", archive: "/archive", contains: "must be configured together"},
		"token only": {token: "/secure/token", archive: "/archive", contains: "must be configured together"},
		"state only": {state: "/state/cursor.json", archive: "/archive", contains: "must be configured together"},
		"ca only":    {ca: "/secure/ca.pem", archive: "/archive", contains: "must be configured together"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := configureAuditReplica(test.endpoint, test.token, test.ca, test.state, test.archive); err == nil || !strings.Contains(err.Error(), test.contains) {
				t.Fatalf("config err=%v", err)
			}
		})
	}
	configured, err := configureAuditReplica(
		"https://replica.example/v1/archive-segments", "/secure/token", "/secure/ca.pem", "/state/cursor.json", "/archive",
	)
	if err != nil || configured.endpoint != "https://replica.example/v1/archive-segments" || configured.tokenFile != "/secure/token" ||
		configured.caFile != "/secure/ca.pem" || configured.stateFile != "/state/cursor.json" {
		t.Fatalf("configured=%+v err=%v", configured, err)
	}
}

func TestOpenLockedServerStoreRejectsASecondProcessBeforeSQLiteOpen(t *testing.T) {
	if os.Getenv(serverStoreHelperMode) == "reject" {
		path := os.Getenv(serverStoreHelperPath)
		handle, err := openLockedServerStore(path)
		if handle != nil {
			_ = handle.Close()
		}
		if !errors.Is(err, store.ErrDatabaseInUse) {
			t.Fatalf("second process error=%v", err)
		}
		_, _ = os.Stdout.WriteString("OPENFIELD_SECOND_WRITER_REJECTED\n")
		return
	}

	runRejectedProcess := func(path string) {
		t.Helper()
		command := exec.Command(os.Args[0], "-test.run=^TestOpenLockedServerStoreRejectsASecondProcessBeforeSQLiteOpen$")
		environment := make([]string, 0, len(os.Environ())+2)
		for _, item := range os.Environ() {
			if !strings.HasPrefix(item, serverStoreHelperMode+"=") && !strings.HasPrefix(item, serverStoreHelperPath+"=") {
				environment = append(environment, item)
			}
		}
		command.Env = append(environment, serverStoreHelperMode+"=reject", serverStoreHelperPath+"="+path)
		output, err := command.CombinedOutput()
		if err != nil || !strings.Contains(string(output), "OPENFIELD_SECOND_WRITER_REJECTED") {
			t.Fatalf("second process was not rejected before database open: %v\n%s", err, output)
		}
	}

	t.Run("lock-precedes-database-creation", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "openfield.db")
		lock, err := store.AcquireServerLock(path)
		if err != nil {
			t.Fatal(err)
		}
		runRejectedProcess(path)
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("rejected process created or opened database: %v", err)
		}
		if err := lock.Close(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("running-server-owns-the-writer", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "openfield.db")
		handle, err := openLockedServerStore(path)
		if err != nil {
			t.Fatal(err)
		}
		runRejectedProcess(path)
		if err := handle.Close(); err != nil {
			t.Fatal(err)
		}
		reopened, err := openLockedServerStore(path)
		if err != nil {
			t.Fatalf("writer lock was not released after clean close: %v", err)
		}
		if err := reopened.Close(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("failed-database-open-releases-the-writer", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "openfield.db")
		if err := os.WriteFile(path, []byte("not a sqlite database"), 0o600); err != nil {
			t.Fatal(err)
		}
		if handle, err := openLockedServerStore(path); err == nil || handle != nil {
			if handle != nil {
				_ = handle.Close()
			}
			t.Fatalf("malformed database unexpectedly opened: %v", err)
		}
		lock, err := store.AcquireServerLock(path)
		if err != nil {
			t.Fatalf("failed database open leaked the writer lock: %v", err)
		}
		if err := lock.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestControlPlanePublicConfigReportsTheEnforcedBoundary(t *testing.T) {
	configuration := controlPlanePublicConfig()
	if configuration.Mode != "single-relay" || configuration.Database != "sqlite" ||
		configuration.WriterCoordination != "exclusive-process-lock" || configuration.HighAvailability {
		t.Fatalf("unexpected control-plane configuration: %+v", configuration)
	}
	encoded, err := json.Marshal(configuration)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"openfield.db", ".server.lock", "path", "error"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("public control-plane configuration leaked internal state %q: %s", forbidden, encoded)
		}
	}
}

type fakeIdentity struct {
	enabled         bool
	token           string
	authError       error
	authCalls       int
	authSessionName string
	authRemoteAddr  string
	reauthError     error
	recent          identity.RecentAuthenticationInfo
	revoked         string
	sessions        []identity.SessionInfo
	bindDenied      bool
}

type principalFakeIdentity struct {
	*fakeIdentity
	principal identity.Principal
}

func TestAccountServiceBoundaryPublicConfigFollowsIdentityRuntime(t *testing.T) {
	managed := accountServiceBoundaryPublicConfig(&fakeIdentity{enabled: true})
	if err := serviceboundary.Validate(managed); err != nil || managed.Mode != serviceboundary.ModeManagedSelfHosted {
		t.Fatalf("managed service boundary = %+v err=%v", managed, err)
	}
	development := accountServiceBoundaryPublicConfig(&fakeIdentity{enabled: false})
	if err := serviceboundary.Validate(development); err != nil || development.Mode != serviceboundary.ModeServerDevelopment {
		t.Fatalf("development service boundary = %+v err=%v", development, err)
	}
	if got := accountServiceBoundaryPublicConfig(nil); got != development {
		t.Fatalf("nil identity manager service boundary = %+v", got)
	}
}

func TestAccountServiceIntegrationPublicConfigUsesOnlyRegisteredClasses(t *testing.T) {
	tests := []struct {
		oidc, ice, dynamicTURN, notifications, operations bool
	}{
		{},
		{oidc: true},
		{ice: true},
		{dynamicTURN: true},
		{notifications: true},
		{operations: true},
		{oidc: true, ice: true, dynamicTURN: true, notifications: true, operations: true},
	}
	for _, test := range tests {
		var notification *provider.Descriptor
		if test.notifications {
			descriptor := provider.Descriptor{SchemaVersion: provider.SchemaVersion, ID: "openfield.security-webhook", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassNotification}}
			notification = &descriptor
		}
		var operations *provider.Descriptor
		if test.operations {
			descriptor := provider.Descriptor{SchemaVersion: provider.SchemaVersion, ID: "openfield.relay-operations-webhook", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassOperationsNotification}}
			operations = &descriptor
		}
		registry, err := configuredProviderRegistry(test.oidc, test.ice, test.dynamicTURN, nil, notification, operations)
		if err != nil {
			t.Fatal(err)
		}
		got := accountServiceIntegrationPublicConfig(registry)
		want := serviceintegration.Current(test.oidc, test.ice || test.dynamicTURN, test.notifications, test.operations)
		if err := serviceintegration.Validate(got); err != nil || got != want {
			t.Fatalf("integration manifest(%t,%t,%t,%t,%t) = %+v want=%+v err=%v", test.oidc, test.ice, test.dynamicTURN, test.notifications, test.operations, got, want, err)
		}
	}
	descriptor := provider.Descriptor{SchemaVersion: provider.SchemaVersion, ID: "openfield.security-webhook", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassNotification}}
	registry, err := configuredProviderRegistry(true, true, true, nil, &descriptor, nil)
	if err != nil {
		t.Fatal(err)
	}
	descriptors := registry.Descriptors()
	wantIDs := []string{"openfield.ice-config", "openfield.oidc", "openfield.security-webhook", "openfield.turn-rest"}
	if len(descriptors) != len(wantIDs) {
		t.Fatalf("provider descriptors=%+v", descriptors)
	}
	for index, wantID := range wantIDs {
		if descriptors[index].ID != wantID || descriptors[index].SchemaVersion != provider.SchemaVersion || descriptors[index].ProtocolVersion != 1 {
			t.Fatalf("provider descriptor %d=%+v", index, descriptors[index])
		}
	}
	publicBytes, err := json.Marshal(accountServiceIntegrationPublicConfig(registry))
	if err != nil {
		t.Fatal(err)
	}
	for _, privateValue := range wantIDs {
		if strings.Contains(string(publicBytes), privateValue) {
			t.Fatalf("public integration manifest leaked provider ID %q: %s", privateValue, publicBytes)
		}
	}
	sidecarDescriptor := provider.Descriptor{
		SchemaVersion: provider.SchemaVersion, ID: "example.security-notify", ProtocolVersion: 1,
		Classes: []provider.Class{provider.ClassNotification},
	}
	sidecarRegistry, err := configuredProviderRegistry(false, false, false, nil, &sidecarDescriptor, nil)
	if err != nil || len(sidecarRegistry.Descriptors()) != 1 || sidecarRegistry.Descriptors()[0].ID != sidecarDescriptor.ID {
		t.Fatalf("sidecar registry=%+v err=%v", sidecarRegistry.Descriptors(), err)
	}
	if manifest := accountServiceIntegrationPublicConfig(sidecarRegistry); !manifest.SecurityNotifications {
		t.Fatalf("sidecar notification class was not projected: %+v", manifest)
	}
	relaySidecarDescriptor := provider.Descriptor{
		SchemaVersion: provider.SchemaVersion, ID: "example.relay", ProtocolVersion: 1,
		Classes: []provider.Class{provider.ClassRelay},
	}
	relaySidecarRegistry, err := configuredProviderRegistry(false, false, false, []provider.Descriptor{relaySidecarDescriptor}, nil, nil)
	if err != nil || len(relaySidecarRegistry.Descriptors()) != 1 || relaySidecarRegistry.Descriptors()[0].ID != relaySidecarDescriptor.ID {
		t.Fatalf("relay sidecar registry=%+v err=%v", relaySidecarRegistry.Descriptors(), err)
	}
	publicRelay, err := json.Marshal(accountServiceIntegrationPublicConfig(relaySidecarRegistry))
	if err != nil || !accountServiceIntegrationPublicConfig(relaySidecarRegistry).ICE || strings.Contains(string(publicRelay), relaySidecarDescriptor.ID) {
		t.Fatalf("relay sidecar public integration=%s err=%v", publicRelay, err)
	}
	secondRelaySidecarDescriptor := provider.Descriptor{
		SchemaVersion: provider.SchemaVersion, ID: "example.relay-standby", ProtocolVersion: 1,
		Classes: []provider.Class{provider.ClassRelay},
	}
	multipleRelayRegistry, err := configuredProviderRegistry(false, false, false,
		[]provider.Descriptor{secondRelaySidecarDescriptor, relaySidecarDescriptor}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	multipleDescriptors := multipleRelayRegistry.Descriptors()
	if len(multipleDescriptors) != 2 || multipleDescriptors[0].ID != relaySidecarDescriptor.ID ||
		multipleDescriptors[1].ID != secondRelaySidecarDescriptor.ID {
		t.Fatalf("multiple Relay Provider descriptors=%+v", multipleDescriptors)
	}
	multiplePublic, err := json.Marshal(accountServiceIntegrationPublicConfig(multipleRelayRegistry))
	if err != nil || !accountServiceIntegrationPublicConfig(multipleRelayRegistry).ICE ||
		strings.Contains(string(multiplePublic), relaySidecarDescriptor.ID) || strings.Contains(string(multiplePublic), secondRelaySidecarDescriptor.ID) {
		t.Fatalf("multiple relay public integration=%s err=%v", multiplePublic, err)
	}
}

func (manager *principalFakeIdentity) Principal(token string) (identity.Principal, bool) {
	if manager == nil || manager.fakeIdentity == nil || token == "" || token != manager.token {
		return identity.Principal{}, false
	}
	return manager.principal, true
}

func TestAccountContextProofAndBindingRejectStaleWebRequests(t *testing.T) {
	principal := identity.Principal{
		UserID: "user-alpha", Username: "alpha", DisplayName: "Alpha", Role: "owner", SessionID: "login-alpha",
	}
	proof := accountContextProof(principal, true)
	if !strings.HasPrefix(proof, "v1.") || len(proof) != 46 || strings.Contains(proof, principal.UserID) ||
		strings.Contains(proof, principal.SessionID) || strings.Contains(proof, principal.Role) {
		t.Fatalf("invalid or identifying account context proof %q", proof)
	}
	if proof != accountContextProof(principal, true) {
		t.Fatal("account context proof is not deterministic")
	}
	for _, changed := range []identity.Principal{
		{UserID: "user-beta", Role: principal.Role, SessionID: principal.SessionID},
		{UserID: principal.UserID, Role: "member", SessionID: principal.SessionID},
		{UserID: principal.UserID, Role: principal.Role, SessionID: "login-beta"},
	} {
		if accountContextProof(changed, true) == proof {
			t.Fatalf("changed principal retained proof: %+v", changed)
		}
	}
	if accountContextProof(principal, false) != "" || accountContextProof(identity.Principal{UserID: "user-alpha", Role: "owner"}, true) != "" {
		t.Fatal("unauthenticated or sessionless principal received a proof")
	}

	manager := &principalFakeIdentity{
		fakeIdentity: &fakeIdentity{enabled: true, token: "context-cookie-token"},
		principal:    principal,
	}
	handlerCalls := 0
	handler := accountContextBinding(manager, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		handlerCalls++
		writeJSON(w, http.StatusOK, map[string]bool{"adopted": true})
	}))
	request := func(path, expected string, withCookie bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://localhost:8787"+path, nil)
		if withCookie {
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
		}
		if expected != "" {
			req.Header.Set(accountContextHeader, expected)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder
	}

	accepted := request("/api/v1/devices", proof, true)
	if accepted.Code != http.StatusOK || accepted.Header().Get(accountContextHeader) != proof ||
		accepted.Header().Get("Cache-Control") != "no-store" || handlerCalls != 1 {
		t.Fatalf("accepted response status=%d headers=%v calls=%d body=%s", accepted.Code, accepted.Header(), handlerCalls, accepted.Body.String())
	}
	stale := request("/api/v1/devices", "v1."+strings.Repeat("A", 43), true)
	if stale.Code != http.StatusConflict || stale.Header().Get(accountContextHeader) != proof || handlerCalls != 1 ||
		!strings.Contains(stale.Body.String(), `"code":"account_context_changed"`) {
		t.Fatalf("stale response status=%d headers=%v calls=%d body=%s", stale.Code, stale.Header(), handlerCalls, stale.Body.String())
	}
	nativeCompatible := request("/api/v1/devices", "", true)
	if nativeCompatible.Code != http.StatusOK || handlerCalls != 2 {
		t.Fatalf("native-compatible request status=%d calls=%d body=%s", nativeCompatible.Code, handlerCalls, nativeCompatible.Body.String())
	}
	public := request("/healthz", "v1."+strings.Repeat("B", 43), true)
	if public.Code != http.StatusOK || public.Header().Get(accountContextHeader) != "" || handlerCalls != 3 {
		t.Fatalf("public response status=%d headers=%v calls=%d", public.Code, public.Header(), handlerCalls)
	}
	unauthenticated := request("/api/v1/devices", proof, false)
	if unauthenticated.Code != http.StatusOK || unauthenticated.Header().Get(accountContextHeader) != "" || handlerCalls != 4 {
		t.Fatalf("unauthenticated compatibility status=%d headers=%v calls=%d", unauthenticated.Code, unauthenticated.Header(), handlerCalls)
	}
}

func TestTeamPolicyPublicConfigExposesOnlyRotationKeyIDs(t *testing.T) {
	directory := t.TempDir()
	activePrivate, activeBundle := filepath.Join(directory, "active-private.json"), filepath.Join(directory, "active-bundle.json")
	nextPrivate, nextBundle := filepath.Join(directory, "next-private.json"), filepath.Join(directory, "next-bundle.json")
	if _, err := teampolicy.GenerateKeyPair(activePrivate, activeBundle, time.Unix(1784653200, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	if _, err := teampolicy.GenerateKeyPair(nextPrivate, nextBundle, time.Unix(1784653260, 0).UTC()); err != nil {
		t.Fatal(err)
	}
	active, err := teampolicy.LoadSigner(activePrivate)
	if err != nil {
		t.Fatal(err)
	}
	next, err := teampolicy.LoadSigner(nextPrivate)
	if err != nil {
		t.Fatal(err)
	}
	config := teamPolicyPublicConfig(active, next, time.Hour)
	if config["configured"] != true || config["rotationProbeConfigured"] != true || config["activeKeyId"] != active.KeyID() ||
		config["nextKeyId"] != next.KeyID() || config["signatureKeyId"] != active.KeyID() || config["ttlSeconds"] != int64(3600) ||
		config["batchMaxTargets"] != store.MaxDeviceTrustPolicyBatchTargets {
		t.Fatalf("config=%+v", config)
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "private") || strings.Contains(string(encoded), "seed") || strings.Contains(string(encoded), "signature\"") {
		t.Fatalf("public config leaked private signer material: %s", encoded)
	}
}

type testViewerRelay struct {
	accountStarted chan struct{}
	guestStarted   chan struct{}
	blockAccount   bool
	accountErr     error
	guestErr       error
}

func (r *testViewerRelay) ServeViewer(conn *protocol.Conn, _ string) error {
	if r.accountStarted != nil {
		close(r.accountStarted)
	}
	if r.blockAccount {
		_, _, err := conn.ReadMessage()
		return err
	}
	return r.accountErr
}

func (r *testViewerRelay) ServeGuestViewer(_ *protocol.Conn, _ string) error {
	if r.guestStarted != nil {
		close(r.guestStarted)
	}
	return r.guestErr
}

func (f *fakeIdentity) Enabled() bool { return f.enabled }
func (f *fakeIdentity) BeginPasswordAuthentication(password, remoteAddr, sessionName string) (identity.PendingAuthentication, error) {
	f.authCalls++
	f.authSessionName = sessionName
	f.authRemoteAddr = remoteAddr
	if f.authError != nil {
		return identity.PendingAuthentication{}, f.authError
	}
	if password != "correct horse battery staple" {
		return identity.PendingAuthentication{}, identity.ErrInvalidCredentials
	}
	return identity.PendingAuthentication{}, nil
}
func (f *fakeIdentity) Authenticate(password, remoteAddr, sessionName string) (string, time.Time, error) {
	f.authCalls++
	f.authSessionName = sessionName
	f.authRemoteAddr = remoteAddr
	if f.authError != nil || password != "correct horse battery staple" {
		if f.authError != nil {
			return "", time.Time{}, f.authError
		}
		return "", time.Time{}, identity.ErrInvalidCredentials
	}
	return f.token, time.Now().Add(time.Hour), nil
}
func (f *fakeIdentity) AuthenticateExternal(remoteAddr, sessionName string, verifier func() (bool, error)) (string, time.Time, error) {
	f.authCalls++
	f.authSessionName = sessionName
	f.authRemoteAddr = remoteAddr
	if f.authError != nil {
		return "", time.Time{}, f.authError
	}
	valid, err := verifier()
	if err != nil {
		return "", time.Time{}, err
	}
	if !valid {
		return "", time.Time{}, identity.ErrInvalidCredentials
	}
	return f.token, time.Now().Add(time.Hour), nil
}
func (f *fakeIdentity) BeginExternalAuthentication(remoteAddr, sessionName string, verifier func() (bool, error)) (identity.PendingAuthentication, error) {
	f.authCalls++
	f.authSessionName = sessionName
	f.authRemoteAddr = remoteAddr
	if f.authError != nil {
		return identity.PendingAuthentication{}, f.authError
	}
	valid, err := verifier()
	if err != nil {
		return identity.PendingAuthentication{}, err
	}
	if !valid {
		return identity.PendingAuthentication{}, identity.ErrInvalidCredentials
	}
	return identity.PendingAuthentication{}, nil
}
func (f *fakeIdentity) CompletePendingAuthentication(_ identity.PendingAuthentication, remoteAddr string, verifier func() (bool, error)) (string, time.Time, error) {
	f.authCalls++
	f.authRemoteAddr = remoteAddr
	if f.authError != nil {
		return "", time.Time{}, f.authError
	}
	valid, err := verifier()
	if err != nil {
		return "", time.Time{}, err
	}
	if !valid {
		return "", time.Time{}, identity.ErrInvalidCredentials
	}
	return f.token, time.Now().Add(time.Hour), nil
}
func (f *fakeIdentity) CompletePrimaryAuthentication(_ identity.PendingAuthentication, remoteAddr string) (string, time.Time, error) {
	f.authRemoteAddr = remoteAddr
	if f.authError != nil {
		return "", time.Time{}, f.authError
	}
	return f.token, time.Now().Add(time.Hour), nil
}
func (f *fakeIdentity) Reauthenticate(password, _ string) error {
	if f.reauthError != nil {
		return f.reauthError
	}
	if password != "correct horse battery staple" {
		return identity.ErrInvalidCredentials
	}
	return nil
}
func (f *fakeIdentity) ReauthenticateExternal(_ string, verifier func() (bool, error)) error {
	if f.reauthError != nil {
		return f.reauthError
	}
	valid, err := verifier()
	if err != nil {
		return err
	}
	if !valid {
		return identity.ErrInvalidCredentials
	}
	return nil
}
func (f *fakeIdentity) ReauthenticateAdditionalFactor(remoteAddr string, verifier func() (bool, error)) error {
	return f.ReauthenticateExternal(remoteAddr, verifier)
}
func (f *fakeIdentity) MarkRecentAuthentication(token, _ string, method string) (identity.RecentAuthenticationInfo, error) {
	if !f.Valid(token) {
		return identity.RecentAuthenticationInfo{}, identity.ErrRecentAuthenticationRequired
	}
	now, expires := time.Now().UTC(), time.Now().UTC().Add(identity.RecentAuthenticationLifetime)
	f.recent = identity.RecentAuthenticationInfo{Recent: true, Method: method, VerifiedAt: &now, ExpiresAt: &expires}
	return f.recent, nil
}
func (f *fakeIdentity) RecentAuthentication(token, _ string) identity.RecentAuthenticationInfo {
	if !f.Valid(token) {
		return identity.RecentAuthenticationInfo{}
	}
	return f.recent
}
func (f *fakeIdentity) PreparePasswordChangeAfterReauthentication(token, newPassword, _ string) (identity.Credential, uint64, error) {
	if !f.Valid(token) || !f.recent.Recent {
		return identity.Credential{}, 0, identity.ErrRecentAuthenticationRequired
	}
	credential, err := identity.DeriveOwnerCredential(newPassword)
	return credential, 0, err
}
func (f *fakeIdentity) Valid(token string) bool { return f.enabled && token == f.token }
func (f *fakeIdentity) BindSession(token string, _ func()) (func(), bool) {
	return func() {}, !f.bindDenied && f.enabled && token == f.token
}
func (f *fakeIdentity) Revoke(token string) { f.revoked = token }
func (f *fakeIdentity) Sessions(_ string) []identity.SessionInfo {
	return append([]identity.SessionInfo(nil), f.sessions...)
}
func (f *fakeIdentity) RenameSession(sessionID, name string) (bool, error) {
	if strings.TrimSpace(name) == "" || len([]rune(strings.TrimSpace(name))) > 80 {
		return false, identity.ErrInvalidSessionName
	}
	for index := range f.sessions {
		if f.sessions[index].ID == sessionID {
			f.sessions[index].Name = name
			return true, nil
		}
	}
	return false, nil
}
func (f *fakeIdentity) RevokeSession(sessionID string) bool {
	for index := range f.sessions {
		if f.sessions[index].ID == sessionID {
			f.sessions = append(f.sessions[:index], f.sessions[index+1:]...)
			return true
		}
	}
	return false
}
func (f *fakeIdentity) RevokeOthers(_ string) int {
	revoked := 0
	kept := f.sessions[:0]
	for _, session := range f.sessions {
		if session.Current {
			kept = append(kept, session)
		} else {
			revoked++
		}
	}
	f.sessions = kept
	return revoked
}
func (f *fakeIdentity) RevokeAll() int {
	revoked := len(f.sessions)
	f.sessions = nil
	f.revoked = f.token
	return revoked
}

func TestPasskeyRequestContextRequiresLocalhostOrHTTPSDomainAndExactOrigin(t *testing.T) {
	local := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/v1/auth/passkey/login/begin", nil)
	local.RemoteAddr = "127.0.0.1:42000"
	local.Header.Set("Origin", "http://localhost:8787")
	context, reason := passkeyRequestContext(local, true)
	if reason != "" || context.RPID != "localhost" || context.Origin != "http://localhost:8787" {
		t.Fatalf("local context=%+v reason=%q", context, reason)
	}

	ip := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/auth/passkey/login/begin", nil)
	ip.RemoteAddr = "127.0.0.1:42000"
	ip.Header.Set("Origin", "http://127.0.0.1:8787")
	if _, reason := passkeyRequestContext(ip, true); !strings.Contains(reason, "IP addresses") {
		t.Fatalf("IP reason=%q", reason)
	}

	https := httptest.NewRequest(http.MethodPost, "https://remote.example.test/api/v1/auth/passkey/login/begin", nil)
	https.RemoteAddr = "203.0.113.8:42000"
	https.Header.Set("Origin", "https://remote.example.test")
	context, reason = passkeyRequestContext(https, true)
	if reason != "" || context.RPID != "remote.example.test" {
		t.Fatalf("HTTPS context=%+v reason=%q", context, reason)
	}
	https.Header.Set("Origin", "https://evil.example.test")
	if _, reason := passkeyRequestContext(https, true); !strings.Contains(reason, "exactly match") {
		t.Fatalf("wrong origin reason=%q", reason)
	}

	insecureRemote := httptest.NewRequest(http.MethodPost, "http://remote.example.test/api/v1/auth/passkey/login/begin", nil)
	insecureRemote.RemoteAddr = "203.0.113.8:42000"
	insecureRemote.Header.Set("Origin", "http://remote.example.test")
	if _, reason := passkeyRequestContext(insecureRemote, true); !strings.Contains(reason, "HTTPS") {
		t.Fatalf("insecure remote reason=%q", reason)
	}
}

func TestDecodePasskeyCredentialIDRequiresMatchingCanonicalEnvelope(t *testing.T) {
	raw := []byte("credential-id")
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	decoded, err := decodePasskeyCredentialID(encoded, encoded, "public-key")
	if err != nil || string(decoded) != string(raw) {
		t.Fatalf("decoded=%q err=%v", decoded, err)
	}
	if _, err := decodePasskeyCredentialID(encoded, base64.RawURLEncoding.EncodeToString([]byte("other")), "public-key"); err == nil {
		t.Fatal("mismatched raw ID was accepted")
	}
	if _, err := decodePasskeyCredentialID(encoded+"=", encoded+"=", "public-key"); err == nil {
		t.Fatal("padded encoding was accepted")
	}
}

func TestPasswordReauthenticationRequiresSessionOriginTransportAndMarksRecent(t *testing.T) {
	manager := &fakeIdentity{enabled: true, token: "authenticated-session"}
	audits := make([]string, 0)
	audit := func(_ *http.Request, action, _ string, outcome string, _ map[string]any) {
		audits = append(audits, action+":"+outcome)
	}
	request := func(target, origin, remote, password string, authenticated bool) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"password": password})
		r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(string(body)))
		r.RemoteAddr = remote
		r.Header.Set("Origin", origin)
		if authenticated {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
		}
		w := httptest.NewRecorder()
		reauthenticateWithPassword(w, r, manager, audit)
		return w
	}
	if got := request("http://localhost:8787/api/v1/auth/reauth/password", "http://localhost:8787", "127.0.0.1:1", "correct horse battery staple", false); got.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request("http://localhost:8787/api/v1/auth/reauth/password", "http://evil.example", "127.0.0.1:1", "correct horse battery staple", true); got.Code != http.StatusForbidden {
		t.Fatalf("origin status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request("http://remote.example/api/v1/auth/reauth/password", "http://remote.example", "192.0.2.10:1", "correct horse battery staple", true); got.Code != http.StatusUpgradeRequired {
		t.Fatalf("transport status=%d body=%s", got.Code, got.Body.String())
	}
	if got := request("http://localhost:8787/api/v1/auth/reauth/password", "http://localhost:8787", "127.0.0.1:1", "wrong password", true); got.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password status=%d body=%s", got.Code, got.Body.String())
	}
	verified := request("http://localhost:8787/api/v1/auth/reauth/password", "http://localhost:8787", "127.0.0.1:1", "correct horse battery staple", true)
	if verified.Code != http.StatusOK || verified.Header().Get("Cache-Control") != "no-store" || !strings.Contains(verified.Body.String(), `"recent":true`) ||
		!strings.Contains(verified.Body.String(), `"method":"password"`) {
		t.Fatalf("verified status=%d headers=%v body=%s", verified.Code, verified.Header(), verified.Body.String())
	}
	if strings.Join(audits, ",") != "auth.reauthenticate_password:denied,auth.reauthenticate_password:success" {
		t.Fatalf("audits=%v", audits)
	}
}

func TestPasskeyReauthenticationBindsSessionOriginSourceAndUpdatesCounter(t *testing.T) {
	database := recoveryTestStore(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKeyDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	credentialID := []byte("reauthentication-credential")
	userHandle, err := database.PasskeyUserHandle(context.Background(), "owner")
	if err != nil {
		t.Fatal(err)
	}
	created, err := database.CreateOwnerPasskey(context.Background(), store.PasskeyCredential{
		Name: "Security key", RPID: "localhost", CredentialID: credentialID,
		PublicKeyDER: publicKeyDER, Algorithm: passkey.AlgorithmEdDSA,
	})
	if err != nil {
		t.Fatal(err)
	}
	manager := &fakeIdentity{enabled: true, token: "authenticated-session", sessions: []identity.SessionInfo{{ID: "login-current", Current: true}}}
	challenges := passkey.NewChallengeStore()
	beginRequest := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/v1/auth/reauth/passkey/begin", nil)
	beginRequest.RemoteAddr = "127.0.0.1:42000"
	beginRequest.Header.Set("Origin", "http://localhost:8787")
	beginRequest.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	beginRecorder := httptest.NewRecorder()
	beginPasskeyReauthentication(beginRecorder, beginRequest, manager, database, challenges)
	var beginPayload struct {
		PublicKey struct {
			Challenge        string `json:"challenge"`
			RPID             string `json:"rpId"`
			AllowCredentials []struct {
				ID string `json:"id"`
			} `json:"allowCredentials"`
		} `json:"publicKey"`
	}
	if beginRecorder.Code != http.StatusOK || json.Unmarshal(beginRecorder.Body.Bytes(), &beginPayload) != nil ||
		beginPayload.PublicKey.RPID != "localhost" || len(beginPayload.PublicKey.AllowCredentials) != 1 ||
		beginPayload.PublicKey.AllowCredentials[0].ID != base64.RawURLEncoding.EncodeToString(credentialID) {
		t.Fatalf("begin status=%d body=%s payload=%+v", beginRecorder.Code, beginRecorder.Body.String(), beginPayload)
	}
	clientData, err := json.Marshal(map[string]any{
		"type": "webauthn.get", "challenge": beginPayload.PublicKey.Challenge,
		"origin": "http://localhost:8787", "crossOrigin": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte("localhost"))
	authenticatorData := make([]byte, 37)
	copy(authenticatorData, rpHash[:])
	authenticatorData[32] = 0x05
	binary.BigEndian.PutUint32(authenticatorData[33:], 1)
	clientHash := sha256.Sum256(clientData)
	signed := append(append([]byte(nil), authenticatorData...), clientHash[:]...)
	signature := ed25519.Sign(privateKey, signed)
	encodedCredentialID := base64.RawURLEncoding.EncodeToString(credentialID)
	finishBody, err := json.Marshal(map[string]any{"credential": map[string]any{
		"id": encodedCredentialID, "rawId": encodedCredentialID, "type": "public-key",
		"response": map[string]string{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authenticatorData),
			"signature":         base64.RawURLEncoding.EncodeToString(signature),
			"userHandle":        base64.RawURLEncoding.EncodeToString(userHandle),
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	audited := ""
	finishRequest := httptest.NewRequest(http.MethodPost, "http://localhost:8787/api/v1/auth/reauth/passkey/finish", strings.NewReader(string(finishBody)))
	finishRequest.RemoteAddr = "127.0.0.1:42000"
	finishRequest.Header.Set("Origin", "http://localhost:8787")
	finishRequest.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	finishRecorder := httptest.NewRecorder()
	finishPasskeyReauthentication(finishRecorder, finishRequest, manager, database, challenges, func(_ *http.Request, action, targetID, outcome string, metadata map[string]any) {
		audited = action + ":" + targetID + ":" + outcome + ":" + metadata["method"].(string)
	})
	if finishRecorder.Code != http.StatusOK || !strings.Contains(finishRecorder.Body.String(), `"recent":true`) || !strings.Contains(finishRecorder.Body.String(), `"method":"passkey"`) {
		t.Fatalf("finish status=%d body=%s", finishRecorder.Code, finishRecorder.Body.String())
	}
	if audited != "auth.reauthenticate_passkey:"+created.ID+":success:passkey" {
		t.Fatalf("audit=%q", audited)
	}
	updated, err := database.OwnerPasskeyByCredentialID(context.Background(), credentialID)
	if err != nil || updated.SignCount != 1 || updated.LastUsedAt == nil {
		t.Fatalf("updated=%+v err=%v", updated, err)
	}
}

func TestMemberDiscoverablePasskeyLoginAndManagementStayUserScoped(t *testing.T) {
	database := recoveryTestStore(t)
	ctx := context.Background()
	owner, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	member, _ := identity.DeriveCredential("user-member-passkey", "member.passkey", "Member Passkey", "member", "member passkey password")
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKeyDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	ownerHandle, err := database.PasskeyUserHandle(ctx, owner.UserID)
	if err != nil {
		t.Fatal(err)
	}
	memberHandle, err := database.PasskeyUserHandle(ctx, member.UserID)
	if err != nil {
		t.Fatal(err)
	}
	ownerPasskey, err := database.CreateUserPasskey(ctx, owner.UserID, store.PasskeyCredential{
		Name: "Owner Security Key", RPID: "localhost", CredentialID: []byte("owner-discoverable-credential"),
		PublicKeyDER: publicKeyDER, Algorithm: passkey.AlgorithmEdDSA,
	})
	if err != nil {
		t.Fatal(err)
	}
	memberCredentialID := []byte("member-discoverable-credential")
	memberPasskey, err := database.CreateUserPasskey(ctx, member.UserID, store.PasskeyCredential{
		Name: "Member Touch ID", RPID: "localhost", CredentialID: memberCredentialID,
		PublicKeyDER: publicKeyDER, Algorithm: passkey.AlgorithmEdDSA,
	})
	if err != nil {
		t.Fatal(err)
	}
	challenges := passkey.NewChallengeStore()
	const origin = "http://localhost:8787"
	const remoteAddr = "127.0.0.1:44000"
	const clientName = "Member Safari"

	beginRequest := httptest.NewRequest(http.MethodPost, origin+"/api/v1/auth/passkey/login/begin", strings.NewReader(`{"clientName":"Member Safari"}`))
	beginRequest.RemoteAddr = remoteAddr
	beginRequest.Header.Set("Origin", origin)
	beginRecorder := httptest.NewRecorder()
	beginPasskeyLogin(beginRecorder, beginRequest, directory, database, challenges)
	var loginBegin struct {
		PublicKey struct {
			Challenge        string `json:"challenge"`
			RPID             string `json:"rpId"`
			AllowCredentials []any  `json:"allowCredentials"`
		} `json:"publicKey"`
	}
	if beginRecorder.Code != http.StatusOK || json.Unmarshal(beginRecorder.Body.Bytes(), &loginBegin) != nil ||
		loginBegin.PublicKey.RPID != "localhost" || loginBegin.PublicKey.Challenge == "" || loginBegin.PublicKey.AllowCredentials != nil {
		t.Fatalf("discoverable begin status=%d body=%s payload=%+v", beginRecorder.Code, beginRecorder.Body.String(), loginBegin)
	}
	loginBody := passkeyAssertionBody(t, loginBegin.PublicKey.Challenge, origin, "localhost", memberCredentialID, memberHandle, privateKey, 1, clientName)
	loginRequest := httptest.NewRequest(http.MethodPost, origin+"/api/v1/auth/passkey/login/finish", strings.NewReader(loginBody))
	loginRequest.RemoteAddr = remoteAddr
	loginRequest.Header.Set("Origin", origin)
	loginRecorder := httptest.NewRecorder()
	audit := ""
	finishPasskeyLogin(loginRecorder, loginRequest, directory, database, challenges, func(actorID, targetID, outcome string, _ map[string]any) {
		audit = actorID + ":" + targetID + ":" + outcome
	})
	if loginRecorder.Code != http.StatusOK {
		t.Fatalf("member login status=%d body=%s", loginRecorder.Code, loginRecorder.Body.String())
	}
	cookies := loginRecorder.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("member login cookies=%+v", cookies)
	}
	memberCookie := cookies[0]
	principal, ok := directory.Principal(memberCookie.Value)
	if !ok || principal.UserID != member.UserID || principal.Username != member.Username || principal.Role != "member" {
		t.Fatalf("member principal=%+v ok=%v", principal, ok)
	}
	if audit != member.UserID+":"+memberPasskey.ID+":success" {
		t.Fatalf("member login audit=%q", audit)
	}
	memberSessions := directory.Sessions(memberCookie.Value)
	if len(memberSessions) != 1 || memberSessions[0].UserID != member.UserID {
		t.Fatalf("member sessions=%+v", memberSessions)
	}

	reauthBeginRequest := httptest.NewRequest(http.MethodPost, origin+"/api/v1/auth/reauth/passkey/begin", nil)
	reauthBeginRequest.RemoteAddr = remoteAddr
	reauthBeginRequest.Header.Set("Origin", origin)
	reauthBeginRequest.AddCookie(memberCookie)
	reauthBeginRecorder := httptest.NewRecorder()
	beginPasskeyReauthentication(reauthBeginRecorder, reauthBeginRequest, directory, database, challenges)
	var reauthBegin struct {
		PublicKey struct {
			Challenge        string `json:"challenge"`
			AllowCredentials []struct {
				ID string `json:"id"`
			} `json:"allowCredentials"`
		} `json:"publicKey"`
	}
	if reauthBeginRecorder.Code != http.StatusOK || json.Unmarshal(reauthBeginRecorder.Body.Bytes(), &reauthBegin) != nil ||
		len(reauthBegin.PublicKey.AllowCredentials) != 1 || reauthBegin.PublicKey.AllowCredentials[0].ID != base64.RawURLEncoding.EncodeToString(memberCredentialID) {
		t.Fatalf("member reauth begin status=%d body=%s payload=%+v", reauthBeginRecorder.Code, reauthBeginRecorder.Body.String(), reauthBegin)
	}
	reauthBody := passkeyAssertionBody(t, reauthBegin.PublicKey.Challenge, origin, "localhost", memberCredentialID, memberHandle, privateKey, 2, "")
	reauthRequest := httptest.NewRequest(http.MethodPost, origin+"/api/v1/auth/reauth/passkey/finish", strings.NewReader(reauthBody))
	reauthRequest.RemoteAddr = remoteAddr
	reauthRequest.Header.Set("Origin", origin)
	reauthRequest.AddCookie(memberCookie)
	reauthRecorder := httptest.NewRecorder()
	finishPasskeyReauthentication(reauthRecorder, reauthRequest, directory, database, challenges, nil)
	if reauthRecorder.Code != http.StatusOK || !strings.Contains(reauthRecorder.Body.String(), `"method":"passkey"`) {
		t.Fatalf("member reauth status=%d body=%s", reauthRecorder.Code, reauthRecorder.Body.String())
	}

	mutationMu := &sync.Mutex{}
	management := passkeyManagementHandler(directory, database, challenges, mutationMu, func() string { return "OpenField Test" }, nil)
	listRequest := httptest.NewRequest(http.MethodGet, origin+"/api/v1/auth/passkeys", nil)
	listRequest.RemoteAddr = remoteAddr
	listRequest.AddCookie(memberCookie)
	listRecorder := httptest.NewRecorder()
	management(listRecorder, listRequest)
	var listed struct {
		Passkeys []struct {
			ID string `json:"id"`
		} `json:"passkeys"`
	}
	if listRecorder.Code != http.StatusOK || json.Unmarshal(listRecorder.Body.Bytes(), &listed) != nil || len(listed.Passkeys) != 1 || listed.Passkeys[0].ID != memberPasskey.ID {
		t.Fatalf("member passkeys status=%d body=%s payload=%+v", listRecorder.Code, listRecorder.Body.String(), listed)
	}

	registerRequest := httptest.NewRequest(http.MethodPost, origin+"/api/v1/auth/passkeys/register/begin", strings.NewReader(`{"name":"Member Phone"}`))
	registerRequest.RemoteAddr = remoteAddr
	registerRequest.Header.Set("Origin", origin)
	registerRequest.AddCookie(memberCookie)
	registerRecorder := httptest.NewRecorder()
	management(registerRecorder, registerRequest)
	var registration struct {
		PublicKey struct {
			User struct {
				ID          string `json:"id"`
				Name        string `json:"name"`
				DisplayName string `json:"displayName"`
			} `json:"user"`
		} `json:"publicKey"`
	}
	if registerRecorder.Code != http.StatusOK || json.Unmarshal(registerRecorder.Body.Bytes(), &registration) != nil ||
		registration.PublicKey.User.ID != base64.RawURLEncoding.EncodeToString(memberHandle) || registration.PublicKey.User.Name != member.Username ||
		registration.PublicKey.User.DisplayName != member.DisplayName {
		t.Fatalf("member registration status=%d body=%s payload=%+v", registerRecorder.Code, registerRecorder.Body.String(), registration)
	}

	deleteRequest := httptest.NewRequest(http.MethodDelete, origin+"/api/v1/auth/passkeys/"+ownerPasskey.ID, nil)
	deleteRequest.RemoteAddr = remoteAddr
	deleteRequest.Header.Set("Origin", origin)
	deleteRequest.AddCookie(memberCookie)
	deleteRecorder := httptest.NewRecorder()
	management(deleteRecorder, deleteRequest)
	if deleteRecorder.Code != http.StatusNotFound {
		t.Fatalf("cross-user delete status=%d body=%s", deleteRecorder.Code, deleteRecorder.Body.String())
	}
	if _, err := database.UserPasskeyByCredentialID(ctx, owner.UserID, []byte("owner-discoverable-credential")); err != nil {
		t.Fatalf("owner passkey changed by member: %v", err)
	}
	_ = ownerHandle
}

func passkeyAssertionBody(t *testing.T, challenge, origin, rpID string, credentialID, userHandle []byte,
	privateKey ed25519.PrivateKey, signCount uint32, clientName string) string {
	t.Helper()
	clientData, err := json.Marshal(map[string]any{
		"type": "webauthn.get", "challenge": challenge, "origin": origin, "crossOrigin": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte(rpID))
	authenticatorData := make([]byte, 37)
	copy(authenticatorData, rpHash[:])
	authenticatorData[32] = 0x05
	binary.BigEndian.PutUint32(authenticatorData[33:], signCount)
	clientHash := sha256.Sum256(clientData)
	signed := append(append([]byte(nil), authenticatorData...), clientHash[:]...)
	encodedCredentialID := base64.RawURLEncoding.EncodeToString(credentialID)
	payload := map[string]any{
		"credential": map[string]any{
			"id": encodedCredentialID, "rawId": encodedCredentialID, "type": "public-key",
			"response": map[string]string{
				"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
				"authenticatorData": base64.RawURLEncoding.EncodeToString(authenticatorData),
				"signature":         base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, signed)),
				"userHandle":        base64.RawURLEncoding.EncodeToString(userHandle),
			},
		},
	}
	if clientName != "" {
		payload["clientName"] = clientName
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestLocalAdminLoginCookieAndLogout(t *testing.T) {
	manager := &fakeIdentity{enabled: true, token: "random-session-token"}
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/login", strings.NewReader(`{"password":"correct horse battery staple","clientName":"Safari · macOS"}`))
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("Origin", "http://127.0.0.1")
	recorder := httptest.NewRecorder()
	loginLocalAdmin(recorder, request, manager)
	if recorder.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("login cache control=%q", recorder.Header().Get("Cache-Control"))
	}
	if manager.authSessionName != "Safari · macOS" {
		t.Fatalf("session name=%q", manager.authSessionName)
	}
	cookies := recorder.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies = %+v", cookies)
	}
	cookie := cookies[0]
	if cookie.Name != sessionCookieName || cookie.Value != manager.token || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.Secure {
		t.Fatalf("session cookie = %+v", cookie)
	}

	authenticatedRequest := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/devices", nil)
	authenticatedRequest.AddCookie(cookie)
	if !consoleAuthenticated(manager, authenticatedRequest) {
		t.Fatal("valid session cookie was rejected")
	}

	logoutRequest := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/logout", nil)
	logoutRequest.Header.Set("Origin", "http://127.0.0.1")
	logoutRequest.AddCookie(cookie)
	logoutRecorder := httptest.NewRecorder()
	logoutLocalAdmin(logoutRecorder, logoutRequest, manager)
	if logoutRecorder.Code != http.StatusNoContent || manager.revoked != manager.token {
		t.Fatalf("logout status=%d revoked=%q", logoutRecorder.Code, manager.revoked)
	}
	cleared := logoutRecorder.Result().Cookies()
	if len(cleared) != 1 || cleared[0].MaxAge != -1 {
		t.Fatalf("cleared cookie = %+v", cleared)
	}
}

func TestLogoutRevokesOnlyTheCurrentLoginAndItsBoundRemoteConnections(t *testing.T) {
	manager, err := identity.New("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	verify := func() (bool, error) { return true, nil }
	current, _, err := manager.AuthenticateExternal("127.0.0.1:11001", "Current browser", verify)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := manager.AuthenticateExternal("127.0.0.1:11002", "Other browser", verify)
	if err != nil {
		t.Fatal(err)
	}
	currentClosed, otherClosed := 0, 0
	if _, ok := manager.BindSession(current, func() { currentClosed++ }); !ok {
		t.Fatal("could not bind current browser remote connection")
	}
	if _, ok := manager.BindSession(other, func() { otherClosed++ }); !ok {
		t.Fatal("could not bind other browser remote connection")
	}

	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/logout", nil)
	request.Header.Set("Origin", "http://127.0.0.1")
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: current})
	recorder := httptest.NewRecorder()
	logoutLocalAdmin(recorder, request, manager)

	if recorder.Code != http.StatusNoContent || manager.Valid(current) || !manager.Valid(other) {
		t.Fatalf("logout status=%d currentValid=%v otherValid=%v", recorder.Code, manager.Valid(current), manager.Valid(other))
	}
	if currentClosed != 1 || otherClosed != 0 {
		t.Fatalf("bound remote callbacks current=%d other=%d", currentClosed, otherClosed)
	}
	sessions := manager.Sessions(other)
	if len(sessions) != 1 || !sessions[0].Current || sessions[0].Name != "Other browser" || sessions[0].RemoteConnections != 1 {
		t.Fatalf("remaining sessions=%+v", sessions)
	}
}

func TestAuthSessionRevocationScopesPreserveCurrentLogin(t *testing.T) {
	manager, err := identity.New("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	verify := func() (bool, error) { return true, nil }
	current, _, err := manager.AuthenticateExternal("127.0.0.1:12001", "Current browser", verify)
	if err != nil {
		t.Fatal(err)
	}
	firstOther, _, err := manager.AuthenticateExternal("127.0.0.1:12002", "First other browser", verify)
	if err != nil {
		t.Fatal(err)
	}
	secondOther, _, err := manager.AuthenticateExternal("127.0.0.1:12003", "Second other browser", verify)
	if err != nil {
		t.Fatal(err)
	}
	currentClosed, firstOtherClosed, secondOtherClosed := 0, 0, 0
	if _, ok := manager.BindSession(current, func() { currentClosed++ }); !ok {
		t.Fatal("could not bind current browser remote connection")
	}
	if _, ok := manager.BindSession(firstOther, func() { firstOtherClosed++ }); !ok {
		t.Fatal("could not bind first other browser remote connection")
	}
	if _, ok := manager.BindSession(secondOther, func() { secondOtherClosed++ }); !ok {
		t.Fatal("could not bind second other browser remote connection")
	}

	sessionIDs := make(map[string]string)
	for _, session := range manager.Sessions(current) {
		sessionIDs[session.Name] = session.ID
	}
	firstOtherID := sessionIDs["First other browser"]
	if firstOtherID == "" {
		t.Fatalf("sessions=%+v", manager.Sessions(current))
	}
	handler := authSessionsHandler(manager, nil, nil)
	request := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, nil)
		r.Header.Set("Origin", "http://127.0.0.1")
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: current})
		w := httptest.NewRecorder()
		handler(w, r)
		return w
	}

	one := request("/api/v1/auth/sessions/" + firstOtherID + "/revoke")
	var onePayload struct {
		Revoked        bool `json:"revoked"`
		Reauthenticate bool `json:"reauthenticate"`
	}
	if one.Code != http.StatusOK || json.Unmarshal(one.Body.Bytes(), &onePayload) != nil || !onePayload.Revoked || onePayload.Reauthenticate {
		t.Fatalf("single revoke status=%d body=%s", one.Code, one.Body.String())
	}
	if !manager.Valid(current) || manager.Valid(firstOther) || !manager.Valid(secondOther) || currentClosed != 0 || firstOtherClosed != 1 || secondOtherClosed != 0 {
		t.Fatalf("after single revoke current=%v first=%v second=%v callbacks=%d/%d/%d", manager.Valid(current), manager.Valid(firstOther), manager.Valid(secondOther), currentClosed, firstOtherClosed, secondOtherClosed)
	}
	if len(one.Result().Cookies()) != 0 {
		t.Fatalf("single other revoke unexpectedly changed current cookie: %+v", one.Result().Cookies())
	}

	allOthers := request("/api/v1/auth/sessions/revoke-others")
	var allPayload struct {
		Revoked int `json:"revoked"`
	}
	if allOthers.Code != http.StatusOK || json.Unmarshal(allOthers.Body.Bytes(), &allPayload) != nil || allPayload.Revoked != 1 {
		t.Fatalf("revoke others status=%d body=%s", allOthers.Code, allOthers.Body.String())
	}
	if !manager.Valid(current) || manager.Valid(secondOther) || currentClosed != 0 || firstOtherClosed != 1 || secondOtherClosed != 1 {
		t.Fatalf("after revoke others current=%v second=%v callbacks=%d/%d/%d", manager.Valid(current), manager.Valid(secondOther), currentClosed, firstOtherClosed, secondOtherClosed)
	}
	sessions := manager.Sessions(current)
	if len(sessions) != 1 || !sessions[0].Current || sessions[0].Name != "Current browser" || sessions[0].RemoteConnections != 1 {
		t.Fatalf("remaining sessions=%+v", sessions)
	}
}

func TestRecoveryCodeLoginCreatesNormalSessionAndConsumesCode(t *testing.T) {
	database := recoveryTestStore(t)
	codes, _, err := database.ReplaceOwnerRecoveryCodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	manager := &fakeIdentity{enabled: true, token: "recovery-session-token"}
	outcomes := make([]string, 0, 2)
	login := func(code string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/recovery", strings.NewReader(`{"code":"`+code+`","clientName":"Recovery Safari"}`))
		request.RemoteAddr = "127.0.0.1:12345"
		request.Header.Set("Origin", "http://127.0.0.1")
		recorder := httptest.NewRecorder()
		loginWithRecoveryCode(recorder, request, manager, database, func(outcome string) { outcomes = append(outcomes, outcome) })
		return recorder
	}
	first := login(codes[0])
	if first.Code != http.StatusOK || first.Header().Get("Cache-Control") != "no-store" || manager.authSessionName != "Recovery Safari" {
		t.Fatalf("first status=%d headers=%v body=%s session=%q", first.Code, first.Header(), first.Body.String(), manager.authSessionName)
	}
	cookies := first.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != sessionCookieName || cookies[0].Value != manager.token || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("recovery login cookies=%+v", cookies)
	}
	var payload struct {
		Authenticated bool   `json:"authenticated"`
		Method        string `json:"method"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &payload); err != nil || !payload.Authenticated || payload.Method != "recovery_code" {
		t.Fatalf("payload=%+v err=%v", payload, err)
	}
	second := login(codes[0])
	if second.Code != http.StatusUnauthorized || len(outcomes) != 2 || outcomes[0] != "success" || outcomes[1] != "denied" {
		t.Fatalf("second status=%d body=%s outcomes=%v", second.Code, second.Body.String(), outcomes)
	}
	status, err := database.OwnerRecoveryCodeStatus(context.Background())
	if err != nil || status.Remaining != 9 {
		t.Fatalf("status=%+v err=%v", status, err)
	}
}

func TestMemberRecoveryLoginUsesUsernameWithoutConsumingAnotherAccountsCode(t *testing.T) {
	database := recoveryTestStore(t)
	ctx := context.Background()
	owner, err := identity.DeriveOwnerCredential("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	member, err := identity.DeriveCredential("user-recovery-login", "recovery.member", "Recovery Member", "member", "member recovery password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	ownerCodes, _, err := database.ReplaceOwnerRecoveryCodes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	memberCodes, _, err := database.ReplaceUserRecoveryCodes(ctx, member.UserID)
	if err != nil {
		t.Fatal(err)
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	audits := make([]string, 0, 2)
	login := func(username, code string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"username": username, "code": code, "clientName": "Member Recovery Browser"})
		request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/auth/recovery", strings.NewReader(string(body)))
		request.RemoteAddr = "127.0.0.1:23456"
		request.Header.Set("Origin", "http://127.0.0.1")
		recorder := httptest.NewRecorder()
		loginUserWithRecoveryCode(recorder, request, directory, database, func(userID, outcome string) {
			audits = append(audits, userID+":"+outcome)
		})
		return recorder
	}
	wrongAccount := login(member.Username, ownerCodes[0])
	if wrongAccount.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-account status=%d body=%s", wrongAccount.Code, wrongAccount.Body.String())
	}
	ownerStatus, err := database.OwnerRecoveryCodeStatus(ctx)
	if err != nil || ownerStatus.Remaining != 10 {
		t.Fatalf("owner status=%+v err=%v", ownerStatus, err)
	}
	success := login(" Recovery.Member ", memberCodes[0])
	if success.Code != http.StatusOK {
		t.Fatalf("member status=%d body=%s", success.Code, success.Body.String())
	}
	cookies := success.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies=%+v", cookies)
	}
	principal, ok := directory.Principal(cookies[0].Value)
	if !ok || principal.UserID != member.UserID || principal.Role != "member" {
		t.Fatalf("principal=%+v ok=%v", principal, ok)
	}
	memberStatus, err := database.UserRecoveryCodeStatus(ctx, member.UserID)
	if err != nil || memberStatus.Remaining != 9 {
		t.Fatalf("member status=%+v err=%v", memberStatus, err)
	}
	if len(audits) != 2 || audits[0] != "unknown:denied" || audits[1] != member.UserID+":success" {
		t.Fatalf("audits=%v", audits)
	}
}

func TestRecoveryCodeManagementRequiresSessionRecentAuthenticationOriginAndTLS(t *testing.T) {
	database := recoveryTestStore(t)
	manager := &fakeIdentity{enabled: true, token: "authenticated-session"}
	audits := make([]string, 0)
	handler := authRecoveryCodesHandler(manager, database, &sync.Mutex{}, func(_ *http.Request, action, outcome string, metadata map[string]any) {
		audits = append(audits, action+":"+outcome)
		if action == "auth.recovery_codes_rotate" && outcome == "success" && metadata["count"] != 10 {
			t.Fatalf("rotation metadata=%v", metadata)
		}
	})
	request := func(method, target, body, origin, remote string, authenticated bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.RemoteAddr = remote
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if authenticated {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
		}
		w := httptest.NewRecorder()
		handler(w, r)
		return w
	}
	unauthenticated := request(http.MethodGet, "http://127.0.0.1/api/v1/auth/recovery-codes", "", "", "127.0.0.1:1", false)
	if unauthenticated.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d", unauthenticated.Code)
	}
	wrongOrigin := request(http.MethodPost, "http://127.0.0.1/api/v1/auth/recovery-codes/rotate", "", "http://evil.example", "127.0.0.1:1", true)
	if wrongOrigin.Code != http.StatusForbidden {
		t.Fatalf("origin status=%d", wrongOrigin.Code)
	}
	insecureRemote := request(http.MethodPost, "http://remote.example/api/v1/auth/recovery-codes/rotate", "", "http://remote.example", "192.0.2.10:1", true)
	if insecureRemote.Code != http.StatusUpgradeRequired {
		t.Fatalf("insecure remote status=%d", insecureRemote.Code)
	}
	withoutRecentAuthentication := request(http.MethodPost, "http://127.0.0.1/api/v1/auth/recovery-codes/rotate", "", "http://127.0.0.1", "127.0.0.1:1", true)
	if withoutRecentAuthentication.Code != http.StatusPreconditionRequired || !strings.Contains(withoutRecentAuthentication.Body.String(), "recent_authentication_required") {
		t.Fatalf("missing recent authentication status=%d body=%s", withoutRecentAuthentication.Code, withoutRecentAuthentication.Body.String())
	}
	manager.recent = identity.RecentAuthenticationInfo{Recent: true, Method: identity.AuthenticationMethodPasskey}
	rotated := request(http.MethodPost, "http://127.0.0.1/api/v1/auth/recovery-codes/rotate", "", "http://127.0.0.1", "127.0.0.1:1", true)
	var rotation struct {
		Codes         []string                 `json:"codes"`
		RecoveryCodes store.RecoveryCodeStatus `json:"recoveryCodes"`
	}
	if rotated.Code != http.StatusOK || rotated.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("rotation status=%d headers=%v body=%s", rotated.Code, rotated.Header(), rotated.Body.String())
	}
	if err := json.Unmarshal(rotated.Body.Bytes(), &rotation); err != nil || len(rotation.Codes) != 10 || rotation.RecoveryCodes.Remaining != 10 {
		t.Fatalf("rotation=%+v err=%v", rotation, err)
	}
	statusResponse := request(http.MethodGet, "http://127.0.0.1/api/v1/auth/recovery-codes", "", "", "127.0.0.1:1", true)
	if statusResponse.Code != http.StatusOK || strings.Contains(statusResponse.Body.String(), rotation.Codes[0]) {
		t.Fatalf("status=%d body=%s", statusResponse.Code, statusResponse.Body.String())
	}
	revoked := request(http.MethodDelete, "http://127.0.0.1/api/v1/auth/recovery-codes", "", "http://127.0.0.1", "127.0.0.1:1", true)
	if revoked.Code != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", revoked.Code, revoked.Body.String())
	}
	status, err := database.OwnerRecoveryCodeStatus(context.Background())
	if err != nil || status.Configured || status.Remaining != 0 {
		t.Fatalf("revoked status=%+v err=%v", status, err)
	}
	wantAudits := []string{"auth.recovery_codes_rotate:denied", "auth.recovery_codes_rotate:success", "auth.recovery_codes_revoke:success"}
	if strings.Join(audits, ",") != strings.Join(wantAudits, ",") {
		t.Fatalf("audits=%v", audits)
	}
}

func TestRecoveryCodeRemoteLoginRequiresTLSAndSameOrigin(t *testing.T) {
	database := recoveryTestStore(t)
	manager := &fakeIdentity{enabled: true, token: "token"}
	request := httptest.NewRequest(http.MethodPost, "http://remote.example/api/v1/auth/recovery", strings.NewReader(`{"code":"OFR-INVALID","clientName":"Browser"}`))
	request.RemoteAddr = "192.0.2.10:1234"
	request.Header.Set("Origin", "http://remote.example")
	recorder := httptest.NewRecorder()
	loginWithRecoveryCode(recorder, request, manager, database)
	if recorder.Code != http.StatusUpgradeRequired || manager.authCalls != 0 {
		t.Fatalf("remote status=%d authCalls=%d", recorder.Code, manager.authCalls)
	}

	request = httptest.NewRequest(http.MethodPost, "https://remote.example/api/v1/auth/recovery", strings.NewReader(`{"code":"OFR-INVALID","clientName":"Browser"}`))
	request.RemoteAddr = "192.0.2.10:1234"
	request.Header.Set("Origin", "https://evil.example")
	recorder = httptest.NewRecorder()
	loginWithRecoveryCode(recorder, request, manager, database)
	if recorder.Code != http.StatusForbidden || manager.authCalls != 0 {
		t.Fatalf("origin status=%d authCalls=%d", recorder.Code, manager.authCalls)
	}
}

func recoveryTestStore(t *testing.T) *store.Store {
	t.Helper()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	credential, err := identity.DeriveOwnerCredential("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err := database.CreateOwner(context.Background(), credential); err != nil {
		t.Fatal(err)
	}
	return database
}

func TestLoginRequiresTLSOutsideLoopback(t *testing.T) {
	manager := &fakeIdentity{enabled: true, token: "token"}
	request := httptest.NewRequest(http.MethodPost, "http://remote.example/api/v1/auth/login", strings.NewReader(`{"password":"correct horse battery staple"}`))
	request.RemoteAddr = "192.0.2.20:12345"
	request.Header.Set("Origin", "http://remote.example")
	recorder := httptest.NewRecorder()
	loginLocalAdmin(recorder, request, manager)
	if recorder.Code != http.StatusUpgradeRequired || manager.authCalls != 0 {
		t.Fatalf("status=%d authCalls=%d", recorder.Code, manager.authCalls)
	}
}

func TestLoginRejectsOriginAndRateLimit(t *testing.T) {
	manager := &fakeIdentity{enabled: true, token: "token"}
	request := httptest.NewRequest(http.MethodPost, "https://remote.example/api/v1/auth/login", strings.NewReader(`{"password":"correct horse battery staple"}`))
	request.RemoteAddr = "192.0.2.20:12345"
	request.Header.Set("Origin", "https://attacker.example")
	recorder := httptest.NewRecorder()
	loginLocalAdmin(recorder, request, manager)
	if recorder.Code != http.StatusForbidden || manager.authCalls != 0 {
		t.Fatalf("origin status=%d authCalls=%d", recorder.Code, manager.authCalls)
	}

	manager.authError = identity.ErrRateLimited
	request = httptest.NewRequest(http.MethodPost, "https://remote.example/api/v1/auth/login", strings.NewReader(`{"password":"wrong password"}`))
	request.RemoteAddr = "192.0.2.20:12345"
	request.Header.Set("Origin", "https://remote.example")
	request.Header.Set("X-Forwarded-Proto", "https")
	recorder = httptest.NewRecorder()
	loginLocalAdmin(recorder, request, manager)
	if recorder.Code != http.StatusTooManyRequests || recorder.Header().Get("Retry-After") != "300" {
		t.Fatalf("rate limit status=%d headers=%v", recorder.Code, recorder.Header())
	}
}

func TestRequireConsoleAuth(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/devices", nil)
	recorder := httptest.NewRecorder()
	if !requireConsoleAuth(&fakeIdentity{}, recorder, request) {
		t.Fatal("disabled development authentication should allow the request")
	}
	manager := &fakeIdentity{enabled: true, token: "token"}
	if requireConsoleAuth(manager, recorder, request) {
		t.Fatal("missing session cookie should be rejected")
	}
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", recorder.Code)
	}
}

func TestAuthSessionsListRenameAndRevoke(t *testing.T) {
	now := time.Date(2026, 7, 19, 3, 0, 0, 0, time.UTC)
	manager := &fakeIdentity{enabled: true, token: "token", sessions: []identity.SessionInfo{
		{ID: "login-current", Name: "当前浏览器", RemoteIP: "127.0.0.1", Current: true, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)},
		{ID: "login-other", Name: "办公室浏览器", RemoteIP: "192.0.2.20", CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)},
	}}
	scopes := nativeauthscope.NewStore()
	if err := scopes.RegisterSessionIntent(manager.token, "login-other", "terminal",
		nativeauthscope.Intent{Version: nativeauthscope.IntentVersion, DeviceID: "studio-mac"}, "192.0.2.20", time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	type auditEntry struct{ action, target, outcome string }
	audits := make([]auditEntry, 0)
	handler := authSessionsHandler(manager, scopes, func(_ *http.Request, action, target, outcome string, _ map[string]any) {
		audits = append(audits, auditEntry{action: action, target: target, outcome: outcome})
	})
	request := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(body))
		r.Header.Set("Origin", "http://127.0.0.1")
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
		w := httptest.NewRecorder()
		handler(w, r)
		return w
	}

	listed := request(http.MethodGet, "/api/v1/auth/sessions", "")
	var payload struct {
		Sessions []authSessionView `json:"sessions"`
	}
	if listed.Code != http.StatusOK || json.Unmarshal(listed.Body.Bytes(), &payload) != nil || len(payload.Sessions) != 2 {
		t.Fatalf("list status=%d body=%s", listed.Code, listed.Body.String())
	}
	if listed.Header().Get("Cache-Control") != "no-store" || strings.Contains(listed.Body.String(), manager.token) {
		t.Fatalf("unsafe session list headers=%v body=%s", listed.Header(), listed.Body.String())
	}
	if payload.Sessions[0].NativeScope != nil || payload.Sessions[1].NativeScope == nil ||
		payload.Sessions[1].NativeScope.Version != nativeauthscope.SessionSummaryVersion || payload.Sessions[1].NativeScope.Operation != "terminal" ||
		strings.Contains(listed.Body.String(), "studio-mac") || strings.Contains(listed.Body.String(), "intent") {
		t.Fatalf("native scope projection=%+v body=%s", payload.Sessions, listed.Body.String())
	}
	emptyName := request(http.MethodPost, "/api/v1/auth/sessions/login-other/rename", `{"name":"  "}`)
	if emptyName.Code != http.StatusBadRequest || manager.sessions[1].Name != "办公室浏览器" {
		t.Fatalf("empty rename status=%d sessions=%+v", emptyName.Code, manager.sessions)
	}
	renamed := request(http.MethodPost, "/api/v1/auth/sessions/login-other/rename", `{"name":"支持电脑"}`)
	if renamed.Code != http.StatusOK || manager.sessions[1].Name != "支持电脑" {
		t.Fatalf("rename status=%d sessions=%+v", renamed.Code, manager.sessions)
	}
	revokedOthers := request(http.MethodPost, "/api/v1/auth/sessions/revoke-others", "")
	if revokedOthers.Code != http.StatusOK || len(manager.sessions) != 1 || !manager.sessions[0].Current {
		t.Fatalf("revoke others status=%d sessions=%+v", revokedOthers.Code, manager.sessions)
	}
	if _, ok := scopes.SummaryForSession("login-other"); ok {
		t.Fatal("revoke others retained native session scope")
	}
	revokedCurrent := request(http.MethodPost, "/api/v1/auth/sessions/login-current/revoke", "")
	cookies := revokedCurrent.Result().Cookies()
	if revokedCurrent.Code != http.StatusOK || len(manager.sessions) != 0 || len(cookies) != 1 || cookies[0].MaxAge != -1 {
		t.Fatalf("revoke current status=%d sessions=%+v cookies=%+v", revokedCurrent.Code, manager.sessions, cookies)
	}
	if len(audits) != 4 || audits[0].action != "auth.session_rename" || audits[0].outcome != "denied" ||
		audits[1].action != "auth.session_rename" || audits[2].action != "auth.sessions_revoke_others" || audits[3].action != "auth.session_revoke" {
		t.Fatalf("audits=%+v", audits)
	}
}

func TestAuthSessionsRejectsCrossOriginWrite(t *testing.T) {
	manager := &fakeIdentity{enabled: true, token: "token", sessions: []identity.SessionInfo{{ID: "login-current", Current: true}}}
	handler := authSessionsHandler(manager, nil, nil)
	r := httptest.NewRequest(http.MethodPost, "https://remote.example/api/v1/auth/sessions/login-current/revoke", nil)
	r.Header.Set("Origin", "https://attacker.example")
	r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: manager.token})
	w := httptest.NewRecorder()
	handler(w, r)
	if w.Code != http.StatusForbidden || len(manager.sessions) != 1 {
		t.Fatalf("status=%d sessions=%+v", w.Code, manager.sessions)
	}
}

func TestAuthSessionsCannotMutateAnotherUsersSession(t *testing.T) {
	owner, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	member, _ := identity.DeriveCredential("user-session-member", "session.member", "Session Member", "member", "member session password")
	directory, err := identity.NewDirectory([]identity.Credential{owner, member})
	if err != nil {
		t.Fatal(err)
	}
	ownerToken, _, err := directory.Authenticate("correct horse battery staple", "192.0.2.10", "Owner")
	if err != nil {
		t.Fatal(err)
	}
	memberToken, _, err := directory.AuthenticateUser(member.Username, "member session password", "192.0.2.11", "Member")
	if err != nil {
		t.Fatal(err)
	}
	memberSessions := directory.Sessions(memberToken)
	if len(memberSessions) != 1 {
		t.Fatalf("member sessions=%+v", memberSessions)
	}
	handler := authSessionsHandler(directory, nil, nil)
	request := func(token, method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(body))
		r.Header.Set("Origin", "http://127.0.0.1")
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		w := httptest.NewRecorder()
		handler(w, r)
		return w
	}
	sessionID := memberSessions[0].ID
	if response := request(ownerToken, http.MethodPost, "/api/v1/auth/sessions/"+sessionID+"/rename", `{"name":"Cross-account"}`); response.Code != http.StatusNotFound {
		t.Fatalf("cross-account rename status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(ownerToken, http.MethodPost, "/api/v1/auth/sessions/"+sessionID+"/revoke", ""); response.Code != http.StatusNotFound {
		t.Fatalf("cross-account revoke status=%d body=%s", response.Code, response.Body.String())
	}
	if !directory.Valid(memberToken) {
		t.Fatal("cross-account session request revoked the member")
	}
	if response := request(memberToken, http.MethodPost, "/api/v1/auth/sessions/"+sessionID+"/rename", `{"name":"Member Browser"}`); response.Code != http.StatusOK {
		t.Fatalf("own rename status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestRequireConsoleRoleRejectsAuthenticatedMember(t *testing.T) {
	member, _ := identity.DeriveCredential("user-role-check", "role.check", "Role Check", "member", "member role check password")
	directory, err := identity.NewDirectory([]identity.Credential{member})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := directory.AuthenticateUser(member.Username, "member role check password", "192.0.2.12", "Member")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/audit", nil)
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	recorder := httptest.NewRecorder()
	if _, allowed := requireConsoleRole(directory, recorder, request, "owner", "admin"); allowed || recorder.Code != http.StatusForbidden {
		t.Fatalf("allowed=%v status=%d body=%s", allowed, recorder.Code, recorder.Body.String())
	}
}

func TestAuditHandlerReturnsGlobalOrRedactedScopedViewsByRole(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	owner, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	admin, _ := identity.DeriveCredential("user-audit-admin", "audit.admin", "Audit Admin", "admin", "audit admin password")
	member, _ := identity.DeriveCredential("user-audit-handler-member", "audit.handler.member", "Audit Member", "member", "audit handler member password")
	auditor, _ := identity.DeriveCredential("user-audit-handler-viewer", "audit.handler.viewer", "Audit Viewer", "auditor", "audit handler viewer password")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	for _, credential := range []identity.Credential{admin, member, auditor} {
		if _, err := database.CreateUser(ctx, credential, false); err != nil {
			t.Fatal(err)
		}
	}
	device := store.Device{ID: "audit-handler-device", Name: "Audit Handler Device", PublicKey: []byte("audit-handler-device-key")}
	if _, err := database.AuthorizeDevice(ctx, device, "", true); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserDeviceAccess(ctx, member.UserID, device.ID, store.AccessControl, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserDeviceAccess(ctx, auditor.UserID, device.ID, store.AccessView, owner.UserID); err != nil {
		t.Fatal(err)
	}
	for _, event := range []store.AuditEvent{
		{ActorType: "user", ActorID: member.UserID, Action: "member.account", TargetType: "account", TargetID: member.UserID, Outcome: "success", RemoteIP: "203.0.113.10", Metadata: map[string]any{"method": "password"}},
		{ActorType: "viewer", ActorID: "viewer-other-user", Action: "shared.device.session", TargetType: "device", TargetID: device.ID, Outcome: "success", RemoteIP: "203.0.113.11", Metadata: map[string]any{"sessionId": "sensitive-session"}},
		{ActorType: "user", ActorID: auditor.UserID, Action: "auditor.account", TargetType: "account", TargetID: auditor.UserID, Outcome: "success", RemoteIP: "203.0.113.12", Metadata: map[string]any{"method": "recovery"}},
		{ActorType: "user", ActorID: admin.UserID, Action: "global.only", TargetType: "enrollment_token", TargetID: "enroll-private", Outcome: "success", RemoteIP: "203.0.113.13", Metadata: map[string]any{"secretLabel": "internal"}},
	} {
		if err := database.RecordAudit(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	directory, err := identity.NewDirectory([]identity.Credential{owner, admin, member, auditor})
	if err != nil {
		t.Fatal(err)
	}
	authenticate := func(credential identity.Credential, password string) string {
		token, _, err := directory.AuthenticateUser(credential.Username, password, "192.0.2.44", "Audit test")
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	adminToken := authenticate(admin, "audit admin password")
	memberToken := authenticate(member, "audit handler member password")
	auditorToken := authenticate(auditor, "audit handler viewer password")
	handler := auditHandler(directory, database)
	type responsePayload struct {
		Events []store.AuditEvent `json:"events"`
		Scope  struct {
			Mode     string `json:"mode"`
			Redacted bool   `json:"redacted"`
		} `json:"scope"`
	}
	request := func(token string) (*httptest.ResponseRecorder, responsePayload) {
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/audit?limit=100", nil)
		if token != "" {
			r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
		}
		w := httptest.NewRecorder()
		handler(w, r)
		var payload responsePayload
		_ = json.Unmarshal(w.Body.Bytes(), &payload)
		return w, payload
	}
	if response, _ := request(""); response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d body=%s", response.Code, response.Body.String())
	}
	adminResponse, adminPayload := request(adminToken)
	if adminResponse.Code != http.StatusOK || adminPayload.Scope.Mode != "global" || adminPayload.Scope.Redacted || len(adminPayload.Events) != 4 {
		t.Fatalf("admin status=%d payload=%+v body=%s", adminResponse.Code, adminPayload, adminResponse.Body.String())
	}
	if adminPayload.Events[0].RemoteIP == "" || adminPayload.Events[0].Metadata == nil {
		t.Fatalf("global audit was unexpectedly redacted: %+v", adminPayload.Events)
	}
	assertScoped := func(name, token, ownAction string) {
		t.Helper()
		response, payload := request(token)
		if response.Code != http.StatusOK || payload.Scope.Mode != "scoped" || !payload.Scope.Redacted {
			t.Fatalf("%s status=%d payload=%+v body=%s", name, response.Code, payload, response.Body.String())
		}
		actions := make(map[string]store.AuditEvent, len(payload.Events))
		for _, event := range payload.Events {
			actions[event.Action] = event
			if event.RemoteIP != "" || event.Metadata != nil {
				t.Fatalf("%s scoped event leaked details: %+v", name, event)
			}
		}
		if _, ok := actions[ownAction]; !ok {
			t.Fatalf("%s missing own action %q: %+v", name, ownAction, payload.Events)
		}
		if event, ok := actions["shared.device.session"]; !ok || event.ActorID != "" {
			t.Fatalf("%s missing or exposed shared session: %+v", name, event)
		}
		if _, ok := actions["global.only"]; ok {
			t.Fatalf("%s received global-only event: %+v", name, payload.Events)
		}
	}
	assertScoped("member", memberToken, "member.account")
	assertScoped("auditor", auditorToken, "auditor.account")
}

func TestViewerConnectionClosesWhenLoginSessionIsRevoked(t *testing.T) {
	manager, err := identity.New("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := manager.Authenticate("correct horse battery staple", "127.0.0.1:1000", "Studio Safari")
	if err != nil {
		t.Fatal(err)
	}
	serverRaw, clientRaw := net.Pipe()
	defer clientRaw.Close()
	conn := protocol.NewConn(serverRaw, nil, false, false)
	relay := &testViewerRelay{accountStarted: make(chan struct{}), blockAccount: true}
	done := make(chan error, 1)
	go func() {
		done <- serveViewerConnection(manager, relay, conn, "127.0.0.1:1000", token)
	}()
	select {
	case <-relay.accountStarted:
	case <-time.After(time.Second):
		t.Fatal("account Viewer route did not start")
	}
	manager.Revoke(token)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("revoked login session left Viewer connection open")
		}
	case <-time.After(time.Second):
		t.Fatal("revoked login session did not close Viewer connection")
	}
}

func TestViewerConnectionKeepsGuestAndDevelopmentRoutesUnbound(t *testing.T) {
	sentinelGuest := errors.New("guest route")
	serverRaw, clientRaw := net.Pipe()
	defer serverRaw.Close()
	defer clientRaw.Close()
	conn := protocol.NewConn(serverRaw, nil, false, false)
	manager := &fakeIdentity{enabled: true, token: "valid-token"}
	relay := &testViewerRelay{guestStarted: make(chan struct{}), guestErr: sentinelGuest}
	if err := serveViewerConnection(manager, relay, conn, "127.0.0.1:1000", "stale-token"); !errors.Is(err, sentinelGuest) {
		t.Fatalf("stale account cookie route error=%v", err)
	}
	select {
	case <-relay.guestStarted:
	default:
		t.Fatal("stale account cookie did not use isolated guest route")
	}

	sentinelAccount := errors.New("development account route")
	relay = &testViewerRelay{accountStarted: make(chan struct{}), accountErr: sentinelAccount}
	manager.enabled = false
	if err := serveViewerConnection(manager, relay, conn, "127.0.0.1:1000", ""); !errors.Is(err, sentinelAccount) {
		t.Fatalf("development Viewer route error=%v", err)
	}
	select {
	case <-relay.accountStarted:
	default:
		t.Fatal("authentication-disabled development mode did not use account Viewer route")
	}
}

func TestViewerConnectionFailsClosedWhenSessionIsRevokedDuringBinding(t *testing.T) {
	serverRaw, clientRaw := net.Pipe()
	defer serverRaw.Close()
	defer clientRaw.Close()
	conn := protocol.NewConn(serverRaw, nil, false, false)
	manager := &fakeIdentity{enabled: true, token: "valid-token", bindDenied: true}
	relay := &testViewerRelay{accountStarted: make(chan struct{}), guestStarted: make(chan struct{})}
	err := serveViewerConnection(manager, relay, conn, "127.0.0.1:1000", manager.token)
	if !errors.Is(err, identity.ErrInvalidCredentials) {
		t.Fatalf("binding race error=%v", err)
	}
	select {
	case <-relay.accountStarted:
		t.Fatal("revoked session reached account Viewer route")
	case <-relay.guestStarted:
		t.Fatal("revoked authenticated session fell back to guest route")
	default:
	}
}

func TestParseICEServers(t *testing.T) {
	servers, err := parseICEServers(`[
		{"urls":["stun:stun.example.com:3478"]},
		{"urls":["turn:turn.example.com:3478?transport=udp","turns:turn.example.com:5349"],"username":"temporary-user","credential":"temporary-password"}
	]`)
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 2 || len(servers[1].URLs) != 2 || servers[1].Credential != "temporary-password" {
		t.Fatalf("servers=%+v", servers)
	}
	if servers, err := parseICEServers("  "); err != nil || servers != nil {
		t.Fatalf("empty config servers=%+v err=%v", servers, err)
	}
	invalid := []string{
		`[{"urls":["https://not-ice.example"]}]`,
		`[{"urls":[]}]`,
		`[{"urls":["stun:"]}]`,
		`[{"urls":["stun:example.com"],"unknown":true}]`,
		`[{"urls":["stun:example.com"]}] {}`,
	}
	for _, raw := range invalid {
		if _, err := parseICEServers(raw); err == nil {
			t.Fatalf("invalid ICE config accepted: %s", raw)
		}
	}
}

func TestParseTURNCredentialTTL(t *testing.T) {
	if got, err := parseTURNCredentialTTL(""); err != nil || got != 10*time.Minute {
		t.Fatalf("default TTL=%s err=%v", got, err)
	}
	if got, err := parseTURNCredentialTTL(" 45m "); err != nil || got != 45*time.Minute {
		t.Fatalf("configured TTL=%s err=%v", got, err)
	}
	for _, raw := range []string{"not-a-duration", "1m", "25h", "-10m"} {
		if _, err := parseTURNCredentialTTL(raw); err == nil {
			t.Fatalf("invalid TURN credential TTL accepted: %q", raw)
		}
	}
}

func TestConfigureSessionICEFailsClosed(t *testing.T) {
	turn := []protocol.ICEServer{{URLs: []string{"turn:turn.example.test:3478"}}}
	secret := "0123456789abcdef0123456789abcdef"
	provider, ttl, err := configureSessionICE(turn, secret, "", "15m")
	if err != nil || provider == nil || ttl != 15*time.Minute {
		t.Fatalf("dynamic ICE provider=%v ttl=%s err=%v", provider, ttl, err)
	}
	runtime, err := configuredRelayRuntime(provider)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 29, 5, 0, 0, 0, time.UTC)
	rawEndpoint := "viewer\x00private-viewer\x00private-session\x00private-negotiation"
	issued, expiresAt := runtime.ForEndpoint(rawEndpoint, now)
	if len(issued) != 1 || expiresAt != now.Add(15*time.Minute).Unix() ||
		strings.Contains(issued[0].Username, "private") || strings.Contains(issued[0].Credential, "private") {
		t.Fatalf("SDK relay runtime issued=%+v expiry=%d", issued, expiresAt)
	}
	if provider, ttl, err := configureSessionICE(turn, "", "", ""); err != nil || provider != nil || ttl != 0 {
		t.Fatalf("static ICE provider=%v ttl=%s err=%v", provider, ttl, err)
	}
	bundlePath := filepath.Join(t.TempDir(), "turn-secrets.json")
	bundle, err := turnauth.NewSecretBundle(15 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := turnauth.WriteSecretBundleExclusive(bundlePath, bundle); err != nil {
		t.Fatal(err)
	}
	if provider, ttl, err := configureSessionICE(turn, "", bundlePath, "15m"); err != nil || provider == nil || ttl != 15*time.Minute {
		t.Fatalf("bundle ICE provider=%v ttl=%s err=%v", provider, ttl, err)
	}
	if _, _, err := configureSessionICE(turn, "", bundlePath, "10m"); err == nil {
		t.Fatal("bundle/config TTL mismatch was accepted")
	}
	if _, _, err := configureSessionICE(turn, secret, bundlePath, "15m"); err == nil {
		t.Fatal("legacy and bundle TURN sources were accepted together")
	}
	invalid := []struct {
		name, secret, ttl string
		servers           []protocol.ICEServer
	}{
		{"ttl without secret", "", "10m", turn},
		{"short secret", "short", "10m", turn},
		{"invalid ttl", secret, "1m", turn},
		{"no TURN URL", secret, "10m", []protocol.ICEServer{{URLs: []string{"stun:stun.example.test:3478"}}}},
		{"static TURN credential", secret, "10m", []protocol.ICEServer{{URLs: []string{"turn:turn.example.test:3478"}, Credential: "static"}}},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			if _, _, err := configureSessionICE(test.servers, test.secret, "", test.ttl); err == nil {
				t.Fatal("invalid dynamic ICE configuration was accepted")
			}
		})
	}
}

func TestResolveTURNSharedSecretSupportsSecretFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "turn-secret")
	secret := "0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveTURNSharedSecret("", path); err != nil || got != secret {
		t.Fatalf("secret length=%d err=%v", len(got), err)
	}
	if _, err := resolveTURNSharedSecret(secret, path); err == nil {
		t.Fatal("direct and file secret were accepted together")
	}
	if got, err := resolveTURNSharedSecret(secret, ""); err != nil || got != secret {
		t.Fatalf("direct secret length=%d err=%v", len(got), err)
	}
}

func TestResolveServerBootstrapSecretsSupportsFilesAndRejectsMixedSources(t *testing.T) {
	directory := t.TempDir()
	tokenPath := filepath.Join(directory, "enrollment-token")
	if err := os.WriteFile(tokenPath, []byte("one-time-enrollment-token\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secrets, err := resolveServerBootstrapSecrets("", tokenPath)
	if err != nil || secrets.enrollmentToken != "one-time-enrollment-token" {
		t.Fatalf("secrets=%+v err=%v", secrets, err)
	}
	if _, err := resolveServerBootstrapSecrets("inline enrollment token", tokenPath); err == nil || strings.Contains(err.Error(), "inline enrollment token") {
		t.Fatalf("mixed enrollment source err=%v", err)
	}
	inline, err := resolveServerBootstrapSecrets("inline enrollment token", "")
	if err != nil || inline.enrollmentToken != "inline enrollment token" {
		t.Fatalf("inline=%+v err=%v", inline, err)
	}
}

func TestPersistentDeviceViewExposesAuthenticatedIdentityKey(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	publicKey := []byte("persisted-ed25519-public-key")
	if _, err := database.AuthorizeDevice(context.Background(), store.Device{
		ID: "studio-mac", Name: "Studio Mac", Platform: "darwin", Version: "test", PublicKey: publicKey,
	}, "", true); err != nil {
		t.Fatal(err)
	}
	if err := database.MarkDeviceConnected(context.Background(), "studio-mac"); err != nil {
		t.Fatal(err)
	}
	views, err := persistentDeviceViews(context.Background(), database, relay.New(""))
	if err != nil {
		t.Fatal(err)
	}
	if len(views) != 1 || views[0].IdentityKey != base64.RawURLEncoding.EncodeToString(publicKey) || views[0].LastConnectedAt == nil {
		t.Fatalf("device views=%+v", views)
	}
}

func TestStoreAgentAuthorizerRotatesDeviceKeyAndPublishesContinuityChain(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	oldPublic, oldPrivate, _ := ed25519.GenerateKey(rand.Reader)
	newPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	deviceID := "server-rotation-host"
	if _, err := database.AuthorizeDevice(ctx, store.Device{ID: deviceID, Name: "Before", Platform: "darwin", Version: "old", PublicKey: oldPublic}, "", true); err != nil {
		t.Fatal(err)
	}
	oldEncoded := base64.RawURLEncoding.EncodeToString(oldPublic)
	newEncoded := base64.RawURLEncoding.EncodeToString(newPublic)
	certificate := ed25519.Sign(oldPrivate, protocol.AgentKeyRotationPayload(deviceID, oldEncoded, newEncoded))
	authorizer := &storeAgentAuthorizer{database: database, logger: slog.Default()}
	rotated, err := authorizer.AuthorizeAgent(ctx, relay.AgentIdentity{
		DeviceID: deviceID, Name: "After", Platform: "darwin", Version: "new", PublicKey: newPublic,
		PreviousPublicKey: oldPublic, KeyRotationSignature: certificate,
	})
	if err != nil || !rotated {
		t.Fatalf("rotate=%v err=%v", rotated, err)
	}
	views, err := persistentDeviceViews(ctx, database, relay.New(""))
	if err != nil || len(views) != 1 || views[0].IdentityKey != newEncoded || len(views[0].IdentityKeyRotations) != 1 {
		t.Fatalf("views=%+v err=%v", views, err)
	}
	continuity := views[0].IdentityKeyRotations[0]
	if continuity.PreviousKey != oldEncoded || continuity.PublicKey != newEncoded || continuity.Signature != base64.RawURLEncoding.EncodeToString(certificate) {
		t.Fatalf("continuity=%+v", continuity)
	}
	events, err := database.ListAudit(ctx, 1)
	if err != nil || len(events) != 1 || events[0].Action != "device.key.rotate" || events[0].Outcome != "success" || len(events[0].Metadata) != 0 {
		t.Fatalf("events=%+v err=%v", events, err)
	}

	thirdPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := authorizer.AuthorizeAgent(ctx, relay.AgentIdentity{
		DeviceID: deviceID, Name: "Tampered", Platform: "darwin", Version: "bad", PublicKey: thirdPublic,
		PreviousPublicKey: newPublic, KeyRotationSignature: certificate,
	}); !errors.Is(err, store.ErrDeviceKeyMismatch) {
		t.Fatalf("tampered rotation err=%v", err)
	}
	events, err = database.ListAudit(ctx, 2)
	denied := false
	for _, event := range events {
		denied = denied || event.Action == "device.key.rotate" && event.Outcome == "denied"
	}
	if err != nil || len(events) != 2 || !denied {
		t.Fatalf("denied events=%+v err=%v", events, err)
	}
}

func TestStoreAgentAuthorizerPreservesStableEnrollmentDenialReasons(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	authorizer := &storeAgentAuthorizer{database: database, logger: slog.Default()}
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = authorizer.AuthorizeAgent(ctx, relay.AgentIdentity{
		DeviceID: "new-host", Name: "New Host", Platform: "darwin", Version: "test", PublicKey: publicKey,
	})
	if code := relay.AgentAuthorizationCode(err); code != relay.AgentAuthorizationEnrollmentDenied || !errors.Is(err, store.ErrEnrollmentDenied) {
		t.Fatalf("enrollment err=%v code=%q", err, code)
	}
	if _, err := database.AuthorizeDevice(ctx, store.Device{
		ID: "known-host", Name: "Known Host", Platform: "darwin", Version: "test", PublicKey: publicKey,
	}, "", true); err != nil {
		t.Fatal(err)
	}
	otherKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = authorizer.AuthorizeAgent(ctx, relay.AgentIdentity{
		DeviceID: "known-host", Name: "Known Host", Platform: "darwin", Version: "test", PublicKey: otherKey,
	})
	if code := relay.AgentAuthorizationCode(err); code != relay.AgentAuthorizationKeyMismatch || !errors.Is(err, store.ErrDeviceKeyMismatch) {
		t.Fatalf("mismatch err=%v code=%q", err, code)
	}
	if revoked, err := database.RevokeDevice(ctx, "known-host"); err != nil || !revoked {
		t.Fatalf("revoke=%v err=%v", revoked, err)
	}
	_, err = authorizer.AuthorizeAgent(ctx, relay.AgentIdentity{
		DeviceID: "known-host", Name: "Known Host", Platform: "darwin", Version: "test", PublicKey: publicKey,
	})
	if code := relay.AgentAuthorizationCode(err); code != relay.AgentAuthorizationDeviceRevoked || !errors.Is(err, store.ErrDeviceRevoked) {
		t.Fatalf("revoked err=%v code=%q", err, code)
	}
}

func TestDeviceSettingsAPIUpdatesMetadataAndAuditsFieldNames(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	device := store.Device{ID: "studio-mac", Name: "Studio Mac", Platform: "darwin", Version: "test", PublicKey: []byte("public-key-one")}
	if _, err := database.AuthorizeDevice(context.Background(), device, "", true); err != nil {
		t.Fatal(err)
	}
	handler := deviceActionHandler(slog.Default(), database, relay.New(""), &fakeIdentity{})
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/devices/studio-mac/settings", strings.NewReader(`{"alias":"剪辑工作站","group":"工作室","notes":"仅限本机信任连接","favorite":true}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "http://127.0.0.1")
	recorder := httptest.NewRecorder()
	handler(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("settings status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var payload struct {
		Device persistentDeviceView `json:"device"`
	}
	if err := json.NewDecoder(recorder.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Device.Alias != "剪辑工作站" || payload.Device.Group != "工作室" || !payload.Device.Favorite || payload.Device.IdentityKey == "" {
		t.Fatalf("updated device=%+v", payload.Device)
	}
	events, err := database.ListAudit(context.Background(), 1)
	if err != nil || len(events) != 1 || events[0].Action != "device.settings.update" {
		t.Fatalf("audit=%+v err=%v", events, err)
	}
	encodedMetadata, _ := json.Marshal(events[0].Metadata)
	if strings.Contains(string(encodedMetadata), "仅限本机信任连接") || !strings.Contains(string(encodedMetadata), "favorite") {
		t.Fatalf("audit metadata=%s", encodedMetadata)
	}

	invalid := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/devices/studio-mac/settings", strings.NewReader(`{"alias":"ok","unknown":true}`))
	invalid.Header.Set("Content-Type", "application/json")
	invalidRecorder := httptest.NewRecorder()
	handler(invalidRecorder, invalid)
	if invalidRecorder.Code != http.StatusBadRequest {
		t.Fatalf("unknown settings field status=%d", invalidRecorder.Code)
	}
	crossOrigin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/devices/studio-mac/settings", strings.NewReader(`{"alias":"attacker"}`))
	crossOrigin.Header.Set("Content-Type", "application/json")
	crossOrigin.Header.Set("Origin", "https://attacker.example")
	crossOriginRecorder := httptest.NewRecorder()
	handler(crossOriginRecorder, crossOrigin)
	if crossOriginRecorder.Code != http.StatusForbidden {
		t.Fatalf("cross-origin settings status=%d", crossOriginRecorder.Code)
	}
}

func TestStoreAuthorizerAcceptsRegisteredViewerIdentity(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	created, stored, err := database.RegisterViewerIdentity(context.Background(), store.ViewerIdentity{ID: "viewer-browser-one", Name: "Browser One", PublicKey: publicKey})
	if err != nil || !created {
		t.Fatalf("register viewer=%+v created=%v err=%v", stored, created, err)
	}
	authorizer := &storeAgentAuthorizer{database: database, logger: slog.Default()}
	authorized, err := authorizer.AuthorizeViewer(context.Background(), relay.ViewerIdentity{ViewerID: stored.ID, ViewerName: "Spoofed Name", PublicKey: publicKey})
	if err != nil || authorized.ViewerName != stored.Name || authorized.KeyFingerprint != stored.KeyFingerprint {
		t.Fatalf("authorized=%+v err=%v", authorized, err)
	}
	wrongKey := append([]byte(nil), publicKey...)
	wrongKey[0] ^= 1
	if _, err := authorizer.AuthorizeViewer(context.Background(), relay.ViewerIdentity{ViewerID: stored.ID, PublicKey: wrongKey}); !errors.Is(err, store.ErrViewerKeyMismatch) {
		t.Fatalf("wrong viewer key err=%v", err)
	}
	view := newViewerIdentityView(stored)
	if view.PublicKey != base64.RawURLEncoding.EncodeToString(publicKey) || view.KeyFingerprint == "" {
		t.Fatalf("viewer view=%+v", view)
	}
}

func TestAccountViewerAuthorizationEnforcesUserScopeModeAndViewerOwnership(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	owner, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	member, _ := identity.DeriveCredential("user-viewer-member", "viewer.member", "Viewer Member", "member", "member viewer password")
	auditor, _ := identity.DeriveCredential("user-viewer-auditor", "viewer.auditor", "Viewer Auditor", "auditor", "auditor viewer password")
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	if _, err := database.CreateUser(ctx, auditor, false); err != nil {
		t.Fatal(err)
	}
	for _, device := range []store.Device{
		{ID: "viewer-granted-host", Name: "Granted Host", Platform: "darwin", Version: "test", PublicKey: []byte("granted-device-key")},
		{ID: "viewer-hidden-host", Name: "Hidden Host", Platform: "linux", Version: "test", PublicKey: []byte("hidden-device-key")},
	} {
		if _, err := database.AuthorizeDevice(ctx, device, "", true); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.SetUserDeviceAccess(ctx, member.UserID, "viewer-granted-host", store.AccessView, "owner"); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserDeviceAccess(ctx, auditor.UserID, "viewer-granted-host", store.AccessView, "owner"); err != nil {
		t.Fatal(err)
	}
	memberKey, _, _ := ed25519.GenerateKey(rand.Reader)
	ownerKey, _, _ := ed25519.GenerateKey(rand.Reader)
	memberViewer := store.ViewerIdentity{ID: "viewer-member-browser", Name: "Member Browser", PublicKey: memberKey}
	ownerViewer := store.ViewerIdentity{ID: "viewer-owner-browser", Name: "Owner Browser", PublicKey: ownerKey}
	if created, _, err := database.RegisterViewerIdentityForUser(ctx, member.UserID, memberViewer); err != nil || !created {
		t.Fatalf("register member viewer created=%v err=%v", created, err)
	}
	if created, _, err := database.RegisterViewerIdentityForUser(ctx, owner.UserID, ownerViewer); err != nil || !created {
		t.Fatalf("register owner viewer created=%v err=%v", created, err)
	}
	request := relay.AccountViewerRequest{DeviceID: "viewer-granted-host", Mode: "watch", Viewer: relay.ViewerIdentity{ViewerID: memberViewer.ID, PublicKey: memberKey}}
	viewer, access, err := authorizeAccountViewer(ctx, database, member.UserID, request)
	if err != nil || viewer.ViewerID != memberViewer.ID || access.Access != store.AccessView || access.Source != "device" {
		t.Fatalf("watch viewer=%+v access=%+v err=%v", viewer, access, err)
	}
	request.Mode = "control"
	if _, access, err := authorizeAccountViewer(ctx, database, member.UserID, request); !errors.Is(err, store.ErrAccessDenied) || access.Access != store.AccessView {
		t.Fatalf("view-only control access=%+v err=%v", access, err)
	}
	request.Mode = "watch"
	request.Capabilities = protocol.DeviceToolCapabilities(false, false, false, false, true)
	if _, access, err := authorizeAccountViewer(ctx, database, member.UserID, request); !errors.Is(err, store.ErrAccessDenied) || access.Access != store.AccessView {
		t.Fatalf("view-only power access=%+v err=%v", access, err)
	}
	request.Capabilities = nil
	request.Mode, request.DeviceID = "watch", "viewer-hidden-host"
	if _, _, err := authorizeAccountViewer(ctx, database, member.UserID, request); !errors.Is(err, store.ErrAccessDenied) {
		t.Fatalf("hidden device err=%v", err)
	}
	request.DeviceID, request.Viewer = "viewer-granted-host", relay.ViewerIdentity{ViewerID: ownerViewer.ID, PublicKey: ownerKey}
	if _, _, err := authorizeAccountViewer(ctx, database, member.UserID, request); !errors.Is(err, store.ErrAccessDenied) {
		t.Fatalf("borrowed owner viewer err=%v", err)
	}
	request.Viewer = relay.ViewerIdentity{ViewerID: memberViewer.ID, PublicKey: memberKey}
	if _, _, err := authorizeAccountViewer(ctx, database, auditor.UserID, request); !errors.Is(err, store.ErrAccessDenied) {
		t.Fatalf("auditor remote view err=%v", err)
	}
	request.DeviceID, request.Viewer = "viewer-hidden-host", relay.ViewerIdentity{ViewerID: ownerViewer.ID, PublicKey: ownerKey}
	// The server owner cannot reach a device it neither added nor was granted.
	if _, access, err := authorizeAccountViewer(ctx, database, owner.UserID, request); !errors.Is(err, store.ErrAccessDenied) {
		t.Fatalf("owner access=%+v err=%v", access, err)
	}
}

func TestIssueOfflineAccessLeaseIsShortLivedViewerAndAccountScoped(t *testing.T) {
	ctx := context.Background()
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	member, _ := identity.DeriveCredential("user-offline-member", "offline.member", "Offline Member", "member", "offline member password")
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	deviceKey, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := database.AuthorizeDevice(ctx, store.Device{ID: "offline-host", Name: "Offline Host", PublicKey: deviceKey}, "", true); err != nil {
		t.Fatal(err)
	}
	if err := database.SetUserDeviceAccess(ctx, member.UserID, "offline-host", store.AccessView, member.UserID); err != nil {
		t.Fatal(err)
	}
	viewerKey, _, _ := ed25519.GenerateKey(rand.Reader)
	viewer := store.ViewerIdentity{ID: "viewer-offline-member", Name: "Offline Viewer", PublicKey: viewerKey}
	if _, _, err := database.RegisterViewerIdentityForUser(ctx, member.UserID, viewer); err != nil {
		t.Fatal(err)
	}
	keyDirectory := t.TempDir()
	privatePath, bundlePath := filepath.Join(keyDirectory, "private.json"), filepath.Join(keyDirectory, "bundle.json")
	now := time.Unix(1784649600, 0).UTC()
	if _, err := teampolicy.GenerateKeyPair(privatePath, bundlePath, now); err != nil {
		t.Fatal(err)
	}
	signer, _ := teampolicy.LoadSigner(privatePath)
	bundle, _ := teampolicy.ReadTrustBundle(bundlePath)
	input := offlineAccessLeaseRequest{
		DeviceID: "offline-host", ViewerID: viewer.ID,
		PublicKey: base64.RawURLEncoding.EncodeToString(viewerKey),
	}
	lease, access, err := issueOfflineAccessLease(ctx, database, member.UserID, input, signer, time.Hour, now)
	if err != nil || access.Access != store.AccessView || protocol.HasCapability(lease.Capabilities, protocol.CapabilityControl) ||
		protocol.HasCapability(lease.Capabilities, protocol.CapabilityFiles) || !protocol.HasCapability(lease.Capabilities, protocol.CapabilityScreen) {
		t.Fatalf("lease=%+v access=%+v err=%v", lease, access, err)
	}
	if err := teampolicy.VerifyOfflineAccess(lease, bundle, input.DeviceID, input.ViewerID, input.PublicKey, now.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	input.ViewerID = "viewer-borrowed-key"
	if _, _, err := issueOfflineAccessLease(ctx, database, member.UserID, input, signer, time.Hour, now); err == nil {
		t.Fatal("borrowed Viewer identity received an offline access lease")
	}
}

func TestPersistentDeviceViewsFilterMemberAndAuditorScopes(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	ctx := context.Background()
	owner, _ := identity.DeriveOwnerCredential("correct horse battery staple")
	if err := database.CreateOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	member, _ := identity.DeriveCredential("user-device-filter", "device.filter", "Device Filter", "member", "member device password")
	if _, err := database.CreateUser(ctx, member, false); err != nil {
		t.Fatal(err)
	}
	devicePrivateKeys := map[string]ed25519.PrivateKey{}
	for _, id := range []string{"filter-visible-host", "filter-hidden-host"} {
		publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		devicePrivateKeys[id] = privateKey
		if _, err := database.AuthorizeDevice(ctx, store.Device{ID: id, Name: id, Platform: "linux", Version: "test", PublicKey: publicKey}, "", true); err != nil {
			t.Fatal(err)
		}
	}
	if err := database.SetUserDeviceAccess(ctx, member.UserID, "filter-visible-host", store.AccessView, "owner"); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("member-hidden-team-policy-key"))
	acceptedAt := time.Unix(1784653200, 0).UTC()
	privateKey := devicePrivateKeys["filter-visible-host"]
	publicKey := privateKey.Public().(ed25519.PublicKey)
	ack := protocol.TeamTrustPolicyAck{Version: 2, DeviceID: "filter-visible-host", Revision: 2,
		PolicyKeyID: "ed25519-" + base64.RawURLEncoding.EncodeToString(digest[:]), PolicyExpiresAt: acceptedAt.Add(time.Hour).Unix(),
		EffectiveMaxTrustLease: "30d", EffectiveMaxSessionDuration: "1h", EffectiveCapabilities: []string{"screen"},
		State: "removed", AcceptedAt: acceptedAt.Unix()}
	if _, err := database.RecordDeviceTrustPolicyReceipt(ctx, store.DeviceTrustPolicyReceipt{
		DeviceID: "filter-visible-host", PolicyKeyID: ack.PolicyKeyID, Revision: 2,
		PolicyExpiresAt: acceptedAt.Add(time.Hour), State: "removed", EffectiveMaxTrustLease: "30d", AcceptedAt: acceptedAt,
		PolicyVersion: 2, EffectiveMaxSessionDuration: "1h", EffectiveCapabilities: []string{"screen"},
		AgentPublicKey: publicKey, AgentSignature: ed25519.Sign(privateKey, protocol.TeamTrustPolicyAckPayload(ack)),
	}); err != nil {
		t.Fatal(err)
	}
	items, err := persistentDeviceViewsForPrincipal(ctx, database, relay.New(""), identity.Principal{UserID: member.UserID, Role: "member"})
	if err != nil || len(items) != 1 || items[0].ID != "filter-visible-host" || items[0].AccountAccess != store.AccessView || len(items[0].TeamTrustPolicyKeyReceipts) != 0 {
		t.Fatalf("member devices=%+v err=%v", items, err)
	}
	// "My devices" is personal for the owner too; the admin console lists all.
	items, err = persistentDeviceViewsForPrincipal(ctx, database, relay.New(""), identity.Principal{UserID: owner.UserID, Role: "owner"})
	if err != nil || len(items) != 0 {
		t.Fatalf("owner personal devices=%+v err=%v", items, err)
	}
	items, err = persistentDeviceViews(ctx, database, relay.New(""))
	if err != nil || len(items) != 2 || items[0].AccountAccess != store.AccessControl || items[1].AccountAccess != store.AccessControl {
		t.Fatalf("admin console devices=%+v err=%v", items, err)
	}
	visibleReceipt := false
	for _, item := range items {
		visibleReceipt = visibleReceipt || item.ID == "filter-visible-host" && len(item.TeamTrustPolicyKeyReceipts) == 1
	}
	if !visibleReceipt {
		t.Fatalf("owner receipt evidence missing from devices=%+v", items)
	}
}

func TestStoreAuthorizerRecordsHostAssistancePolicy(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	authorizer := &storeAgentAuthorizer{database: database, logger: slog.Default()}
	authorizer.RecordRelayEvent(context.Background(), relay.RelayEvent{
		Action:       "assistance.policy",
		DeviceID:     "studio-mac",
		Capabilities: []string{"screen", "control"},
		Outcome:      "success",
	})
	events, err := database.ListAudit(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Action != "assistance.policy" || events[0].ActorType != "device" || events[0].ActorID != "studio-mac" || events[0].TargetID != "studio-mac" {
		t.Fatalf("policy audit=%+v", events)
	}
	capabilities, ok := events[0].Metadata["capabilities"].([]any)
	if !ok || len(capabilities) != 2 || capabilities[1] != "control" {
		t.Fatalf("policy audit metadata=%+v", events[0].Metadata)
	}
}

func TestStoreAuthorizerRecordsIdentityFreeAgentTeamPolicyReceipt(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	agentPublicKey, agentPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.AuthorizeDevice(context.Background(), store.Device{
		ID: "studio-mac", Name: "Studio Mac", Platform: "darwin", Version: "test", PublicKey: agentPublicKey,
	}, "", true); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("candidate team policy signer"))
	keyID := "ed25519-" + base64.RawURLEncoding.EncodeToString(digest[:])
	acceptedAt := time.Unix(1784653200, 0).UTC()
	ack := protocol.TeamTrustPolicyAck{Version: 2, DeviceID: "studio-mac", Revision: 7, PolicyKeyID: keyID,
		PolicyExpiresAt: acceptedAt.Add(time.Hour).Unix(), EffectiveMaxTrustLease: "7d", EffectiveMaxSessionDuration: "1h",
		EffectiveCapabilities: []string{"screen"}, State: "enforced", AcceptedAt: acceptedAt.Unix()}
	authorizer := &storeAgentAuthorizer{database: database, logger: slog.Default()}
	authorizer.RecordRelayEvent(context.Background(), relay.RelayEvent{
		Action: "device.trust_policy.ack", DeviceID: "studio-mac", Outcome: "success",
		PolicyRevision: 7, PolicyKeyID: keyID, PolicyExpiresAt: acceptedAt.Add(time.Hour).Unix(),
		PolicyState: "enforced", EffectiveMaxTrustLease: "7d", PolicyAcceptedAt: acceptedAt.Unix(),
		PolicyVersion: 2, EffectiveMaxSessionDuration: "1h", EffectiveCapabilities: []string{"screen"},
		PolicyAgentPublicKey: agentPublicKey,
		PolicyAgentSignature: ed25519.Sign(agentPrivateKey, protocol.TeamTrustPolicyAckPayload(ack)),
	})
	receipts, err := database.ListDeviceTrustPolicyReceipts(context.Background(), "studio-mac", 32)
	if err != nil || len(receipts) != 1 || receipts[0].PolicyKeyID != keyID || receipts[0].Revision != 7 || !receipts[0].AcceptedAt.Equal(acceptedAt) {
		t.Fatalf("receipts=%+v err=%v", receipts, err)
	}
	views, err := persistentDeviceViews(context.Background(), database, relay.New(""))
	if err != nil || len(views) != 1 || len(views[0].TeamTrustPolicyKeyReceipts) != 1 || views[0].TeamTrustPolicyKeyReceipts[0].PolicyKeyID != keyID {
		t.Fatalf("receipt views=%+v err=%v", views, err)
	}
	events, err := database.ListAudit(context.Background(), 1)
	if err != nil || len(events) != 1 || events[0].ActorType != "device" || events[0].ActorID != "studio-mac" ||
		events[0].Action != "device.trust_policy.ack" || events[0].Metadata["revision"] != float64(7) ||
		events[0].Metadata["state"] != "enforced" || events[0].Metadata["effectiveMaxTrustLease"] != "7d" {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	encoded, _ := json.Marshal(events[0].Metadata)
	if strings.Contains(string(encoded), "viewer") || strings.Contains(string(encoded), "signature") || strings.Contains(string(encoded), "keyId") {
		t.Fatalf("receipt metadata leaked identity material: %s", encoded)
	}
}

func TestStoreAuthorizerRecordsDeviceTrustAuthorization(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err := database.AuthorizeDevice(context.Background(), store.Device{
		ID: "studio-mac", Name: "Studio Mac", Platform: "darwin", Version: "test", PublicKey: []byte("device-key"),
	}, "", true); err != nil {
		t.Fatal(err)
	}
	authorizer := &storeAgentAuthorizer{database: database, logger: slog.Default()}
	authorizer.RecordRelayEvent(context.Background(), relay.RelayEvent{
		Action: "session.start", DeviceID: "studio-mac", SessionID: "session-trusted",
		ViewerID: "viewer-one", ViewerName: "我的浏览器", Mode: "watch",
		Authorization: protocol.AuthorizationDeviceTrust, Capabilities: protocol.AssistanceCapabilities(false), Outcome: "success",
	})
	events, err := database.ListAudit(context.Background(), 1)
	if err != nil || len(events) != 1 {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	if events[0].Metadata["authorization"] != protocol.AuthorizationDeviceTrust {
		t.Fatalf("authorization metadata=%+v", events[0].Metadata)
	}
	devices, err := database.ListDevices(context.Background())
	if err != nil || len(devices) != 1 || devices[0].LastConnectedAt == nil {
		t.Fatalf("device recent use=%+v err=%v", devices, err)
	}
}

func TestStoreAuthorizerMarksOnlySuccessfulSessionStartAsRecentUse(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err := database.AuthorizeDevice(context.Background(), store.Device{
		ID: "recent-device", Name: "Recent Device", Platform: "linux", Version: "test", PublicKey: []byte("recent-device-key"),
	}, "", true); err != nil {
		t.Fatal(err)
	}
	authorizer := &storeAgentAuthorizer{database: database, logger: slog.Default()}
	authorizer.RecordRelayEvent(context.Background(), relay.RelayEvent{Action: "session.start", DeviceID: "recent-device", Outcome: "denied"})
	authorizer.RecordRelayEvent(context.Background(), relay.RelayEvent{Action: "session.end", DeviceID: "recent-device", Outcome: "success"})
	devices, err := database.ListDevices(context.Background())
	if err != nil || len(devices) != 1 || devices[0].LastConnectedAt != nil {
		t.Fatalf("non-start event changed recent use=%+v err=%v", devices, err)
	}
	authorizer.RecordRelayEvent(context.Background(), relay.RelayEvent{Action: "session.start", DeviceID: "recent-device", Outcome: "success"})
	devices, err = database.ListDevices(context.Background())
	if err != nil || len(devices) != 1 || devices[0].LastConnectedAt == nil {
		t.Fatalf("successful start recent use=%+v err=%v", devices, err)
	}
}

func TestStoreAuthorizerRecordsGuestWithoutShareSecret(t *testing.T) {
	database, err := store.Open(filepath.Join(t.TempDir(), "openfield.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	authorizer := &storeAgentAuthorizer{database: database, logger: slog.Default()}
	authorizer.RecordRelayEvent(context.Background(), relay.RelayEvent{
		Action: "session.start", DeviceID: "studio-mac", SessionID: "session-guest",
		ViewerID: "guest-one", ViewerName: "临时协助访客", Mode: "watch", Guest: true,
		Authorization: protocol.AuthorizationAssistance, Capabilities: protocol.AssistanceCapabilities(false), Outcome: "success",
	})
	events, err := database.ListAudit(context.Background(), 1)
	if err != nil || len(events) != 1 {
		t.Fatalf("events=%+v err=%v", events, err)
	}
	if events[0].Metadata["guest"] != true || events[0].Metadata["authorization"] != protocol.AuthorizationAssistance {
		t.Fatalf("guest metadata=%+v", events[0].Metadata)
	}
	for _, forbidden := range []string{"code", "share", "url", "signature"} {
		if _, exists := events[0].Metadata[forbidden]; exists {
			t.Fatalf("guest audit contains %s: %+v", forbidden, events[0].Metadata)
		}
	}
}

func TestUnauthenticatedServerRequiresExplicitNumericLoopback(t *testing.T) {
	tests := []struct {
		address string
		allowed bool
	}{
		{address: "127.0.0.1:8787", allowed: true},
		{address: "127.9.8.7:0", allowed: true},
		{address: "[::1]:8787", allowed: true},
		{address: ":8787"},
		{address: "0.0.0.0:8787"},
		{address: "[::]:8787"},
		{address: "192.0.2.10:8787"},
		{address: "localhost:8787"},
		{address: "127.0.0.1"},
		{address: "127.0.0.1:"},
		{address: "127.0.0.1:http"},
		{address: "127.0.0.1:08787"},
		{address: ""},
	}
	for _, test := range tests {
		t.Run(test.address, func(t *testing.T) {
			err := requireUnauthenticatedLoopbackAddress(test.address)
			if test.allowed && err != nil {
				t.Fatalf("expected %q to be allowed: %v", test.address, err)
			}
			if !test.allowed && err == nil {
				t.Fatalf("expected %q to be rejected", test.address)
			}
		})
	}
}
