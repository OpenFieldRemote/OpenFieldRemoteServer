//go:build darwin || linux

package providersidecar

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

func TestRelayProviderRunsPinnedPrivacyMinimumSidecar(t *testing.T) {
	now := time.Date(2026, 7, 29, 12, 30, 0, 0, time.UTC)
	script := `#!/bin/sh
IFS= read -r request
if [ "$OPENFIELD_PROVIDER_PROTOCOL" != "openfield-relay-sidecar-stdio-v1" ] || [ "$OPENFIELD_PROVIDER_RESOURCE_BUDGET" != 1 ] || [ "$OPENFIELD_PROVIDER_RESOURCE_BINDING" != none ]; then exit 9; fi
if [ "${OPENFIELD_INTERNAL_PROVIDER_EXECUTABLE+x}" = x ] || [ "${OPENFIELD_INTERNAL_PROVIDER_SHA256+x}" = x ] || [ "${OPENFIELD_INTERNAL_PROVIDER_RESOURCE_BINDING+x}" = x ] || [ "${OPENFIELD_SIDECAR_RELAY_SECRET_ATTACK+x}" = x ]; then exit 10; fi
case "$request" in
  *'"operation":"relay.agent-defaults"'*) printf '%s\n' '{"schemaVersion":1,"status":"accepted","servers":[{"urls":["stun:stun.example.test:3478"]}]}' ;;
  *'"operation":"relay.issue"'*) printf '%s\n' '{"schemaVersion":1,"status":"accepted","servers":[{"urls":["turn:turn.example.test:3478"],"username":"short-lived","credential":"private-credential"}],"expiresAtUnix":'"$((` + strconv.FormatInt(now.Unix(), 10) + ` + 600))"'}' ;;
  *) exit 11 ;;
esac
`
	t.Setenv("OPENFIELD_SIDECAR_RELAY_SECRET_ATTACK", "must-not-cross")
	runtime, executable, _, _ := newRelayTestRuntime(t, script, 5*time.Second)
	if runtime.ProviderDescriptor().ID != "example.relay" || len(runtime.EndpointID()) != 64 {
		t.Fatalf("descriptor=%+v endpoint=%q", runtime.ProviderDescriptor(), runtime.EndpointID())
	}
	defaults, err := runtime.AgentDefaults(context.Background())
	if err != nil || len(defaults.Servers) != 1 || defaults.Servers[0].URLs[0] != "stun:stun.example.test:3478" {
		t.Fatalf("defaults=%+v err=%v", defaults, err)
	}
	request := relaySidecarTestRequest(now)
	issued, err := runtime.Issue(context.Background(), request)
	if err != nil || len(issued.Servers) != 1 || issued.ExpiresAt != now.Add(10*time.Minute) {
		t.Fatalf("issued=%+v err=%v", issued, err)
	}
	issued.Servers[0].URLs[0] = "turn:mutated.example"
	second, err := runtime.Issue(context.Background(), request)
	if err != nil || second.Servers[0].URLs[0] != "turn:turn.example.test:3478" {
		t.Fatalf("second=%+v err=%v", second, err)
	}
	runtime.calls <- struct{}{}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := runtime.Issue(canceled, request); !errors.Is(err, provider.ErrUnavailable) {
		t.Fatalf("occupied Relay Provider error=%v", err)
	}
	<-runtime.calls
	if err := os.WriteFile(executable, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.Issue(context.Background(), request); !errors.Is(err, provider.ErrUnavailable) {
		t.Fatalf("mutated Relay executable error=%v", err)
	}
}

func TestRelayProviderRejectsMalformedAndFailedResults(t *testing.T) {
	now := time.Date(2026, 7, 29, 13, 0, 0, 0, time.UTC)
	tests := []struct {
		name, response string
		timeout        time.Duration
		want           error
	}{
		{name: "rejected", response: `printf '%s\n' '{"schemaVersion":1,"status":"rejected"}'`, want: provider.ErrRejected},
		{name: "unavailable", response: `printf '%s\n' '{"schemaVersion":1,"status":"unavailable"}'`, want: provider.ErrUnavailable},
		{name: "freeform field", response: `printf '%s\n' '{"schemaVersion":1,"status":"accepted","message":"private"}'`, want: provider.ErrInvalid},
		{name: "short ttl", response: `printf '%s\n' '{"schemaVersion":1,"status":"accepted","servers":[{"urls":["turn:turn.example.test:3478"],"username":"u","credential":"c"}],"expiresAtUnix":` + strconv.FormatInt(now.Add(time.Minute).Unix(), 10) + `}'`, want: provider.ErrInvalid},
		{name: "failed with credentials", response: `printf '%s\n' '{"schemaVersion":1,"status":"unavailable","servers":[{"urls":["turn:turn.example.test:3478"],"username":"u","credential":"c"}]}'`, want: provider.ErrInvalid},
		{name: "oversized", response: `i=0; while [ $i -lt 70000 ]; do printf x; i=$((i+1)); done`, want: provider.ErrInvalid},
		{name: "timeout", response: `/bin/sleep 2`, timeout: time.Second, want: provider.ErrUnavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			timeout := test.timeout
			if timeout == 0 {
				timeout = DefaultTimeout
			}
			runtime, _, _, _ := newRelayTestRuntime(t, "#!/bin/sh\nIFS= read -r _\n"+test.response+"\n", timeout)
			_, err := runtime.Issue(context.Background(), relaySidecarTestRequest(now))
			if !errors.Is(err, test.want) {
				t.Fatalf("Relay sidecar error=%v want=%v", err, test.want)
			}
		})
	}
}

func TestRelayManifestCannotLoadAsNotificationProvider(t *testing.T) {
	_, _, manifestPath, trustPath := newRelayTestRuntime(t, "#!/bin/sh\nexit 0\n", 2*time.Second)
	if _, err := LoadNotificationProvider(manifestPath, trustPath); err == nil {
		t.Fatal("Relay manifest loaded as Notification Provider")
	}
}

func TestRelayProviderRechecksSignedResourceBeforeEveryCall(t *testing.T) {
	directory := t.TempDir()
	privatePath, trustPath := filepath.Join(directory, "private.json"), filepath.Join(directory, "trust.json")
	manifestPath, executable := filepath.Join(directory, "manifest.json"), filepath.Join(directory, "relay.sh")
	resource, invoked := filepath.Join(directory, "relay-config.json"), filepath.Join(directory, "invoked")
	script := "#!/bin/sh\ncase \"$OPENFIELD_PROVIDER_RESOURCE_BINDING\" in sha256-*) ;; *) exit 8 ;; esac\nprintf x >> \"$PWD/invoked\"\nIFS= read -r _\nprintf '%s\\n' '{\"schemaVersion\":1,\"status\":\"accepted\",\"servers\":[{\"urls\":[\"stun:stun.example.test:3478\"]}]}'\n"
	if err := os.WriteFile(executable, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resource, []byte("signed-config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateSigningKeyPair(privatePath, trustPath, time.Now()); err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := provider.Descriptor{SchemaVersion: 1, ID: "example.relay", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassRelay}}
	manifest, _, err := signer.SignRelayManifestWithResources(descriptor, executable, []string{resource}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	runtime, err := LoadRelayProvider(manifestPath, trustPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.AgentDefaults(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resource, []byte("tampered-config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.AgentDefaults(context.Background()); !errors.Is(err, provider.ErrUnavailable) {
		t.Fatalf("changed resource error=%v", err)
	}
	payload, err := os.ReadFile(invoked)
	if err != nil || string(payload) != "x" {
		t.Fatalf("sidecar ran after resource tamper: invoked=%q err=%v", payload, err)
	}
}

func newRelayTestRuntime(t *testing.T, script string, timeout time.Duration) (*RelayProvider, string, string, string) {
	t.Helper()
	directory := t.TempDir()
	privatePath, trustPath := filepath.Join(directory, "private.json"), filepath.Join(directory, "trust.json")
	manifestPath, executable := filepath.Join(directory, "manifest.json"), filepath.Join(directory, "relay.sh")
	if err := os.WriteFile(executable, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateSigningKeyPair(privatePath, trustPath, time.Now()); err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := provider.Descriptor{SchemaVersion: 1, ID: "example.relay", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassRelay}}
	manifest, _, err := signer.SignRelayManifest(descriptor, executable, timeout)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	runtime, err := LoadRelayProvider(manifestPath, trustPath)
	if err != nil {
		t.Fatal(err)
	}
	return runtime, executable, manifestPath, trustPath
}

func relaySidecarTestRequest(now time.Time) provider.RelayRequest {
	return provider.RelayRequest{
		SchemaVersion: 1, Role: provider.RelayRoleViewer,
		EndpointRef: "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)), RequestedAt: now,
	}
}
