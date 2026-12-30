//go:build darwin || linux

package providersidecar

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

func TestNotificationProviderRunsPinnedOneShotSidecar(t *testing.T) {
	directory := t.TempDir()
	privatePath, trustPath := filepath.Join(directory, "private.json"), filepath.Join(directory, "trust.json")
	manifestPath, executable := filepath.Join(directory, "manifest.json"), filepath.Join(directory, "provider.sh")
	writeSidecar := func(status string) {
		t.Helper()
		body := "#!/bin/sh\nIFS= read -r _\nprintf '{\"schemaVersion\":1,\"status\":\"" + status + "\"}\\n'\n"
		if err := os.WriteFile(executable, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeSidecar(provider.SidecarStatusAccepted)
	if _, err := GenerateSigningKeyPair(privatePath, trustPath, time.Now()); err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := provider.Descriptor{SchemaVersion: 1, ID: "example.notify", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassNotification}}
	// This test exercises concurrency and executable pinning, not the provider
	// timeout contract. Use the default budget so a heavily loaded parallel test
	// run cannot turn process-scheduling delay into a false timeout failure.
	manifest, _, err := signer.SignNotificationManifest(descriptor, executable, DefaultTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	runtime, err := LoadNotificationProvider(manifestPath, trustPath)
	if err != nil {
		t.Fatal(err)
	}
	delivery := provider.NotificationDelivery{
		SchemaVersion: 1, DeliveryID: "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)), ContentType: provider.NotificationContentType, Body: []byte("{}"),
	}
	runtime.calls <- struct{}{}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := runtime.Deliver(canceled, delivery); !errors.Is(err, provider.ErrUnavailable) {
		t.Fatalf("occupied Provider call error=%v", err)
	}
	<-runtime.calls
	if err := runtime.Deliver(context.Background(), delivery); err != nil {
		t.Fatal(err)
	}
	writeSidecar(provider.SidecarStatusRejected)
	if err := runtime.Deliver(context.Background(), delivery); !errors.Is(err, provider.ErrUnavailable) {
		t.Fatalf("mutated executable error=%v", err)
	}
}

func TestNotificationProviderKillsDescendantsAfterAcceptedResponse(t *testing.T) {
	directory := t.TempDir()
	privatePath, trustPath := filepath.Join(directory, "private.json"), filepath.Join(directory, "trust.json")
	manifestPath, executable := filepath.Join(directory, "manifest.json"), filepath.Join(directory, "provider.sh")
	script := "#!/bin/sh\n/bin/sleep 30 &\nchild=$!\nprintf '%s\\n' \"$child\" > \"$PWD/child.pid\"\nIFS= read -r _\nprintf '{\"schemaVersion\":1,\"status\":\"accepted\"}\\n'\n"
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
	descriptor := provider.Descriptor{SchemaVersion: 1, ID: "example.notify", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassNotification}}
	manifest, _, err := signer.SignNotificationManifest(descriptor, executable, 15*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	runtime, err := LoadNotificationProvider(manifestPath, trustPath)
	if err != nil {
		t.Fatal(err)
	}
	delivery := provider.NotificationDelivery{
		SchemaVersion: 1, DeliveryID: "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		ContentType: provider.NotificationContentType, Body: []byte("{}"),
	}
	if err := runtime.Deliver(context.Background(), delivery); err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile(filepath.Join(directory, "child.pid"))
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(payload)))
	if err != nil || pid < 2 {
		t.Fatalf("child PID %q err=%v", payload, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		err = syscall.Kill(pid, 0)
		if err == syscall.ESRCH {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sidecar descendant %d survived accepted response: %v", pid, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestNotificationProviderClosesMalformedAndUntrustedProcessResults(t *testing.T) {
	t.Setenv("OPENFIELD_SIDECAR_SECRET_ATTACK", "must-not-cross")
	tests := []struct {
		name    string
		script  string
		timeout time.Duration
		want    error
	}{
		{name: "rejected", script: "IFS= read -r _\nprintf '{\"schemaVersion\":1,\"status\":\"rejected\"}\\n'", want: provider.ErrRejected},
		{name: "unavailable status", script: "IFS= read -r _\nprintf '{\"schemaVersion\":1,\"status\":\"unavailable\"}\\n'", want: provider.ErrUnavailable},
		{name: "freeform field", script: "IFS= read -r _\nprintf '{\"schemaVersion\":1,\"status\":\"accepted\",\"message\":\"private\"}\\n'", want: provider.ErrInvalid},
		{name: "oversized stdout", script: "IFS= read -r _\ni=0; while [ $i -lt 5000 ]; do printf x; i=$((i+1)); done", want: provider.ErrInvalid},
		{name: "nonzero", script: "IFS= read -r _\nexit 7", want: provider.ErrUnavailable},
		{name: "timeout", script: "IFS= read -r _\n/bin/sleep 2", timeout: time.Second, want: provider.ErrUnavailable},
		{name: "environment inherited", script: "IFS= read -r _\nif [ \"${OPENFIELD_SIDECAR_SECRET_ATTACK+x}\" = x ] || [ \"$OPENFIELD_PROVIDER_RESOURCE_BUDGET\" != 1 ]; then exit 9; fi\nprintf '{\"schemaVersion\":1,\"status\":\"accepted\"}\\n'"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			privatePath, trustPath := filepath.Join(directory, "private.json"), filepath.Join(directory, "trust.json")
			manifestPath, executable := filepath.Join(directory, "manifest.json"), filepath.Join(directory, "provider.sh")
			if err := os.WriteFile(executable, []byte("#!/bin/sh\n"+test.script+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			if _, err := GenerateSigningKeyPair(privatePath, trustPath, time.Now()); err != nil {
				t.Fatal(err)
			}
			signer, err := LoadSigner(privatePath)
			if err != nil {
				t.Fatal(err)
			}
			descriptor := provider.Descriptor{SchemaVersion: 1, ID: "example.notify", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassNotification}}
			timeout := test.timeout
			if timeout == 0 {
				timeout = DefaultTimeout
			}
			manifest, _, err := signer.SignNotificationManifest(descriptor, executable, timeout)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(manifestPath, manifest, 0o644); err != nil {
				t.Fatal(err)
			}
			runtime, err := LoadNotificationProvider(manifestPath, trustPath)
			if err != nil {
				t.Fatal(err)
			}
			delivery := provider.NotificationDelivery{
				SchemaVersion: 1, DeliveryID: "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
				ContentType: provider.NotificationContentType, Body: []byte("{}"),
			}
			err = runtime.Deliver(context.Background(), delivery)
			if !errors.Is(err, test.want) || test.want == nil && err != nil {
				t.Fatalf("delivery err=%v want=%v", err, test.want)
			}
		})
	}
}
