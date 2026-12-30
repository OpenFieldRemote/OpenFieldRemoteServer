//go:build darwin || linux

package providersidecar

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

func TestOperationsNotificationProviderRunsOnlyIndependentPinnedProtocol(t *testing.T) {
	directory := t.TempDir()
	privatePath, trustPath := filepath.Join(directory, "private.json"), filepath.Join(directory, "trust.json")
	manifestPath, executable := filepath.Join(directory, "manifest.json"), filepath.Join(directory, "provider.sh")
	script := "#!/bin/sh\nIFS= read -r request\ncase \"$request\" in\n*'operations-notification.deliver'*'application/vnd.openfield.relay-operations-event+json;version=1'*) printf '{\"schemaVersion\":1,\"status\":\"accepted\"}\\n' ;;\n*) printf '{\"schemaVersion\":1,\"status\":\"rejected\"}\\n' ;;\nesac\n"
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
	descriptor := provider.Descriptor{SchemaVersion: 1, ID: "example.operations", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassOperationsNotification}}
	manifest, _, err := signer.SignOperationsNotificationManifest(descriptor, executable, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	runtime, err := LoadOperationsNotificationProvider(manifestPath, trustPath)
	if err != nil {
		t.Fatal(err)
	}
	delivery := provider.OperationsNotificationDelivery{
		SchemaVersion: 1, DeliveryID: "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		ContentType: provider.OperationsNotificationContentType, Body: []byte("{}"),
	}
	if err := runtime.DeliverOperations(context.Background(), delivery); err != nil {
		t.Fatal(err)
	}
	securityDescriptor := provider.Descriptor{SchemaVersion: 1, ID: "example.security", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassNotification}}
	if _, _, err := signer.SignOperationsNotificationManifest(securityDescriptor, executable, 5*time.Second); err == nil {
		t.Fatal("security notification descriptor signed for operations protocol")
	}
	if _, err := LoadNotificationProvider(manifestPath, trustPath); !errors.Is(err, provider.ErrInvalid) {
		t.Fatalf("operations manifest loaded as security notification Provider: %v", err)
	}
}
