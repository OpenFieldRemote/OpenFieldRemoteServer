package providersidecar

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

func TestManifestV2BindsResourcesAndReadsLegacyV1(t *testing.T) {
	directory := t.TempDir()
	privatePath, trustPath := filepath.Join(directory, "private.json"), filepath.Join(directory, "trust.json")
	executable := filepath.Join(directory, "provider")
	firstResource, secondResource := filepath.Join(directory, "a-config.json"), filepath.Join(directory, "b-config.json")
	if err := os.WriteFile(executable, []byte("provider\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for path, payload := range map[string]string{firstResource: "first\n", secondResource: "second\n"} {
		if err := os.WriteFile(path, []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	trust, err := GenerateSigningKeyPair(privatePath, trustPath, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := provider.Descriptor{SchemaVersion: 1, ID: "example.relay", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassRelay}}
	manifest, endpointID, err := signer.SignRelayManifestWithResources(descriptor, executable, []string{secondResource, firstResource}, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	payload, verifiedID, err := VerifyManifest(manifest, trust)
	if err != nil || verifiedID != endpointID || payload.Version != ManifestVersion || len(payload.Resources) != 2 ||
		payload.Resources[0].Path != firstResource || payload.Resources[1].Path != secondResource {
		t.Fatalf("payload=%+v verified=%q endpoint=%q err=%v", payload, verifiedID, endpointID, err)
	}
	binding, err := manifestResourceBinding(payload.Resources)
	if err != nil || !validManifestResourceBinding(binding) || binding == "none" {
		t.Fatalf("resource binding=%q err=%v", binding, err)
	}
	singleBinding, err := ResourceBindingForFile(firstResource)
	if err != nil || !validManifestResourceBinding(singleBinding) || singleBinding == binding {
		t.Fatalf("single resource binding=%q combined=%q err=%v", singleBinding, binding, err)
	}
	if emptyBinding, err := manifestResourceBinding(nil); err != nil || emptyBinding != "none" || !validManifestResourceBinding(emptyBinding) {
		t.Fatalf("empty resource binding=%q err=%v", emptyBinding, err)
	}
	withoutResource, otherID, err := signer.SignRelayManifest(descriptor, executable, 2*time.Second)
	if err != nil || bytes.Equal(withoutResource, manifest) || otherID == endpointID {
		t.Fatalf("resource did not affect signed identity: endpoint=%q other=%q err=%v", endpointID, otherID, err)
	}
	if err := os.WriteFile(firstResource, []byte("tampered\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyManifest(manifest, trust); err == nil {
		t.Fatal("changed signed resource passed")
	}
	legacy := signLegacyManifestForTest(t, signer, descriptor, executable, 2*time.Second)
	if _, _, err := VerifyManifest(legacy, trust); err == nil {
		t.Fatal("version 1 manifest passed")
	}
}

func TestManifestResourcePathsFailClosed(t *testing.T) {
	directory := t.TempDir()
	privatePath, trustPath := filepath.Join(directory, "private.json"), filepath.Join(directory, "trust.json")
	executable, resource := filepath.Join(directory, "provider"), filepath.Join(directory, "config.json")
	if err := os.WriteFile(executable, []byte("provider\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(resource, []byte("{}\n"), 0o600); err != nil {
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
	for name, resources := range map[string][]string{
		"relative": {"config.json"}, "duplicate": {resource, resource}, "executable": {executable},
		"too many": {resource, resource + "1", resource + "2", resource + "3", resource + "4"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := signer.SignNotificationManifestWithResources(descriptor, executable, resources, 2*time.Second); err == nil {
				t.Fatal("invalid resources passed")
			}
		})
	}
}

func TestManifestResourceMetadataMustBeCanonical(t *testing.T) {
	directory := t.TempDir()
	executable := filepath.Join(directory, "provider")
	first := filepath.Join(directory, "a.json")
	second := filepath.Join(directory, "b.json")
	digest := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	valid := []ManifestResource{{Path: first, SHA256: digest, Size: 2}, {Path: second, SHA256: digest, Size: 3}}
	if err := validateManifestResources(valid, executable); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		resources []ManifestResource
	}{
		{name: "unsorted", resources: []ManifestResource{valid[1], valid[0]}},
		{name: "duplicate", resources: []ManifestResource{valid[0], valid[0]}},
		{name: "executable", resources: []ManifestResource{{Path: executable, SHA256: digest, Size: 2}}},
		{name: "relative", resources: []ManifestResource{{Path: "config.json", SHA256: digest, Size: 2}}},
		{name: "bad digest", resources: []ManifestResource{{Path: first, SHA256: "not-a-digest", Size: 2}}},
		{name: "empty", resources: []ManifestResource{{Path: first, SHA256: digest, Size: 0}}},
		{name: "oversized", resources: []ManifestResource{{Path: first, SHA256: digest, Size: MaxManifestResourceBytes + 1}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validateManifestResources(test.resources, executable); err == nil {
				t.Fatal("invalid manifest resource metadata passed")
			}
		})
	}
}

func TestSignedNotificationManifest(t *testing.T) {
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "private.json")
	trustPath := filepath.Join(directory, "trust.json")
	executable := filepath.Join(directory, "provider")
	if err := os.WriteFile(executable, []byte("test executable\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	trust, err := GenerateSigningKeyPair(privatePath, trustPath, time.Date(2026, 7, 29, 1, 2, 3, 0, time.UTC))
	if err != nil || !trust.valid() {
		t.Fatalf("key generation: trust=%+v err=%v", trust, err)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := provider.Descriptor{
		SchemaVersion: provider.SchemaVersion, ID: "example.security-notify", ProtocolVersion: 1,
		Classes: []provider.Class{provider.ClassNotification},
	}
	manifest, endpointID, err := signer.SignNotificationManifest(descriptor, executable, 2*time.Second)
	if err != nil || len(endpointID) != 64 {
		t.Fatalf("sign manifest endpoint=%q err=%v", endpointID, err)
	}
	verified, verifiedID, err := VerifyManifest(manifest, trust)
	if err != nil || verifiedID != endpointID || verified.Descriptor.ID != descriptor.ID || verified.Executable != executable {
		t.Fatalf("verified=%+v id=%q err=%v", verified, verifiedID, err)
	}
	tampered := bytes.Replace(manifest, []byte("example.security-notify"), []byte("example.security-hijack"), 1)
	if _, _, err := VerifyManifest(tampered, trust); err == nil {
		t.Fatal("tampered manifest passed")
	}
	if err := os.WriteFile(executable, []byte("changed executable\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyManifest(manifest, trust); err == nil {
		t.Fatal("changed executable passed")
	}
}

func TestManifestRejectsBroadDescriptorAndPrivateKeyPermissions(t *testing.T) {
	directory := t.TempDir()
	privatePath := filepath.Join(directory, "private.json")
	trustPath := filepath.Join(directory, "trust.json")
	executable := filepath.Join(directory, "provider")
	if err := os.WriteFile(executable, []byte("provider\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateSigningKeyPair(privatePath, trustPath, time.Now()); err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := provider.Descriptor{SchemaVersion: 1, ID: "example.broad", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassRelay, provider.ClassNotification}}
	if _, _, err := signer.SignNotificationManifest(descriptor, executable, DefaultTimeout); err == nil {
		t.Fatal("multi-class sidecar descriptor passed")
	}
	validDescriptor := provider.Descriptor{SchemaVersion: 1, ID: "example.notify", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassNotification}}
	if err := validatePayload(ManifestPayload{
		Format: ManifestFormat, Version: ManifestVersion, Descriptor: validDescriptor,
		Protocol: provider.NotificationSidecarProtocol, Executable: executable,
		ExecutableSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", TimeoutMillis: int64(^uint64(0) >> 1),
	}); err == nil {
		t.Fatal("overflowing timeout passed")
	}
	if err := os.Chmod(privatePath, 0o644); err == nil {
		if _, err := LoadSigner(privatePath); err == nil {
			t.Fatal("world-readable signing key passed")
		}
	}
}

func TestResourceBudgetConstantsAreClosedAndUsable(t *testing.T) {
	if ResourceBudgetVersion != 1 || MaxConcurrentCalls != 1 || MaxCPUSeconds != 10 ||
		MaxMemoryBytes != 1<<30 || MaxOpenFiles != 64 || MaxFileBytes != 64<<10 || MaxWindowsProcesses != 4 {
		t.Fatalf("unexpected Provider resource budget: version=%d concurrent=%d cpu=%d memory=%d files=%d fileBytes=%d processes=%d",
			ResourceBudgetVersion, MaxConcurrentCalls, MaxCPUSeconds, MaxMemoryBytes, MaxOpenFiles, MaxFileBytes, MaxWindowsProcesses)
	}
}

func TestManifestBindsProviderClassToSidecarProtocol(t *testing.T) {
	directory := t.TempDir()
	privatePath, trustPath := filepath.Join(directory, "private.json"), filepath.Join(directory, "trust.json")
	executable := filepath.Join(directory, "provider")
	if err := os.WriteFile(executable, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	trust, err := GenerateSigningKeyPair(privatePath, trustPath, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := LoadSigner(privatePath)
	if err != nil {
		t.Fatal(err)
	}
	notificationDescriptor := provider.Descriptor{SchemaVersion: 1, ID: "example.notify", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassNotification}}
	relayDescriptor := provider.Descriptor{SchemaVersion: 1, ID: "example.relay", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassRelay}}
	if _, _, err := signer.SignNotificationManifest(relayDescriptor, executable, 2*time.Second); err == nil {
		t.Fatal("Relay descriptor signed with notification protocol")
	}
	if _, _, err := signer.SignRelayManifest(notificationDescriptor, executable, 2*time.Second); err == nil {
		t.Fatal("notification descriptor signed with Relay protocol")
	}
	manifest, endpointID, err := signer.SignRelayManifest(relayDescriptor, executable, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	payload, verifiedID, err := VerifyManifest(manifest, trust)
	if err != nil || verifiedID != endpointID || payload.Protocol != provider.RelaySidecarProtocol || payload.Descriptor.ID != relayDescriptor.ID {
		t.Fatalf("payload=%+v endpoint=%q verified=%q err=%v", payload, endpointID, verifiedID, err)
	}
}

func signLegacyManifestForTest(t *testing.T, signer *Signer, descriptor provider.Descriptor, executable string, timeout time.Duration) []byte {
	t.Helper()
	digest, err := executableDigest(executable)
	if err != nil {
		t.Fatal(err)
	}
	payload := ManifestPayload{
		Format: ManifestFormat, Version: 1, Descriptor: descriptor,
		Protocol: provider.RelaySidecarProtocol, Executable: executable,
		ExecutableSHA256: digest, TimeoutMillis: timeout.Milliseconds(),
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	payloadDigest := sha256.Sum256(payloadJSON)
	signature := ed25519.Sign(signer.privateKey, append([]byte("openfield-provider-sidecar-manifest-signature-v1\x00"), payloadJSON...))
	envelope := ManifestEnvelope{
		Format: ManifestFormat, Version: 1, Payload: payloadJSON,
		Signature: ManifestSignature{
			Algorithm: SignatureAlgorithm, KeyID: signer.keyID, Payload: SignaturePayload,
			PayloadSHA256: hex.EncodeToString(payloadDigest[:]), Value: base64.RawURLEncoding.EncodeToString(signature),
		},
	}
	result, err := marshalFile(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
