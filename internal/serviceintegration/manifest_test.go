package serviceintegration

import (
	"testing"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

func TestCurrentManifestAndNoneValidate(t *testing.T) {
	for _, manifest := range []Manifest{
		None(),
		Current(true, false, true, false),
		Current(true, true, true, true),
	} {
		if err := Validate(manifest); err != nil {
			t.Fatalf("validate %+v: %v", manifest, err)
		}
	}
	if got := None(); got != (Manifest{SchemaVersion: 1}) {
		t.Fatalf("none = %+v", got)
	}
}

func TestManifestRejectsVersionDrift(t *testing.T) {
	for _, version := range []int{0, 2, -1} {
		manifest := Current(true, true, true, true)
		manifest.SchemaVersion = version
		if err := Validate(manifest); err == nil {
			t.Fatalf("accepted schema version %d", version)
		}
	}
}

func TestProviderRegistryProjectionIsPrivacyBounded(t *testing.T) {
	registry, err := provider.NewRegistry(
		provider.Descriptor{SchemaVersion: 1, ID: "example.identity", ProtocolVersion: 3, Classes: []provider.Class{provider.ClassIdentity}},
		provider.Descriptor{SchemaVersion: 1, ID: "example.storage-compute", ProtocolVersion: 7, Classes: []provider.Class{provider.ClassStorage, provider.ClassCompute}},
		provider.Descriptor{SchemaVersion: 1, ID: "example.relay-notify", ProtocolVersion: 2, Classes: []provider.Class{provider.ClassRelay, provider.ClassNotification}},
		provider.Descriptor{SchemaVersion: 1, ID: "example.operations", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassOperationsNotification}},
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := FromProviderRegistry(registry); got != Current(true, true, true, true) {
		t.Fatalf("projection=%+v", got)
	}
	storageOnly, err := provider.NewRegistry(provider.Descriptor{
		SchemaVersion: 1, ID: "example.storage", ProtocolVersion: 1, Classes: []provider.Class{provider.ClassStorage},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := FromProviderRegistry(storageOnly); got != None() {
		t.Fatalf("storage leaked into public service manifest: %+v", got)
	}
}
