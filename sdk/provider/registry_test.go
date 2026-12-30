package provider

import (
	"reflect"
	"testing"
)

func TestRegistryValidatesCopiesAndSortsDescriptors(t *testing.T) {
	input := []Descriptor{
		{SchemaVersion: 1, ID: "openfield.turn-rest", ProtocolVersion: 1, Classes: []Class{ClassRelay}},
		{SchemaVersion: 1, ID: "openfield.identity", ProtocolVersion: 2, Classes: []Class{ClassIdentity, ClassNotification}},
	}
	registry, err := NewRegistry(input...)
	if err != nil {
		t.Fatal(err)
	}
	input[0].Classes[0] = ClassCompute
	if !registry.Has(ClassRelay) || !registry.Has(ClassIdentity) || !registry.Has(ClassNotification) || registry.Has(ClassCompute) || registry.Has(ClassStorage) {
		t.Fatalf("unexpected capability projection: %+v", registry.Descriptors())
	}
	want := []string{"openfield.identity", "openfield.turn-rest"}
	got := registry.Descriptors()
	if len(got) != 2 || got[0].ID != want[0] || got[1].ID != want[1] {
		t.Fatalf("descriptor order=%v", got)
	}
	got[0].Classes[0] = ClassCompute
	if registry.Descriptors()[0].Classes[0] != ClassIdentity {
		t.Fatal("returned descriptor mutated the registry")
	}
	if !reflect.DeepEqual(ClassValues(), []Class{ClassIdentity, ClassStorage, ClassCompute, ClassRelay, ClassNotification, ClassOperationsNotification}) {
		t.Fatalf("class order=%v", ClassValues())
	}
}

func TestRegistryRejectsInvalidDescriptors(t *testing.T) {
	valid := Descriptor{SchemaVersion: 1, ID: "example.provider", ProtocolVersion: 1, Classes: []Class{ClassIdentity}}
	tests := []Descriptor{
		{},
		{SchemaVersion: 2, ID: valid.ID, ProtocolVersion: 1, Classes: valid.Classes},
		{SchemaVersion: 1, ID: "Example Provider", ProtocolVersion: 1, Classes: valid.Classes},
		{SchemaVersion: 1, ID: ".example", ProtocolVersion: 1, Classes: valid.Classes},
		{SchemaVersion: 1, ID: valid.ID, ProtocolVersion: 0, Classes: valid.Classes},
		{SchemaVersion: 1, ID: valid.ID, ProtocolVersion: MaxProtocolVersion + 1, Classes: valid.Classes},
		{SchemaVersion: 1, ID: valid.ID, ProtocolVersion: 1},
		{SchemaVersion: 1, ID: valid.ID, ProtocolVersion: 1, Classes: []Class{"unknown"}},
		{SchemaVersion: 1, ID: valid.ID, ProtocolVersion: 1, Classes: []Class{ClassRelay, ClassIdentity}},
		{SchemaVersion: 1, ID: valid.ID, ProtocolVersion: 1, Classes: []Class{ClassIdentity, ClassIdentity}},
	}
	for index, descriptor := range tests {
		if _, err := NewRegistry(descriptor); err == nil {
			t.Errorf("invalid descriptor %d passed: %+v", index, descriptor)
		}
	}
	if _, err := NewRegistry(valid, valid); err == nil {
		t.Fatal("duplicate provider ID passed")
	}
	overflow := make([]Descriptor, MaxProviders+1)
	if _, err := NewRegistry(overflow...); err == nil {
		t.Fatal("provider limit passed")
	}
}

func TestZeroRegistryIsEmpty(t *testing.T) {
	var registry Registry
	if registry.Has(ClassIdentity) || len(registry.Descriptors()) != 0 {
		t.Fatalf("zero registry=%+v", registry)
	}
}
