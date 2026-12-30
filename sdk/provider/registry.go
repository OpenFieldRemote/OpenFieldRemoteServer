// Package provider defines the public, vendor-neutral registration contract
// for optional OpenField service providers. It is intentionally a capability
// registry, not a plugin loader: registration cannot grant account, Host, or
// session authority and descriptors cannot carry endpoints or credentials.
package provider

import (
	"errors"
	"sort"
)

const (
	SchemaVersion      = 1
	MaxProviders       = 32
	MaxProviderIDBytes = 64
	MaxProtocolVersion = 1_000_000
)

// Class is a closed service class. Storage and compute are registered here so
// compatible provider modules can be designed without coupling them to a
// marketplace or billing model; the OpenField core does not currently consume
// either class.
type Class string

const (
	ClassIdentity               Class = "identity"
	ClassStorage                Class = "storage"
	ClassCompute                Class = "compute"
	ClassRelay                  Class = "relay"
	ClassNotification           Class = "notification"
	ClassOperationsNotification Class = "operations_notification"
)

var classOrder = []Class{
	ClassIdentity,
	ClassStorage,
	ClassCompute,
	ClassRelay,
	ClassNotification,
	ClassOperationsNotification,
}

// Descriptor is deliberately non-secret and machine-readable. ID identifies
// an adapter implementation, not a tenant, provider account, endpoint, region,
// price, health state, or selected resource. ProtocolVersion belongs to that
// adapter's operation contract; it is not an OpenField release version.
type Descriptor struct {
	SchemaVersion   int     `json:"schemaVersion"`
	ID              string  `json:"id"`
	ProtocolVersion int     `json:"protocolVersion"`
	Classes         []Class `json:"classes"`
}

// Registry is an immutable validated snapshot. Its zero value is an empty
// registry. Callers receive copies so they cannot mutate registration state.
type Registry struct {
	descriptors []Descriptor
	classes     map[Class]bool
}

// NewRegistry validates all descriptors, rejects duplicate IDs, and stores a
// deterministic ID-sorted snapshot. Registration itself never starts a
// provider, performs network I/O, or proves that a provider is healthy.
func NewRegistry(descriptors ...Descriptor) (Registry, error) {
	if len(descriptors) > MaxProviders {
		return Registry{}, errors.New("provider registry exceeds its provider limit")
	}
	result := Registry{
		descriptors: make([]Descriptor, 0, len(descriptors)),
		classes:     make(map[Class]bool),
	}
	ids := make(map[string]bool, len(descriptors))
	for _, descriptor := range descriptors {
		if err := ValidateDescriptor(descriptor); err != nil {
			return Registry{}, err
		}
		if ids[descriptor.ID] {
			return Registry{}, errors.New("provider registry contains a duplicate provider ID")
		}
		ids[descriptor.ID] = true
		copyDescriptor := cloneDescriptor(descriptor)
		result.descriptors = append(result.descriptors, copyDescriptor)
		for _, class := range copyDescriptor.Classes {
			result.classes[class] = true
		}
	}
	sort.Slice(result.descriptors, func(i, j int) bool {
		return result.descriptors[i].ID < result.descriptors[j].ID
	})
	return result, nil
}

// ValidateDescriptor rejects ambiguous or extensible descriptors. Classes
// must be unique and appear in the fixed ClassValues order.
func ValidateDescriptor(descriptor Descriptor) error {
	if descriptor.SchemaVersion != SchemaVersion {
		return errors.New("provider descriptor schema version is invalid")
	}
	if !validProviderID(descriptor.ID) {
		return errors.New("provider descriptor ID is invalid")
	}
	if descriptor.ProtocolVersion < 1 || descriptor.ProtocolVersion > MaxProtocolVersion {
		return errors.New("provider descriptor protocol version is invalid")
	}
	if len(descriptor.Classes) < 1 || len(descriptor.Classes) > len(classOrder) {
		return errors.New("provider descriptor classes are invalid")
	}
	previous := -1
	for _, class := range descriptor.Classes {
		index := classIndex(class)
		if index < 0 || index <= previous {
			return errors.New("provider descriptor classes are not canonical")
		}
		previous = index
	}
	return nil
}

// ClassValues returns the closed class list in canonical order.
func ClassValues() []Class {
	return append([]Class(nil), classOrder...)
}

// Has reports only whether at least one registered descriptor declares the
// class. It does not report health, use, allocation, or authorization.
func (registry Registry) Has(class Class) bool {
	return registry.classes != nil && registry.classes[class]
}

// Descriptors returns a deep copy in deterministic provider-ID order.
func (registry Registry) Descriptors() []Descriptor {
	result := make([]Descriptor, len(registry.descriptors))
	for index, descriptor := range registry.descriptors {
		result[index] = cloneDescriptor(descriptor)
	}
	return result
}

func cloneDescriptor(descriptor Descriptor) Descriptor {
	descriptor.Classes = append([]Class(nil), descriptor.Classes...)
	return descriptor
}

func classIndex(class Class) int {
	for index, candidate := range classOrder {
		if class == candidate {
			return index
		}
	}
	return -1
}

func validProviderID(value string) bool {
	if len(value) < 1 || len(value) > MaxProviderIDBytes {
		return false
	}
	for index := 0; index < len(value); index++ {
		character := value[index]
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
			continue
		}
		if character != '.' && character != '-' && character != '_' || index == 0 || index == len(value)-1 {
			return false
		}
	}
	return true
}
