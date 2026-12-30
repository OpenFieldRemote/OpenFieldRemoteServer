// Package serviceintegration defines the public, machine-readable declaration
// of optional external service classes configured for an OpenField runtime.
// It deliberately exposes only coarse booleans: provider names, endpoints,
// regions, credentials, prices, health, and usage are separate trust domains.
package serviceintegration

import (
	"errors"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

const SchemaVersion = 1

// Manifest is public deployment metadata. A true field means the runtime is
// configured to use that optional integration class; it does not prove the
// provider is healthy, currently selected for a session, or trusted by an
// endpoint. Billing and central file storage remain outside this manifest and
// are fixed by serviceboundary.Manifest.
type Manifest struct {
	SchemaVersion           int  `json:"schemaVersion"`
	OIDC                    bool `json:"oidc"`
	ICE                     bool `json:"ice"`
	SecurityNotifications   bool `json:"securityNotifications"`
	OperationsNotifications bool `json:"operationsNotifications"`
}

// Current returns the exact current declaration.
func Current(oidc, ice, securityNotifications, operationsNotifications bool) Manifest {
	return Manifest{
		SchemaVersion:           SchemaVersion,
		OIDC:                    oidc,
		ICE:                     ice,
		SecurityNotifications:   securityNotifications,
		OperationsNotifications: operationsNotifications,
	}
}

// None returns the local-direct declaration. It is also useful when a central
// development Server has no optional integrations configured.
func None() Manifest {
	return Current(false, false, false, false)
}

// FromProviderRegistry is the only projection from the operator-side SDK
// registry into public account configuration. Provider IDs, protocol versions,
// storage, and compute declarations deliberately do not cross this boundary.
func FromProviderRegistry(registry provider.Registry) Manifest {
	return Current(
		registry.Has(provider.ClassIdentity),
		registry.Has(provider.ClassRelay),
		registry.Has(provider.ClassNotification),
		registry.Has(provider.ClassOperationsNotification),
	)
}

// Validate rejects unknown schema versions. JSON consumers must additionally
// reject unknown fields; the Go type itself is intentionally all closed bools.
func Validate(manifest Manifest) error {
	if manifest.SchemaVersion != SchemaVersion {
		return errors.New("service integration schema version is invalid")
	}
	return nil
}
