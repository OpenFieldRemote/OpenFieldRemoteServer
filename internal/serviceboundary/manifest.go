// Package serviceboundary defines the public, machine-readable declaration of
// where an OpenField runtime keeps account, audit, Host, trust, and remote file
// data. The declaration is intentionally a closed contract: adding a storage
// or billing provider must change this package and its consumers explicitly.
package serviceboundary

import "errors"

const SchemaVersion = 1

const (
	ModeManagedSelfHosted = "managed-self-hosted"
	ModeServerDevelopment = "server-development"
	ModeLocalDirect       = "local-direct"
)

// Manifest is public deployment metadata. Its values are closed enums rather
// than user-controlled prose so Web clients can reject drift and impossible
// combinations without learning account, device, or file content.
type Manifest struct {
	SchemaVersion      int    `json:"schemaVersion"`
	Mode               string `json:"mode"`
	Operator           string `json:"operator"`
	Billing            string `json:"billing"`
	CentralFileStorage string `json:"centralFileStorage"`
	AccountRecords     string `json:"accountRecords"`
	AuditRecords       string `json:"auditRecords"`
	HostSettings       string `json:"hostSettings"`
	TrustRecords       string `json:"trustRecords"`
	RemoteFileContent  string `json:"remoteFileContent"`
}

// Managed returns the current central Server contract.
func Managed() Manifest {
	return Manifest{
		SchemaVersion: SchemaVersion, Mode: ModeManagedSelfHosted,
		Operator: "deployment-operator", Billing: "not-provided", CentralFileStorage: "not-provided",
		AccountRecords: "instance-database", AuditRecords: "instance-database",
		HostSettings: "endpoint-local", TrustRecords: "endpoint-local", RemoteFileContent: "endpoint-session-only",
	}
}

// ServerDevelopment returns the central Server contract when persistent
// account authentication is disabled. Audit records still belong to the
// instance database; this is not the same data boundary as Agent local-direct.
func ServerDevelopment() Manifest {
	return Manifest{
		SchemaVersion: SchemaVersion, Mode: ModeServerDevelopment,
		Operator: "development-process-owner", Billing: "not-provided", CentralFileStorage: "not-provided",
		AccountRecords: "not-persistent", AuditRecords: "instance-database",
		HostSettings: "endpoint-local", TrustRecords: "endpoint-local", RemoteFileContent: "endpoint-session-only",
	}
}

// LocalDirect returns the Agent-owned local-direct contract. It has no
// persistent account directory; local security records and Host state stay on
// the endpoint.
func LocalDirect() Manifest {
	return Manifest{
		SchemaVersion: SchemaVersion, Mode: ModeLocalDirect,
		Operator: "local-os-user", Billing: "not-provided", CentralFileStorage: "not-provided",
		AccountRecords: "not-persistent", AuditRecords: "endpoint-local",
		HostSettings: "endpoint-local", TrustRecords: "endpoint-local", RemoteFileContent: "endpoint-session-only",
	}
}

// Server returns the exact central Server declaration for the active account
// mode.
func Server(authenticationEnabled bool) Manifest {
	if authenticationEnabled {
		return Managed()
	}
	return ServerDevelopment()
}

// Validate accepts only one of the two exact current contracts. This makes a
// future billing, cloud storage, or external account provider an explicit
// schema and product change instead of a silent copy change.
func Validate(manifest Manifest) error {
	var expected Manifest
	switch manifest.Mode {
	case ModeManagedSelfHosted:
		expected = Managed()
	case ModeServerDevelopment:
		expected = ServerDevelopment()
	case ModeLocalDirect:
		expected = LocalDirect()
	default:
		return errors.New("service boundary mode is invalid")
	}
	if manifest != expected {
		return errors.New("service boundary contract is invalid")
	}
	return nil
}
