package provider

import "time"

const NotificationSidecarProtocol = "openfield-notification-sidecar-stdio-v1"
const OperationsNotificationSidecarProtocol = "openfield-operations-notification-sidecar-stdio-v1"

// RelaySidecarProtocol exposes the privacy-minimum RelayProvider contract to a
// signed one-shot process. Times use Unix seconds so implementations do not
// need to reproduce Go's time.Time JSON formatting.
const RelaySidecarProtocol = "openfield-relay-sidecar-stdio-v1"

const (
	NotificationSidecarOperation           = "notification.deliver"
	OperationsNotificationSidecarOperation = "operations-notification.deliver"
	RelaySidecarDefaultsOperation          = "relay.agent-defaults"
	RelaySidecarIssueOperation             = "relay.issue"
	SidecarStatusAccepted                  = "accepted"
	SidecarStatusRejected                  = "rejected"
	SidecarStatusUnavailable               = "unavailable"
)

// NotificationSidecarRequest is one exact stdin JSON document. Body uses
// encoding/json's standard padded base64 representation. Implementations must
// treat it as opaque sensitive data and must not retain or log it.
type NotificationSidecarRequest struct {
	SchemaVersion int                  `json:"schemaVersion"`
	Operation     string               `json:"operation"`
	Delivery      NotificationDelivery `json:"delivery"`
}

type OperationsNotificationSidecarRequest struct {
	SchemaVersion int                            `json:"schemaVersion"`
	Operation     string                         `json:"operation"`
	Delivery      OperationsNotificationDelivery `json:"delivery"`
}

// RelaySidecarRequest is one exact stdin frame. Agent-defaults carries only
// schemaVersion and operation. Issue additionally carries role, an OpenField-
// generated opaque reference, and a whole-second UTC timestamp.
type RelaySidecarRequest struct {
	SchemaVersion   int       `json:"schemaVersion"`
	Operation       string    `json:"operation"`
	Role            RelayRole `json:"role,omitempty"`
	EndpointRef     string    `json:"endpointRef,omitempty"`
	RequestedAtUnix *int64    `json:"requestedAtUnix,omitempty"`
}

// RelaySidecarResponse has no free-form error or provider metadata. Accepted
// responses carry one bounded ICE snapshot; rejected/unavailable carry no
// servers or expiry.
type RelaySidecarResponse struct {
	SchemaVersion int         `json:"schemaVersion"`
	Status        string      `json:"status"`
	Servers       []ICEServer `json:"servers,omitempty"`
	ExpiresAtUnix int64       `json:"expiresAtUnix,omitempty"`
}

func RelayDefaultsSidecarRequest() RelaySidecarRequest {
	return RelaySidecarRequest{SchemaVersion: SchemaVersion, Operation: RelaySidecarDefaultsOperation}
}

func RelayIssueSidecarRequest(request RelayRequest) RelaySidecarRequest {
	requestedAtUnix := request.RequestedAt.Unix()
	return RelaySidecarRequest{
		SchemaVersion: SchemaVersion, Operation: RelaySidecarIssueOperation,
		Role: request.Role, EndpointRef: request.EndpointRef, RequestedAtUnix: &requestedAtUnix,
	}
}

func (request RelaySidecarRequest) RelayRequest() RelayRequest {
	requestedAtUnix := int64(0)
	if request.RequestedAtUnix != nil {
		requestedAtUnix = *request.RequestedAtUnix
	}
	return RelayRequest{
		SchemaVersion: SchemaVersion, Role: request.Role, EndpointRef: request.EndpointRef,
		RequestedAt: time.Unix(requestedAtUnix, 0).UTC(),
	}
}

func (response RelaySidecarResponse) RelayResult() RelayResult {
	result := RelayResult{SchemaVersion: SchemaVersion, Servers: make([]ICEServer, len(response.Servers))}
	for index, server := range response.Servers {
		result.Servers[index] = ICEServer{URLs: append([]string(nil), server.URLs...), Username: server.Username, Credential: server.Credential}
	}
	if response.ExpiresAtUnix != 0 {
		result.ExpiresAt = time.Unix(response.ExpiresAtUnix, 0).UTC()
	}
	return result
}

// NotificationSidecarResponse is one exact stdout JSON document. No message
// field exists, preventing endpoint, credential, tenant, or receiver-controlled
// text from crossing back into OpenField logs.
type NotificationSidecarResponse struct {
	SchemaVersion int    `json:"schemaVersion"`
	Status        string `json:"status"`
}

type OperationsNotificationSidecarResponse struct {
	SchemaVersion int    `json:"schemaVersion"`
	Status        string `json:"status"`
}

func ValidateNotificationSidecarRequest(request NotificationSidecarRequest) error {
	if request.SchemaVersion != SchemaVersion || request.Operation != NotificationSidecarOperation {
		return ErrInvalid
	}
	return ValidateNotificationDelivery(request.Delivery)
}

func ValidateNotificationSidecarResponse(response NotificationSidecarResponse) error {
	if response.SchemaVersion != SchemaVersion {
		return ErrInvalid
	}
	switch response.Status {
	case SidecarStatusAccepted, SidecarStatusRejected, SidecarStatusUnavailable:
		return nil
	default:
		return ErrInvalid
	}
}

func ValidateOperationsNotificationSidecarRequest(request OperationsNotificationSidecarRequest) error {
	if request.SchemaVersion != SchemaVersion || request.Operation != OperationsNotificationSidecarOperation {
		return ErrInvalid
	}
	return ValidateOperationsNotificationDelivery(request.Delivery)
}

func ValidateOperationsNotificationSidecarResponse(response OperationsNotificationSidecarResponse) error {
	if response.SchemaVersion != SchemaVersion {
		return ErrInvalid
	}
	switch response.Status {
	case SidecarStatusAccepted, SidecarStatusRejected, SidecarStatusUnavailable:
		return nil
	default:
		return ErrInvalid
	}
}

func ValidateRelaySidecarRequest(request RelaySidecarRequest) error {
	if request.SchemaVersion != SchemaVersion {
		return ErrInvalid
	}
	switch request.Operation {
	case RelaySidecarDefaultsOperation:
		if request.Role != "" || request.EndpointRef != "" || request.RequestedAtUnix != nil {
			return ErrInvalid
		}
		return nil
	case RelaySidecarIssueOperation:
		if request.RequestedAtUnix == nil {
			return ErrInvalid
		}
		return ValidateRelayRequest(request.RelayRequest())
	default:
		return ErrInvalid
	}
}

func ValidateRelaySidecarResponse(request RelaySidecarRequest, response RelaySidecarResponse) error {
	if ValidateRelaySidecarRequest(request) != nil || response.SchemaVersion != SchemaVersion {
		return ErrInvalid
	}
	switch response.Status {
	case SidecarStatusAccepted:
		result := response.RelayResult()
		if request.Operation == RelaySidecarDefaultsOperation {
			return ValidateRelayDefaults(result)
		}
		return ValidateRelayResult(request.RelayRequest(), result)
	case SidecarStatusRejected, SidecarStatusUnavailable:
		if len(response.Servers) != 0 || response.ExpiresAtUnix != 0 {
			return ErrInvalid
		}
		return nil
	default:
		return ErrInvalid
	}
}
