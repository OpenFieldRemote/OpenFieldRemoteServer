package provider

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	NotificationContentType           = "application/vnd.openfield.security-event-batch+json;version=1"
	OperationsNotificationContentType = "application/vnd.openfield.relay-operations-event+json;version=1"
	MaxNotificationBodyBytes          = 64 << 10
	MaxRelayServers                   = 8
	MaxRelayURLs                      = 16
	MaxRelayURLsPerServer             = 8
	MaxRelayURLBytes                  = 2048
	MaxRelayUsernameBytes             = 256
	MaxRelayCredentialBytes           = 1024
	MinRelayCredentialTTL             = 2 * time.Minute
	MaxRelayCredentialTTL             = 24 * time.Hour
)

var (
	// ErrUnavailable is retryable. Implementations must not wrap endpoint,
	// credential, tenant, response-body, or user-controlled details into errors
	// returned across the OpenField runtime boundary.
	ErrUnavailable = errors.New("provider unavailable")
	// ErrRejected is a non-success response from an otherwise reached provider.
	ErrRejected = errors.New("provider rejected request")
	// ErrInvalid marks a request or response that violates this SDK contract.
	ErrInvalid = errors.New("provider contract is invalid")
)

// NotificationDelivery is a privacy-minimum, already-projected security event
// batch. Body is sensitive operational data even though direct identifiers are
// excluded; providers must not log it or use it as an authorization source.
type NotificationDelivery struct {
	SchemaVersion int    `json:"schemaVersion"`
	DeliveryID    string `json:"deliveryId"`
	ContentType   string `json:"contentType"`
	Body          []byte `json:"body"`
}

// NotificationProvider delivers bounded at-least-once notifications. A
// successful return acknowledges this DeliveryID; retries may repeat the exact
// same body and ID.
type NotificationProvider interface {
	ProviderDescriptor() Descriptor
	Deliver(context.Context, NotificationDelivery) error
}

// OperationsNotificationDelivery is an already projected Relay operations
// transition. It deliberately uses a distinct type and content type so an
// availability event cannot cross the security-notification runtime boundary.
type OperationsNotificationDelivery struct {
	SchemaVersion int    `json:"schemaVersion"`
	DeliveryID    string `json:"deliveryId"`
	ContentType   string `json:"contentType"`
	Body          []byte `json:"body"`
}

type OperationsNotificationProvider interface {
	ProviderDescriptor() Descriptor
	DeliverOperations(context.Context, OperationsNotificationDelivery) error
}

// ValidateNotificationDelivery enforces the SDK boundary before provider code
// runs. It deliberately does not parse Body: OpenField owns the event schema,
// while providers transport opaque exact bytes.
func ValidateNotificationDelivery(delivery NotificationDelivery) error {
	if delivery.SchemaVersion != SchemaVersion || delivery.ContentType != NotificationContentType ||
		len(delivery.Body) < 1 || len(delivery.Body) > MaxNotificationBodyBytes || !validOpaqueReference(delivery.DeliveryID) {
		return ErrInvalid
	}
	return nil
}

// CloneNotificationDelivery prevents a provider from mutating dispatcher-owned
// bytes or retaining a slice that OpenField later reuses.
func CloneNotificationDelivery(delivery NotificationDelivery) NotificationDelivery {
	delivery.Body = append([]byte(nil), delivery.Body...)
	return delivery
}

func ValidateOperationsNotificationDelivery(delivery OperationsNotificationDelivery) error {
	if delivery.SchemaVersion != SchemaVersion || delivery.ContentType != OperationsNotificationContentType ||
		len(delivery.Body) < 1 || len(delivery.Body) > MaxNotificationBodyBytes || !validOpaqueReference(delivery.DeliveryID) {
		return ErrInvalid
	}
	return nil
}

func CloneOperationsNotificationDelivery(delivery OperationsNotificationDelivery) OperationsNotificationDelivery {
	delivery.Body = append([]byte(nil), delivery.Body...)
	return delivery
}

// RelayRole is the only endpoint property visible to a RelayProvider.
type RelayRole string

const (
	RelayRoleAgent  RelayRole = "agent"
	RelayRoleViewer RelayRole = "viewer"
)

// RelayRequest contains no device, account, session, negotiation, IP, origin,
// or user identifier. EndpointRef is an opaque, process-keyed reference made by
// OpenField and is suitable only for separating credentials.
type RelayRequest struct {
	SchemaVersion int
	Role          RelayRole
	EndpointRef   string
	RequestedAt   time.Time
}

// ICEServer is the public SDK representation of the browser-compatible subset.
// It is converted into OpenField's authenticated signaling type only after
// validation.
type ICEServer struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}

// RelayResult is one exact credential snapshot. ExpiresAt is required whenever
// any TURN credential is present and is zero for non-credential defaults.
type RelayResult struct {
	SchemaVersion int
	Servers       []ICEServer
	ExpiresAt     time.Time
}

// RelayProvider supplies long-lived STUN-only Agent defaults and fresh,
// endpoint-separated session credentials. Implementations must be concurrent
// safe and honor context cancellation.
type RelayProvider interface {
	ProviderDescriptor() Descriptor
	AgentDefaults(context.Context) (RelayResult, error)
	Issue(context.Context, RelayRequest) (RelayResult, error)
}

func ValidateRelayRequest(request RelayRequest) error {
	if request.SchemaVersion != SchemaVersion ||
		request.Role != RelayRoleAgent && request.Role != RelayRoleViewer ||
		!validOpaqueReference(request.EndpointRef) || request.RequestedAt.IsZero() || request.RequestedAt.Location() != time.UTC {
		return ErrInvalid
	}
	return nil
}

// ValidateRelayDefaults requires a zero-expiry, credential-free, STUN-only
// snapshot so a long-lived Agent never caches an expiring TURN credential.
func ValidateRelayDefaults(result RelayResult) error {
	if result.SchemaVersion != SchemaVersion || !result.ExpiresAt.IsZero() {
		return ErrInvalid
	}
	credentialed, hasTURN, err := validateRelayServers(result.Servers, true)
	if err != nil || credentialed || hasTURN {
		return ErrInvalid
	}
	return nil
}

// ValidateRelayResult rejects malformed, static, expired, or overlong TURN
// credentials before they enter authenticated Agent/Viewer signaling.
func ValidateRelayResult(request RelayRequest, result RelayResult) error {
	if err := ValidateRelayRequest(request); err != nil || result.SchemaVersion != SchemaVersion || len(result.Servers) == 0 {
		return ErrInvalid
	}
	credentialed, hasTURN, err := validateRelayServers(result.Servers, false)
	if err != nil || hasTURN != credentialed {
		return ErrInvalid
	}
	if credentialed {
		if result.ExpiresAt.IsZero() || result.ExpiresAt.Location() != time.UTC {
			return ErrInvalid
		}
		ttl := result.ExpiresAt.Sub(request.RequestedAt)
		if ttl < MinRelayCredentialTTL || ttl > MaxRelayCredentialTTL {
			return ErrInvalid
		}
	} else if !result.ExpiresAt.IsZero() {
		return ErrInvalid
	}
	return nil
}

// CloneRelayResult deep-copies URLs so provider-owned slices cannot mutate
// already validated signaling state.
func CloneRelayResult(result RelayResult) RelayResult {
	cloned := result
	cloned.Servers = make([]ICEServer, len(result.Servers))
	for index, server := range result.Servers {
		cloned.Servers[index] = server
		cloned.Servers[index].URLs = append([]string(nil), server.URLs...)
	}
	return cloned
}

// ValidateProviderClass binds a runtime interface to its registered class.
func ValidateProviderClass(descriptor Descriptor, class Class) error {
	if err := ValidateDescriptor(descriptor); err != nil {
		return err
	}
	for _, candidate := range descriptor.Classes {
		if candidate == class {
			return nil
		}
	}
	return fmt.Errorf("%w: provider descriptor does not declare required class", ErrInvalid)
}

func validateRelayServers(servers []ICEServer, defaults bool) (credentialed, hasTURN bool, err error) {
	if len(servers) > MaxRelayServers {
		return false, false, ErrInvalid
	}
	totalURLs := 0
	for _, server := range servers {
		if len(server.URLs) < 1 || len(server.URLs) > MaxRelayURLsPerServer ||
			!validBoundedText(server.Username, MaxRelayUsernameBytes) || !validBoundedText(server.Credential, MaxRelayCredentialBytes) ||
			(server.Username == "") != (server.Credential == "") {
			return false, false, ErrInvalid
		}
		serverTURN := false
		for _, rawURL := range server.URLs {
			if !validBoundedText(rawURL, MaxRelayURLBytes) || rawURL != strings.TrimSpace(rawURL) {
				return false, false, ErrInvalid
			}
			scheme, rest, found := strings.Cut(rawURL, ":")
			if !found || rest == "" || rest != strings.TrimSpace(rest) {
				return false, false, ErrInvalid
			}
			switch strings.ToLower(scheme) {
			case "stun", "stuns":
			case "turn", "turns":
				serverTURN = true
				hasTURN = true
			default:
				return false, false, ErrInvalid
			}
			totalURLs++
		}
		serverCredentialed := server.Username != ""
		if defaults && (serverTURN || serverCredentialed) || serverCredentialed != serverTURN {
			return false, false, ErrInvalid
		}
		credentialed = credentialed || serverCredentialed
	}
	if totalURLs > MaxRelayURLs {
		return false, false, ErrInvalid
	}
	return credentialed, hasTURN, nil
}

func validOpaqueReference(value string) bool {
	const prefix = "hmac-sha256-"
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, prefix))
	return err == nil && len(decoded) == 32
}

func validBoundedText(value string, maximum int) bool {
	if len(value) > maximum || !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}
