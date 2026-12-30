package provider

import (
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

func TestNotificationDeliveryValidationAndCopy(t *testing.T) {
	delivery := NotificationDelivery{
		SchemaVersion: 1,
		DeliveryID:    opaqueReference(0x11),
		ContentType:   NotificationContentType,
		Body:          []byte(`{"format":"openfield-security-event-batch"}`),
	}
	if err := ValidateNotificationDelivery(delivery); err != nil {
		t.Fatal(err)
	}
	copy := CloneNotificationDelivery(delivery)
	delivery.Body[0] = 'X'
	if copy.Body[0] == 'X' {
		t.Fatal("notification body was not copied")
	}
	attacks := []func(*NotificationDelivery){
		func(value *NotificationDelivery) { value.SchemaVersion = 2 },
		func(value *NotificationDelivery) { value.DeliveryID = "raw-session" },
		func(value *NotificationDelivery) { value.ContentType = "application/json" },
		func(value *NotificationDelivery) { value.Body = nil },
		func(value *NotificationDelivery) { value.Body = make([]byte, MaxNotificationBodyBytes+1) },
	}
	for index, attack := range attacks {
		candidate := CloneNotificationDelivery(delivery)
		candidate.Body = []byte(`{}`)
		candidate.DeliveryID = opaqueReference(0x11)
		attack(&candidate)
		if err := ValidateNotificationDelivery(candidate); !errors.Is(err, ErrInvalid) {
			t.Errorf("notification attack %d err=%v", index, err)
		}
	}
}

func TestOperationsNotificationDeliveryIsIsolatedFromSecurityWire(t *testing.T) {
	delivery := OperationsNotificationDelivery{
		SchemaVersion: 1, DeliveryID: opaqueReference(0x33), ContentType: OperationsNotificationContentType,
		Body: []byte(`{"format":"openfield-relay-operations-event"}`),
	}
	if err := ValidateOperationsNotificationDelivery(delivery); err != nil {
		t.Fatal(err)
	}
	copy := CloneOperationsNotificationDelivery(delivery)
	delivery.Body[0] = 'X'
	if copy.Body[0] == 'X' {
		t.Fatal("operations notification body was not copied")
	}
	if err := ValidateOperationsNotificationDelivery(OperationsNotificationDelivery{
		SchemaVersion: 1, DeliveryID: opaqueReference(0x33), ContentType: NotificationContentType, Body: []byte(`{}`),
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("security content type crossed operations boundary: %v", err)
	}
	if err := ValidateNotificationDelivery(NotificationDelivery{
		SchemaVersion: 1, DeliveryID: opaqueReference(0x33), ContentType: OperationsNotificationContentType, Body: []byte(`{}`),
	}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("operations content type crossed security boundary: %v", err)
	}
}

func TestRelayRequestResultAndDefaultsValidation(t *testing.T) {
	now := time.Date(2026, 7, 29, 3, 0, 0, 0, time.UTC)
	request := RelayRequest{SchemaVersion: 1, Role: RelayRoleViewer, EndpointRef: opaqueReference(0x22), RequestedAt: now}
	result := RelayResult{
		SchemaVersion: 1,
		Servers: []ICEServer{
			{URLs: []string{"stun:stun.example.test:3478"}},
			{URLs: []string{"turn:turn.example.test:3478?transport=udp"}, Username: "temporary-user", Credential: "temporary-password"},
		},
		ExpiresAt: now.Add(10 * time.Minute),
	}
	if err := ValidateRelayRequest(request); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRelayResult(request, result); err != nil {
		t.Fatal(err)
	}
	defaults := RelayResult{SchemaVersion: 1, Servers: []ICEServer{{URLs: []string{"stun:stun.example.test:3478"}}}}
	if err := ValidateRelayDefaults(defaults); err != nil {
		t.Fatal(err)
	}
	copy := CloneRelayResult(result)
	result.Servers[0].URLs[0] = "stun:mutated.example"
	if copy.Servers[0].URLs[0] == result.Servers[0].URLs[0] {
		t.Fatal("relay result was not deeply copied")
	}

	requestAttacks := []RelayRequest{
		{},
		{SchemaVersion: 2, Role: RelayRoleViewer, EndpointRef: request.EndpointRef, RequestedAt: now},
		{SchemaVersion: 1, Role: "owner", EndpointRef: request.EndpointRef, RequestedAt: now},
		{SchemaVersion: 1, Role: RelayRoleViewer, EndpointRef: "viewer/session", RequestedAt: now},
		{SchemaVersion: 1, Role: RelayRoleViewer, EndpointRef: request.EndpointRef, RequestedAt: now.In(time.FixedZone("local", 3600))},
	}
	for index, candidate := range requestAttacks {
		if err := ValidateRelayRequest(candidate); !errors.Is(err, ErrInvalid) {
			t.Errorf("request attack %d err=%v", index, err)
		}
	}

	resultAttacks := []func(*RelayResult){
		func(value *RelayResult) { value.SchemaVersion = 2 },
		func(value *RelayResult) { value.Servers = nil },
		func(value *RelayResult) { value.Servers[1].URLs[0] = "https://turn.example.test" },
		func(value *RelayResult) { value.Servers[1].Username = "" },
		func(value *RelayResult) { value.Servers[1].Credential = "" },
		func(value *RelayResult) { value.Servers[1].URLs[0] = "stun:stun.example.test" },
		func(value *RelayResult) { value.ExpiresAt = now.Add(time.Minute) },
		func(value *RelayResult) { value.ExpiresAt = now.Add(MaxRelayCredentialTTL + time.Second) },
		func(value *RelayResult) { value.ExpiresAt = time.Time{} },
		func(value *RelayResult) { value.Servers[1].Credential = "bad\ncredential" },
	}
	for index, attack := range resultAttacks {
		candidate := CloneRelayResult(copy)
		attack(&candidate)
		if err := ValidateRelayResult(request, candidate); !errors.Is(err, ErrInvalid) {
			t.Errorf("result attack %d err=%v", index, err)
		}
	}
	if err := ValidateRelayDefaults(RelayResult{SchemaVersion: 1, Servers: copy.Servers}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("credentialed defaults err=%v", err)
	}
}

func TestProviderDescriptorMustDeclareRuntimeClass(t *testing.T) {
	descriptor := Descriptor{SchemaVersion: 1, ID: "example.provider", ProtocolVersion: 1, Classes: []Class{ClassRelay}}
	if err := ValidateProviderClass(descriptor, ClassRelay); err != nil {
		t.Fatal(err)
	}
	if err := ValidateProviderClass(descriptor, ClassNotification); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong class err=%v", err)
	}
	if err := ValidateProviderClass(descriptor, ClassOperationsNotification); !errors.Is(err, ErrInvalid) {
		t.Fatalf("operations notification class err=%v", err)
	}
}

func opaqueReference(value byte) string {
	data := make([]byte, 32)
	for index := range data {
		data[index] = value
	}
	return "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(data)
}
