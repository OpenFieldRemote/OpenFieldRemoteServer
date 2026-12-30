package provider

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func TestNotificationSidecarContract(t *testing.T) {
	delivery := NotificationDelivery{
		SchemaVersion: SchemaVersion, DeliveryID: "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		ContentType: NotificationContentType, Body: []byte("{}"),
	}
	request := NotificationSidecarRequest{SchemaVersion: SchemaVersion, Operation: NotificationSidecarOperation, Delivery: delivery}
	if err := ValidateNotificationSidecarRequest(request); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{SidecarStatusAccepted, SidecarStatusRejected, SidecarStatusUnavailable} {
		if err := ValidateNotificationSidecarResponse(NotificationSidecarResponse{SchemaVersion: SchemaVersion, Status: status}); err != nil {
			t.Fatalf("status %q: %v", status, err)
		}
	}
	request.Operation = "relay.issue"
	if err := ValidateNotificationSidecarRequest(request); err == nil {
		t.Fatal("unknown sidecar operation passed")
	}
	if err := ValidateNotificationSidecarResponse(NotificationSidecarResponse{SchemaVersion: SchemaVersion, Status: "ok"}); err == nil {
		t.Fatal("extensible response status passed")
	}
}

func TestOperationsNotificationSidecarContractIsDistinct(t *testing.T) {
	delivery := OperationsNotificationDelivery{
		SchemaVersion: SchemaVersion, DeliveryID: "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		ContentType: OperationsNotificationContentType, Body: []byte("{}"),
	}
	request := OperationsNotificationSidecarRequest{
		SchemaVersion: SchemaVersion, Operation: OperationsNotificationSidecarOperation, Delivery: delivery,
	}
	if err := ValidateOperationsNotificationSidecarRequest(request); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{SidecarStatusAccepted, SidecarStatusRejected, SidecarStatusUnavailable} {
		if err := ValidateOperationsNotificationSidecarResponse(OperationsNotificationSidecarResponse{SchemaVersion: SchemaVersion, Status: status}); err != nil {
			t.Fatalf("status %q: %v", status, err)
		}
	}
	request.Operation = NotificationSidecarOperation
	if err := ValidateOperationsNotificationSidecarRequest(request); err == nil {
		t.Fatal("security operation crossed operations sidecar boundary")
	}
}

func TestRelaySidecarContract(t *testing.T) {
	defaults := RelayDefaultsSidecarRequest()
	defaultsJSON, err := json.Marshal(defaults)
	if err != nil || string(defaultsJSON) != `{"schemaVersion":1,"operation":"relay.agent-defaults"}` {
		t.Fatalf("defaults JSON=%s err=%v", defaultsJSON, err)
	}
	defaultResponse := RelaySidecarResponse{
		SchemaVersion: SchemaVersion, Status: SidecarStatusAccepted,
		Servers: []ICEServer{{URLs: []string{"stun:stun.example.test:3478"}}},
	}
	if err := ValidateRelaySidecarRequest(defaults); err != nil {
		t.Fatal(err)
	}
	if err := ValidateRelaySidecarResponse(defaults, defaultResponse); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	request := RelayRequest{
		SchemaVersion: SchemaVersion, Role: RelayRoleViewer,
		EndpointRef: "hmac-sha256-" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)), RequestedAt: now,
	}
	wire := RelayIssueSidecarRequest(request)
	wireJSON, err := json.Marshal(wire)
	wantWire := `{"schemaVersion":1,"operation":"relay.issue","role":"viewer","endpointRef":"` + request.EndpointRef + `","requestedAtUnix":1785326400}`
	if err != nil || string(wireJSON) != wantWire {
		t.Fatalf("issue JSON=%s want=%s err=%v", wireJSON, wantWire, err)
	}
	response := RelaySidecarResponse{
		SchemaVersion: SchemaVersion, Status: SidecarStatusAccepted,
		Servers:       []ICEServer{{URLs: []string{"turn:turn.example.test:3478"}, Username: "short-lived", Credential: "secret"}},
		ExpiresAtUnix: now.Add(10 * time.Minute).Unix(),
	}
	if err := ValidateRelaySidecarRequest(wire); err != nil || wire.RelayRequest() != request {
		t.Fatalf("wire=%+v reconstructed=%+v err=%v", wire, wire.RelayRequest(), err)
	}
	if err := ValidateRelaySidecarResponse(wire, response); err != nil {
		t.Fatal(err)
	}
	responseJSON, err := json.Marshal(response)
	wantResponse := `{"schemaVersion":1,"status":"accepted","servers":[{"urls":["turn:turn.example.test:3478"],"username":"short-lived","credential":"secret"}],"expiresAtUnix":1785327000}`
	if err != nil || string(responseJSON) != wantResponse {
		t.Fatalf("response JSON=%s want=%s err=%v", responseJSON, wantResponse, err)
	}
	response.ExpiresAtUnix = now.Add(time.Minute).Unix()
	if err := ValidateRelaySidecarResponse(wire, response); err == nil {
		t.Fatal("short-lived Relay sidecar credential passed")
	}
	response = RelaySidecarResponse{SchemaVersion: SchemaVersion, Status: SidecarStatusUnavailable, Servers: defaultResponse.Servers}
	if err := ValidateRelaySidecarResponse(wire, response); err == nil {
		t.Fatal("failed Relay response carried servers")
	}
	wire.Operation = NotificationSidecarOperation
	if err := ValidateRelaySidecarRequest(wire); err == nil {
		t.Fatal("cross-class Relay sidecar operation passed")
	}
}
