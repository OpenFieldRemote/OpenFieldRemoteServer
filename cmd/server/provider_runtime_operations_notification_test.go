package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

type operationsSnapshotStoreFake struct {
	snapshot store.RelayOperationsDeliverySnapshot
	err      error
}

func (s operationsSnapshotStoreFake) RelayOperationsDeliverySnapshot(context.Context, string) (store.RelayOperationsDeliverySnapshot, error) {
	return s.snapshot, s.err
}

func TestRelayRuntimeOperationsNotificationHandlerIsExactReadOnlyAndRoleGated(t *testing.T) {
	now := time.Date(2026, 7, 29, 12, 30, 0, 0, time.UTC)
	database := operationsSnapshotStoreFake{snapshot: store.RelayOperationsDeliverySnapshot{
		Pending: 2, Delivered: 7, Dead: 1, LastSuccessAt: &now, NextAttemptAt: &now, LastOutcome: "retrying",
	}}
	request := func(role, method, suffix string) *httptest.ResponseRecorder {
		manager := relayRuntimeProbeTestManager(role, true)
		r := httptest.NewRequest(method, "http://127.0.0.1:8787/api/v1/auth/providers/relay-runtime/operations-notifications"+suffix, nil)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "probe-session"})
		w := httptest.NewRecorder()
		relayRuntimeOperationsNotificationHandler(manager, database, strings.Repeat("a", 64), "privacy-minimum-relay-operations-https-webhook")(w, r)
		return w
	}
	response := request("owner", http.MethodGet, "")
	var body relayRuntimeOperationsNotificationResponse
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &body) != nil ||
		!body.Configured || !body.EndpointReady || body.State != "dead" || body.Pending != 2 || body.Delivered != 7 || body.Dead != 1 ||
		body.LastOutcome != "retrying" || body.LastSuccessAt == nil || body.NextAttemptAt == nil {
		t.Fatalf("status=%d body=%s parsed=%+v", response.Code, response.Body.String(), body)
	}
	for _, forbidden := range []string{"endpointId", "url", "token", "deliveryId", "body", "attempts", "errorCode"} {
		if strings.Contains(response.Body.String(), forbidden) {
			t.Fatalf("response exposed %q: %s", forbidden, response.Body.String())
		}
	}
	if invalid := request("admin", http.MethodGet, "?replay=true"); invalid.Code != http.StatusBadRequest || strings.Contains(invalid.Body.String(), "replay") {
		t.Fatalf("invalid status=%d body=%s", invalid.Code, invalid.Body.String())
	}
	if wrongMethod := request("owner", http.MethodPost, ""); wrongMethod.Code != http.StatusMethodNotAllowed || wrongMethod.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("method status=%d body=%s", wrongMethod.Code, wrongMethod.Body.String())
	}
	for _, role := range []string{"member", "auditor"} {
		if denied := request(role, http.MethodGet, ""); denied.Code != http.StatusForbidden {
			t.Fatalf("role=%s status=%d body=%s", role, denied.Code, denied.Body.String())
		}
	}
}

func TestRelayRuntimeOperationsNotificationHandlerHasDisabledStartingAndUnavailableStates(t *testing.T) {
	manager := relayRuntimeProbeTestManager("owner", true)
	invoke := func(database relayOperationsDeliverySnapshotter, endpointID, mode string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/auth/providers/relay-runtime/operations-notifications", nil)
		r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "probe-session"})
		w := httptest.NewRecorder()
		relayRuntimeOperationsNotificationHandler(manager, database, endpointID, mode)(w, r)
		return w
	}
	disabled := invoke(nil, "", "")
	var body relayRuntimeOperationsNotificationResponse
	if disabled.Code != http.StatusOK || json.Unmarshal(disabled.Body.Bytes(), &body) != nil || body.Configured || body.State != "disabled" || body.LastOutcome != "idle" {
		t.Fatalf("disabled status=%d body=%s", disabled.Code, disabled.Body.String())
	}
	starting := invoke(nil, "", "sidecar")
	if starting.Code != http.StatusOK || json.Unmarshal(starting.Body.Bytes(), &body) != nil || !body.Configured || body.State != "starting" || body.EndpointReady {
		t.Fatalf("starting status=%d body=%s", starting.Code, starting.Body.String())
	}
	unavailable := invoke(operationsSnapshotStoreFake{err: errors.New("private database detail")}, strings.Repeat("b", 64), "sidecar")
	if unavailable.Code != http.StatusInternalServerError || strings.Contains(unavailable.Body.String(), "private database detail") {
		t.Fatalf("unavailable status=%d body=%s", unavailable.Code, unavailable.Body.String())
	}
}
