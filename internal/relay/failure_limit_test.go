package relay

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

// Requests that reach the host and are not accepted add up, so one device
// cannot keep the question at the host on screen.
func TestRefusedRequestsAreLimited(t *testing.T) {
	hub := New("")
	hub.grantTimeout = 20 * time.Millisecond
	agent := startInviteTestAgent(t, hub, protocol.Message{Type: "agent_hello", DeviceID: "limited-host", Name: "Host",
		TrustedAccessEnabled: true, Capabilities: protocol.DeviceToolCapabilities(true, false, false)})
	go func() {
		for {
			var ignored protocol.Message
			if agent.client.ReadJSON(&ignored) != nil {
				return
			}
		}
	}()
	connect := func(address string) string {
		t.Helper()
		server, client := websocketPair(t)
		done := make(chan error, 1)
		go func() {
			done <- hub.ServeViewerAuthorized(server, address, func(_ context.Context, request AccountViewerRequest) (ViewerIdentity, error) {
				authorized := request.Viewer
				authorized.AccountAccess = "control"
				return authorized, nil
			})
		}()
		writeViewerHello(t, client, protocol.Message{Type: "viewer_hello", DeviceID: "limited-host", ViewerID: "ofr-account-viewer",
			Authorization: protocol.AuthorizationDeviceTrust, Mode: "watch", Capabilities: protocol.DeviceToolCapabilities(true, false, false)})
		var answer protocol.Message
		if err := client.ReadJSON(&answer); err != nil {
			t.Fatal(err)
		}
		_ = client.Close()
		<-done
		return answer.ErrorCode
	}
	for i := 0; i < 5; i++ {
		if code := connect("198.51.100.7:1000"); code != protocol.ErrorCodeHostConfirmationTimeout {
			t.Fatalf("request %d: %s", i, code)
		}
	}
	if code := connect("198.51.100.7:1000"); code != "rate_limited" {
		t.Fatalf("sixth request: %s", code)
	}
	if code := connect("198.51.100.8:1000"); code != protocol.ErrorCodeHostConfirmationTimeout {
		t.Fatalf("another address: %s", code)
	}
}

func TestExpiredFailuresAreDropped(t *testing.T) {
	now := time.Now()
	windows := map[string]failureWindow{"current": {count: 1, until: now.Add(time.Minute)}}
	for i := 0; i < 2000; i++ {
		windows[strconv.Itoa(i)] = failureWindow{count: 1, until: now.Add(-time.Second)}
	}
	dropExpired(windows, now)
	if len(windows) != 1 || windows["current"].count != 1 {
		t.Fatalf("%d windows left", len(windows))
	}
}
