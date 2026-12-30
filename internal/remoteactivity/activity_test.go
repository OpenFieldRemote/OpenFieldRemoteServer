package remoteactivity

import (
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
)

func TestProjectRemoteActivityDerivesStatusDurationAndMore(t *testing.T) {
	now := time.Date(2026, 7, 22, 14, 0, 0, 0, time.UTC)
	ended := now.Add(-20 * time.Second)
	raw := []RawEvent{
		{OccurredAt: now, Kind: KindAttempt, DeviceName: "工作室电脑", DeviceState: "active", ControllerRelation: "unassigned_controller", Authorization: protocol.AuthorizationAssistance, Mode: "control", NewSinceReview: true},
		{OccurredAt: now.Add(-time.Minute), EndedAt: &ended, Kind: KindSession, DeviceName: "家里电脑", DeviceState: "active", ControllerRelation: "self", Authorization: protocol.AuthorizationDeviceTrust, Mode: "watch", Capabilities: protocol.AssistanceCapabilities(false)},
		{OccurredAt: now.Add(-2 * time.Minute), Kind: KindSession, DeviceName: "旧电脑", DeviceState: "revoked", ControllerRelation: "guest", Authorization: protocol.AuthorizationAssistance, Mode: "control", Capabilities: protocol.AssistanceCapabilities(true)},
	}
	timeline, err := Project(raw, 2)
	if err != nil {
		t.Fatal(err)
	}
	if timeline.Version != Version || !timeline.HasMore || len(timeline.Events) != 2 {
		t.Fatalf("timeline=%+v", timeline)
	}
	if timeline.Events[0].Status != StatusDenied || !timeline.Events[0].NeedsReview || len(timeline.Events[0].Capabilities) != 0 || timeline.Events[0].EndedAt != nil {
		t.Fatalf("attempt=%+v", timeline.Events[0])
	}
	session := timeline.Events[1]
	if session.Status != StatusCompleted || session.NeedsReview || session.EndedAt == nil || session.DurationSeconds == nil || *session.DurationSeconds != 40 {
		t.Fatalf("session=%+v", session)
	}
	raw[1].Capabilities[0] = "changed"
	if timeline.Events[1].Capabilities[0] != protocol.CapabilityScreen {
		t.Fatal("projected capabilities alias the input")
	}
}

func TestProjectRemoteActivityRejectsInvalidOrNonCanonicalFacts(t *testing.T) {
	now := time.Date(2026, 7, 22, 14, 0, 0, 0, time.UTC)
	valid := RawEvent{OccurredAt: now, Kind: KindSession, DeviceName: "电脑", DeviceState: "active", ControllerRelation: "self", Authorization: protocol.AuthorizationDeviceTrust, Mode: "watch", Capabilities: protocol.AssistanceCapabilities(false)}
	cases := []RawEvent{
		{OccurredAt: now, Kind: "unknown", DeviceName: "电脑", DeviceState: "active", ControllerRelation: "self", Authorization: protocol.AuthorizationDeviceTrust, Mode: "watch"},
		{OccurredAt: now, Kind: KindSession, DeviceName: " 电脑", DeviceState: "active", ControllerRelation: "self", Authorization: protocol.AuthorizationDeviceTrust, Mode: "watch", Capabilities: protocol.AssistanceCapabilities(false)},
		{OccurredAt: now, Kind: KindSession, DeviceName: "电脑", DeviceState: "missing", ControllerRelation: "self", Authorization: protocol.AuthorizationDeviceTrust, Mode: "watch", Capabilities: protocol.AssistanceCapabilities(false)},
		{OccurredAt: now, Kind: KindSession, DeviceName: "电脑", DeviceState: "active", ControllerRelation: "unknown", Authorization: protocol.AuthorizationDeviceTrust, Mode: "watch", Capabilities: protocol.AssistanceCapabilities(false)},
		{OccurredAt: now, Kind: KindSession, DeviceName: "电脑", DeviceState: "active", ControllerRelation: "self", Authorization: "unknown", Mode: "watch", Capabilities: protocol.AssistanceCapabilities(false)},
		{OccurredAt: now, Kind: KindSession, DeviceName: "电脑", DeviceState: "active", ControllerRelation: "self", Authorization: protocol.AuthorizationDeviceTrust, Mode: "view", Capabilities: protocol.AssistanceCapabilities(false)},
		{OccurredAt: now, Kind: KindSession, DeviceName: "电脑", DeviceState: "active", ControllerRelation: "self", Authorization: protocol.AuthorizationDeviceTrust, Mode: "watch", Capabilities: []string{protocol.CapabilityClipboard, protocol.CapabilityScreen}},
		{OccurredAt: now, Kind: KindAttempt, DeviceName: "电脑", DeviceState: "active", ControllerRelation: "self", Authorization: protocol.AuthorizationAssistance, Mode: "watch", Capabilities: protocol.AssistanceCapabilities(false)},
	}
	before := now.Add(-time.Second)
	invalidEnd := valid
	invalidEnd.EndedAt = &before
	cases = append(cases, invalidEnd)
	for index, item := range cases {
		if _, err := Project([]RawEvent{item}, 1); err == nil {
			t.Fatalf("case %d accepted: %+v", index, item)
		}
	}
	outOfOrder := valid
	outOfOrder.OccurredAt = now.Add(time.Second)
	if _, err := Project([]RawEvent{valid, outOfOrder}, 2); err == nil {
		t.Fatal("out-of-order events accepted")
	}
	if _, err := Project([]RawEvent{valid}, 0); err == nil {
		t.Fatal("zero limit accepted")
	}
	valid.DeviceName = strings.Repeat("机", 80)
	if _, err := Project([]RawEvent{valid}, 1); err != nil {
		t.Fatalf("80-rune device name rejected: %v", err)
	}
	valid.DeviceName += "器"
	if _, err := Project([]RawEvent{valid}, 1); err == nil {
		t.Fatal("81-rune device name accepted")
	}
}
