package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestSenderTransportProfileBrowserValidationIsExactAndFailClosed(t *testing.T) {
	payload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(payload)
	start := strings.Index(app, "\tfunction normalizeStreamProfile(payload, sessionID)")
	if start < 0 {
		t.Fatal("stream profile validator is missing")
	}
	endRelative := strings.Index(app[start:], "\n\n\tfunction acceptStreamProfile(payload)")
	if endRelative <= 0 {
		t.Fatal("cannot isolate stream profile validator")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the sender transport browser contract test")
	}
	script := `
"use strict";
` + app[start:start+endRelative] + `
function check(condition, message) { if (!condition) throw new Error(message); }
function rejected(value) { try { normalizeStreamProfile(value, "session-one"); return false; } catch { return true; } }
const base = {
  type: "screen_profile", sessionId: "session-one", streamMode: "adaptive", streamPreference: "host",
	frameRatePreference: 0, hostFrameRateLimit: 0, bandwidthPreferenceKbps: 0, hostBandwidthLimitKbps: 0,
  streamResolution: "native", resolutionPreference: "host", effectiveMaxDimension: 1920,
  networkFeedback: false, networkPressureLevel: 0, networkMaxDimension: 0, observedReceiveKbps: 0,
  senderTransportFeedback: true, senderTransportPressureLevel: 2, senderTransportMaxDimension: 1920,
  agentObservedSendKbps: 2048, senderTransportRttMs: 88, senderBufferedBytes: 524288,
  mediaBudgetActive: true, mediaBudgetState: "sender_limited", targetMediaKbps: 1024, projectedMediaKbps: 3072,
  effectiveFps: 7, effectiveQuality: 66, pressureLevel: 2, pressureReason: "sender_transport_pressure",
};
const normalized = normalizeStreamProfile(base, "session-one");
check(normalized.senderTransportFeedback && normalized.senderTransportPressureLevel === 2, "valid sender pressure was not adopted");
check(normalized.agentObservedSendKbps === 2048 && normalized.senderTransportRttMs === 88 && normalized.senderBufferedBytes === 524288, "sender observations changed");
check(normalized.mediaBudgetActive && normalized.mediaBudgetState === "sender_limited" && normalized.targetMediaKbps === 1024 && normalized.projectedMediaKbps === 3072, "media budget observations changed");
const capped = normalizeStreamProfile({...base, frameRatePreference: 4, effectiveFps: 4}, "session-one");
check(capped.frameRatePreference === 4 && capped.effectiveFPS === 4, "valid frame-rate ceiling was not adopted");
const bandwidth = normalizeStreamProfile({...base, bandwidthPreferenceKbps: 2048}, "session-one");
check(bandwidth.bandwidthPreferenceKbps === 2048 && bandwidth.targetMediaKbps === 1024, "stricter runtime budget was not preserved");
const fair = normalizeStreamProfile({...base, mediaBudgetState: "host_fair_share", targetMediaKbps: 8333}, "session-one");
check(fair.mediaBudgetState === "host_fair_share" && fair.targetMediaKbps === 8333, "host fair-share budget was not adopted");
const idle = {...base, effectiveMaxDimension: 0, senderTransportFeedback: false, senderTransportPressureLevel: 0,
  senderTransportMaxDimension: 0, agentObservedSendKbps: 0, senderTransportRttMs: 0, senderBufferedBytes: 0,
  mediaBudgetActive: false, mediaBudgetState: "inactive", targetMediaKbps: 0,
  effectiveFps: 15, effectiveQuality: 92, pressureLevel: 0, pressureReason: "configured"};
check(normalizeStreamProfile(idle, "session-one").senderTransportFeedback === false, "idle sender state was rejected");
const hostCapped = normalizeStreamProfile({...idle, hostFrameRateLimit: 8, effectiveFps: 8, pressureReason: "host_frame_rate_limit"}, "session-one");
check(hostCapped.hostFrameRateLimit === 8 && hostCapped.effectiveFPS === 8, "valid Host frame-rate ceiling was not adopted");
const viewerLimited = normalizeStreamProfile({...idle, bandwidthPreferenceKbps: 512, mediaBudgetActive: true,
  mediaBudgetState: "viewer_limited", targetMediaKbps: 512, effectiveFps: 8, pressureReason: "viewer_preference"}, "session-one");
check(viewerLimited.mediaBudgetState === "viewer_limited" && viewerLimited.bandwidthPreferenceKbps === 512, "valid Viewer bandwidth ceiling was not adopted");
const hostLimited = normalizeStreamProfile({...idle, hostBandwidthLimitKbps: 2048, mediaBudgetActive: true,
  mediaBudgetState: "host_limited", targetMediaKbps: 2048, effectiveFps: 8, pressureReason: "host_bandwidth_limit"}, "session-one");
check(hostLimited.mediaBudgetState === "host_limited" && hostLimited.hostBandwidthLimitKbps === 2048, "valid Host bandwidth ceiling was not adopted");
check(rejected({...base, sessionId: "other"}), "cross-session profile was accepted");
check(rejected({...base, extra: true}), "unknown profile field was accepted");
check(rejected({...base, senderTransportFeedback: false}), "disabled sender feedback retained observations");
check(rejected({...base, senderTransportPressureLevel: 3}), "sender pressure exceeded final pressure");
check(rejected({...base, senderTransportMaxDimension: 1280}), "sender pressure dimension mismatch was accepted");
check(rejected({...base, effectiveMaxDimension: 2560}), "effective dimension ignored sender pressure");
check(rejected({...base, pressureReason: "configured"}), "positive pressure used a configured reason");
check(rejected({...base, senderTransportRttMs: 60001}), "sender RTT overflow was accepted");
check(rejected({...base, senderBufferedBytes: 1073741825}), "sender queue overflow was accepted");
check(rejected({...base, mediaBudgetActive: false}), "inactive media budget retained a target");
check(rejected({...base, mediaBudgetState: "available_bandwidth"}), "unknown media budget state was accepted");
check(rejected({...base, mediaBudgetState: "host_fair_share", targetMediaKbps: 7000}), "unknown host fair-share budget was accepted");
check(rejected({...base, targetMediaKbps: 127}), "media budget below the safety floor was accepted");
check(rejected({...base, frameRatePreference: 7}), "unknown frame-rate ceiling was accepted");
check(rejected({...base, frameRatePreference: 4, effectiveFps: 7}), "effective FPS escaped the session ceiling");
check(rejected({...base, hostFrameRateLimit: 7}), "unknown Host frame-rate ceiling was accepted");
check(rejected({...base, hostFrameRateLimit: 4, effectiveFps: 7}), "effective FPS escaped the Host frame-rate ceiling");
check(rejected({...idle, pressureReason: "host_frame_rate_limit"}), "Host frame-rate reason lacked a Host ceiling");
check(rejected({...idle, hostFrameRateLimit: 8, effectiveFps: 4, pressureReason: "host_frame_rate_limit"}), "Host frame-rate reason did not match the effective FPS");
check(rejected({...base, bandwidthPreferenceKbps: 1536}), "unknown bandwidth ceiling was accepted");
check(rejected({...base, bandwidthPreferenceKbps: 512, targetMediaKbps: 1024}), "effective media budget escaped the session ceiling");
check(rejected({...base, mediaBudgetState: "viewer_limited"}), "Viewer-limited state without a Viewer ceiling was accepted");
check(rejected({...base, bandwidthPreferenceKbps: 2048, mediaBudgetState: "viewer_limited", targetMediaKbps: 1024}), "Viewer-limited state did not match the selected ceiling");
check(rejected({...base, hostBandwidthLimitKbps: 1536}), "unknown Host bandwidth ceiling was accepted");
check(rejected({...base, hostBandwidthLimitKbps: 512, targetMediaKbps: 1024}), "effective media budget escaped the Host ceiling");
check(rejected({...base, mediaBudgetState: "host_limited"}), "Host-limited state without a Host ceiling was accepted");
check(rejected({...idle, hostBandwidthLimitKbps: 2048, bandwidthPreferenceKbps: 2048, mediaBudgetActive: true, mediaBudgetState: "viewer_limited", targetMediaKbps: 2048, effectiveFps: 8, pressureReason: "viewer_preference"}), "equal Viewer ceiling replaced the Host constraint source");
`
	if output, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("sender transport browser contract failed: %v\n%s", err, output)
	}
}
