package webui

import (
	"strings"
	"testing"
)

func TestRTPVideoStatsApplicationIntegration(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	performancePayload, err := assets.ReadFile("static/performance_profile.js")
	if err != nil {
		t.Fatal(err)
	}
	index, app, performance := string(indexPayload), string(appPayload), string(performancePayload)

	for _, contract := range []string{
		`id="panel-rtp-video-stats"`, `<script src="/rtp_video_stats.js" defer></script>`,
		`最多 8 组增量`, `不保存 SSRC、track/mid/codec/transport/candidate ID`,
		`候选地址或 decoderImplementation`, `页面不会为此请求采集权限`,
		`不会进入性能凭据、审计或上传`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("RTP video stats markup is missing %q", contract)
		}
	}
	if strings.Count(index, `id="panel-rtp-video-stats"`) != 1 {
		t.Error("RTP video stats diagnostics id must be unique")
	}
	moduleIndex := strings.Index(index, `<script src="/rtp_video_stats.js" defer></script>`)
	appIndex := strings.Index(index, `<script src="/app.js" defer></script>`)
	if moduleIndex < 0 || appIndex < 0 || moduleIndex > appIndex {
		t.Error("RTP video stats module must load before the application")
	}

	for _, contract := range []string{
		`rtpVideoStats: window.OpenFieldRTPVideoStats?.initial?.() || null`,
		`panelRTPVideoStats: $("#panel-rtp-video-stats")`, `function resetRTPVideoStats()`,
		`function currentRTPVideoInboundReport(stats, pc)`, `report?.type === "inbound-rtp"`,
		`report.kind === "video" || report.mediaType === "video"`, `report.isRemote !== true`,
		`receiver.track?.kind === "video"`, `trackIDs.includes(report.trackIdentifier)`,
		`function projectRTPVideoStats(report)`, `sampledAtMilliseconds: Math.round(performance.now())`,
		`powerEfficientDecoder: typeof report.powerEfficientDecoder === "boolean"`,
		`observeRTPVideoStats(stats, pc);`, `function renderRTPVideoStats()`, `renderRTPVideoStats();`,
		`diagnostics.rtpVideoStats = window.OpenFieldRTPVideoStats?.initial?.() || null`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("RTP video stats application integration is missing %q", contract)
		}
	}
	if strings.Contains(app, "decoderImplementation") {
		t.Error("application must not read or render decoderImplementation")
	}
	if strings.Contains(performance, "rtpVideo") || strings.Contains(performance, "RTP 视频") {
		t.Error("RTP video stats must not silently extend the performance credential")
	}
	copyStart := strings.Index(app, "async function copyDiagnosticsSummary()")
	if copyStart < 0 {
		t.Fatal("copyDiagnosticsSummary is missing")
	}
	copyEnd := strings.Index(app[copyStart:], "\n\tfunction ")
	if copyEnd < 0 {
		t.Fatal("cannot isolate copyDiagnosticsSummary")
	}
	copySource := app[copyStart : copyStart+copyEnd]
	if strings.Contains(copySource, "rtpVideoStats") || strings.Contains(copySource, "rtpVideoStatsSummary") {
		t.Error("RTP video stats must remain outside copied diagnostics in this milestone")
	}
}
