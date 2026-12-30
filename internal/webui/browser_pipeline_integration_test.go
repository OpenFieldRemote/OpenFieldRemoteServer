package webui

import (
	"strings"
	"testing"
)

func TestBrowserPipelineApplicationIntegration(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	index, app := string(indexPayload), string(appPayload)

	for _, contract := range []string{
		`id="panel-browser-pipeline"`, `<script src="/browser_pipeline.js" defer></script>`,
		`当前路径最近 16 个已认证显示帧`, `路径切换即清空`, `Canvas 提交不代表 GPU 已呈现`,
		`标准媒体轨的内部解码不可拆分`, `不会进入性能凭据、审计或上传`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("browser pipeline markup is missing %q", contract)
		}
	}
	if strings.Count(index, `id="panel-browser-pipeline"`) != 1 {
		t.Error("browser pipeline diagnostics id must be unique")
	}
	moduleIndex := strings.Index(index, `<script src="/browser_pipeline.js" defer></script>`)
	appIndex := strings.Index(index, `<script src="/app.js" defer></script>`)
	if moduleIndex < 0 || appIndex < 0 || moduleIndex > appIndex {
		t.Error("browser pipeline module must load before the application")
	}

	for _, contract := range []string{
		`browserPipeline: window.OpenFieldBrowserPipeline?.initial?.() || null`,
		`const browserPipelineStartedAt = performance.now()`,
		`path: frame.codec === screenCodecHEVC ? "hevc_webcodecs" : frame.codec === screenCodecH264 ? "h264_webcodecs" : "jpeg"`,
		`path: "h264_rtp", effectiveFps: state.diagnostics.effectiveFPS, decodeMicroseconds: null`,
		`function browserPipelineMicroseconds(`, `function observeBrowserPipeline(`, `function browserPipelineSummary()`,
		`function renderBrowserPipeline()`, `renderBrowserPipeline();`,
		`decode: "主要：本地解码"`, `draw: "主要：Canvas 提交"`,
		`diagnostics.browserPipeline = window.OpenFieldBrowserPipeline?.initial?.() || null`,
		`browserPipelineReady: Boolean(browserPipeline?.ready)`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("browser pipeline application integration is missing %q", contract)
		}
	}
	if strings.Count(app, `path: "h264_rtp", effectiveFps: state.diagnostics.effectiveFPS, decodeMicroseconds: null`) != 1 {
		t.Error("RTP browser pipeline observation must be attached exactly once")
	}
	if strings.Count(app, `path: frame.codec === screenCodecHEVC ? "hevc_webcodecs" : frame.codec === screenCodecH264 ? "h264_webcodecs" : "jpeg"`) != 1 {
		t.Error("direct browser pipeline observation must be attached exactly once")
	}
}
