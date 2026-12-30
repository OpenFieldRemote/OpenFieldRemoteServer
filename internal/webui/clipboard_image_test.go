package webui

import (
	"strings"
	"testing"
)

func TestExplicitBoundedImageClipboardContractsAreEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, marker := range []string{
		"const maxClipboardImageSize = 8 * 1024 * 1024",
		"const clipboardImageChunkSize = 24 * 1024",
		"const clipboardImageMaxTransferMilliseconds = 2 * 60 * 1000",
		"const clipboardImageBackpressureIdleMilliseconds = 15 * 1000",
		"clipboardCRC32(bytes.subarray",
		"crypto.subtle.digest(\"SHA-256\", bytes)",
		"不接受动画 PNG",
		"transfer.target !== sourceTarget",
		"clipboardImagePinnedPathReady(path, target)",
		"await waitClipboardImageBackpressure(path, target, deadline)",
		"clipboard_image_timeout",
		"clipboardImagePreviewTimer = setTimeout",
		"sendClipboardPlaintextPinned(context, chunk, path, target, transfer.deadline)",
		"decryptClipboardPayload(message, \"relay\", event.currentTarget)",
		"state.clipboardDecryptQueue = state.clipboardDecryptQueue.then",
		"clearClipboardImageState(\"连接已结束\")",
		"navigator.clipboard.write([new ClipboardItem",
	} {
		if !strings.Contains(app, marker) {
			t.Fatalf("image clipboard contract missing %q", marker)
		}
	}
	if strings.Contains(app, "navigator.clipboard.write([new ClipboardItem") && !strings.Contains(app, "elements.clipboardImageCopyLocal.addEventListener(\"click\"") {
		t.Fatal("image clipboard can be written without an explicit copy button")
	}
	if strings.Contains(app, "setInterval(sendClipboardImage") || strings.Contains(app, "clipboard.addEventListener(\"message\", copyLocalClipboardImage") {
		t.Fatal("image clipboard contains an implicit synchronization path")
	}
	if !strings.Contains(app, "elements.clipboardImageClear.addEventListener(\"click\", clearClipboardImagePreview)") {
		t.Fatal("image preview cannot be explicitly cleared")
	}

	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlData)
	for _, marker := range []string{
		`id="clipboard-image-card"`,
		`id="clipboard-image-read"`,
		`id="clipboard-image-paste-local"`,
		`id="clipboard-image-copy-local" type="button" disabled`,
		`id="clipboard-image-download" type="button" disabled`,
		`id="clipboard-image-clear" type="button" disabled`,
		"连续 15 秒无进展或总时长达到 2 分钟会失败清理",
		"远端预览保留 2 分钟",
		"不会静默覆盖本机剪贴板",
		"断线或收权会立即丢弃未完成传输和预览",
	} {
		if !strings.Contains(html, marker) {
			t.Fatalf("image clipboard disclosure missing %q", marker)
		}
	}
}
