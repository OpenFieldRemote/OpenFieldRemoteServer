package webui

import (
	"strings"
	"testing"
)

func TestDeviceToolLauncherPreparesScreenlessLeastPrivilegeRequests(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	stylePayload, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	html, javascript, styles := string(indexPayload), string(appPayload), string(stylePayload)

	for _, fragment := range []string{
		`data-connection-preset="files" aria-pressed="false"`,
		`data-connection-preset="terminal" aria-pressed="false"`,
		`class="device-tool-launcher" data-roles="owner admin member"`,
		`id="detail-files" type="button" data-roles="owner admin member"`,
		`id="detail-terminal" type="button" data-roles="owner admin member"`,
		`id="detail-ports" type="button" data-roles="owner admin member" aria-expanded="false" aria-controls="native-port-handoff"`,
		`id="native-port-handoff" aria-labelledby="native-port-handoff-title" hidden`,
		`不会自动联网、启动命令、监听端口或传输文件`,
		`不含账号、密码、TOTP、协助码、Token、身份路径、Pin 或 Grant`,
		`id="native-port-plan-preview" tabindex="0"`,
		`id="download-native-port-plan" type="button"`,
		`owner-only 的 <code>-profile-file</code>`,
		`<code>-transport auto|relay|p2p</code>`,
		`不能覆盖被控端本机上限，显式 P2P 失败不会回退`,
		`配置不保存密码/TOTP 内容`,
		`<code>-credential-prompt</code>`,
		`不会从桌面入口、管道或配置自动启用`,
		`不请求屏幕，也不采集远端像素`,
		`Host P2P-only 或 Viewer 本次获批“严格 P2P”时，运行中的获权工具会话才按需创建 STUN-only WebRTC`,
	} {
		if !strings.Contains(html, fragment) {
			t.Fatalf("device tool launcher HTML missing %q", fragment)
		}
	}
	for _, fragment := range []string{
		`files: Object.freeze(["files"])`,
		`terminal: Object.freeze(["terminal"])`,
		`[elements.controlOnConnect, elements.clipboardOnConnect, elements.audioOnConnect]`,
		`elements.detailFiles.addEventListener("click", () => connectSelectedDevice("files"))`,
		`elements.detailTerminal.addEventListener("click", () => connectSelectedDevice("terminal"))`,
		`elements.detailPorts.addEventListener("click", prepareNativePortHandoff)`,
		`nativePortHandoff?.plan({ deviceId: deviceID, localPort, remotePort })`,
		`nativePortHandoff?.portPlan({ serverOrigin: location.origin, deviceId: deviceID, localPort, remotePort })`,
		`elements.downloadNativePortPlan.addEventListener("click", downloadNativePortHandoffPlan)`,
		`const preserveNativePortHandoff = state.selectedDeviceID === deviceID && !elements.nativePortHandoff.hidden`,
		`if (preserveNativePortHandoff && !elements.detailPorts.disabled) renderNativePortHandoff()`,
		`!capabilities.includes("screen")`,
		`自动 · 无画面工具默认 Relay，Host P2P-only 时直连`,
	} {
		if !strings.Contains(javascript, fragment) {
			t.Fatalf("device tool launcher JavaScript missing %q", fragment)
		}
	}
	for _, forbidden := range []string{
		`[elements.controlOnConnect, elements.clipboardOnConnect, elements.filesOnConnect`,
		`["screen", "files"]`,
		`["screen", "terminal"]`,
		`elements.screenOnConnect.checked = false;
			elements.filesOnConnect.checked = false`,
		`elements.screenOnConnect.checked = false;
			elements.terminalOnConnect.checked = false`,
	} {
		if strings.Contains(javascript, forbidden) {
			t.Fatalf("device tool launcher retained implicit screen request %q", forbidden)
		}
	}
	if !strings.Contains(styles, `.device-tool-launcher-actions`) ||
		!strings.Contains(styles, `grid-template-columns: repeat(auto-fit,minmax(104px,1fr))`) ||
		!strings.Contains(styles, `.native-port-handoff`) {
		t.Fatal("device tool launcher responsive layout contract is missing")
	}

	start := strings.Index(javascript, "function connectSelectedDevice(")
	if start < 0 {
		t.Fatal("cannot isolate device tool launcher preparation")
	}
	end := strings.Index(javascript[start:], "\n\n\tfunction renderNativePortHandoff(")
	if end < 0 {
		t.Fatal("cannot isolate device tool launcher preparation")
	}
	launcher := javascript[start : start+end]
	for _, forbidden := range []string{
		"fetch(", "new WebSocket", ".submit(", "requestSubmit", "sendTerminal", "queueFile", "localStorage", "indexedDB",
	} {
		if strings.Contains(launcher, forbidden) {
			t.Errorf("device tool launcher preparation contains authority, execution, transfer, or persistence primitive %q", forbidden)
		}
	}

	start = strings.Index(javascript, "function prepareNativePortHandoff(")
	if start < 0 {
		t.Fatal("cannot isolate native port handoff preparation")
	}
	end = strings.Index(javascript[start:], "\n\n\tasync function copyNativePortHandoffFragment(")
	if end < 0 {
		t.Fatal("cannot isolate native port handoff preparation")
	}
	handoff := javascript[start : start+end]
	for _, forbidden := range []string{
		"fetch(", "new WebSocket", "navigator.clipboard", "localStorage", "indexedDB", "location.href", "window.open", "openfield://", "secure_ports", "elements.form.submit",
	} {
		if strings.Contains(handoff, forbidden) {
			t.Errorf("native port handoff preparation contains authority, persistence, protocol, or launch primitive %q", forbidden)
		}
	}

	start = strings.Index(javascript, "function downloadNativePortHandoffPlan(")
	if start < 0 {
		t.Fatal("cannot isolate native port plan download")
	}
	end = strings.Index(javascript[start:], "\n\n\tconst connectionCapabilityOrder")
	if end < 0 {
		t.Fatal("cannot bound native port plan download")
	}
	download := javascript[start : start+end]
	for _, required := range []string{
		`new Blob([artifact.json], { type: artifact.mediaType })`,
		`anchor.download = artifact.fileName`,
		`URL.revokeObjectURL(objectURL)`,
	} {
		if !strings.Contains(download, required) {
			t.Errorf("native port plan download is missing %q", required)
		}
	}
	for _, forbidden := range []string{
		"fetch(", "new WebSocket", "navigator.clipboard", "localStorage", "sessionStorage", "indexedDB", "location.href", "window.open", "openfield://", "secure_ports", "password", "totp", "assistance",
	} {
		if strings.Contains(strings.ToLower(download), strings.ToLower(forbidden)) {
			t.Errorf("native port plan download contains authority, secret, launch, or persistence primitive %q", forbidden)
		}
	}
}
