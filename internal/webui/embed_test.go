package webui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestWorkspaceNavigationUsesIndependentViewsAcrossDesktopAndMobile(t *testing.T) {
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
	index, app, styles := string(indexPayload), string(appPayload), string(stylePayload)
	for _, contract := range []string{
		`<body data-app-view="devices">`, `id="workspace-context"`, `id="workspace-title"`,
		`data-app-view-section="devices"`, `data-app-view-section="assist"`,
		`data-app-view-section="history"`, `data-app-view-section="settings"`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("workspace navigation markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		"function appViewAvailable(view)", `function selectAppView(view, scroll = true, historyMode = "none", focusHeading = false)`,
		`document.body.dataset.appView = selected`, `section.classList.toggle("is-view-hidden"`,
		`item.setAttribute("aria-current", "page")`, `selectAppView("assist", false)`,
		`selectAppView("settings", false)`, `selectAppView(button.dataset.view, true, "push", true)`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("workspace navigation behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{
		".app-view-section.is-view-hidden { display: none !important; }",
		".app-view-section:not(.is-view-hidden) { opacity: 1; transform: none; }",
		".sidebar { inset: auto 0 0; width: auto; height: 68px; display: flex;",
		".nav-list { width: 100%; grid-auto-flow: column;",
		".main-content { margin-left: 0; padding: 22px 16px 92px; }",
		`body[data-app-view="assist"] .hero-card { display: none; }`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("workspace navigation style is missing %q", contract)
		}
	}
	if strings.Contains(styles, "animation: view-in") || strings.Contains(styles, "@keyframes view-in") {
		t.Error("workspace visibility must not depend on an animation completing")
	}
}

func TestWorkspaceHistoryDeepLinksSettingsAndDropsBearerFragments(t *testing.T) {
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
	index, app, styles := string(indexPayload), string(appPayload), string(stylePayload)
	if !strings.Contains(index, `id="workspace-title" tabindex="-1"`) {
		t.Error("workspace title is not programmatically focusable")
	}
	for _, contract := range []string{
		"function workspaceRouteFromLocation()", "function updateWorkspaceHistory(view, settingsCategory, deviceID, mode, deviceOverlayEntry = false)",
		`url.searchParams.get("view")`, `url.searchParams.get("settings")`, `url.searchParams.get("device")`, `url.searchParams.set("settings", settingsCategory)`,
		`new URL(location.pathname, location.origin)`, `url.hash = ""`, `openfieldWorkspace: { view, settings: settingsCategory, device: deviceID, deviceOverlayEntry }`, "history[`${mode}State`]",
		`window.addEventListener("popstate"`, `if (!state.appRoutingReady || state.shareMode) return`,
		`applyWorkspaceRoute(requested, "replace", true, true)`, `reconcileDeviceDetailRoute`,
		`elements.deviceDetailClose.addEventListener("click", () => closeDeviceDetail())`,
		`elements.deviceDetail.hidden ? elements.managementProblem : elements.deviceDetailClose`,
		`const focusedDeviceAction = document.activeElement?.classList?.contains("detail-device")`,
		`target?.isConnected ? target : (currentCard || elements.refresh)`,
		`selectAppView(button.dataset.view, true, "push", true)`, `selectSettingsCategory(button.dataset.settingsCategory, "push")`,
		`state.appView = initialRoute.view`, `state.settingsCategory = initialRoute.settings`, `state.pendingDeviceRoute = initialRoute.device`,
		`applyWorkspaceRoute(initialRoute, "replace", false, false)`, `elements.workspaceTitle.focus({ preventScroll: true })`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("workspace history behavior is missing %q", contract)
		}
	}
	start := strings.Index(app, "function updateWorkspaceHistory(view, settingsCategory, deviceID, mode, deviceOverlayEntry = false)")
	if start < 0 {
		t.Fatal("cannot find workspace history writer")
	}
	end := strings.Index(app[start:], "\n\tfunction appViewAvailable(view)")
	if end < 0 {
		t.Fatal("cannot isolate workspace history writer")
	}
	historyWriter := app[start : start+end]
	if strings.Contains(historyWriter, "url.hash = location.hash") || strings.Contains(historyWriter, "${url.hash}") {
		t.Error("workspace history writer must not preserve bearer fragments")
	}
	for _, contract := range []string{
		".topbar h1:focus-visible", ".card-heading h2:focus-visible", ".management-card:focus-visible",
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("workspace focus styling is missing %q", contract)
		}
	}
}

func TestDeviceDetailRouteCanonicalizesWithoutSecrets(t *testing.T) {
	data, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(data)
	for _, bounds := range [][2]string{
		{"function applyWorkspaceRoute(", "\n\tfunction appViewAvailable("},
		{"function openDeviceDetail(", "\n\tfunction hideDeviceDetail("},
		{"function reconcileDeviceDetailRoute(", "\n\tasync function copyDeviceDetailLink("},
	} {
		segmentStart := strings.Index(app, bounds[0])
		if segmentStart < 0 {
			t.Fatalf("cannot find device route segment %q", bounds[0])
		}
		segmentEnd := strings.Index(app[segmentStart:], bounds[1])
		if segmentEnd < 0 {
			t.Fatalf("cannot isolate device route segment %q", bounds[0])
		}
		segment := app[segmentStart : segmentStart+segmentEnd]
		for _, forbidden := range []string{"fetch(", "new WebSocket(", ".submit(", `method: "POST"`} {
			if strings.Contains(segment, forbidden) {
				t.Errorf("device route segment %q contains forbidden connection or mutation primitive %q", bounds[0], forbidden)
			}
		}
	}
	start := strings.Index(app, "const appViewDetails = Object.freeze(")
	end := strings.Index(app, "\n\tfunction applyWorkspaceRoute(")
	if start < 0 || end <= start {
		t.Fatal("cannot isolate workspace route implementation")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the workspace route contract test")
	}
	script := `
global.location = {};
let written = null;
global.history = {
  state: null,
  replaceState(state, ignored, target) { written = { method: "replace", state, target }; this.state = state; },
  pushState(state, ignored, target) { written = { method: "push", state, target }; this.state = state; },
};
` + app[start:end] + `
function reset(raw) {
  const value = new URL(raw);
  global.location = { href: value.href, origin: value.origin, pathname: value.pathname, search: value.search, hash: value.hash };
  history.state = null;
  written = null;
}
function check(condition, message) { if (!condition) throw new Error(message); }
reset("https://relay.example/remote?device=studio-mac&token=secret#share=bearer");
let route = workspaceRouteFromLocation();
check(route.view === "devices" && route.device === "studio-mac", "valid device route was not parsed");
updateWorkspaceHistory("devices", "instance", route.device, "replace");
check(written.target === "/remote?device=studio-mac", "device route was not allowlist-canonicalized");
check(!written.target.includes("secret") && !written.target.includes("share") && !written.target.includes("#"), "secret material survived canonicalization");
check(written.state.openfieldWorkspace.device === "studio-mac" && written.state.openfieldWorkspace.deviceOverlayEntry === false, "history state is incomplete");
reset("https://relay.example/remote?view=devices&device=%2Fetc%2Fpasswd&code=1234");
route = workspaceRouteFromLocation();
check(route.device === "", "invalid device identifier was accepted");
updateWorkspaceHistory(route.view, route.settings, route.device, "replace");
check(written.target === "/remote", "invalid device or unknown query value survived canonicalization");
reset("https://relay.example/remote?view=assist&device=studio-mac&session=sensitive");
route = workspaceRouteFromLocation();
check(route.view === "assist" && route.device === "", "non-device workspace retained a device route");
updateWorkspaceHistory(route.view, route.settings, route.device, "replace");
check(written.target === "/remote?view=assist", "non-device workspace was not canonicalized");
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("workspace route contract failed: %v\n%s", err, output)
	}
}

func TestConnectionIntentIsLeastPrivilegePreviewedAndImmutable(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	stylesPayload, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	index, app, styles := string(indexPayload), string(appPayload), string(stylesPayload)
	for _, contract := range []string{
		`class="connection-preset-buttons" role="group" aria-label="最小权限连接预设"`,
		`data-connection-preset="watch" aria-pressed="true"`, `data-connection-preset="control" aria-pressed="false"`,
		`data-connection-preset="collaborate" aria-pressed="false"`,
		`data-connection-preset="files" aria-pressed="false"`, `data-connection-preset="terminal" aria-pressed="false"`,
		`data-connection-preset="wake" aria-pressed="false"`, `data-connection-preset="power" aria-pressed="false"`,
		`id="screen-on-connect" type="checkbox" checked`, `id="wake-on-connect" type="checkbox"`, `id="power-on-connect" type="checkbox"`,
		`id="connection-intent-preview" role="status" aria-live="polite" aria-atomic="true"`,
		`id="connection-intent-target"`, `id="connection-intent-scope-label"`, `id="connection-intent-scope"`, `id="connection-intent-authorization"`, `id="connection-intent-capabilities"`,
		`id="connection-intent-transport"`, `id="connection-intent-risk"`, `确认并开始连接`,
		`这是待签署请求，不是已获授权；被控端仍可拒绝或只签署其中一部分。`,
		`与 Host 路径上限取交集`, `策略或逐会话授权未收到时不会创建 WebRTC 或 ICE 候选`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("connection intent markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`connectionIntent: null`, `const connectionCapabilityOrder = Object.freeze(["screen", "control", "clipboard", "files", "terminal", "audio", "wake", "power"])`,
		`watch: Object.freeze(["screen"])`, `control: Object.freeze(["screen", "control"])`,
		`collaborate: Object.freeze(["screen", "control", "clipboard"])`, `files: Object.freeze(["files"])`, `terminal: Object.freeze(["terminal"])`,
		`wake: Object.freeze(["wake"])`, `power: Object.freeze(["power"])`, `function createConnectionIntent(input)`,
		`function publicConnectionIntent(intent)`, `function renderConnectionIntentPreview()`, `function activeConnectionTransportPreference()`,
		`const intent = connectionIntentFromForm(invitation)`, `state.connectionIntent = publicConnectionIntent(intent)`,
		`const requestedCapabilities = intent.capabilities.slice()`, `state.pendingViewerHello = { deviceId: intent.deviceID, code: intent.code`,
		`if (!connectionIntentDeviceStillCurrent(intent))`, `current.accountAccess === intent.directoryAccess`, `state.connectionIntent = null`,
		`directoryAccess === "view"`, `elements.controlOnConnect.disabled = directoryAccess === "view"`,
		`preferredTransport: activeConnectionTransportPreference()`, `activeConnectionTransportPreference() === "relay"`,
		`state.secure.transportPolicy === "relay_only"`, `context?.transportPolicy === "p2p_only"`, `transportPolicyCanStart !== true`,
		`type: "web_transport_request", sessionId: state.sessionID, preference: "p2p", capabilities`, `function acceptWebTransportStatus(payload, context)`,
		`type: "transport_policy_request", sessionId: state.sessionID`, `function acceptTransportPolicy(payload, context)`,
		`Object.keys(payload || {}).sort().join(",") !== "policy,sessionId,type"`, `Host 已收紧为仅加密 Relay`,
		`Host 已允许自动路径；为避免静默升级，本次会话继续使用 Relay`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("connection intent behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`.connection-preset-buttons { display: grid; grid-template-columns: repeat(auto-fit,minmax(104px,1fr));`,
		`.connection-preset-buttons button[aria-pressed="true"]`, `.connection-intent-preview {`,
		`.connection-intent-preview dl { display: grid; grid-template-columns: repeat(2,minmax(0,1fr));`,
		`.connection-preset-buttons { grid-template-columns: 1fr; }`, `.connection-intent-preview dl { grid-template-columns: 1fr; }`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("connection intent styling is missing %q", contract)
		}
	}

	previewStart := strings.Index(app, "function applyConnectionPreset(name)")
	previewEnd := strings.Index(app, "\n\tfunction activeConnectionTransportPreference()")
	if previewStart < 0 || previewEnd <= previewStart {
		t.Fatal("cannot isolate connection intent preview")
	}
	preview := app[previewStart:previewEnd]
	for _, forbidden := range []string{"fetch(", "new WebSocket(", ".submit(", "requestSubmit", "localStorage", "indexedDB", "history."} {
		if strings.Contains(preview, forbidden) {
			t.Errorf("connection intent preview contains authority or persistence primitive %q", forbidden)
		}
	}

	connectStart := strings.Index(app, "async function connect(event)")
	if connectStart < 0 {
		t.Fatal("cannot find connection submission")
	}
	connectEndRelative := strings.Index(app[connectStart:], "\n\tasync function handleViewerSocketClose(")
	if connectEndRelative < 0 {
		t.Fatal("cannot isolate connection submission")
	}
	connect := app[connectStart : connectStart+connectEndRelative]
	firstAwait := strings.Index(connect, "await ensureViewerIdentity()")
	intentRead := strings.Index(connect, "const intent = connectionIntentFromForm(invitation)")
	if intentRead < 0 || firstAwait < 0 || intentRead >= firstAwait {
		t.Fatal("connection intent is not captured before asynchronous identity work")
	}
	for _, forbidden := range []string{
		"elements.screenOnConnect.checked", "elements.controlOnConnect.checked", "elements.clipboardOnConnect.checked", "elements.filesOnConnect.checked",
		"elements.terminalOnConnect.checked", "elements.audioOnConnect.checked", "elements.wakeOnConnect.checked", "elements.powerOnConnect.checked", "elements.transportPreference.value",
	} {
		if strings.Contains(connect[firstAwait:], forbidden) {
			t.Errorf("connection submission rereads mutable form state after asynchronous work via %q", forbidden)
		}
	}
	if strings.Count(connect, "if (!connectionIntentDeviceStillCurrent(intent))") != 2 {
		t.Fatal("connection submission must recheck directory identity after both Viewer identity and Agent pin work")
	}

	start := strings.Index(app, "const connectionCapabilityOrder = Object.freeze(")
	end := strings.Index(app, "\n\tfunction connectionPresetFor(")
	canonicalStart := strings.Index(app, "function canonicalCapabilities(values)")
	canonicalEndRelative := strings.Index(app[canonicalStart:], "\n\n\tasync function readAssistanceShareFragment()")
	currentStart := strings.Index(app, "function connectionIntentDeviceStillCurrent(intent)")
	currentEndRelative := strings.Index(app[currentStart:], "\n\tfunction connectionPreparationContext(")
	if start < 0 || end <= start || canonicalStart < 0 || canonicalEndRelative <= 0 || currentStart < 0 || currentEndRelative <= 0 {
		t.Fatal("cannot isolate executable connection intent implementation")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the connection intent contract test")
	}
	script := `
"use strict";
const deviceRoutePattern = /^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$/u;
` + app[canonicalStart:canonicalStart+canonicalEndRelative] + app[start:end] + app[currentStart:currentStart+currentEndRelative] + `
function check(condition, message) { if (!condition) throw new Error(message); }
function base(overrides = {}) {
  return {
	allowedCapabilities: null, audio: false, authorization: "device_trust", clipboard: false, code: "", control: false,
	deviceID: "studio-mac", directoryAccess: "control", directoryIdentityKey: "A".repeat(43), directoryOnline: true, directoryStatus: "active",
	files: false, guest: false, power: false, screen: true, terminal: false, transport: "auto", wake: false, ...overrides,
  };
}

let source = base();
let intent = createConnectionIntent(source);
check(intent.ok && intent.mode === "watch" && intent.capabilities.join(",") === "screen", "watch intent was not least privilege");
check(Object.isFrozen(intent) && Object.isFrozen(intent.capabilities), "intent or capability snapshot is mutable");
source.control = true;
check(intent.mode === "watch" && intent.capabilities.join(",") === "screen", "source mutation changed captured intent");
let publicIntent = publicConnectionIntent(intent);
check(!Object.prototype.hasOwnProperty.call(publicIntent, "code") && Object.isFrozen(publicIntent) && Object.isFrozen(publicIntent.capabilities), "public intent retained a code or mutable capability list");
intent = createConnectionIntent(base({ control: true, clipboard: true, files: true, terminal: true, audio: true, wake: true, transport: "relay" }));
check(intent.ok && intent.mode === "control" && intent.capabilities.join(",") === "screen,control,clipboard,files,terminal,audio,wake" && intent.transport === "relay", "custom intent was not canonical");
intent = createConnectionIntent(base({ screen: false, wake: true }));
check(intent.ok && intent.mode === "watch" && intent.capabilities.join(",") === "wake", "screen-free wake intent was rejected");
intent = createConnectionIntent(base({ screen: false, power: true }));
check(intent.ok && intent.mode === "watch" && intent.capabilities.join(",") === "power", "screen-free power intent was rejected");
intent = createConnectionIntent(base({ screen: false, files: true }));
check(intent.ok && intent.mode === "watch" && intent.capabilities.join(",") === "files", "screen-free files intent was rejected");
intent = createConnectionIntent(base({ screen: false, terminal: true }));
check(intent.ok && intent.mode === "watch" && intent.capabilities.join(",") === "terminal", "screen-free terminal intent was rejected");
intent = createConnectionIntent(base({ screen: false, files: true, transport: "p2p" }));
check(intent.ok && intent.transport === "p2p", "strict P2P file intent was rejected");
check(!createConnectionIntent(base({ screen: false, wake: true, transport: "p2p" })).ok, "metadata-only wake accepted a strict P2P application path");
check(!createConnectionIntent(base({ screen: false, control: true })).ok, "screen-free desktop control was accepted");
check(!createConnectionIntent(base({ screen: false, clipboard: true })).ok, "screen-free clipboard was accepted");
check(!createConnectionIntent(base({ screen: false, audio: true })).ok, "screen-free audio was accepted");
intent = createConnectionIntent(base({ authorization: "assistance", code: "482631", guest: true, allowedCapabilities: ["screen", "control"], control: true }));
check(intent.ok && intent.capabilities.join(",") === "screen,control", "guest subset was rejected");
check(!createConnectionIntent(base({ authorization: "assistance", code: "482631", guest: true, allowedCapabilities: ["screen"], control: true })).ok, "guest exceeded signed capability ceiling");
check(!createConnectionIntent(base({ authorization: "assistance", code: "482631", guest: true, allowedCapabilities: ["wake"], screen: false, wake: true })).ok, "guest wake capability was accepted");
check(!createConnectionIntent(base({ authorization: "assistance", code: "482631", guest: true, allowedCapabilities: ["power"], screen: false, power: true })).ok, "guest power capability was accepted");
check(!createConnectionIntent(base({ deviceID: "../../secret" })).ok, "invalid device identifier was accepted");
check(!createConnectionIntent(base({ authorization: "assistance", code: "bad value" })).ok, "invalid assistance code was accepted");
check(!createConnectionIntent(base({ transport: "direct" })).ok, "unknown transport was accepted");
check(!createConnectionIntent(base({ allowedCapabilities: ["control", "screen"] })).ok, "non-canonical capability order was accepted");
check(!createConnectionIntent(base({ directoryAccess: "view", control: true })).ok, "view-only account ceiling allowed control mode");
check(!createConnectionIntent(base({ directoryAccess: "view", screen: false, power: true })).ok, "view-only account ceiling allowed remote power");
check(createConnectionIntent(base({ directoryAccess: "view", clipboard: true })).ok, "view mode incorrectly removed independently authorized tools");
const state = { devices: [{ id: "studio-mac", status: "active", online: true, identityKey: "A".repeat(43), accountAccess: "control" }] };
check(connectionIntentDeviceStillCurrent(createConnectionIntent(base())), "unchanged directory snapshot was rejected");
state.devices[0].accountAccess = "view";
check(!connectionIntentDeviceStillCurrent(createConnectionIntent(base())), "account access drift did not invalidate the captured request");
const extra = base(); extra.token = "secret";
check(!createConnectionIntent(extra).ok, "unknown intent field was accepted");
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("connection intent executable contract failed: %v\n%s", err, output)
	}
}

func TestViewerTURNProbeIsRelayOnlyOneTimeAndPrivacyMinimal(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	probePayload, err := assets.ReadFile("static/viewer_turn_probe.js")
	if err != nil {
		t.Fatal(err)
	}
	index, app, probe := string(indexPayload), string(appPayload), string(probePayload)
	for _, contract := range []string{
		`id="account-center-relay-viewer-data-plane-probe"`, `id="account-center-relay-viewer-data-plane-probe-title"`,
		`id="account-center-relay-viewer-data-plane-probe-boundary"`, `<script src="/viewer_turn_probe.js" defer></script>`, `<script src="/viewer_relay_monitor.js" defer></script>`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("Viewer TURN probe markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`const viewerTURNProbe = globalThis.OpenFieldViewerTURNProbe`, `viewerTURNProbe.validPreparationEnvelope(preparationEnvelope)`,
		`preparationEnvelope = null`, `viewerTURNProbe.validReceipt(receipt)`, `accountWorkspaceReadIsCurrent(read)`,
		`body: JSON.stringify({action: "complete", probeId: probeID, outcome: localResult.outcome, stage: localResult.stage})`,
		`结果只覆盖此浏览器此刻的网络路径`, `不是可信终端证明`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("Viewer TURN probe integration is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`iceTransportPolicy: "relay"`, `crypto.getRandomValues(challenge)`, `local.candidateType === "relay" && remote.candidateType === "relay"`,
		`globalThis.OpenFieldViewerTURNProbe = Object.freeze`, `return fixedResult("suppressed", "busy")`, `offerer.close()`, `answerer.close()`,
	} {
		if !strings.Contains(probe, contract) {
			t.Errorf("Viewer TURN probe implementation is missing %q", contract)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the Viewer TURN probe validator test")
	}
	script := probe + `
function check(condition, message) { if (!condition) throw new Error(message); }
const preparation = {
  schemaVersion: 1,
  preparation: {
    schemaVersion: 1,
    probeId: "AAAAAAAAAAAAAAAAAAAAAA",
    deadline: Math.floor(Date.now() / 1000) + 30,
    timeoutSeconds: 20,
    offererServers: [{urls: ["turn:relay.example.test:3478?transport=udp"], username: "offerer-user", credential: "offerer-secret"}],
    answererServers: [{urls: ["turns:relay.example.test:5349?transport=tcp"], username: "answerer-user", credential: "answerer-secret"}],
  },
};
(async () => {
  check(OpenFieldViewerTURNProbe.validPreparationEnvelope(preparation), "valid preparation was rejected");
  check(!OpenFieldViewerTURNProbe.validPreparationEnvelope({...preparation, providerId: "private"}), "unknown preparation field was accepted");
  const shared = JSON.parse(JSON.stringify(preparation));
  shared.preparation.answererServers[0].username = "offerer-user";
  shared.preparation.answererServers[0].credential = "offerer-secret";
  check(!OpenFieldViewerTURNProbe.validPreparationEnvelope(shared), "shared credential was accepted");
  const unsupported = await OpenFieldViewerTURNProbe.run(preparation);
  check(unsupported.outcome === "suppressed" && unsupported.stage === "unsupported" && Object.keys(unsupported).length === 2, "unsupported result was not fixed");
  class FakePeerConnection extends EventTarget {
    static instances = [];
    constructor(configuration) {
      super();
      this.configuration = configuration;
      this.iceGatheringState = "gathering";
      this.localDescription = null;
      this.closed = false;
      FakePeerConnection.instances.push(this);
    }
    createDataChannel() { return {binaryType: "", readyState: "connecting"}; }
    async createOffer() { return {type: "offer", sdp: ""}; }
    async setLocalDescription(description) { this.localDescription = description; }
    close() { this.closed = true; }
  }
  globalThis.RTCPeerConnection = FakePeerConnection;
  const controller = new AbortController();
  const aborting = OpenFieldViewerTURNProbe.run(preparation, {signal: controller.signal, abortStage: () => "visibility"});
  controller.abort();
  const hidden = await aborting;
  check(hidden.outcome === "suppressed" && hidden.stage === "visibility", "visibility abort was not privacy-minimal");
  check(FakePeerConnection.instances.length === 2 && FakePeerConnection.instances.every(peer => peer.closed), "aborted probe did not close both peer connections");
  const receipt = {schemaVersion: 1, probe: {schemaVersion: 1, vantage: "viewer", outcome: "passed", stage: "complete"}};
  check(OpenFieldViewerTURNProbe.validReceipt(receipt), "valid receipt was rejected");
  check(!OpenFieldViewerTURNProbe.validReceipt({...receipt, candidate: "private"}), "receipt with network data was accepted");
})().catch(error => { console.error(error); process.exitCode = 1; });
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Viewer TURN probe validator failed: %v\n%s", err, output)
	}
}

func TestConnectionPreparationIsCancellableContextBoundAndStaleSafe(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	stylesPayload, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	index, app, styles := string(indexPayload), string(appPayload), string(stylesPayload)
	for _, contract := range []string{
		`id="connection-preparation" role="status" aria-live="polite" aria-atomic="true"`,
		`aria-labelledby="connection-preparation-title" aria-describedby="connection-preparation-detail" hidden`,
		`id="connection-preparation-detail"`, `id="cancel-connection-preparation" type="button">取消连接`,
		`尚未创建远控会话或网络连接。`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("connection preparation markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`.connection-preparation { display: flex;`, `.connection-preparation[hidden] { display: none; }`,
		`.connection-preparation button:focus-visible`, `.connection-preparation { align-items: stretch; flex-direction: column; }`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("connection preparation styling is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`connectionAttemptCounter: 0`, `connectionAttempt: null`, `function connectionPreparationContext()`,
		`function beginConnectionPreparation(intent)`, `const attempt = Object.freeze({ id: state.connectionAttemptCounter })`,
		`function connectionPreparationCanContinue(attempt, context)`, `function cancelConnectionPreparation(showNotice = true, restoreFocus = true)`,
		`elements.cancelConnectionPreparation.addEventListener("click"`, `if (selected !== "assist") cancelConnectionPreparation(true, false)`,
		`cancelConnectionPreparation(false, false);`, `elements.form.setAttribute("aria-busy", "true")`,
		`尚未创建远控会话或 WebSocket；取消后迟到结果不能继续连接。`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("connection preparation behavior is missing %q", contract)
		}
	}

	start := strings.Index(app, "function connectionPreparationContext()")
	end := strings.Index(app, "\n\tfunction updateAuthorizationForm()")
	if start < 0 || end <= start {
		t.Fatal("cannot isolate connection preparation state machine")
	}
	preparation := app[start:end]
	for _, forbidden := range []string{"fetch(", "new WebSocket(", ".submit(", "requestSubmit", "localStorage", "indexedDB", "history."} {
		if strings.Contains(preparation, forbidden) {
			t.Errorf("connection preparation state machine contains authority or persistence primitive %q", forbidden)
		}
	}

	connectStart := strings.Index(app, "async function connect(event)")
	connectEndRelative := strings.Index(app[connectStart:], "\n\tasync function handleViewerSocketClose(")
	if connectStart < 0 || connectEndRelative < 0 {
		t.Fatal("cannot isolate connection submission for preparation ordering")
	}
	connect := app[connectStart : connectStart+connectEndRelative]
	begin := strings.Index(connect, "const attempt = beginConnectionPreparation(intent)")
	identity := strings.Index(connect, "await ensureViewerIdentity()")
	finish := strings.Index(connect, "finishConnectionPreparation(attempt)")
	socket := strings.Index(connect, "new WebSocket(")
	if begin < 0 || identity <= begin || finish <= identity || socket <= finish {
		t.Fatal("connection preparation is not owned from before identity work through the WebSocket boundary")
	}
	if strings.Count(connect, "connectionPreparationCanContinue(attempt, preparationContext)") < 7 {
		t.Fatal("connection submission does not guard every asynchronous identity and pin continuation")
	}
	for _, contract := range []string{
		`reconcilePinnedDeviceKey(state.device, () => connectionPreparationCanContinue(attempt, preparationContext))`,
		`verifyLocalDeviceFingerprint(state.device, () => connectionPreparationCanContinue(attempt, preparationContext))`,
		"if (!canCommit()) return null;\n\t\tsaveDeviceKey(device.id, expected)",
		"if (!canCommit()) return false;\n\t\tsaveDeviceKey(device.id, device.identityKey)",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("late pin mutation guard is missing %q", contract)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the connection preparation contract test")
	}
	script := `
"use strict";
const notices = [];
const state = {
  shareMode: false,
  assistanceShare: null,
  config: { authenticationRequired: true, authenticated: true, localDirect: false, principal: { userId: "user-1", sessionId: "login-1", role: "member" } },
  devices: [{ id: "studio-mac", name: "Studio", alias: "工作室" }],
  connectionAttemptCounter: 0, connectionAttempt: null, connectionIntent: null, device: { id: "old" },
};
const attributes = new Map();
const elements = {
  connectionPreparation: { hidden: true }, connectionPreparationDetail: { textContent: "" },
  form: { setAttribute(name, value) { attributes.set(name, value); }, removeAttribute(name) { attributes.delete(name); } },
  connectButton: { disabled: false, focus() { this.focused = true; } },
};
const connectionCapabilityLabels = { screen: "屏幕观看", control: "键鼠控制" };
function displayDeviceName(device) { return device.alias || device.name || device.id; }
function publicConnectionIntent(intent) { return Object.freeze({ deviceID: intent.deviceID, capabilities: Object.freeze(intent.capabilities.slice()), transport: intent.transport }); }
function toast(message) { notices.push(message); }
function requestAnimationFrame(callback) { callback(); }
function secureRuntimeReadiness() { return { ready: true }; }
` + preparation + `
function check(condition, message) { if (!condition) throw new Error(message); }
const secretIntent = { deviceID: "studio-mac", code: "482631", capabilities: Object.freeze(["screen"]), transport: "auto" };
const context = connectionPreparationContext();
const first = beginConnectionPreparation(secretIntent);
check(Object.isFrozen(first) && Object.keys(first).join(",") === "id", "attempt state retained mutable or non-minimal fields");
check(!JSON.stringify(state).includes("482631"), "secret code entered public attempt state");
check(!elements.connectionPreparation.hidden && attributes.get("aria-busy") === "true" && elements.connectButton.disabled, "preparation UI did not become busy and cancellable");
check(connectionPreparationCanContinue(first, context), "current account-bound attempt was rejected");
state.config.principal.sessionId = "login-2";
check(!connectionPreparationCanContinue(first, context), "changed login session retained attempt ownership");
check(state.connectionAttempt === null && state.connectionIntent === null && elements.connectionPreparation.hidden && !elements.connectButton.disabled, "context drift did not clear preparation state");
state.config.principal.sessionId = "login-1";
const stale = beginConnectionPreparation(secretIntent);
check(cancelConnectionPreparation(true, true), "explicit cancellation failed");
check(notices.length === 1 && elements.connectButton.focused, "explicit cancellation did not announce or restore focus");
const current = beginConnectionPreparation(secretIntent);
check(!finishConnectionPreparation(stale) && state.connectionAttempt === current, "stale completion replaced a newer attempt");
check(finishConnectionPreparation(current) && state.connectionAttempt === null && state.connectionIntent !== null && elements.connectButton.disabled, "successful preparation did not retain the secret-free intent through session start");
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("connection preparation executable contract failed: %v\n%s", err, output)
	}
}

func TestViewerIdentityIsAccountScopedLazyAndStaleSafe(t *testing.T) {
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
		"每个账号使用独立、不可导出的 Ed25519 私钥", `id="viewer-identity-id">尚未载入`,
		`id="rotate-viewer-identity" type="button">登记本机控制身份`,
		"登录、浏览设备和读取设置不会自动创建或登记本机控制身份；连接或此按钮才会触发。",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("account-scoped Viewer identity markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`viewerIdentityScope: ""`, `viewerIdentityPromiseScope: ""`, `viewerIdentityGeneration: 0`,
		`return state.config?.authenticated && principal.userId ? ` + "`account:${principal.userId}`" + ` : ""`,
		`return ` + "`viewer-ed25519-v2:${scope}`",
		`state.viewerIdentityPromise === promise`, `currentViewerIdentityScope() === scope`,
		`if (previousWorkspaceContext !== currentAccountWorkspaceContext()) resetAccountWorkspaceState()`,
		`resetViewerIdentityState(true);`, `async function manageLocalViewerIdentity()`,
		`viewer_identity_enrollment_required`, `原连接请求不会自动重放`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("account-scoped Viewer identity behavior is missing %q", contract)
		}
	}

	workspaceStart := strings.Index(app, "async function loadAuthorizedWorkspace(silentDevices)")
	workspaceEnd := strings.Index(app, "\n\tasync function loadTeam()")
	if workspaceStart < 0 || workspaceEnd <= workspaceStart {
		t.Fatal("cannot isolate authorized workspace bootstrap")
	}
	workspace := app[workspaceStart:workspaceEnd]
	for _, forbidden := range []string{"ensureViewerIdentity", "identityRecord", "indexedDB", "viewerIdentityPromise", "new WebSocket", `method: "POST"`} {
		if strings.Contains(workspace, forbidden) {
			t.Errorf("read-only workspace bootstrap contains identity mutation primitive %q", forbidden)
		}
	}

	reauthStart := strings.Index(app, "async function sendReauthenticationCode()")
	reauthEnd := strings.Index(app, "\n\tasync function changePassword(event)")
	if reauthStart < 0 || reauthEnd <= reauthStart {
		t.Fatal("cannot isolate recent-authentication flows")
	}
	for _, forbidden := range []string{"ensureViewerIdentity", "resumeViewerIdentityEnrollment", "/api/v1/viewer-identities"} {
		if strings.Contains(app[reauthStart:reauthEnd], forbidden) {
			t.Errorf("recent authentication silently replays Viewer enrollment via %q", forbidden)
		}
	}

	manageStart := strings.Index(app, "async function manageLocalViewerIdentity()")
	manageEnd := strings.Index(app, "\n\tfunction browserSessionName()")
	if manageStart < 0 || manageEnd <= manageStart {
		t.Fatal("cannot isolate explicit Viewer identity management")
	}
	manage := app[manageStart:manageEnd]
	if recent, ensure := strings.Index(manage, "requireRecentAuthenticationInUI()"), strings.Index(manage, "await ensureViewerIdentity()"); recent < 0 || ensure <= recent {
		t.Fatal("explicit Viewer identity registration does not require recent authentication before enrollment")
	}

	scopeStart := strings.Index(app, "function currentViewerIdentityScope()")
	scopeEnd := strings.Index(app, "\n  async function identityRecord(")
	ensureStart := strings.Index(app, "async function ensureViewerIdentity()")
	ensureEnd := strings.Index(app, "\n\tfunction showAuthGate(show)")
	if scopeStart < 0 || scopeEnd <= scopeStart || ensureStart < 0 || ensureEnd <= ensureStart {
		t.Fatal("cannot isolate executable Viewer identity scope and adoption functions")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the Viewer identity scope contract test")
	}
	script := `
"use strict";
const state = {
  shareMode: false, assistanceShare: null,
  config: { authenticationRequired: true, authenticated: true, localDirect: false, principal: { userId: "user-a" } },
  viewerIdentity: null, viewerIdentityScope: "", viewerIdentityPromise: null, viewerIdentityPromiseScope: "", viewerIdentityGeneration: 0,
  viewerIdentities: [{ id: "legacy-a", keyFingerprint: "SHA256:legacy-a", status: "active" }],
};
function renderCurrentViewerIdentity() {}
function renderViewerIdentities() {}
` + app[scopeStart:scopeEnd] + `
function viewerEnrollmentPayload() { return new Uint8Array([1]); }
function guestViewerIdentity() { throw new Error("unexpected guest identity"); }
async function localViewerIdentity(scope) { return { id: "viewer-" + scope, name: "Browser", publicKey: "public", fingerprint: "SHA256:" + scope, privateKey: {} }; }
const crypto = { subtle: { async sign() { return new Uint8Array([1]); } } };
function toBase64URL() { return "signature"; }
const pending = new Map();
async function fetch(_url, options) {
  const id = JSON.parse(options.body).id;
  return new Promise(resolve => pending.set(id, resolve));
}
async function managementJSONResponse(response) { return response; }
function validViewerIdentity() { return true; }
function invalidManagementResponse() { return new Error("invalid response"); }
function clearManagementOperationProblem() {}
async function loadAccountSecurityOverview() {}
` + app[ensureStart:ensureEnd] + `
function check(condition, message) { if (!condition) throw new Error(message); }
async function pump() { for (let i = 0; i < 8; i += 1) await Promise.resolve(); }
(async () => {
check(currentViewerIdentityScope() === "account:user-a", "first account scope is invalid");
const slotA = viewerIdentityStorageSlot(currentViewerIdentityScope());
state.config.principal.userId = "user-b";
const slotB = viewerIdentityStorageSlot(currentViewerIdentityScope());
check(slotA !== slotB && !slotA.includes("session") && !slotB.includes("session"), "accounts share a storage slot or slot is session-bound");
state.config.principal.userId = "user-a";
const first = ensureViewerIdentity();
await pump();
check(pending.has("viewer-account:user-a"), "first enrollment did not reach the deferred response");
state.config.principal.userId = "user-b";
resetViewerIdentityState(false);
const second = ensureViewerIdentity();
await pump();
check(pending.has("viewer-account:user-b"), "second account did not receive an independent enrollment");
const secondOwnedPromise = state.viewerIdentityPromise;
pending.get("viewer-account:user-a")({ viewer: { id: "viewer-account:user-a", keyFingerprint: "SHA256:a" }, created: true });
let firstRejected = false;
try { await first; } catch { firstRejected = true; }
check(firstRejected && state.viewerIdentity === null && state.viewerIdentityPromise === secondOwnedPromise, "late first-account result replaced or cleared the second account attempt");
pending.get("viewer-account:user-b")({ viewer: { id: "viewer-account:user-b", keyFingerprint: "SHA256:b" }, created: true });
const identityB = await second;
check(identityB.id === "viewer-account:user-b" && state.viewerIdentityScope === "account:user-b", "second account identity was not committed to its scope");
resetViewerIdentityState(true);
check(state.viewerIdentity === null && state.viewerIdentityPromise === null && state.viewerIdentities.length === 0, "logout reset retained account identity state");
})().catch(error => { console.error(error); process.exitCode = 1; });
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Viewer identity account-scope executable contract failed: %v\n%s", err, output)
	}
}

func TestAccountWorkspaceReadsArePrincipalSessionScopedAndStaleSafe(t *testing.T) {
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appPayload)
	for _, contract := range []string{
		`accountWorkspaceGeneration: 0`, `configLoadGeneration: 0`,
		`return ` + "`account\\n${principal.userId}\\n${principal.sessionId}\\n${principal.role || \"\"}`" + ``,
		`read.generation === state.accountWorkspaceGeneration`, `read.context === currentAccountWorkspaceContext()`,
		`state.teamUsers = []`, `state.teamInvitations = []`, `state.audit = []`, `state.passkeys = []`,
		`state.totpStatus = { configured: false }`, `state.recoveryCodeStatus = { configured: false, remaining: 0, generatedAt: null }`,
		`state.accountSecurityOverview = null`, `state.accountSecurityActivity = null`, `state.remoteActivity = null`,
		`state.configLoadGeneration += 1`, `if (!state.shareMode) resetAccountWorkspaceState()`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("account workspace isolation is missing %q", contract)
		}
	}

	for _, functionName := range []string{
		"loadAccountSecurityOverview", "loadAccountSecurityActivity", "loadRemoteActivity", "loadTeam", "loadDevices",
		"loadViewerIdentities", "loadLoginSessions", "loadAudit", "loadRecentAuthentication", "loadRecoveryCodeStatus",
		"loadTOTPStatus", "loadPasskeys",
	} {
		start := strings.Index(app, "async function "+functionName+"(")
		if start < 0 {
			t.Errorf("cannot find %s", functionName)
			continue
		}
		rest := app[start:]
		end := strings.Index(rest, "\n\tasync function ")
		if end < 0 {
			end = strings.Index(rest, "\n  async function ")
		}
		if end < 0 {
			end = len(rest)
		}
		body := rest[:end]
		if !strings.Contains(body, "beginAccountWorkspaceRead()") || !strings.Contains(body, "accountWorkspaceReadIsCurrent(read)") {
			t.Errorf("%s does not bind response adoption to the current account workspace", functionName)
		}
	}

	loginStart := strings.Index(app, "async function completeLogin(newAccount)")
	loginEnd := strings.Index(app[loginStart:], "\n\tasync function requestLoginCode")
	if loginStart < 0 || loginEnd < 0 {
		t.Fatal("cannot isolate authenticated workspace reveal")
	}
	login := app[loginStart : loginStart+loginEnd]
	configAt := strings.Index(login, "await loadConfig({ deferAuthenticatedReveal: true })")
	workspaceAt := strings.Index(login, "await loadAuthorizedWorkspace(false)")
	revealAt := strings.Index(login, "showAuthGate(false)")
	if configAt < 0 || workspaceAt <= configAt || revealAt <= workspaceAt {
		t.Fatal("login reveals the workspace before the new principal data has been adopted")
	}

	helperStart := strings.Index(app, "function currentAccountWorkspaceContext()")
	helperEnd := strings.Index(app, "\n\tfunction resetAccountWorkspaceState()")
	viewerStart := strings.Index(app, "async function loadViewerIdentities()")
	viewerEnd := strings.Index(app[viewerStart:], "\n\tfunction renderViewerIdentities()")
	if helperStart < 0 || helperEnd <= helperStart || viewerStart < 0 || viewerEnd < 0 {
		t.Fatal("cannot isolate executable account workspace functions")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the account workspace contract test")
	}
	script := `
"use strict";
const state = {
  shareMode: false, accountWorkspaceGeneration: 7,
  config: { authenticationRequired: true, authenticated: true, localDirect: false, principal: { userId: "user-a", sessionId: "session-a", role: "owner" } },
  viewerIdentities: [],
};
` + app[helperStart:helperEnd] + `
const pending = [];
function fetch() { return new Promise(resolve => pending.push(resolve)); }
async function managementJSONResponse(response) { return response; }
function validManagementArray(values, _maximum, predicate) { return Array.isArray(values) && values.every(predicate); }
function validViewerIdentity(value) { return value && typeof value.id === "string"; }
function invalidManagementResponse() { return new Error("invalid"); }
function clearManagementOperationProblem() {}
function renderViewerIdentities() {}
function reportManagementFailure() { throw new Error("stale failures must not be reported"); }
` + app[viewerStart:viewerStart+viewerEnd] + `
function check(condition, message) { if (!condition) throw new Error(message); }
(async () => {
  const readA = beginAccountWorkspaceRead();
  check(accountWorkspaceReadIsCurrent(readA), "current account read was rejected");
  const first = loadViewerIdentities();
  await Promise.resolve();
  state.accountWorkspaceGeneration += 1;
  state.config.principal = { userId: "user-b", sessionId: "session-b", role: "member" };
  state.viewerIdentities = [];
  check(!accountWorkspaceReadIsCurrent(readA), "old account/session retained adoption rights");
  const second = loadViewerIdentities();
  await Promise.resolve();
  pending[0]({ viewers: [{ id: "viewer-a" }] });
  await first;
  check(state.viewerIdentities.length === 0, "late account A response entered account B state");
  pending[1]({ viewers: [{ id: "viewer-b" }] });
  await second;
  check(state.viewerIdentities.length === 1 && state.viewerIdentities[0].id === "viewer-b", "current account B response was not adopted");
  const readB = beginAccountWorkspaceRead();
  state.config.principal.sessionId = "session-b2";
  check(!accountWorkspaceReadIsCurrent(readB), "same-user session rotation did not invalidate reads");
})().catch(error => { console.error(error); process.exitCode = 1; });
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("account workspace executable contract failed: %v\n%s", err, output)
	}
}

func TestSettingsCategoriesSeparateAuthorityLayers(t *testing.T) {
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
	index, app, styles := string(indexPayload), string(appPayload), string(stylePayload)
	for _, contract := range []string{
		`role="tablist" aria-label="设置分类"`,
		`id="settings-category-instance"`, `id="settings-category-team"`,
		`id="settings-category-security"`, `id="settings-category-identity"`,
		`class="management-card account-card" id="instance-card" data-settings-category="instance"`,
		`class="management-card team-card" id="team-management-card" data-roles="owner admin" data-settings-category="team"`,
		`class="management-card reauthentication-card" data-roles="owner admin member auditor" data-settings-category="security"`,
		`class="management-card viewer-identity-card" id="viewer-identity-card" data-roles="owner admin member" data-settings-category="identity"`,
		`id="settings-category-panel" role="tabpanel"`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("settings category markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`function selectSettingsCategory(category, historyMode = "none")`,
		`card.classList.toggle("is-settings-filtered", filtered)`,
		`tab.setAttribute("aria-selected", String(active))`,
		`focusSettingsCard("security", elements.reauthenticationCard)`,
		`['ArrowLeft', 'ArrowRight', 'Home', 'End']`,
		`security_overview: ["security", elements.accountSecurityOverviewCard]`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("settings category behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{
		".settings-category-shell", ".settings-category-tab.is-active",
		".management-card.is-settings-filtered { display: none !important; }",
		".management-card[data-settings-category] { scroll-margin-top: 96px; }",
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("settings category styling is missing %q", contract)
		}
	}
}

func TestTeamScopeResultDistinguishesNoopFromRuntimeRevocation(t *testing.T) {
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
		`id="team-scope-result" role="status" aria-live="polite" hidden`,
		`function currentTeamScopeGrantAccess(userID, kind, resourceID)`,
		`JSON.stringify({ access: value === "remove" ? "" : value, expectedAccess, expectedGroupStateToken, remove: value === "remove" })`,
		`kind === "groups" && !validGroupStateToken(expectedGroupStateToken)`,
		`kind === "groups" ? !validGroupStateToken(payload.groupStateToken) : payload.groupStateToken !== ""`,
		`payload.effectiveChanged !== (payload.effectiveDevicesChanged > 0)`,
		`effectiveDevicesChanged: payload.effectiveDevicesChanged, sessionsRevoked: payload.sessionsRevoked`,
		`授权与当前状态一致：未撤销登录或远控会话。`,
		`授权来源记录已更新，但重叠授权使实际设备权限不变`,
		`实际权限已影响 ${payload.effectiveDevicesChanged} 台设备`,
		`error.problem.id === "state_conflict"`,
		`提交未生效：授权已被其他管理员更新，当前状态已刷新；请复核后再明确提交。`,
	} {
		if !strings.Contains(index+app, contract) {
			t.Errorf("team scope result contract is missing %q", contract)
		}
	}

	helperStart := strings.Index(app, "\tfunction currentTeamScopeGrantAccess(")
	if helperStart < 0 {
		t.Fatal("cannot isolate team scope expected-access helper")
	}
	helperEnd := strings.Index(app[helperStart:], "\n\tasync function createTeamInvitation(")
	if helperEnd < 0 {
		t.Fatal("cannot isolate team scope expected-access helper")
	}
	helperEnd += helperStart
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the team scope expected-access contract test")
	}
	script := `
const state = { teamAuthorization: {
  deviceAccess: [{ userId: "member-a", deviceId: "device-a", access: "control" }],
  groupAccess: [{ userId: "member-a", sourceId: "group-a", access: "view" }],
} };
` + app[helperStart:helperEnd] + `
function check(value, expected, label) { if (value !== expected) throw new Error(label + ": " + value); }
check(currentTeamScopeGrantAccess("member-a", "devices", "device-a"), "control", "direct grant");
check(currentTeamScopeGrantAccess("member-a", "groups", "group-a"), "view", "group grant");
check(currentTeamScopeGrantAccess("member-a", "devices", "missing"), "", "missing grant");
check(currentTeamScopeGrantAccess("member-b", "groups", "group-a"), "", "other user grant");
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("team scope expected-access executable contract failed: %v\n%s", err, output)
	}
}

func TestTeamGroupTopologyUsesExactStateAndEffectiveDelta(t *testing.T) {
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appPayload)
	for _, contract := range []string{
		`const groupStateTokenPattern = /^v1\.[A-Za-z0-9_-]{43}$/u`,
		`validGroupStateToken(item.stateToken)`,
		`const expectedMember = (state.teamAuthorization?.memberships || []).some`,
		`JSON.stringify({ member, expectedMember, expectedStateToken: group.stateToken })`,
		`payload.effectiveChanged !== (payload.effectiveUsersChanged > 0)`,
		`!validGroupStateToken(payload.stateToken)`,
		`重叠授权使实际权限和会话保持不变`,
		`expectedStateToken: group.stateToken`,
		`删除权限设备组？组授权与邀请中的组引用会一并移除；只有实际设备权限变化的账号会退出。`,
		`payload.effectiveChanged !== (payload.effectiveDevicesChanged > 0)`,
		`if (error instanceof ManagementProblemError && error.problem.id === "state_conflict") await loadTeam();`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("team group topology contract is missing %q", contract)
		}
	}
}

func TestSettingsAuthorityMapConnectsFourLayersWithoutMutatingAuthority(t *testing.T) {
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
	index, app, styles := string(indexPayload), string(appPayload), string(stylePayload)
	for _, contract := range []string{
		`class="settings-layer-overview" aria-labelledby="settings-layer-title"`,
		`id="settings-layer-title">四层设置与权威边界`,
		`data-settings-layer="deployment"`, `data-settings-layer="account"`,
		`data-settings-layer="device"`, `data-settings-layer="session"`,
		`data-settings-layer-action="deployment"`, `data-settings-layer-action="account"`,
		`data-settings-layer-action="device"`, `data-settings-layer-action="session" disabled`,
		`id="settings-layer-effective" role="status"`,
		`id="control-plane-mode">正在读取`, `id="control-plane-boundary">正在读取`,
		`中心页面不会替被控端授权`, `离开会话后不保留偏好`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("settings authority map markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`function settingsLayerSessionIsCurrent()`, `function settingsLayerSnapshot()`,
		`function settingsLayerScopeLabel(role)`, `function validControlPlaneConfiguration(value)`,
		`function renderSettingsLayerOverview()`, `function activateSettingsLayer(layer)`,
		`Object.keys(value).sort().join(",") === "database,highAvailability,mode,writerCoordination"`,
		`value.mode === "single-relay"`, `value.writerCoordination === "exclusive-process-lock"`,
		`configPayload.localDirect !== true && !validControlPlaneConfiguration(configPayload.controlPlane)`,
		`SQLite · 单 Relay 写者`, `共享同一数据库的第二个 Relay 会启动失败；在线备份、独占恢复`,
		`state.sessionID && state.secure?.ready && state.sessionCapabilities.includes("screen")`,
		`state.devices.filter(device => device.status !== "revoked")`,
		`elements.settingsLayerSessionAction.disabled = !snapshot.session.available`,
		`elements.settingsLayerDeploymentAction.textContent = roleAllowed("owner") ? "查看部署边界" : "查看只读实例信息"`,
		`currentRole() === "auditor" ? "查看授权设备"`,
		`if (state.sessionDocked) setSessionDocked(false, false)`,
		`document.body.classList.toggle("session-docked", next)`,
		`setSessionPanelOpen(true)`, `selectSessionPanelView("overview", true)`,
		`selectAppView("devices", true, "push", true)`,
		`button.addEventListener("click", () => activateSettingsLayer(button.dataset.settingsLayerAction))`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("settings authority map behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`.settings-layer-list { display: grid; grid-template-columns: repeat(4,minmax(0,1fr));`,
		`.settings-layer-card[data-layer-state="active"]::before`,
		`.settings-layer-card .secondary-button { width: 100%; min-height: 44px;`,
		`body.session-docked .settings-layer-overview { margin-right: 438px; }`,
		`body.session-docked .settings-layer-list { grid-template-columns: repeat(2,minmax(0,1fr)); }`,
		`.settings-layer-list { grid-template-columns: minmax(0,1fr); }`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("settings authority map styling is missing %q", contract)
		}
	}

	segmentStart := strings.Index(app, "function settingsLayerSessionIsCurrent()")
	segmentEnd := strings.Index(app, "\n\tconst securityOverviewActionDetails")
	if segmentStart < 0 || segmentEnd <= segmentStart {
		t.Fatal("cannot isolate settings authority map implementation")
	}
	segment := app[segmentStart:segmentEnd]
	for _, forbidden := range []string{
		"fetch(", "new WebSocket", "sendInput(", "queueControlPayload(", "requestCapability(",
		`.submit(`, `method: "POST"`, `setMode("control"`, "principal.username", "principal.userId",
		"keyFingerprint", "grantNonce", "metadata", "message.error",
	} {
		if strings.Contains(segment, forbidden) {
			t.Errorf("settings authority map contains forbidden mutation, secret, or elevation primitive %q", forbidden)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the settings authority map contract test")
	}
	script := `
const sessionClasses = new Set();
const makeNode = () => ({ dataset: {}, textContent: "", disabled: false, hidden: false });
const elements = {
  settingsLayerDeployment: makeNode(), settingsLayerDeploymentState: makeNode(), settingsLayerDeploymentAction: makeNode(),
  settingsLayerAccount: makeNode(), settingsLayerAccountState: makeNode(), settingsLayerAccountAction: makeNode(),
  settingsLayerDevice: makeNode(), settingsLayerDeviceState: makeNode(), settingsLayerDeviceAction: makeNode(),
  settingsLayerSession: makeNode(), settingsLayerSessionState: makeNode(), settingsLayerSessionAction: makeNode(), settingsLayerEffective: makeNode(),
  session: { classList: { contains: value => sessionClasses.has(value) } },
  proxyCard: { hidden: false }, instanceCard: {}, accountSecurityOverviewCard: {},
  deviceSearch: { focused: 0, focus() { this.focused += 1; } },
};
const state = {
  config: { authenticationRequired: true, authenticated: true, secureTransport: true, enrollmentProtected: true, instance: { name: "Studio" }, principal: { role: "owner" }, proxy: {}, controlPlane: { mode: "single-relay", database: "sqlite", writerCoordination: "exclusive-process-lock", highAvailability: false } },
  devicesLoaded: true,
  devices: [{ status: "active", online: true }, { status: "active", online: false }, { status: "revoked", online: true }],
  sessionID: "", secure: null, sessionCapabilities: [], sessionDocked: false, mode: "watch",
};
const calls = [];
function currentRole() { return state.config.principal.role; }
function roleName(role) { return ({ owner: "所有者", admin: "管理员", member: "操作员", auditor: "审计员" })[role] || "未登录"; }
function roleAllowed(...roles) { return roles.includes(currentRole()); }
function focusSettingsCard(category, card) { calls.push(["settings", category, card]); }
function selectAppView(...args) { calls.push(["view", ...args]); }
function requestAnimationFrame(callback) { callback(); }
function setSessionDocked(value) { calls.push(["dock", value]); state.sessionDocked = value; }
function setSessionPanelOpen(value) { calls.push(["panel", value]); }
function selectSessionPanelView(view, focus) { calls.push(["session-view", view, focus]); }
` + segment + `
function check(condition, message) { if (!condition) throw new Error(message); }
const idle = settingsLayerSnapshot();
check(idle.deployment.state === "ready" && idle.account.label === "Studio · 所有者", "deployment/account authority was not projected from adopted config");
check(idle.deployment.label.endsWith("单 Relay 写者"), "enforced single-writer topology was not shown in the deployment layer");
check(validControlPlaneConfiguration(state.config.controlPlane), "canonical control-plane configuration was rejected");
check(!validControlPlaneConfiguration({ ...state.config.controlPlane, highAvailability: true }), "unsupported HA claim was accepted");
check(!validControlPlaneConfiguration({ ...state.config.controlPlane, extra: true }), "unknown control-plane field was accepted");
check(idle.device.label === "2 台可见 · 1 台在线 · 全实例范围", "revoked devices were included or owner scope was mislabeled in the authority summary");
check(!idle.session.available && idle.session.label === "没有活动会话", "idle page fabricated an active session layer");
renderSettingsLayerOverview();
check(elements.settingsLayerSessionAction.disabled, "idle session action was enabled");
check(elements.settingsLayerDeploymentAction.textContent === "查看部署边界" && elements.settingsLayerDeviceAction.textContent === "选择设备", "owner actions were mislabeled");

for (const [role, scope, deployment, deviceAction] of [
  ["admin", "全实例范围", "查看只读实例信息", "选择设备"],
  ["member", "已分配范围", "查看只读实例信息", "选择授权设备"],
  ["auditor", "已分配范围", "查看只读实例信息", "查看授权设备"],
]) {
  state.config.principal.role = role;
  const roleSnapshot = settingsLayerSnapshot();
  renderSettingsLayerOverview();
  check(roleSnapshot.device.label.endsWith(scope), role + " scope label was not derived from the adopted role");
  check(elements.settingsLayerDeploymentAction.textContent === deployment && elements.settingsLayerDeviceAction.textContent === deviceAction, role + " actions were misleading");
  const beforeDeployment = calls.length;
  activateSettingsLayer("deployment");
  check(calls.length === beforeDeployment + 1 && calls.at(-1)[2] === elements.instanceCard, role + " deployment action exposed the owner-only proxy boundary");
}
state.config.principal.role = "owner";
renderSettingsLayerOverview();
activateSettingsLayer("deployment");
check(calls.at(-1)[2] === elements.proxyCard, "owner deployment action did not expose the proxy boundary");

sessionClasses.add("is-open");
state.sessionID = "session-a";
state.secure = { ready: true };
state.sessionCapabilities = ["screen", "control", "clipboard"];
state.mode = "control";
renderSettingsLayerOverview();
check(elements.settingsLayerSession.dataset.layerState === "active", "authenticated session was not marked active");
check(elements.settingsLayerSessionState.textContent === "正在控制 · 3 项当前可用", "session summary did not use the effective capability set");
check(!elements.settingsLayerSessionAction.disabled, "authenticated screen session action stayed disabled");

state.sessionDocked = true;
state.mode = "watch";
const beforeCapabilities = state.sessionCapabilities.join(",");
activateSettingsLayer("session");
check(state.sessionDocked === false && calls.some(call => call[0] === "panel" && call[1] === true), "docked session was not expanded into its existing settings panel");
check(calls.some(call => call[0] === "session-view" && call[1] === "overview"), "session navigation did not select the overview surface");
check(state.mode === "watch" && state.sessionCapabilities.join(",") === beforeCapabilities, "settings navigation changed mode or capability authority");

activateSettingsLayer("device");
check(calls.some(call => call[0] === "view" && call[1] === "devices") && elements.deviceSearch.focused === 1, "device layer did not navigate to the existing directory");
activateSettingsLayer("account");
check(calls.filter(call => call[0] === "settings").length === 5, "account/deployment layers did not use existing settings surfaces");

state.sessionCapabilities = ["control"];
renderSettingsLayerOverview();
check(elements.settingsLayerSessionAction.disabled && elements.settingsLayerSessionState.textContent === "正在核验 Agent 签名会话", "session without effective screen stayed actionable");
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("settings authority map executable contract failed: %v\n%s", err, output)
	}
}

func TestSessionSettingsAreEphemeralGrantBoundAndAccessible(t *testing.T) {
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
	index, app, styles := string(indexPayload), string(appPayload), string(stylePayload)
	for _, contract := range []string{
		`id="session-panel-toggle" type="button" aria-label="关闭会话设置" aria-controls="session-panel" aria-expanded="true"`,
		`id="session-panel" aria-label="会话设置"`, `role="tablist" aria-label="会话设置分类"`,
		`data-session-panel-tab="overview"`, `data-session-panel-tab="display"`, `data-session-panel-tab="tools"`, `data-session-panel-tab="authorization"`,
		`role="tabpanel" aria-labelledby="session-tab-display" data-session-panel-view="display"`,
		`id="session-capability-list" aria-live="polite"`, `id="session-tools-empty"`,
		`id="session-capability-notice" role="status" hidden`, `id="session-reauthorize" type="button"`,
		"会话偏好不会修改主机设置，也不能突破主机资源策略或网络收紧后的有效上限。",
		"“未获授权”只表示请求未进入签名 Grant；“已收回”表示当前连接后来被进一步收紧。",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("session settings markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`requestedCapabilities: []`, `signedGrantCapabilities: []`, `sessionPanelView: "overview"`,
		`function selectSessionPanelView(view, focusTab = false)`, `function setSessionPanelOpen(open, restoreFocus = false)`,
		`function applySessionCapabilityUpdate(message)`, `function renderSessionCapabilityMatrix()`, `state.requestedCapabilities = requestedCapabilities.slice()`,
		`state.requestedCapabilities = []`, `const signedGrant = new Set(state.signedGrantCapabilities)`, `const signed = Boolean(state.sessionID)`,
		`const narrowed = state.sessionCapabilities.filter(capability => signed.has(capability) && announced.has(capability))`,
		`const newlyRevoked = previouslyEffective.filter(capability => !narrowed.includes(capability))`,
		`if (newlyRevoked.includes("audio")) stopAudioPlayback()`,
		`if (newlyRevoked.includes("wake")) clearWakeState()`, `if (newlyRevoked.includes("power")) clearPowerState()`,
		`updateFilesUI()`, `updateTerminalUI()`,
		`function stopAudioPlayback()`, `state.audioContext = null`, `state.audioGain = null`,
		`const forceWatch = message.mode === "watch" || !narrowed.includes("control")`,
		`setMode(forceWatch ? "watch" : state.mode, false)`,
		`toast(` + "`" + `当前连接已收紧：${newlyRevoked.map(capability => sessionCapabilityLabels[capability]).join("、")}已收回` + "`" + `, true)`,
		`row.className = "is-revoked"`, `status.textContent = "已收回"`,
		`status.textContent = signed ? "未获授权" : "已请求 · 待确认"`,
		`Agent 签名 Grant 上限 ${signedCount} 项 · 当前可用 ${grantedCount} 项`,
		`const deniedCapabilities = signed`, `const revokedCapabilities = signed`,
		`elements.sessionCapabilityNoticeTitle.textContent = revokedCapabilities.length ? "当前连接已被收紧" : "部分请求未获授权"`,
		`本连接不会因主机重新开放而恢复；需要新的 Agent 签名会话。`,
		`function leaveSessionForReauthorization()`, `elements.sessionReauthorize.addEventListener("click", leaveSessionForReauthorization)`,
		`setSessionPanelOpen(!state.requestedCapabilities.includes("screen") || !window.matchMedia("(max-width: 760px)").matches)`,
		`elements.sessionPanelToggle.setAttribute("aria-expanded", String(visible))`,
		`["ArrowLeft", "ArrowRight", "Home", "End"]`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("session settings behavior is missing %q", contract)
		}
	}
	start := strings.Index(app, "function renderSessionCapabilityMatrix()")
	if start < 0 {
		t.Fatal("cannot find session capability projection")
	}
	end := strings.Index(app[start:], "\n\n\tfunction leaveSessionForReauthorization()")
	if end < 0 {
		t.Fatal("cannot isolate session capability projection")
	}
	projection := app[start : start+end]
	for _, forbidden := range []string{"remoteIp", "viewerId", "deviceName", "metadata", "grantNonce", "publicKey", "credential", "message.error"} {
		if strings.Contains(projection, forbidden) {
			t.Errorf("session capability projection reads forbidden detail %q", forbidden)
		}
	}
	readyStart := strings.Index(app, "async function acceptViewerReady(message)")
	if readyStart < 0 {
		t.Fatal("cannot find signed viewer-ready acceptance")
	}
	readyEnd := strings.Index(app[readyStart:], "\n\tfunction screenAAD")
	if readyEnd < 0 {
		t.Fatal("cannot isolate signed viewer-ready acceptance")
	}
	ready := app[readyStart : readyStart+readyEnd]
	verification := strings.Index(ready, `if (!await crypto.subtle.verify("Ed25519"`)
	signedAssignment := strings.Index(ready, `state.signedGrantCapabilities = capabilities.slice()`)
	effectiveAssignment := strings.Index(ready, `state.sessionCapabilities = capabilities.slice()`)
	if verification < 0 || signedAssignment <= verification || effectiveAssignment <= signedAssignment {
		t.Fatal("signed capability ceiling must be committed only after Agent signature verification and before the effective set")
	}
	if count := strings.Count(app, `state.signedGrantCapabilities = capabilities.slice()`); count != 1 {
		t.Fatalf("signed capability ceiling must have exactly one grant assignment, got %d", count)
	}
	if count := strings.Count(app, `state.signedGrantCapabilities = []`); count != 2 {
		t.Fatalf("signed capability ceiling must be cleared before connect and on disconnect, got %d resets", count)
	}
	updateStart := strings.Index(app, "function applySessionCapabilityUpdate(message)")
	if updateStart < 0 {
		t.Fatal("cannot find plaintext capability narrowing")
	}
	updateEnd := strings.Index(app[updateStart:], "\n\n\tfunction renderSessionCapabilityMatrix()")
	if updateEnd < 0 {
		t.Fatal("cannot isolate plaintext capability narrowing")
	}
	update := app[updateStart : updateStart+updateEnd]
	for _, forbidden := range []string{"signedGrantCapabilities.push", "sessionCapabilities.push", "sessionCapabilities.concat", `setMode(message.mode`} {
		if strings.Contains(update, forbidden) {
			t.Errorf("plaintext mode update contains capability or control elevation path %q", forbidden)
		}
	}
	reauthorizeStart := strings.Index(app, "function leaveSessionForReauthorization()")
	if reauthorizeStart < 0 {
		t.Fatal("cannot find session reauthorization exit")
	}
	reauthorizeEnd := strings.Index(app[reauthorizeStart:], "\n\n\tfunction openSession()")
	if reauthorizeEnd < 0 {
		t.Fatal("cannot isolate session reauthorization exit")
	}
	reauthorize := app[reauthorizeStart : reauthorizeStart+reauthorizeEnd]
	for _, contract := range []string{
		`const assistance = state.authorization === "assistance"`, `const sharedInvitation = state.shareMode`,
		`disconnect(false)`, `elements.code.value = ""`, `elements.code.focus()`, `elements.connectButton.focus()`,
		`当前签名链接已使用，请向被控端获取新的协助链接`, `请重新连接以申请新的本机签名授权`,
	} {
		if !strings.Contains(reauthorize, contract) {
			t.Errorf("session reauthorization exit is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`.session-panel[hidden] { display: none; }`, `.session-panel-tabs`, `.session-panel [role="tabpanel"][hidden] { display: none; }`,
		`.session-capability-list .is-granted strong`, `.session-capability-list .is-revoked strong`, `.session-capability-list .is-not-granted strong`,
		`.session-capability-notice[hidden] { display: none; }`, `.session-capability-notice button`,
		`.session-tools-empty[hidden] { display: none; }`, `.session-icon.is-active`,
		`.display-picker > span { display: none; }`, `.mode-switch button { width: 44px; height: 38px; padding: 0; justify-content: center; font-size: 0; }`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("session settings styling is missing %q", contract)
		}
	}
}

func TestConnectionFailuresUseStableActionableLocalProjection(t *testing.T) {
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
	index, app, styles := string(indexPayload), string(appPayload), string(stylePayload)
	for _, contract := range []string{
		`id="connection-guidance" role="alert" tabindex="-1" hidden`,
		`aria-labelledby="connection-guidance-title"`,
		`aria-describedby="connection-guidance-detail connection-guidance-code"`,
		`id="connection-guidance-action" type="button"`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("connection failure markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`const connectionFailureCatalog = Object.freeze({`,
		`transport_unreachable: { title: "无法连接服务"`,
		`relay_liveness_expired: { title: "连接存活检查已超时"`,
		`invalid_code: { title: "协助码不正确"`,
		`device_offline: { title: "设备当前离线"`,
		`host_confirmation_timeout: { title: "被控端确认已超时"`,
		`device_trust_denied: { title: "本机尚未获得设备信任"`,
		`host_policy_disabled: { title: "被控端已关闭当前访问方式"`,
		`session_grant_invalid: { title: "会话授权验证失败"`,
		`secure_channel_failed: { title: "安全会话已终止"`,
		`connection_rejected: { title: "连接未建立"`,
		`function resolveConnectionFailure(errorCode, fallbackCode = "connection_rejected")`,
		`Object.prototype.hasOwnProperty.call(connectionFailureCatalog, candidate)`,
		`function showConnectionFailure(errorCode, context = {}, fallbackCode = "connection_rejected")`,
		`elements.connectionGuidanceTitle.textContent = failure.title`,
		`elements.connectionGuidanceDetail.textContent = failure.detail`,
		`elements.connectionGuidanceCode.textContent = failure.code`,
		`function handleTerminalConnectionFailure(errorCode, fallbackCode = "connection_rejected")`,
		`handleTerminalConnectionFailure(message.errorCode, "connection_rejected")`,
		`handleTerminalConnectionFailure(message.errorCode, "device_offline")`,
		`failSecureSession("secure_session_failed")`,
		`function activateConnectionFailureAction()`,
		`elements.connectionGuidanceAction.addEventListener("click", activateConnectionFailureAction)`,
		`if (!state.shareMode && (!state.config.authenticationRequired || state.config.authenticated)) void loadDevices(false)`,
		`elements.authorizationMethod.value = "assistance"`,
		`elements.code.value = ""`,
		`elements.connectionGuidance.focus({ preventScroll: true })`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("connection failure behavior is missing %q", contract)
		}
	}
	showStart := strings.Index(app, "function showConnectionFailure(errorCode")
	if showStart < 0 {
		t.Fatal("cannot find connection failure projection")
	}
	showEnd := strings.Index(app[showStart:], "\n\n\tfunction handleTerminalConnectionFailure")
	if showEnd < 0 {
		t.Fatal("cannot isolate connection failure projection")
	}
	projection := app[showStart : showStart+showEnd]
	for _, forbidden := range []string{"message.error", "remoteIp", "viewerId", "deviceName", "metadata", "publicKey", "credential"} {
		if strings.Contains(projection, forbidden) {
			t.Errorf("connection failure projection reads forbidden remote detail %q", forbidden)
		}
	}
	handleMessageStart := strings.Index(app, "function handleMessage(event)")
	if handleMessageStart < 0 {
		t.Fatal("cannot find viewer message handler")
	}
	handleStartRelative := strings.Index(app[handleMessageStart:], `case "error":`)
	handleStart := handleMessageStart + handleStartRelative
	if handleStartRelative < 0 {
		t.Fatal("cannot find terminal relay error handler")
	}
	handleEnd := strings.Index(app[handleStart:], `case "device_offline":`)
	if handleEnd < 0 {
		t.Fatal("cannot isolate terminal relay error handler")
	}
	if strings.Contains(app[handleStart:handleStart+handleEnd], "message.error ||") {
		t.Fatal("terminal relay error handler must not render or forward the remote error body")
	}
	actionStart := strings.Index(app, "function activateConnectionFailureAction()")
	if actionStart < 0 {
		t.Fatal("cannot find explicit connection recovery actions")
	}
	actionEnd := strings.Index(app[actionStart:], "\n\n\tasync function revokeDevice")
	if actionEnd < 0 {
		t.Fatal("cannot isolate explicit connection recovery actions")
	}
	actions := app[actionStart : actionStart+actionEnd]
	for _, forbidden := range []string{"requestSubmit", "form.submit", "new WebSocket", "openSession()", "state.socket.send"} {
		if strings.Contains(actions, forbidden) {
			t.Errorf("explicit connection recovery contains automatic reconnect path %q", forbidden)
		}
	}
	for _, contract := range []string{
		`.connection-guidance[hidden] { display: none; }`,
		`.connection-guidance:focus-visible`,
		`.connection-guidance button:focus-visible`,
		`.primary-button,.connection-preparation,.connection-guidance,.form-note { grid-column: 1 / -1; }`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("connection failure styling is missing %q", contract)
		}
	}
}

func TestSessionToolFailuresUseStableNonElevatingLocalProjection(t *testing.T) {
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
	index, app, styles := string(indexPayload), string(appPayload), string(stylePayload)
	for _, contract := range []string{
		`id="session-operation-notice" role="status" aria-live="polite" hidden`,
		`id="session-operation-title"`, `id="session-operation-detail"`, `id="session-operation-code"`,
		`id="session-operation-action" type="button"`, `id="session-operation-dismiss" type="button"`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("session operation failure markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`const sessionOperationCatalog = Object.freeze({`,
		`display_busy: { title: "显示器暂未切换"`, `quality_busy: { title: "画面偏好暂未应用"`,
		`clipboard_invalid_text: { title: "剪贴板文本未处理"`, `clipboard_host_unavailable: { title: "主机剪贴板暂不可用"`,
		`invalid_transfer: { title: "文件请求未被接受"`, `digest_mismatch: { title: "文件完整性校验失败"`,
		`terminal_not_allowed: { title: "终端权限当前不可用"`, `terminal_unsafe_host: { title: "主机已安全禁用终端"`,
		`webrtc_redial_denied: { title: "点对点重拨已受限"`, `webrtc_unavailable: { title: "点对点连接不可用"`,
		`function resolveSessionOperationFailure(scope, errorCode)`,
		`Object.prototype.hasOwnProperty.call(catalog, errorCode)`,
		`function showSessionOperationFailure(scope, errorCode)`,
		`elements.sessionOperationTitle.textContent = issue.title`,
		`elements.sessionOperationDetail.textContent = issue.detail`,
		`elements.sessionOperationCode.textContent = ` + "`支持代码：${issue.code}`",
		`function activateSessionOperationFailure()`, `selectSessionPanelView(issue.view)`,
		`elements.sessionOperationAction.addEventListener("click", activateSessionOperationFailure)`,
		`elements.sessionOperationDismiss.addEventListener("click", () => clearSessionOperationFailure())`,
		`showSessionOperationFailure("clipboard", payload.errorCode)`,
		`showSessionOperationFailure("files", payload.errorCode)`,
		`showSessionOperationFailure("terminal", payload.errorCode)`,
		`showSessionOperationFailure("network", message.errorCode)`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("session operation failure behavior is missing %q", contract)
		}
	}
	for _, forbidden := range []string{
		`toast(payload.error`, `toast(message.error`, `clearFileTransfer(payload.error`,
		`fallbackToRelay(message.error`, `failWebRTCRestart(message.error`, `requestWebRTCRecovery(message.error`,
	} {
		if strings.Contains(app, forbidden) {
			t.Errorf("session operation failure renders or forwards remote body via %q", forbidden)
		}
	}
	actionStart := strings.Index(app, "function activateSessionOperationFailure()")
	if actionStart < 0 {
		t.Fatal("cannot find session operation action")
	}
	actionEnd := strings.Index(app[actionStart:], "\n\n\tconst sessionPanelViews")
	if actionEnd < 0 {
		t.Fatal("cannot isolate session operation action")
	}
	action := app[actionStart : actionStart+actionEnd]
	for _, forbidden := range []string{"requestSubmit", "form.submit", "queueMetadataPayload", "queueTerminalPayload", "sendFileControl", "state.socket.send", "new WebSocket"} {
		if strings.Contains(action, forbidden) {
			t.Errorf("session operation action contains an automatic retry or authority path %q", forbidden)
		}
	}
	for _, contract := range []string{
		`.session-operation-notice[hidden] { display: none; }`, `.session-operation-notice code`,
		`.session-operation-notice button:focus-visible`, `.session-icon.has-issue`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("session operation failure styling is missing %q", contract)
		}
	}
}

func TestAudioFailuresUseEncryptedStableNonElevatingProjection(t *testing.T) {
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
		`id="audio-card" tabindex="-1" hidden`,
		`固定采集状态仍经可靠 Relay 保持音频密钥加密`,
		`画面主动计时请求封顶 80 ms`, `不代表声卡与显示器已完成物理校准`,
		`audioRemoteState: "waiting"`,
		`function decodeAudioStatus(bytes)`,
		`1: "audio_capture_permission", 2: "audio_capture_unavailable", 3: "audio_capture_failed"`,
		`function handleAudioPlaintext(plaintext, newest = true)`,
		`const audioCodecOpus = "opus"`, `type: "audio_codec"`, `AudioDecoder.isConfigSupported(audioDecoderConfig)`,
		`function acceptAudioCodecStatus(payload, context)`, `function requestPCMCodecFallback(context, reason)`,
		`function acceptAudioBitrateStatus(payload, context)`, `type === "audio_bitrate"`,
		`128 / 96 / 64 kbps`, `当前所有 Viewer 最差的新鲜接收报告`,
		`oap3 && codec === audioCodecOpus`, `headerSize + 1275`, `data.numberOfFrames !== packet.frames`,
		`showSessionOperationFailure("audio", decodeAudioStatus(bytes))`,
		`state.audioRemoteState = "receiving"`,
		`state.audioContext.onstatechange = updateAudioUI`,
		`elements.audioResume.disabled = running`,
		`audio_capture_permission: { title: "主机未允许系统声音采集"`,
		`audio_capture_unavailable: { title: "主机暂不支持系统声音"`,
		`audio_capture_failed: { title: "主机系统声音采集中断"`,
		`audio_playback_unsupported: { title: "浏览器不支持系统声音播放"`,
		`audio_playback_blocked: { title: "浏览器尚未启用声音播放"`,
		`audio_playback_failed: { title: "浏览器声音播放未启动"`,
		`audio_unknown: { title: "系统声音暂不可用"`,
		`audio: "audio_unknown"`,
		`"audio-status": elements.audioCard`,
		`播放已启用 · 等待主机声音数据`,
		`48 kHz 双声道 ${codec}`,
		`encoder_overloaded: "Agent Opus 无法持续实时编码，已回退 PCM"`,
	} {
		if !strings.Contains(index+app, contract) {
			t.Errorf("stable audio failure contract is missing %q", contract)
		}
	}
	for _, forbidden := range []string{
		`播放中 · 48 kHz 双声道 PCM`,
		`showSessionOperationFailure("audio", error.message)`,
		`audioStatus.textContent = error`,
	} {
		if strings.Contains(app, forbidden) {
			t.Errorf("audio failure exposes an unverified or misleading state via %q", forbidden)
		}
	}
}

func TestAccountAPIFailuresUseStableNonElevatingProjection(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	stylesPayload, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	index, app, styles := string(indexPayload), string(appPayload), string(stylesPayload)
	for _, contract := range []string{
		`id="account-operation-problem" data-settings-category="security" role="alert"`,
		`id="account-operation-problem-title"`, `id="account-operation-problem-detail"`,
		`id="account-operation-problem-code"`, `id="account-operation-problem-action"`, `id="account-operation-problem-dismiss"`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("account operation problem markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`const accountProblemCatalog = Object.freeze({`, `class AccountProblemError extends Error`,
		`OF-ACCOUNT-AUTH-001`, `OF-ACCOUNT-VERIFY-001`, `OF-ACCOUNT-RECOVERY-001`,
		`OF-ACCOUNT-TRANSPORT-001`, `OF-ACCOUNT-LIMIT-001`, `OF-ACCOUNT-POLICY-001`,
		`OF-ACCOUNT-STATE-001`, `OF-ACCOUNT-SERVICE-001`, `OF-ACCOUNT-PROTOCOL-001`, `OF-ACCOUNT-NETWORK-001`,
		`const accountServerCodeProblems = Object.freeze({`, `function accountResponseError(response, payload, operation`,
		`function reportAccountFailure(error, operation`, `message = ` + "`${problem.detail} · 支持码 ${problem.supportCode}`",
		`accountMutationError(response, payload, "password_change")`, `reportAccountFailure(error, "login_email", "", elements.authError)`,
		`elements.accountProblemAction.addEventListener("click", openAccountProblemTarget)`,
		`elements.accountProblemDismiss.addEventListener("click", () => clearAccountOperationProblem())`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("stable account API problem contract is missing %q", contract)
		}
	}
	connectStart := strings.Index(app, "async function connect(event)")
	if connectStart < 0 {
		t.Fatal("cannot isolate account and management API client")
	}
	accountAPI := app[:connectStart]
	for _, forbidden := range []string{"payload.error", "beginPayload.error", "finishPayload.error", "response.statusText", "response.text()"} {
		if strings.Contains(accountAPI, forbidden) {
			t.Errorf("account or management API client can render untrusted response text via %q", forbidden)
		}
	}
	actionStart := strings.Index(app, "function openAccountProblemTarget()")
	actionEnd := strings.Index(app[actionStart:], "\n\n\tclass ManagementProblemError")
	if actionStart < 0 || actionEnd < 0 {
		t.Fatal("cannot isolate account problem action")
	}
	action := app[actionStart : actionStart+actionEnd]
	for _, forbidden := range []string{"fetch(", "requestSubmit", "form.submit", ".click()", "location.reload", "new WebSocket"} {
		if strings.Contains(action, forbidden) {
			t.Errorf("account problem action contains an automatic retry or authority path %q", forbidden)
		}
	}
	for _, contract := range []string{
		`.account-operation-problem {`, `.account-operation-problem[hidden]`, `.account-operation-problem code`, `.account-operation-problem-actions button`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("account operation problem styling is missing %q", contract)
		}
	}
}

func TestManagementAPIFailuresUseStableNonElevatingProjection(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	stylesPayload, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	index, app, styles := string(indexPayload), string(appPayload), string(stylesPayload)
	for _, contract := range []string{
		`id="management-operation-problem" role="alert"`, `id="management-operation-problem-title"`,
		`id="management-operation-problem-detail"`, `id="management-operation-problem-code"`,
		`id="management-operation-problem-action"`, `id="management-operation-problem-dismiss"`,
		`id="team-management-card"`, `id="instance-card"`, `id="enrollment-card"`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("management operation problem markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`class ManagementProblemError extends Error`, `const managementProblemCatalog = Object.freeze({`,
		`const managementOperationCatalog = Object.freeze({`, `const managementServerCodeProblems = Object.freeze({`,
		`supportCode: ` + "`OF-MGMT-${context.domain}-${definition.suffix}`", `AUTH-001`, `VERIFY-001`, `TRANSPORT-001`,
		`POLICY-001`, `LIMIT-001`, `REQUEST-001`, `STATE-001`, `SERVICE-001`, `PROTOCOL-001`, `NETWORK-001`,
		`function managementResponseError(response, payload, operation)`, `async function managementJSONResponse(response, operation)`,
		`async function managementNoContentResponse(response, operation`, `function reportManagementFailure(error, operation`,
		`function validTeamAuthorization(payload)`, `function validDevice(item)`, `function validAuditPayload(payload)`,
		`function validDevicePolicyBatch(payload, expectedMode)`, `function validDeviceKeyProbeBatch(payload)`,
		`managementJSONResponse(response, "team_invitation_create")`, `managementJSONResponse(response, operation)`,
		`managementJSONResponse(response, "viewer_identities_load")`, `managementJSONResponse(response, "audit_load")`,
		`managementJSONResponse(response, "enrollment_create")`, `managementJSONResponse(response, "instance_update")`,
		`elements.managementProblemAction.addEventListener("click", openManagementProblemTarget)`,
		`elements.managementProblemDismiss.addEventListener("click", () => clearManagementOperationProblem())`,
		"state.config.authenticated = true;\n\t\tclearAccountOperationProblem();\n\t\tclearManagementOperationProblem();",
		"clearAccountOperationProblem(\"logout\");\n\t\t  clearManagementOperationProblem();",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("stable management API problem contract is missing %q", contract)
		}
	}
	responseStart := strings.Index(app, "function managementResponseError(response, payload, operation)")
	responseEnd := strings.Index(app[responseStart:], "\n\n\tfunction invalidManagementResponse")
	if responseStart < 0 || responseEnd < 0 {
		t.Fatal("cannot isolate management response projection")
	}
	responseProjection := app[responseStart : responseStart+responseEnd]
	for _, forbidden := range []string{"payload.error", "response.statusText", "response.text()"} {
		if strings.Contains(responseProjection, forbidden) {
			t.Errorf("management response projection consumes untrusted text via %q", forbidden)
		}
	}
	actionStart := strings.Index(app, "function openManagementProblemTarget()")
	actionEnd := strings.Index(app[actionStart:], "\n\n\tfunction validManagementText")
	if actionStart < 0 || actionEnd < 0 {
		t.Fatal("cannot isolate management problem action")
	}
	action := app[actionStart : actionStart+actionEnd]
	for _, forbidden := range []string{"fetch(", "requestSubmit", "form.submit", ".click()", "location.reload", "new WebSocket"} {
		if strings.Contains(action, forbidden) {
			t.Errorf("management problem action contains an automatic retry or authority path %q", forbidden)
		}
	}
	for _, contract := range []string{
		`.management-operation-problem {`, `.management-operation-problem[hidden]`, `.management-operation-problem code`, `.management-operation-problem-actions button`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("management operation problem styling is missing %q", contract)
		}
	}
}

func TestLocalDirectDirectoryProjectionIsSingleDeviceAndAuthorityClosed(t *testing.T) {
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appPayload)
	for _, contract := range []string{
		`local_devices_load: { title: "读取 Agent 本机设备投影", domain: "LOCAL"`,
		`const operation = state.config?.localDirect ? "local_devices_load" : "devices_load";`,
		`state.config?.localDirect ? !validLocalDirectDirectory(payload) : !validManagementArray(payload.devices, 100000, validDevice)`,
		`elements.connectionIntentScopeLabel.textContent = state.shareMode ? "分享上限" : (state.config?.localDirect ? "本机边界" : "账号上限");`,
		`state.config?.localDirect ? "无中心账号 · 仍需 Agent pin"`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("local-direct directory authority contract is missing %q", contract)
		}
	}
	start := strings.Index(app, "const localDirectDirectoryDeviceKeys")
	endRelative := strings.Index(app[start:], "\n\tfunction validViewerIdentity")
	if start < 0 || endRelative <= 0 {
		t.Fatal("cannot isolate local-direct directory validator")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the local-direct directory contract test")
	}
	script := `
"use strict";
function validDevice(value) { return Boolean(value && value.teamTrustPolicy && Array.isArray(value.teamTrustPolicy.allowedCapabilities)); }
function validManagementTimestamp(value) { return typeof value === "string" && Number.isFinite(Date.parse(value)); }
` + app[start:start+endRelative] + `
function check(condition, message) { if (!condition) throw new Error(message); }
function fixture() {
  return { devices: [{
    accountAccess: "control", alias: "", connectedAt: null, createdAt: "2026-07-27T00:00:00Z", favorite: true,
    group: "", height: 0, id: "studio-mac", identityKey: "A".repeat(43), identityKeyRotations: [],
    keyFingerprint: "SHA256:" + "A".repeat(43), lastConnectedAt: null, lastSeenAt: "2026-07-27T00:00:00Z",
    name: "Studio Mac", notes: "", online: false, platform: "darwin", revokedAt: null, settingsAt: null,
    status: "active", teamTrustPolicy: { allowedCapabilities: [], configured: false, deviceId: "studio-mac", enforced: false,
      maxSessionDuration: "", maxTrustLease: "", revision: 1, updatedAt: null, updatedBy: "" },
    teamTrustPolicyAck: null, teamTrustPolicyKeyReceipts: [], version: "test-agent", viewers: 0, width: 0,
  }] };
}
let payload = fixture();
check(validLocalDirectDirectory(payload), "valid Agent-owned projection was rejected");
payload = fixture(); delete payload.devices[0].teamTrustPolicy.allowedCapabilities;
check(!validLocalDirectDirectory(payload), "projection without explicit capability array was accepted");
payload = fixture(); payload.devices.push(structuredClone(payload.devices[0]));
check(!validLocalDirectDirectory(payload), "multi-device local projection was accepted");
payload = fixture(); payload.devices[0].serverRole = "owner";
check(!validLocalDirectDirectory(payload), "unknown local authority field was accepted");
payload = fixture(); payload.devices[0].teamTrustPolicy.configured = true;
check(!validLocalDirectDirectory(payload), "central team policy was smuggled into local projection");
payload = fixture(); payload.devices[0].online = true; payload.devices[0].connectedAt = "2026-07-27T00:00:01Z";
payload.devices[0].lastConnectedAt = payload.devices[0].connectedAt; payload.devices[0].lastSeenAt = payload.devices[0].connectedAt; payload.devices[0].viewers = 1;
check(validLocalDirectDirectory(payload), "consistent online local projection was rejected");
payload = fixture(); payload.directoryRole = "owner";
check(!validLocalDirectDirectory(payload), "unknown local directory envelope field was accepted");
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("local-direct directory executable contract failed: %v\n%s", err, output)
	}
}

func TestAccountCenterSummarizesIdentityWithoutCollapsingAuthorityLayers(t *testing.T) {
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
	index, app, styles := string(indexPayload), string(appPayload), string(stylePayload)
	for _, contract := range []string{
		`id="profile-button" type="button" title="打开账号中心" aria-haspopup="dialog" aria-controls="account-center" aria-expanded="false"`,
		`id="account-center" role="dialog" aria-modal="false" aria-labelledby="account-center-title" aria-describedby="account-center-boundary"`,
		`id="account-center-security" aria-live="polite"`, `id="account-center-login-devices"`, `id="account-center-remote-connections"`,
		`data-account-center-target="security_overview"`, `data-account-center-target="login_sessions"`, `data-account-center-target="viewer_identity"`,
		`id="account-center-mobile" type="button" aria-label="打开账号中心"`,
		"账号登录只证明你是谁；退出当前浏览器不会移除 Host。Viewer 控制身份、账号授权、本机信任和单次会话能力仍分别校验。",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("account center markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		"function renderAccountCenter()", "function setAccountCenterOpen(open, restoreFocus = true, trigger = null)",
		"function openAccountCenterTarget(target)", `overview.sessions.total`, `overview.sessions.activeRemoteConnections`,
		`elements.accountCenterLogout.hidden = !state.config?.authenticationRequired || !authenticated`,
		`elements.accountCenterSecurity.classList.remove("is-action-required", "is-review")`,
		`setAccountCenterOpen(false, false);`, `button.setAttribute("aria-expanded", String(nextOpen))`,
		`document.addEventListener("pointerdown"`, `if (event.key !== "Escape") return;`,
		`viewer_identity: ["identity", elements.viewerIdentityCard]`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("account center behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{
		".account-center { position: fixed;", ".account-center-security.is-action-required", ".account-center-actions button:focus-visible",
		".account-center-mobile { display: none;", ".account-center-mobile { display: grid; place-items: center; }",
		".local-direct-mode #account-center,",
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("account center styling is missing %q", contract)
		}
	}
}

func TestAccountAndDeviceLifecycleActionsHaveSeparateStructuredConfirmation(t *testing.T) {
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
	index, app, styles := string(indexPayload), string(appPayload), string(stylePayload)
	for _, contract := range []string{
		`id="account-lifecycle-confirm" hidden`, `role="alertdialog" aria-modal="true"`,
		`id="account-lifecycle-effect"`, `id="account-lifecycle-preserved"`,
		`id="account-lifecycle-cancel"`, `id="account-lifecycle-apply"`,
		"退出当前浏览器不会移除 Host", "撤销会立即断开 Agent 和当前会话", "不会退出当前浏览器",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("account lifecycle confirmation markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		"const accountLifecycleConfirmationDescriptors = Object.freeze", "function accountLifecycleConfirmationDescriptor(kind)",
		"function validTeamUserUpdateIntent(intent)", "function teamUserUpdateConfirmationDescriptor(intent)",
		"function openAccountLifecycleConfirmation(kind, targetID = \"\", trigger = null, details = null)",
		"function closeAccountLifecycleConfirmation(restoreFocus = true)", "async function confirmAccountLifecycleAction()",
		`context: currentAccountWorkspaceContext()`, `pending.context !== currentAccountWorkspaceContext()`,
		`const targetRequired = kind === "device_revoke" || kind === "login_session_revoke" || teamUserUpdate`,
		`targetID: targetRequired ? targetID : ""`,
		`details: teamUserUpdate ? Object.freeze({ ...details }) : null`,
		`kind === "logout" && elements.accountCenter.contains(requestedReturnFocus) && state.accountCenterReturnFocus?.isConnected`,
		`? state.accountCenterReturnFocus`, `state.accountLifecycleReturnFocus = returnFocus;`,
		`if (pending.kind === "logout") await performLogout();`,
		`else if (pending.kind === "login_session_revoke") await performLoginSessionRevocation(pending.targetID);`,
		`else if (pending.kind === "login_sessions_revoke_others") await performOtherLoginSessionsRevocation();`,
		`else if (pending.kind === "device_revoke") await performDeviceRevocation(pending.targetID);`,
		`else await performTeamUserUpdate(pending.targetID, pending.details);`,
		`openAccountLifecycleConfirmation("team_user_update", userID, document.activeElement, intent)`,
		`expectedSecurityResetRequired: intent.securityResetRequired`,
		`openAccountLifecycleConfirmation("logout", "", document.activeElement)`,
		`openAccountLifecycleConfirmation("login_session_revoke", sessionID, document.activeElement)`,
		`openAccountLifecycleConfirmation("login_sessions_revoke_others", "", document.activeElement)`,
		`openAccountLifecycleConfirmation("device_revoke", deviceID, document.activeElement)`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("account lifecycle confirmation behavior is missing %q", contract)
		}
	}
	revokeStart := strings.Index(app, "async function revokeDevice(deviceID)")
	revokeEnd := -1
	if revokeStart >= 0 {
		revokeEnd = strings.Index(app[revokeStart:], "\n\tasync function performDeviceRevocation(deviceID)")
	}
	if revokeStart < 0 || revokeEnd < 0 {
		t.Fatal("cannot isolate device revocation confirmation boundary")
	}
	if strings.Contains(app[revokeStart:revokeStart+revokeEnd], "window.confirm") {
		t.Error("device revocation still uses an unstructured browser confirm")
	}
	teamUpdateStart := strings.Index(app, "async function saveTeamUser(userID)")
	teamUpdateEnd := -1
	if teamUpdateStart >= 0 {
		teamUpdateEnd = strings.Index(app[teamUpdateStart:], "\n\tasync function performTeamUserUpdate(userID, intent)")
	}
	if teamUpdateStart < 0 || teamUpdateEnd < 0 {
		t.Fatal("cannot isolate team user lifecycle confirmation boundary")
	}
	if strings.Contains(app[teamUpdateStart:teamUpdateStart+teamUpdateEnd], "window.confirm") {
		t.Error("team user lifecycle update still uses an unstructured browser confirm")
	}
	for _, boundary := range []struct {
		start string
		end   string
	}{
		{start: "async function revokeLoginSession(sessionID)", end: "\n\tasync function performLoginSessionRevocation(sessionID)"},
		{start: "async function revokeOtherLoginSessions()", end: "\n\tasync function performOtherLoginSessionsRevocation()"},
	} {
		start := strings.Index(app, boundary.start)
		end := -1
		if start >= 0 {
			end = strings.Index(app[start:], boundary.end)
		}
		if start < 0 || end < 0 {
			t.Fatalf("cannot isolate login lifecycle confirmation boundary %q", boundary.start)
		}
		if strings.Contains(app[start:start+end], "window.confirm") {
			t.Errorf("%s still uses an unstructured browser confirm", boundary.start)
		}
	}
	revokeBoundary := app[revokeStart : revokeStart+revokeEnd]
	hideDetailAt := strings.Index(revokeBoundary, "hideDeviceDetail(false)")
	recentGateAt := strings.Index(revokeBoundary, "requireRecentAuthenticationInUI()")
	if hideDetailAt < 0 || recentGateAt < 0 || hideDetailAt > recentGateAt {
		t.Error("device revocation must close the overlapping detail dialog before focusing recent authentication")
	}
	for _, contract := range []string{
		".account-lifecycle-confirm { position: fixed;", ".account-lifecycle-open { overflow: hidden; }",
		".account-lifecycle-actions button { min-height: 44px; }", ".account-lifecycle-actions { grid-template-columns: 1fr; }",
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("account lifecycle confirmation styling is missing %q", contract)
		}
	}
	start := strings.Index(app, "const accountLifecycleConfirmationDescriptors = Object.freeze")
	end := -1
	if start >= 0 {
		end = strings.Index(app[start:], "\n\tfunction closeAccountLifecycleConfirmation")
	}
	if start < 0 || end < 0 {
		t.Fatal("cannot isolate account lifecycle descriptor")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the account lifecycle descriptor test")
	}
	script := `
function validManagementText(value, maximum, minimum = 0) {
  return typeof value === "string" && [...value].length >= minimum && [...value].length <= maximum;
}
` + app[start:start+end] + `
function check(condition, message) { if (!condition) throw new Error(message); }
const logout = accountLifecycleConfirmationDescriptor("logout");
const oneOther = accountLifecycleConfirmationDescriptor("login_session_revoke");
const allOthers = accountLifecycleConfirmationDescriptor("login_sessions_revoke_others");
const revoke = accountLifecycleConfirmationDescriptor("device_revoke");
check(logout.title === "退出当前浏览器？" && logout.confirmLabel === "仅退出当前浏览器", "logout scope is ambiguous");
check(logout.preserved.includes("Agent Host") && logout.preserved.includes("Viewer 控制身份"), "logout preservation boundary is incomplete");
check(oneOther.title === "退出这个其他登录设备？" && oneOther.confirmLabel === "退出这个登录设备", "single other login scope is ambiguous");
check(oneOther.preserved.includes("当前浏览器") && oneOther.preserved.includes("其他登录设备"), "single other login preservation boundary is incomplete");
check(allOthers.title === "退出全部其他登录设备？" && allOthers.confirmLabel === "退出全部其他登录设备", "all other logins scope is ambiguous");
check(allOthers.effect.includes("当前浏览器继续登录") && allOthers.preserved.includes("Agent Host"), "all other logins preservation boundary is incomplete");
check(revoke.title === "撤销当前 Host 身份？" && revoke.confirmLabel === "撤销 Host 身份", "host revocation scope is ambiguous");
check(revoke.preserved.includes("当前浏览器登录") && revoke.effect.includes("同一设备私钥"), "host revocation boundary is incomplete");
check(accountLifecycleConfirmationDescriptor("delete_account") === null, "unknown lifecycle action was accepted");
const disableMember = teamUserUpdateConfirmationDescriptor({displayName:"Operator", expectedRole:"member", expectedDisabled:false, role:"member", disabled:true, securityResetRequired:false});
check(disableMember.title === "停用成员账号？" && disableMember.effect.includes("全部登录") && disableMember.preserved.includes("不是账号硬删除"), "member disable boundary is incomplete");
const roleChange = teamUserUpdateConfirmationDescriptor({displayName:"Auditor", expectedRole:"auditor", expectedDisabled:false, role:"admin", disabled:false, securityResetRequired:false});
check(roleChange.title === "变更成员角色？" && roleChange.summary.includes("审计员 → 管理员") && roleChange.boundary.includes("服务端会拒绝覆盖"), "member role change boundary is incomplete");
const lockedEnable = teamUserUpdateConfirmationDescriptor({displayName:"Locked", expectedRole:"member", expectedDisabled:true, role:"member", disabled:false, securityResetRequired:true});
check(lockedEnable.effect.includes("仍不能登录") && lockedEnable.confirmLabel === "重新启用成员账号", "locked account enable boundary is incomplete");
check(teamUserUpdateConfirmationDescriptor({displayName:"No-op", expectedRole:"member", expectedDisabled:false, role:"member", disabled:false, securityResetRequired:false}) === null, "no-op account update was confirmable");
logout.title = "changed";
check(accountLifecycleConfirmationDescriptor("logout").title === "退出当前浏览器？", "descriptor caller mutated the canonical copy");
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("account lifecycle descriptor executable contract failed: %v\n%s", err, output)
	}
}

func TestSecurityInboxIsActionProjectionNotFakeUnreadMessaging(t *testing.T) {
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
	index, app, styles := string(indexPayload), string(appPayload), string(stylePayload)
	for _, contract := range []string{
		`id="security-inbox" role="dialog" aria-modal="false" aria-labelledby="security-inbox-title" aria-describedby="security-inbox-boundary"`,
		`id="security-inbox-summary" aria-live="polite"`, `id="security-inbox-list" aria-label="安全待办列表"`,
		`id="security-inbox-button" type="button" aria-label="打开安全待办" aria-haspopup="dialog" aria-controls="security-inbox" aria-expanded="false"`,
		`id="security-inbox-indicator" aria-hidden="true" hidden`, `data-security-inbox-target="security_overview"`, `data-security-inbox-target="history"`,
		`id="security-review-button" type="button" disabled`, "不是未读消息、风险评分或完整审计",
		"服务端单调游标", "不删除审计", "不展示身份、IP、会话标识和凭据材料",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("security inbox markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		"function securityInboxSnapshot()", "function renderSecurityInbox()", "function setSecurityInboxOpen(open, restoreFocus = true)",
		"function focusSecurityInboxTarget(target)", `const sources = [state.accountSecurityOverview, state.accountSecurityActivity, state.remoteActivity]`,
		`if (sources.some(source => !source)) return { status: "loading", items: [], activityReviewCount: 0 }`,
		`if (sources.some(source => source.error)) return { status: "unavailable", items: [], activityReviewCount: 0 }`,
		`state.accountSecurityActivity.events.filter(event => event.needsReview)`,
		`event.status === "denied" && event.needsReview`, `event.status === "unclosed" && event.needsReview`,
		"async function markCurrentSecurityEventsReviewed()", `fetch("/api/v1/auth/security-review"`,
		`body: JSON.stringify({ checkpoint })`, "validSecurityReviewResponse(payload)",
		"async function loadSecurityReviewCheckpoint()", "validSecurityReviewCheckpoint(payload)",
		`await loadSecurityReviewCheckpoint()`, `state.securityReviewCheckpoint = null`,
		`accountSecurityInsightsQueue: Promise.resolve()`,
		`const task = state.accountSecurityInsightsQueue.catch(() => {}).then(async () => {`,
		`state.accountSecurityInsightsQueue = task`,
		`loadAccountSecurityActivity({ preserveReviewCheckpoint: true })`,
		`loadRemoteActivity({ preserveReviewCheckpoint: true })`,
		`elements.refreshSecurityActivity.addEventListener("click", () => { void loadAccountSecurityInsights(); })`,
		`elements.refreshRemoteActivity.addEventListener("click", () => { void loadAccountSecurityInsights(); })`,
		`复核边界已推进；${remaining} 条在快照之后到达的事件仍待复核`,
		`elements.securityInboxButton.setAttribute("aria-expanded", String(nextOpen))`, `setSecurityInboxOpen(false, false)`,
		`selectAppView("history", true, "push", true)`, `focusSettingsCard("security", card)`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("security inbox behavior is missing %q", contract)
		}
	}
	start := strings.Index(app, "function securityInboxSnapshot()")
	if start < 0 {
		t.Fatal("cannot find security inbox projection")
	}
	end := strings.Index(app[start:], "\n\tfunction renderSecurityInbox()")
	if end < 0 {
		t.Fatal("cannot isolate security inbox projection")
	}
	projection := app[start : start+end]
	for _, forbidden := range []string{"deviceName", "remoteIp", "sessionId", "viewerId", "metadata", "credential"} {
		if strings.Contains(projection, forbidden) {
			t.Errorf("security inbox projection must not read %q", forbidden)
		}
	}
	for _, contract := range []string{
		".security-inbox { position: fixed;", ".security-inbox-indicator.is-action-required", ".security-inbox-item.is-critical",
		".security-inbox-close:focus-visible", ".security-inbox-actions .security-review-button", ".local-direct-mode #security-inbox-button,", ".local-direct-mode #security-inbox,",
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("security inbox styling is missing %q", contract)
		}
	}
}

func TestPrivateAccountInventoryExportIsDiscoverableAndFailClosed(t *testing.T) {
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
		`id="account-inventory-card"`, `id="export-account-inventory"`, `id="account-inventory-status"`,
		`id="encrypt-account-inventory" type="checkbox" checked`, `id="account-inventory-passphrase" type="password"`,
		`id="account-inventory-passphrase-confirm" type="password"`, `/account_inventory.js`, "私密文件", "不能导入或克隆账号",
		"PBKDF2 + AES-256-GCM", "密码只在本页内存中", "加密仅保护落盘文件",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("account inventory markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`/api/v1/auth/account-inventory/export`, `globalThis.OpenFieldAccountInventory`,
		`account_inventory_export`, `application/vnd.openfield.account-inventory+json`,
		`application/vnd.openfield.account-inventory-encrypted+json`, `validator.encryptVerified(verified, passphrase)`,
		`trustKeys: auditTrustKeys`,
		`state.auditReceiptTrustKeySetID !== auditTrustKeySetID`, `verified.signatureVerified`,
		`elements.exportAccountInventory.addEventListener("click", exportAccountInventory)`,
		`elements.encryptAccountInventory.addEventListener("change"`, `clearArchivePassphraseInputs()`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("account inventory behavior is missing %q", contract)
		}
	}
}

func TestAccountSecurityOverviewIsAggregateActionableAndNotAScore(t *testing.T) {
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
	index, app, styles := string(indexPayload), string(appPayload), string(stylePayload)
	for _, contract := range []string{
		`id="account-security-overview-card" data-roles="owner admin member auditor" data-settings-category="security"`,
		`id="security-overview-badge"`, `id="security-overview-summary" aria-live="polite"`,
		`data-security-overview-target="recovery_codes"`, `data-security-overview-target="totp"`,
		`data-security-overview-target="passkeys"`, `data-security-overview-target="login_sessions"`,
		`id="security-overview-control-identities"`, `id="security-overview-authorization"`,
		"这里没有安全分数", "不返回恢复码、认证器秘密、Passkey 名称/ID、登录会话名称/ID/IP、控制身份名称/ID/公钥/指纹或授权对象 ID",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("account security overview markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`fetch("/api/v1/auth/security-overview", { cache: "no-store" })`,
		"function validAccountSecurityOverview(overview)", "function renderAccountSecurityOverview()", "async function loadAccountSecurityOverview()",
		`security_overview_unavailable`, `overview.version !== 2`, `overview.actions.length > 8`,
		`overview.passkeys.totalCount > 16`, `overview.sessions.total > 64`, `overview.sessions.activeRemoteConnections > 4096`,
		`overview.controlIdentities.active + overview.controlIdentities.revoked > 4096`, `overview.authorization.scopeMode`,
		`exactKeys(action, ["code", "severity", "target"])`,
		`if (payload.created) void loadAccountSecurityOverview()`,
		`Promise.all([loadViewerIdentities(), loadAccountSecurityOverview(), loadAudit()])`,
		`action.code !== expectedCodes[index] || action.severity !== expected.severity || action.target !== expected.target`,
		`return overview.status === derivedStatus`,
		`focusSettingsCard("security", card)`, `state.config.authenticationRequired`,
		"这不是安全等级、合规结论或不会失陷的保证",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("account security overview behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{
		".security-overview-card", ".security-overview-badge.is-action-required", ".security-overview-action.is-critical",
		".security-overview-facts button:focus-visible",
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("account security overview style is missing %q", contract)
		}
	}
}

func TestAccountSecurityActivityIsSelfScopedFixedAndDataMinimized(t *testing.T) {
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
	index, app, styles := string(indexPayload), string(appPayload), string(stylePayload)
	for _, contract := range []string{
		`id="account-security-activity-card" data-roles="owner admin member auditor" data-settings-category="security"`,
		`id="security-activity-summary" aria-live="polite"`, `id="security-activity-list" aria-label="当前账号安全活动"`,
		`id="refresh-security-activity"`, "时间线不返回审计 ID、操作者/目标 ID", "匿名失败会留在全局审计",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("account security activity markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`fetch("/api/v1/auth/security-activity?limit=20", { cache: "no-store" })`,
		"function validAccountSecurityActivity(timeline)", "function renderAccountSecurityActivity()", "async function loadAccountSecurityActivity({ preserveReviewCheckpoint = false } = {})",
		`timeline.version !== 2`, `timeline.events.length > 20`, `event.category !== details.category`, `typeof event.needsReview !== "boolean"`,
		`account_inventory_exported: { category: "export", title: "导出个人账号安全清单", review: true }`,
		`event.outcome === "mfa_required" && ["password_login", "oidc_login"].includes(event.code)`,
		`event.outcome !== "success" && !mfaChallenge`, `mfa_required: "待二次验证"`, `occurredAt > previousTime`,
		"security_activity_unavailable", "loadAccountSecurityInsights", `loadAccountSecurityActivity({ preserveReviewCheckpoint: true })`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("account security activity behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{
		".security-activity-card", ".security-activity-row.is-review", ".security-activity-outcome.is-mfa-required", ".security-activity-outcome.is-denied", ".security-activity-empty",
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("account security activity styling is missing %q", contract)
		}
	}
}

func TestRemoteActivityIsResourceScopedTypedAndDataMinimized(t *testing.T) {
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
	index, app, styles := string(indexPayload), string(appPayload), string(stylePayload)
	for _, contract := range []string{
		`id="remote-activity-card" data-roles="owner admin member auditor" data-settings-category="security"`,
		`id="remote-activity-summary" aria-live="polite"`, `id="remote-activity-list" aria-label="资源范围内远控访问记录"`,
		`id="refresh-remote-activity"`, "能力只表示会话获准的上限", "撤销范围后立即不可见",
		"记录不返回审计、会话、控制端或用户 ID", "不显示控制端名称、IP 和原始 metadata",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("remote activity markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`fetch("/api/v1/auth/remote-activity?limit=20", { cache: "no-store" })`,
		"function validRemoteActivity(timeline)", "function validRemoteActivityCapabilities(values)",
		"function renderRemoteActivity()", "async function loadRemoteActivity({ preserveReviewCheckpoint = false } = {})", `timeline.version !== 2`, `timeline.events.length > 20`, `typeof event.needsReview !== "boolean"`,
		`event.kind === "session" && event.status === "completed"`, `event.kind === "session" && event.status === "unclosed"`,
		`event.kind === "attempt" && event.status === "denied"`, "Object.keys(event)", "remote_activity_unavailable",
		"[...event.deviceName].length > 80", "获准上限：", "setTimeout(() => { void loadAccountSecurityInsights(); }, 500)",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("remote activity behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{
		".remote-activity-card", ".remote-activity-row.is-review", ".remote-activity-row.is-denied", ".remote-activity-status", ".remote-activity-empty",
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("remote activity styling is missing %q", contract)
		}
	}
}

func TestDiagnosticsSummaryUsesRedactedFieldWhitelist(t *testing.T) {
	data, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	javascript := string(data)
	start := strings.Index(javascript, "async function copyDiagnosticsSummary()")
	if start < 0 {
		t.Fatal("copyDiagnosticsSummary is missing")
	}
	tail := javascript[start:]
	end := strings.Index(tail, "\n\tfunction performanceProfileReady()")
	if end < 0 {
		t.Fatal("cannot isolate copyDiagnosticsSummary")
	}
	summary := tail[:end]

	required := []string{
		`schema: "openfield-diagnostics-v19"`,
		"version:",
		"createdAt:",
		"platform:",
		"authorization:",
		"transport:",
		"hostTransportPolicy:",
		"rttMs:",
		"receiveBitrateKbps:",
		"fps:",
		"resolution:",
		"frameRatePreference:",
		"bandwidthPreferenceKbps:",
		"hostBandwidthLimitKbps:",
		"hostFrameRateLimit:",
		"frameSequenceGaps:",
		"screenKeyFrames:",
		"screenDeltaFrames:",
		"screenPatchFrames:",
		"screenPatchRatioPercent:",
		"averageUpdatedAreaPercent:",
		"avMediaClockStatus:",
		"avEndpointFrontierSkewMs:",
		"avPlaybackSyncStatus:",
		"avPlaybackSkewMs:",
		"keyframeRecoveryRequests:",
		"keyframeRecoveryRetries:",
		"lastKeyframeRecoveryReason:",
		"codec:",
		"codecFallbackReason:",
		"audioCodec:",
		"audioCodecFallbackReason:",
		"networkFeedback:",
		"networkPressureLevel:",
		"networkMaxDimension:",
		"agentObservedReceiveKbps:",
		"senderTransportFeedback:",
		"senderTransportPressureLevel:",
		"senderTransportMaxDimension:",
		"agentObservedSendKbps:",
		"senderTransportRttMs:",
		"senderBufferedBytes:",
		"pipelineStageModel:",
		"captureBackend:",
		"captureStageMs:",
		"transformStageMs:",
		"encodeStageMs:",
		"pipelineProcessingMs:",
		"nativeDroppedFrames:",
		"streamRestarts:",
		"sourcePacingActive:",
		"sourceTargetKbps:",
		"sourceEncodedFrames:",
		"sourceEncodedBytes:",
		"sourceObservedKbps:",
		"sourcePacedFrames:",
		"sourcePaceDelayMs:",
		"endToEndEncrypted:",
		"pathNote:",
	}
	for _, field := range required {
		if !strings.Contains(summary, field) {
			t.Errorf("diagnostic summary is missing allowed field %q", field)
		}
	}

	forbidden := []string{
		"state.sessionID",
		"state.device.id",
		"state.device?.id",
		"state.device.alias",
		"state.device.notes",
		"state.viewerIdentity",
		"identityKey",
		"publicKey",
		"fingerprint",
		"iceServers",
		"sessionICEServers",
		"elements.code",
		"accessCode",
		"viewerId",
		"avPlaybackAnchorCaptureFrame",
		"avVideoCaptureFrame",
		"avAudioCaptureFrame",
		"avPlaybackVideoWaits",
		"avPlaybackBoundedFrames",
		"avPlaybackResyncs",
		"sessionId",
		"deviceId",
		"sdp",
	}
	for _, value := range forbidden {
		if strings.Contains(summary, value) {
			t.Errorf("diagnostic summary includes forbidden source %q", value)
		}
	}
}

func TestLocalDirectModeRemovesCentralAccountSurfaceAndRegistration(t *testing.T) {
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
	index, app, styles := string(indexPayload), string(appPayload), string(stylePayload)
	for _, contract := range []string{
		`id="local-fingerprint-gate"`, `id="local-device-fingerprint"`, "此页面不会显示预期值",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("local direct fingerprint markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		"state.config?.localDirect", "本机直连", "Agent 本机网关", "固定本机网关（排障）",
		"if (state.config?.localDirect) {", "await loadDevices(silentDevices);",
		"async function localDeviceFingerprint(device)", "本机网关返回的设备公钥与摘要不一致",
		"async function verifyLocalDeviceFingerprint(device, canCommit = () => true)", "设备指纹不匹配；已拒绝连接",
		"saveDeviceKey(device.id, device.identityKey)", "已带外核对并固定被控端 Agent 公钥",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("local direct UI contract is missing %q", contract)
		}
	}
	for _, contract := range []string{
		".local-direct-mode .nav-item[data-view=\"history\"]", ".local-direct-mode #management-section",
		".local-direct-mode #audit-section", ".local-fingerprint-gate", ".local-fingerprint-gate.is-verified",
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("local direct visibility contract is missing %q", contract)
		}
	}
}

func TestShortLivedTURNExpiryIsEnforcedByViewer(t *testing.T) {
	data, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	app := string(data)
	for _, contract := range []string{
		"state.sessionICEExpiresAt", "Number.isSafeInteger(expiresAt)", "sessionICESnapshot(message)",
		"function usableSessionICEServers()", "Date.now() < state.sessionICEExpiresAt * 1000",
		`/^stuns?:/i.test(value)`, `new RTCPeerConnection({ iceServers: usableSessionICEServers(), iceTransportPolicy: "all" })`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("short-lived TURN browser contract %q is missing", contract)
		}
	}
}

func TestTeamPolicySignerRotationIsPerDeviceAndEvidenceLimited(t *testing.T) {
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
		`id="device-team-key-rotation"`, `id="device-team-key-rotation-status"`,
		`id="probe-device-team-key"`, "让在线 Agent 验证候选密钥",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("team policy rotation markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		"rotationProbeConfigured", "teamTrustPolicyKeyReceipts", "候选密钥曾回执", "候选密钥待探测",
		"这是一次历史就绪回执，不证明当前仍在线、持续执行或磁盘中的信任包未变化",
		"不能据此推断整个设备群已就绪", "/trust-policy-key-probe", "requireRecentAuthenticationInUI()",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("team policy rotation UI contract is missing %q", contract)
		}
	}
}

func TestTrickleICEIsBoundedAndDoesNotWaitForGathering(t *testing.T) {
	data, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(data)
	for _, contract := range []string{
		`type: "webrtc_ice_candidate"`, `type: "webrtc_ice_complete"`,
		"state.rtcRemoteCandidateCount >= 64", "state.rtcRemoteCandidates.splice(0)",
		"await pc.addIceCandidate(candidate)", "validRemoteICECandidate", "state.rtcOfferSent = true",
		"state.rtcRemoteDescriptionReady = false", "state.rtcRemoteDescriptionReady = true",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("trickle ICE browser contract %q is missing", contract)
		}
	}
	if strings.Contains(app, "waitForICEGathering") {
		t.Fatal("browser still waits for complete ICE gathering before signaling")
	}
}

func TestWebRTCRedialIsAttemptScopedAndBounded(t *testing.T) {
	data, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(data)
	for _, contract := range []string{
		"rtcNegotiationID", "matchesRTCNegotiation", `type: "webrtc_prepare"`, `case "webrtc_prepared"`,
		"requestWebRTCRedial", "state.rtcRetryCount >= 3", "2000 - (Date.now() - state.rtcLastPrepareAt)",
		`pc.connectionState === "disconnected"`, `}, 3000)`, `negotiationId: negotiationID`,
		"sessionICESnapshot", `"webrtc_restart"`, `case "webrtc_restart_ready"`,
		"requestWebRTCRestart", "state.rtcRestartCount < 2", "message.previousNegotiationId !== previousNegotiationID",
		"pc.setConfiguration({ iceServers: usableSessionICEServers() })", "pc.createOffer({ iceRestart: true })",
		`iceRestart: true`, "ICE 已原地恢复，数据通道保持不变",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("WebRTC redial browser contract %q is missing", contract)
		}
	}
	start := strings.Index(app, "async function acceptWebRTCRestartReady")
	if start < 0 {
		t.Fatal("ICE restart implementation boundary is missing")
	}
	end := strings.Index(app[start:], "\n\tfunction requestWebRTCRedial")
	if end < 0 {
		t.Fatal("ICE restart implementation boundary is missing")
	}
	restart := app[start : start+end]
	if strings.Contains(restart, "new RTCPeerConnection") || strings.Contains(restart, "closeRTC()") {
		t.Fatal("ICE restart replaces or closes the active PeerConnection")
	}
}

func TestHealthyTURNCredentialRenewalIsScheduledAndInPlace(t *testing.T) {
	data, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(data)
	for _, contract := range []string{
		"state.sessionICERenewAt", "renewAt >= expiresAt", "scheduleWebRTCCredentialRenewal",
		"requestWebRTCCredentialRenewal", `"webrtc_renew"`, "credentialRenewal: state.rtcCredentialRenewing",
		"Boolean(message.credentialRenewal) !== state.rtcCredentialRenewing",
		"message.previousNegotiationId === state.rtcPreviousNegotiationID",
		"if (!credentialRenewal) state.rtcRestartCount += 1", "正在原地续期 TURN 凭据",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("healthy TURN renewal browser contract %q is missing", contract)
		}
	}
	start := strings.Index(app, "function beginWebRTCRestart")
	if start < 0 {
		t.Fatal("shared in-place restart implementation is missing")
	}
	end := strings.Index(app[start:], "\n\tfunction failWebRTCRestart")
	if end < 0 {
		t.Fatal("shared in-place restart implementation boundary is missing")
	}
	transition := app[start : start+end]
	if strings.Contains(transition, "new RTCPeerConnection") || strings.Contains(transition, "closeRTC()") {
		t.Fatal("credential renewal replaces or closes the active PeerConnection")
	}
}

func TestDeviceTrustControlsAndGrantBindingAreEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, contract := range []string{
		"openfield-session-grant-v3", "message.authorization", `authorization === "device_trust"`,
		"sessionAuthorizationDetail", "精确核验当前控制设备 ID、公钥和授权能力",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("device trust browser contract %q is missing", contract)
		}
	}
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlData)
	for _, control := range []string{`id="authorization-method"`, `value="assistance"`, `value="device_trust"`, `id="panel-authorization"`, `id="session-authorization-detail"`} {
		if !strings.Contains(html, control) {
			t.Errorf("device trust control %q is missing", control)
		}
	}
}

func TestSignedGuestAssistanceContractsAreEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, contract := range []string{
		"readAssistanceShareFragment", "openfield-assistance-share-v2", "history.replaceState",
		"guestViewerIdentity", "state.shareMode", "guest: hello.guest", "share: hello.share",
		`selectAppView("assist", false)`, `const allowed = state.shareMode ? node === elements.form`,
		"Boolean(message.guest) !== state.shareMode", "if (!state.shareMode) saveDeviceKey",
		"assistance_challenge", "assistance_response", "openfield-assistance-key-v1",
		"openfield-assistance-code-v1", "openfield-assistance-code-key-v1", "deriveBits",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("signed guest browser contract %q is missing", contract)
		}
	}
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlData)
	for _, control := range []string{`id="guest-invitation"`, `id="guest-device"`, `id="guest-expiry"`, `id="guest-capabilities"`} {
		if !strings.Contains(html, control) {
			t.Errorf("signed guest control %q is missing", control)
		}
	}
}

func TestDeviceDirectorySettingsAreEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, contract := range []string{
		"syncDeviceGroups", "openDeviceDetail", "saveDeviceSettings", "/settings`",
		"device.settings.update", "device.alias", "device.notes", "device.favorite",
		"saveDeviceTrustPolicy", "/trust-policy`", "device.trust_policy.update", "teamTrustPolicy",
		"Agent 身份签名回执", "尚无当前修订的在线 Agent 签名回执", "requireRecentAuthenticationInUI",
		"deviceGroupsForView", "compareDevices", "lastConnectedAt", "最近使用与在线", "手机 / 平板",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("device directory contract %q is missing", contract)
		}
	}
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlData)
	for _, control := range []string{
		`id="device-search"`, `aria-label="搜索设备"`, `id="device-group-filter"`, `id="device-detail"`,
		`id="device-settings-form"`, `id="device-alias"`, `id="device-notes"`, `id="device-favorite"`,
		`id="device-trust-policy-form"`, `id="device-team-trust-limit"`, `id="device-team-trust-status"`,
		"Agent 必须预置独立公钥", "不会远程改写本机设置", `id="device-team-session-duration"`, `data-device-team-capability="power"`,
		`data-device-view="mine"`, `data-device-view="all"`, `id="detail-last-connected"`,
	} {
		if !strings.Contains(html, control) {
			t.Errorf("device directory control %q is missing", control)
		}
	}
	if count := strings.Count(html, `id="device-favorite"`); count != 1 {
		t.Errorf("device favorite control count = %d, want exactly one", count)
	}
}

func TestLoginSessionManagementIsEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, contract := range []string{
		"browserSessionName", `fetch("/api/v1/auth/sessions"`, "/revoke-others",
		"renameLoginSession", "revokeLoginSession", `clientName: browserSessionName()`,
		"handleViewerSocketClose", "账号登录会话已失效或被撤销，远程连接已同步终止",
		"item.remoteConnections", "活跃远控", "validNativeLoginSessionScope", "item.nativeScope",
		`data-native-scope=`, "服务器强制范围", "名称修改不会改变", "nativeHandoffOperations[item.nativeScope.operation]",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("login session browser contract %q is missing", contract)
		}
	}
	renderStart := strings.Index(app, "function renderLoginSessions()")
	renderEnd := strings.Index(app[renderStart:], "async function renameLoginSession")
	if renderStart < 0 || renderEnd < 0 {
		t.Fatal("login session renderer boundary is missing")
	}
	render := app[renderStart : renderStart+renderEnd]
	for _, forbidden := range []string{"deviceId", "targetId", "intentDigest", "pollToken", "handoffId"} {
		if strings.Contains(render, forbidden) {
			t.Errorf("login session renderer exposes native private field %q", forbidden)
		}
	}
	stylesData, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	styles := string(stylesData)
	for _, contract := range []string{".login-session-native-scope", ".login-session-actions button { min-height: 44px; }"} {
		if !strings.Contains(styles, contract) {
			t.Errorf("login session style contract %q is missing", contract)
		}
	}
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlData)
	for _, control := range []string{`id="login-session-list"`, `id="revoke-other-login-sessions"`, "Cookie 令牌不会显示"} {
		if !strings.Contains(html, control) {
			t.Errorf("login session control %q is missing", control)
		}
	}
}

func TestBoundedAuditExportIsEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	app, html := string(appData), string(htmlData)
	for _, control := range []string{
		`id="audit-export-from"`, `id="audit-export-until"`, `id="export-audit"`, `id="audit-export-note"`,
		"每次最多导出 5,000 条", "文件包含事件数组 SHA-256", "Ed25519 证据包",
	} {
		if !strings.Contains(html, control) {
			t.Errorf("audit export control %q is missing", control)
		}
	}
	for _, contract := range []string{
		"async function exportAudit()", "/api/v1/audit/export?", `new URLSearchParams({ limit: "5000" })`,
		"X-OpenField-Audit-Count", "X-OpenField-Audit-Truncated", "URL.createObjectURL", `anchor.download = filename`,
		"X-OpenField-Audit-Signed", "X-OpenField-Audit-Key-Id", `"audit.export": "导出审计记录"`, "requireRecentAuthenticationInUI()",
		"auditArchiveNote", "validAuditReplicaConfiguration", "validAuditCheckpointConfiguration", "自动连续签名归档", "插入序号", "请在独立系统固定公钥与链头",
		"完整段复制", "段含敏感审计事件", "最小外部 checkpoint", "已自动发布", "接收端是否 WORM/可信时间仍需独立证明", "本机目录只是暂存边界，不是 WORM",
		"signed-https-segment-replica", "replica_publish_failed", "validAuditArchiveConfiguration", `value.mode !== "signed-local-chain"`,
		"validAuditConfiguration", `(configPayload.audit !== undefined && !validAuditConfiguration(configPayload.audit))`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("audit export browser contract %q is missing", contract)
		}
	}
}

func TestPrivacyMinimumSecurityNotificationStatusIsEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	app, html := string(appData), string(htmlData)
	for _, control := range []string{
		`id="security-notification-card"`, `data-roles="owner" data-settings-category="instance"`,
		`id="security-notification-configuration"`, `id="security-notification-state"`, `id="security-notification-last-success"`,
		"固定允许清单", "端点专属假名主体", "接受回执只表示接收实现接受传输", "接收实现只能在 Server 部署环境中配置",
	} {
		if !strings.Contains(html, control) {
			t.Errorf("security notification control %q is missing", control)
		}
	}
	for _, contract := range []string{
		"validSecurityNotificationConfiguration", `"privacy-minimum-provider-sidecar"`,
		`["starting", "ready", "retrying"]`, `["transport-error", "receiver-rejected", "cursor-conflict"]`,
		`!validSecurityNotificationConfiguration(configPayload.securityNotifications)`, "renderSecurityNotificationConfiguration",
		"认证 HTTPS Webhook · 至少一次", "签名 Provider sidecar · 至少一次", "响应正文不会显示", "不表示有人阅读、事件安全或证据成立",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("security notification browser contract %q is missing", contract)
		}
	}
}

func TestAtomicTeamTrustPolicyBatchControlsAreEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	app, html := string(appData), string(htmlData)
	for _, control := range []string{
		`id="team-policy-batch-card"`, `id="team-policy-batch-form"`, `id="team-policy-batch-limit"`,
		`id="team-policy-batch-session-duration"`, `data-team-policy-batch-capability="power"`,
		`id="team-policy-batch-list"`, `id="preview-team-policy-batch"`, `id="apply-team-policy-batch"`,
		`id="team-policy-key-probe-batch"`, `id="team-policy-key-readiness"`, `id="probe-team-policy-key-batch"`,
		"预览不会写入数据库", "任一设备修订在预览后变化，整批提交都会拒绝且不部分写入",
		"离线探测不会排队", "不能据此计算 fleet 合规率或自动切换 signer",
	} {
		if !strings.Contains(html, control) {
			t.Errorf("team policy batch control %q is missing", control)
		}
	}
	for _, contract := range []string{
		"previewTeamTrustPolicyBatch", "applyTeamTrustPolicyBatch", `expectedRevision: Number(device?.teamTrustPolicy?.revision) || 1`,
		`maxSessionDuration`, `allowedCapabilities`, `function validTeamTrustPolicyAck(item, deviceID)`, `function validTeamTrustPolicyReceipts(items, deviceID)`,
		`fetch("/api/v1/device-trust-policy-batches"`, `mode: "apply"`, "requireRecentAuthenticationInUI",
		"数据库未部分写入", "这不是 Agent 当前执行证明", "batchMaxTargets", "probeTeamPolicyKeyBatch",
		`fetch("/api/v1/team-policy-key-probes"`, "buildExactTeamPolicyTargets", "离线且未排队",
		"整批未开始网络投递", "历史回执不是当前执行或持续就绪证明",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("team policy batch browser contract %q is missing", contract)
		}
	}
}

func TestDeclarativeTeamHostPolicyPlanControlsAreEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	moduleData, err := assets.ReadFile("static/team_policy_plan.js")
	if err != nil {
		t.Fatal(err)
	}
	app, html, module := string(appData), string(htmlData), string(moduleData)
	for _, contract := range []string{
		`id="team-policy-plan"`, `id="export-team-policy-plan"`, `id="team-policy-plan-file"`,
		`id="team-policy-plan-signature-file"`, `id="team-policy-plan-signature-label"`,
		`id="preview-team-policy-plan"`, `id="prepare-team-policy-plan"`, `id="approve-team-policy-plan"`,
		`id="apply-team-policy-plan"`, `id="cancel-team-policy-plan-approval"`, `id="team-policy-plan-status"`,
		`id="team-policy-rollout-delay"`, `id="schedule-team-policy-rollout"`, `id="cancel-team-policy-rollout"`,
		`id="team-policy-plan-receipt-select"`, `id="download-team-policy-plan-receipt"`, `id="team-policy-plan-receipt-status"`,
		`id="refresh-team-policy-compliance-observation"`, `id="download-team-policy-compliance-observation"`, `id="team-policy-compliance-observation-status"`,
		`<script src="/team_policy_plan.js" defer></script>`, "独立的离线 Ed25519 密钥", "双账号审批另行绑定精确文件、签名和修订",
		"只有已采用且匹配的 key 才参与浏览器本地验签", "不会用历史发布回执冒充当前状态",
	} {
		if !strings.Contains(html, contract) {
			t.Errorf("team Host policy plan markup is missing %q", contract)
		}
	}
	if strings.Index(html, `<script src="/team_policy_plan.js" defer></script>`) > strings.Index(html, `<script src="/app.js" defer></script>`) {
		t.Error("team Host policy plan verifier must load before the application")
	}
	for _, contract := range []string{
		`fetch("/api/v1/team-host-policy-plan"`, `fetch("/api/v1/team-host-policy-plan-approvals"`, `globalThis.OpenFieldTeamPolicyPlan`, `team_policy_plan_export`,
		`team_policy_plan_prepare`, `team_policy_plan_approve`, `team_policy_plan_cancel`, `validTeamHostPolicyPlanApproval`,
		`team_policy_plan_preview`, `team_policy_plan_apply`, `expectedRevisions`, `requireRecentAuthenticationInUI`,
		`fetch("/api/v1/team-host-policy-rollouts"`, `validTeamHostPolicyRollout`, `team_policy_rollout_schedule`,
		`team_policy_rollout_cancel`, `scheduleTeamHostPolicyRollout`, `cancelTeamHostPolicyRollout`, "服务重启后仍会执行", "整批失败",
		`baseKeys.some(key => !Object.hasOwn(item, key))`, `item.status === "approved" && (!approved || applied || cancelled)`,
		"文件仍在本页内存，服务端审批不会被伪装为仍匹配", "这不是 Agent 当前执行证明",
		"selectTeamHostPolicyPlanSignature", "validTeamHostPolicyPlanAuthentication", "approvalSignatureMatchesFile", "signatureRequired",
		`fetch("/api/v1/team-host-policy-plan-approval-receipts"`, "validTeamHostPolicyPlanApprovalReceiptList",
		"downloadTeamHostPolicyPlanApprovalReceipt", "signatureCryptographicallyVerified", "openfield-admin 与独立审计公钥离线验签",
		`fetch("/api/v1/team-host-policy-compliance-observations"`, "validTeamHostPolicyComplianceObservation", "downloadTeamHostPolicyComplianceObservation",
		"sampled-current-policy-compliance",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("team Host policy plan browser behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`openfield-team-host-policy-plan`, `selected-devices`, `go-encoding-json-v1`, `MAX_POLICIES = 1000`,
		`openfield-team-host-policy-plan-instance-v1\u0000`, `openfield-team-host-policy-plan-revisions-v1\u0000`, `canonicalJSON(document.policies)`, `response-headers`,
		`openfield-team-host-policy-plan-signature`, `verifySignature`, `MAX_SIGNATURE_BYTES`, `signature-payload-digest`,
		`openfield-team-host-policy-plan-approval-receipt-signed`, `verifyApprovalReceipt`, `MAX_APPROVAL_RECEIPT_BYTES`,
		`approval-receipt-payload-digest`, `parseAuditTrustKey`, `verifyReceiptWithTrust`, `offlineVerificationRequired: !signatureTrusted`,
	} {
		if !strings.Contains(module, contract) {
			t.Errorf("team Host policy plan verifier is missing %q", contract)
		}
	}
}

func TestAccountSecurityResetApprovalReceiptControlsAreEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	moduleData, err := assets.ReadFile("static/team_policy_plan.js")
	if err != nil {
		t.Fatal(err)
	}
	app, html, module := string(appData), string(htmlData), string(moduleData)
	for _, contract := range []string{
		`id="team-security-reset-receipt-select"`, `id="download-team-security-reset-receipt"`, `id="team-security-reset-receipt-status"`,
		`id="evidence-trust-card" data-roles="owner admin member auditor" data-settings-category="security"`, `id="audit-receipt-trust-key-files"`, `id="clear-audit-receipt-trust-keys"`,
		`id="adopt-audit-receipt-trust-keys"`, `id="discard-audit-receipt-trust-key-candidates"`,
		`id="audit-receipt-trust-key-confirmation"`, `id="audit-receipt-trust-key-active-list"`,
		`id="audit-receipt-trust-key-candidate-list"`, `id="audit-receipt-trust-key-status"`,
		`id="audit-receipt-trust-key-candidate-status"`, `id="audit-receipt-trust-key-active-set-id"`,
		`id="audit-receipt-trust-key-candidate-set-id"`, `id="audit-receipt-trust-key-transition"`,
		`id="audit-receipt-trust-key-added-list"`, `id="audit-receipt-trust-key-retained-list"`, `id="audit-receipt-trust-key-removed-list"`,
		`id="audit-receipt-trust-key-removal-confirmation"`, `class="audit-trust-file-input"`, `multiple aria-label="选择公钥 / Bundle"`,
		"不含用户名、原始账号 ID、重置链接或凭据标识", "不证明两位真人、独立设备或可信时间",
		"canonical trust bundle 都不会上传或写入浏览器存储", "选择文件只生成待确认预览", "采用此批公钥",
		"我已通过配置库、离线介质或第二管理域核对以上完整 key-set ID 与全部 key ID", "合并后最多 8 把",
		"签名回执与个人账号清单", "账号清单未签名或 signer 不匹配时下载失败关闭", "账号清单还会继续执行自己的 exact-schema reader",
		"我确认移除以上旧公钥后", "历史验证材料应在独立保留期内继续保存",
	} {
		if !strings.Contains(html, contract) {
			t.Errorf("security reset approval receipt markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`fetch("/api/v1/account-security-reset-approval-receipts"`, "validSecurityResetApprovalReceiptList",
		"downloadAccountSecurityResetApprovalReceipt", "verifySecurityResetApprovalReceipt", "浏览器未声明 Ed25519 已验证",
		"selectAuditReceiptTrustKeyCandidates", "adoptAuditReceiptTrustKeys", "discardAuditReceiptTrustKeyCandidates",
		"clearAuditReceiptTrustKeys", "matchingAuditReceiptTrustKey", "renderAuditReceiptTrustCenter", "validator.maxAuditTrustKeys",
		"duplicate audit trust key", "state.auditReceiptTrustKeys = new Map()", "elements.auditReceiptTrustKeyFiles.value = \"\"",
		"state.auditReceiptTrustKeys = candidates", "state.auditReceiptTrustKeySetID = keySetID",
		"auditReceiptTrustKeyIDDiff", "sameAuditReceiptTrustKeyDiff", "auditReceiptTrustKeyRemovalConfirmation",
		"diff.removedKeyIds.length > 0", "历史回执影响",
		"state.auditReceiptTrustKeyCandidateContext !== currentAccountWorkspaceContext()", "accountWorkspaceReadIsCurrent(read)",
		"signatureCryptographicallyVerified !== Boolean(trustKey)", "signatureTrusted !== Boolean(trustKey)",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("security reset approval receipt behavior is missing %q", contract)
		}
	}
	for _, contract := range []string{
		"openfield-account-security-reset-approval-receipt-signed", "verifySecurityResetApprovalReceipt",
		"exact compact JSON bytes of account security reset approval receipt", "security-reset-approval-receipt-payload-digest",
		"distinctAccounts: true", "parseAuditTrustKey", "parseAuditTrustBundle", "parseAuditTrustMaterial", "auditTrustKeySetID", "auditTrustKeySetDiff",
		"verifyAuditSignedPayload", "openfield-audit-signed-export-v1\\u0000", "audit-signed-evidence-signature-verification",
		"MAX_AUDIT_TRUST_KEYS = 8", "MAX_AUDIT_TRUST_KEY_BYTES = 4096", "MAX_AUDIT_TRUST_BUNDLE_BYTES = 32 * 1024",
		"openfield-audit-ed25519-key-v1\\u0000", "openfield-audit-trust-bundle-v1\\u0000", "offlineVerificationRequired: !signatureTrusted",
	} {
		if !strings.Contains(module, contract) {
			t.Errorf("security reset approval receipt verifier is missing %q", contract)
		}
	}
}

func TestAuditReceiptTrustKeyAdoptionIsExplicitMemoryOnlyAndWorkspaceBound(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	selectStart := strings.Index(app, "async function selectAuditReceiptTrustKeyCandidates(event)")
	adoptStart := strings.Index(app, "async function adoptAuditReceiptTrustKeys()")
	discardStart := strings.Index(app, "function discardAuditReceiptTrustKeyCandidates()")
	clearStart := strings.Index(app, "function clearAuditReceiptTrustKeys()")
	downloadStart := strings.Index(app, "async function downloadAccountSecurityResetApprovalReceipt()")
	if selectStart < 0 || adoptStart <= selectStart || discardStart <= adoptStart || clearStart <= discardStart || downloadStart <= clearStart {
		t.Fatal("audit receipt trust-key lifecycle functions are missing or reordered")
	}
	selection := app[selectStart:adoptStart]
	adoption := app[adoptStart:discardStart]
	for _, forbidden := range []string{"state.auditReceiptTrustKeys = parsed", "fetch(", "localStorage", "sessionStorage", "indexedDB", "document.cookie"} {
		if strings.Contains(selection, forbidden) {
			t.Errorf("candidate selection must not establish or persist trust; found %q", forbidden)
		}
	}
	for _, required := range []string{
		"state.auditReceiptTrustKeyCandidates = new Map()", "beginAccountWorkspaceRead()", "accountWorkspaceReadIsCurrent(read)",
		"state.auditReceiptTrustKeyCandidateContext = read.context", "duplicate audit trust key", "已采用 trust set 未改变",
		"parseAuditTrustMaterial", "maxAuditTrustBundleBytes", "auditTrustKeySetID", "state.auditReceiptTrustKeyCandidateSetID = keySetID",
		"auditTrustKeySetDiff", "state.auditReceiptTrustKeyCandidateDiff = diff", "state.auditReceiptTrustKeySetID !== activeKeySetID",
	} {
		if !strings.Contains(selection, required) {
			t.Errorf("candidate selection is missing %q", required)
		}
	}
	for _, required := range []string{
		"state.auditReceiptTrustKeyCandidates.size === 0", "!elements.auditReceiptTrustKeyConfirmation.checked",
		"state.auditReceiptTrustKeyCandidateContext !== currentAccountWorkspaceContext()",
		"await validator.auditTrustKeySetID", "keySetID !== state.auditReceiptTrustKeyCandidateSetID",
		"await validator.auditTrustKeySetDiff", "!sameAuditReceiptTrustKeyDiff(previewDiff, diff)",
		"previewDiff.removedKeyIds.length && !elements.auditReceiptTrustKeyRemovalConfirmation.checked",
		"state.auditReceiptTrustKeys = candidates", "state.auditReceiptTrustKeySetID = keySetID",
	} {
		if !strings.Contains(adoption, required) {
			t.Errorf("explicit trust adoption is missing %q", required)
		}
	}
	for _, forbidden := range []string{"fetch(", "localStorage", "sessionStorage", "indexedDB", "document.cookie"} {
		if strings.Contains(adoption, forbidden) {
			t.Errorf("trust adoption must remain local and memory-only; found %q", forbidden)
		}
	}
	matchingStart := strings.Index(app, "function matchingAuditReceiptTrustKey(keyID)")
	rowsStart := strings.Index(app, "function auditReceiptTrustKeyRows(keys, emptyMessage)")
	if matchingStart < 0 || rowsStart <= matchingStart {
		t.Fatal("matching trust-key function is missing")
	}
	matching := app[matchingStart:rowsStart]
	if !strings.Contains(matching, "state.auditReceiptTrustKeys.get(keyID)") || strings.Contains(matching, "auditReceiptTrustKeyCandidates") {
		t.Error("receipt verification must consult only explicitly adopted trust keys")
	}
	resetStart := strings.Index(app, "function resetAccountWorkspaceState()")
	resetEnd := strings.Index(app, "function accountAvatarText(name)")
	if resetStart < 0 || resetEnd <= resetStart {
		t.Fatal("account workspace reset function is missing")
	}
	reset := app[resetStart:resetEnd]
	for _, required := range []string{
		"state.auditReceiptTrustKeys = new Map()", "state.auditReceiptTrustKeyCandidates = new Map()",
		"state.auditReceiptTrustKeySetID = \"\"", "state.auditReceiptTrustKeyCandidateSetID = \"\"",
		"state.auditReceiptTrustKeyCandidateDiff = null", "state.auditReceiptTrustKeyCandidateContext = \"\"",
		"elements.auditReceiptTrustKeyConfirmation.checked = false", "elements.auditReceiptTrustKeyRemovalConfirmation.checked = false",
	} {
		if !strings.Contains(reset, required) {
			t.Errorf("account workspace reset is missing %q", required)
		}
	}
}

func TestTeamPrincipalLoginAndRoleGatingAreEmbedded(t *testing.T) {
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html, app := string(htmlData), string(appData)
	for _, control := range []string{
		`id="login-email"`, `autocomplete="email"`, `autocomplete="one-time-code"`, `id="current-account"`, `id="profile-name"`,
		`data-roles="owner admin"`, `data-roles="owner admin member"`, `data-roles="owner admin member auditor"`, `id="team-invitation-form"`, `id="team-user-list"`,
		`id="settings-category-identity" type="button" role="tab" aria-selected="false" aria-controls="settings-category-panel" tabindex="-1" data-settings-category="identity" data-roles="owner admin member"`,
		`id="audit-scope-note"`, `id="connect-form" data-roles="owner admin member"`,
		`id="invitation-gate"`, `id="invitation-totp-code"`, `id="invitation-recovery-list"`, "操作员", "审计员",
		`id="team-security-reset-result"`, `id="copy-team-security-reset"`, "安全重置",
		`id="team-invite-access-list"`, `id="team-invite-access-note"`,
		`id="oidc-subject-form"`, `id="oidc-subject-user"`, `id="oidc-subject"`, `id="oidc-subject-list"`,
		`id="oidc-assurance-policy"`,
		`id="oidc-backchannel-logout"`,
		`class="management-card reauthentication-card" data-roles="owner admin member auditor"`,
		`class="management-card password-card" id="password-card" data-roles="owner admin member auditor"`,
		`class="management-card recovery-code-card" data-roles="owner admin member auditor"`,
		`class="management-card totp-card" data-roles="owner admin member auditor"`,
	} {
		if !strings.Contains(html, control) && !strings.Contains(app, control) {
			t.Errorf("team principal control %q is missing", control)
		}
	}
	for _, contract := range []string{
		`email: state.loginEmail, code, clientName: browserSessionName()`, `fetch("/api/v1/auth/email-code"`, `fetch("/api/v1/auth/email-login"`, "state.config?.principal?.role", "applyPrincipalUI", "loadAuthorizedWorkspace",
		`roleAllowed("owner", "admin", "member")`, "账号尚未完成 TOTP 与恢复材料设置", "readTeamInvitationFragment",
		`/api/v1/invitations/accept/begin`, `/api/v1/invitations/accept/finish`, `fetch("/api/v1/team/invitations"`,
		"readSecurityResetFragment", `/api/v1/security-reset/begin`, `/api/v1/security-reset/finish`, "createTeamSecurityReset", `current.id === state.config?.principal?.userId`,
		"state.invitationRecoveryCodes = []", "loadTeam", "saveTeamUser", `roleAllowed("owner", "admin", "member", "auditor")`, "auditor-mode",
		`expectedRole: current.role`, `expectedDisabled: current.disabled`, `securityResetRequired: current.securityResetRequired`,
		`openAccountLifecycleConfirmation("team_user_update", userID, document.activeElement, intent)`,
		`expectedDisplayName: intent.displayName`, `expectedSecurityResetRequired: intent.securityResetRequired`,
		`userID === state.config?.principal?.userId && payload.transition.sessionsRevoked > 0`, "请按新账号状态重新登录",
		`devices: { context: "DEVICE DIRECTORY", title: "管理与连接设备" }`,
		`history: { context: "AUDIT & HISTORY", title: "审阅连接与安全记录" }`, "appViewAvailable",
		`event.outcome === "mfa_required" ? "待二次验证"`,
		`state.auditScope = payload.scope`, "其他操作者身份、来源 IP 和事件详情已脱敏",
		"renderTeamInviteAccess", "invitationAccessPayload", "deviceAccess: initialAccess.deviceAccess", "账号激活事务中落地",
		`device.status === "active"`, "account?.deviceAccess", "初始授权",
		`fetch("/api/v1/team/oidc-subjects"`, "createOIDCSubject", "revokeOIDCSubject", "subjectFingerprint", "原始 subject 未写入数据库或审计",
		"validOIDCPublicConfiguration", "assurancePolicyConfigured", "backchannelLogoutAvailable", "backchannelSessionLogoutAvailable", "未配置 · 不推断上游 MFA", "已启用 · 登录与近期确认均失败关闭", "支持账号与 IdP 会话级",
		"/api/v1/auth/oidc/backchannel-logout", "身份提供方后台注销登录",
		`tasks.push(loadRecentAuthentication(), loadRecoveryCodeStatus(), loadTOTPStatus())`, `!configured || !roleAllowed("owner")`,
		"elements.invitationPassword.required = true", "elements.invitationPassword.required = false",
		"elements.invitationPasswordConfirm.required = false", "elements.invitationTOTPCode.required = false",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("team principal browser contract %q is missing", contract)
		}
	}
}

func TestTeamManagementMobileControlsKeepTouchTargetsAndReflow(t *testing.T) {
	styleData, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	styles := string(styleData)
	for _, contract := range []string{
		`#team-management-card input:not([type="checkbox"]),#team-management-card select,#team-management-card button { min-height: 44px; }`,
		`#team-management-card input[type="checkbox"] { width: 20px; height: 20px; }`,
		`.team-invite-access-row { grid-template-columns: 1fr; }`,
		`.team-invite-access-row select { width: 100%; }`,
		`.team-user-row,.team-invitation-row { grid-template-columns: 1fr; align-items: stretch; }`,
		`.team-user-actions { justify-content: flex-start; }`,
		`.team-user-actions label { min-height: 44px; padding: 0 8px; }`,
		`.team-group-form > div,.team-membership-form > div,.team-scope-form > div { grid-template-columns: 1fr; }`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("mobile team management styling is missing %q", contract)
		}
	}
}

func TestTrustedProxyDiagnosticsAreEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, contract := range []string{
		"renderProxyConfiguration", "proxy.secureSource", "proxy.directPeerTrusted", "proxy.clientIpSource",
		"forwardedProtoStatus", "forwardedForStatus", "可信链从右向左剥离", "代理仍必须覆盖客户端同名头",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("trusted proxy browser contract %q is missing", contract)
		}
	}
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlData)
	for _, control := range []string{
		`id="proxy-transport"`, `id="proxy-policy"`, `id="proxy-peer"`, `id="proxy-client-source"`,
		`id="proxy-header-status"`, `id="proxy-guidance"`, "反向代理与来源边界",
	} {
		if !strings.Contains(html, control) {
			t.Errorf("trusted proxy control %q is missing", control)
		}
	}
}

func TestDiagnosticsControlsAreEmbedded(t *testing.T) {
	data, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	html := string(data)
	for _, id := range []string{
		`id="stat-rtt"`, `id="stat-bitrate"`, `id="panel-rtt"`,
		`id="panel-bitrate"`, `id="panel-gaps"`, `id="panel-codec"`,
		`id="panel-frame-mix"`, `id="panel-frame-coverage"`, `id="panel-keyframe-recoveries"`,
		`id="panel-network-feedback"`, `id="panel-fallback"`, `id="copy-diagnostics"`,
	} {
		if !strings.Contains(html, id) {
			t.Errorf("diagnostic control %s is missing", id)
		}
	}
}

func TestEncryptedClipboardContractsAreEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, contract := range []string{
		"openfield-session-keys-v7", "clipboardFromViewerAAD", "clipboardToViewerAAD",
		`type: "secure_clipboard"`, "clipboardOutSequence", "clipboardInSequence",
		"canonicalCapabilities", `state.sessionCapabilities.includes("clipboard")`,
		`createDataChannel("clipboard")`, `state.rtcClipboard.send(ciphertext)`,
		`clipboard.addEventListener("message"`, "canonicalClipboardText", `!text.includes("\u0000")`, "Relay 回退",
		"navigator.clipboard.readText()", "navigator.clipboard.writeText(elements.clipboardText.value)",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("encrypted clipboard browser contract %q is missing", contract)
		}
	}
	if strings.Contains(app, "openfield-session-keys-v1") {
		t.Fatal("obsolete two-key schedule remains embedded")
	}
	for _, contract := range []string{
		`"screen", "control", "clipboard", "files", "terminal", "ports", "audio", "wake", "power"`,
		"portsFromViewerKey", "portsToViewerKey", "keyMaterial.slice(320, 352)", "keyMaterial.slice(352, 384)",
		"openfield-session-keys-v7", "3328",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("port-capable browser key schedule contract %q is missing", contract)
		}
	}
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlData)
	for _, control := range []string{
		`id="clipboard-on-connect"`, `id="clipboard-card"`, `id="clipboard-text"`,
		`id="clipboard-read"`, `id="clipboard-write"`, `id="clipboard-paste-local"`, `id="clipboard-copy-local"`,
	} {
		if !strings.Contains(html, control) {
			t.Errorf("clipboard control %q is missing", control)
		}
	}
}

func TestTimedScreenDataChannelContractIsEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	windowData, err := assets.ReadFile("static/rtc_frame_window.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, contract := range []string{
		`const screenPacketLifetimeMilliseconds = 500`,
		`createDataChannel("screen", { ordered: false, maxPacketLifeTime: screenPacketLifetimeMilliseconds })`,
		`channel.maxPacketLifeTime === screenPacketLifetimeMilliseconds`,
		`channel.maxRetransmits === null`,
		`handleWebRTCRecoveryFailure("WebRTC 限时画面通道关闭")`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("timed screen DataChannel browser contract %q is missing", contract)
		}
	}
	if strings.Contains(app, `createDataChannel("screen", { ordered: false, maxRetransmits: 0 })`) {
		t.Fatal("legacy retry-count screen DataChannel remains embedded")
	}
	for _, contract := range []string{`frameTimeoutMilliseconds = 1500`, `schedule(function () { remove(chunk.frameID, "timeout", true); }`} {
		if !strings.Contains(string(windowData), contract) {
			t.Errorf("timed screen reassembly contract %q is missing", contract)
		}
	}
}

func TestEncryptedSystemAudioContractsAreEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, contract := range []string{
		"audioToViewerAAD", "audioToViewerKey", "audioHighest", "audioSeen", "acceptAudioSequence", `case "secure_audio"`,
		`createDataChannel("audio", { ordered: false, maxRetransmits: 0 })`,
		`audio.addEventListener("message"`, "decryptAudioPayload", "decodeAudioPCM", "playAudioPCM", "flushAudioQueue", "updateAudioUI",
		`audioReorderWaitMilliseconds = 12`, `audioMaximumQueueFrames = 5760`, `captureFrame`,
		"openfield-audio-agent-to-viewer-v1", "openfield-session-keys-v7", "3328",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("encrypted system audio browser contract %q is missing", contract)
		}
	}
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlData)
	for _, control := range []string{`id="audio-on-connect"`, `id="audio-card"`, `id="audio-status"`, `id="audio-resume"`, `id="audio-volume"`} {
		if !strings.Contains(html, control) {
			t.Errorf("system audio control %q is missing", control)
		}
	}
}

func TestEncryptedTerminalContractsAreEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, contract := range []string{
		"terminalFromViewerAAD", "terminalToViewerAAD", `type: "secure_terminal"`,
		"terminalOutSequence", "terminalInSequence", "terminalOpening", `state.sessionCapabilities.includes("terminal")`,
		`createDataChannel("terminal")`, `terminal.addEventListener("message"`, "updateTerminalUI",
		"terminal_open", "terminal_input", "terminal_close", "terminal_output", "terminal_detach", "terminal_resume",
		`createObjectStore("terminal-resumes"`, "openfield-terminal-resume-slot-v1", "currentTerminalResumeContext",
		"validTerminalResumeRecord", "terminal_resumed", "terminal_resume_invalid", "terminal_resume_expired",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("encrypted terminal browser contract %q is missing", contract)
		}
	}
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlData)
	for _, control := range []string{
		`id="terminal-on-connect"`, `id="terminal-card"`, `id="terminal-output"`,
		`id="terminal-input"`, `id="terminal-open"`, `id="terminal-interrupt"`, `id="terminal-detach"`, `id="terminal-close"`,
		`id="terminal-resume-list"`, "审计只记录开始、显式保留、续接和结束", "一次性续接凭据只存当前浏览器 IndexedDB", "全屏 TUI",
	} {
		if !strings.Contains(html, control) {
			t.Errorf("terminal control %q is missing", control)
		}
	}
	disconnectStart := strings.Index(app, "function disconnect(showNotice = true)")
	if disconnectStart < 0 {
		t.Fatal("cannot find disconnect boundary")
	}
	disconnectEnd := strings.Index(app[disconnectStart:], "\n\tfunction setMode(")
	if disconnectEnd < 0 {
		t.Fatal("cannot isolate disconnect boundary")
	}
	if strings.Contains(app[disconnectStart:disconnectStart+disconnectEnd], "terminal_detach") {
		t.Fatal("ordinary disconnect must not implicitly retain a terminal")
	}
	beforeUnloadStart := strings.Index(app, `window.addEventListener("beforeunload"`)
	if beforeUnloadStart < 0 || strings.Contains(app[beforeUnloadStart:], "terminal_detach") || strings.Contains(app[beforeUnloadStart:], "terminal_resume") {
		t.Fatal("page close must not retain or resume terminal processes")
	}
}

func TestEncryptedFileTransferContractsAreEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, contract := range []string{
		"fileFromViewerAAD", "fileToViewerAAD", `type: "secure_file"`, "fileOutSequence", "fileHighest", "fileSeen",
		`state.sessionCapabilities.includes("files")`, `createDataChannel("files")`, `files.addEventListener("message"`,
		"OFF1", "maxTransferFileSize", "fileChunkSize", "file_upload_start", "file_download_start", "files_list",
		"SHA-256", "URL.createObjectURL", "file_cancel", "Relay 回退", `createObjectStore("file-resumes"`,
		"currentFileResumeContext", "openfield-file-resume-slot-v1", "file_upload_resume_ready", "acceptUploadResumeReady",
		"payload.resumed !== (payload.offset > 0)", `fileResumeRecord("delete"`, "resume_unavailable", "resume_limit",
		`createObjectStore("file-downloads"`, `createObjectStore("file-download-chunks"`, "openfield-file-download-slot-v1",
		"file_download_resume_ready", "acceptDownloadResumeReady", "persistFileDownloadChunk", "openfield-file-download-chunk-v1",
		`name: "AES-GCM"`, "materializeFileDownload", "file_download_commit", "file_download_committed", "local_storage_unavailable",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("encrypted file browser contract %q is missing", contract)
		}
	}
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlData)
	for _, control := range []string{
		`id="files-on-connect"`, `id="files-card"`, `id="file-upload"`, `id="files-refresh"`,
		`id="files-list"`, `id="file-progress"`, `id="file-cancel"`,
		"上传暂存在主机", "下载分块以非导出 AES-GCM 密钥加密", "临时访客不留续传状态",
	} {
		if !strings.Contains(html, control) {
			t.Errorf("file transfer control %q is missing", control)
		}
	}
}

func TestResumableUploadBrowserAdoptsOnlyPersistedExactOffset(t *testing.T) {
	payload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(payload)
	start := strings.Index(app, "async function acceptUploadResumeReady(")
	if start < 0 {
		t.Fatal("cannot find resumable upload adoption")
	}
	end := strings.Index(app[start:], "\n\tasync function beginFileDownload(")
	if end < 0 {
		t.Fatal("cannot isolate resumable upload adoption")
	}
	segment := app[start : start+end]
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the resumable upload contract test")
	}
	script := `
const fileChunkSize = 40 << 10;
let events = [];
let state = { fileTransfer: null };
async function fileResumeRecord(operation, slot, value) { events.push({ operation, slot, value }); }
function updateFileProgress(label, offset, size) { events.push({ progress: [label, offset, size] }); }
function formatFileSize(value) { return String(value); }
async function streamFileUpload(transfer) { events.push({ stream: transfer.offset }); }
async function sendFileControl(payload) { events.push({ sent: payload }); }
function clearFileTransfer() { events.push({ cleared: true }); state.fileTransfer = null; }
function showSessionOperationFailure(scope, code) { events.push({ failure: [scope, code] }); }
` + segment + `
function check(condition, message) { if (!condition) throw new Error(message); }
(async () => {
  const token = "A".repeat(43);
  const transfer = {
    direction: "upload", transferID: "transfer", name: "report.bin", size: fileChunkSize + 7,
    digest: "a".repeat(64), offset: 0, cancelRequested: false, resumeToken: "",
    resumeSlot: "file-resume-v1:" + "B".repeat(43),
    resumeContext: { deviceID: "studio-mac", fingerprint: "SHA256:" + "C".repeat(43) },
  };
  state.fileTransfer = transfer;
  await acceptUploadResumeReady(transfer, {
    resumeToken: token, offset: fileChunkSize, expiresAt: Math.floor(Date.now() / 1000) + 3600, resumed: true,
  });
  check(events[0].operation === "put" && events[0].value.token === token, "resume token was not persisted before adoption");
  check(events.findIndex(event => event.stream === fileChunkSize) > 0, "stream did not continue from authenticated offset");
  check(transfer.offset === fileChunkSize && transfer.resumeToken === token, "transfer did not adopt exact offset/token");
  check(!events.some(event => event.failure), "valid resume produced a failure");

  events = [];
  const mismatch = { ...transfer, transferID: "other", offset: 0, resumeToken: "D".repeat(43), cancelRequested: false };
  state.fileTransfer = mismatch;
  await acceptUploadResumeReady(mismatch, {
    resumeToken: token, offset: fileChunkSize, expiresAt: Math.floor(Date.now() / 1000) + 3600, resumed: true,
  });
  check(events.some(event => event.sent?.type === "file_cancel"), "invalid resume did not cancel host state");
  check(events.some(event => event.failure?.[1] === "resume_unavailable"), "invalid resume did not use fixed local problem");
  check(!events.some(event => event.stream !== undefined), "invalid resume started streaming");
})().catch(error => { console.error(error); process.exit(1); });
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("resumable upload contract failed: %v\n%s", err, output)
	}
}

func TestResumableDownloadBrowserPersistsAuthorizationBeforeOffsetAndCommitsAfterDigest(t *testing.T) {
	payload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(payload)
	loadStart := strings.Index(app, "async function loadFileDownload(")
	if loadStart < 0 {
		t.Fatal("cannot isolate resumable download lookup")
	}
	loadEnd := strings.Index(app[loadStart:], "\n\tfunction fileDownloadChunkAAD(")
	if loadEnd < 0 {
		t.Fatal("cannot isolate resumable download lookup")
	}
	loadDownload := app[loadStart : loadStart+loadEnd]
	adoptionStart := strings.Index(app, "async function acceptDownloadResumeReady(")
	adoptionEnd := strings.Index(app[adoptionStart:], "\n\tasync function rejectCompletedFileDownload(")
	if adoptionStart < 0 || adoptionEnd < 0 {
		t.Fatal("cannot isolate resumable download adoption")
	}
	adoption := app[adoptionStart : adoptionStart+adoptionEnd]
	put := strings.Index(adoption, `await fileDownloadMetadata("put"`)
	adoptOffset := strings.Index(adoption, "transfer.received = record.received")
	if put < 0 || adoptOffset < 0 || put >= adoptOffset {
		t.Fatal("download offset can be adopted before its token/key metadata commits")
	}
	completeStart := strings.Index(app, "async function completeFileDownload(")
	completeEnd := strings.Index(app[completeStart:], "\n\tasync function acceptDownloadResumeReady(")
	if completeStart < 0 || completeEnd < 0 {
		t.Fatal("cannot isolate resumable download completion")
	}
	completion := app[completeStart : completeStart+completeEnd]
	ordered := []string{
		"await transfer.persistQueue", "await materializeFileDownload", `crypto.subtle.digest("SHA-256", bytes)`,
		"anchor.click()", "await markFileDownloadStarted", "transfer.waitingForCommit = true",
	}
	last := -1
	for _, contract := range ordered {
		index := strings.Index(completion, contract)
		if index < 0 || index <= last {
			t.Fatalf("download completion contract %q is missing or out of order", contract)
		}
		last = index
	}
	if strings.Contains(completion, `type: "file_download_commit"`) {
		t.Fatal("download completion can misclassify a commit transport failure as corrupt local data")
	}
	completeCaseStart := strings.Index(app, `case "file_download_complete":`)
	completeCaseEnd := strings.Index(app[completeCaseStart:], `case "file_download_committed":`)
	if completeCaseStart < 0 || completeCaseEnd < 0 {
		t.Fatal("cannot isolate resumable download commit dispatch")
	}
	completeCase := app[completeCaseStart : completeCaseStart+completeCaseEnd]
	prepare := strings.Index(completeCase, "await completeFileDownload(transfer)")
	commit := strings.Index(completeCase, `type: "file_download_commit"`)
	transportFailure := strings.Index(completeCase, `showSessionOperationFailure("files", "transport_unavailable")`)
	reject := strings.Index(completeCase, "await rejectCompletedFileDownload(transfer)")
	stopBeforeReject := -1
	if transportFailure >= 0 {
		stopBeforeReject = strings.Index(completeCase[transportFailure:], "break;")
	}
	if prepare < 0 || commit <= prepare || transportFailure <= commit || reject <= transportFailure || stopBeforeReject < 0 || transportFailure+stopBeforeReject >= reject {
		t.Fatal("download commit must run after verified local materialization and preserve state on transport failure")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the resumable download contract test")
	}
	script := `
const crypto = globalThis.crypto;
const maxTransferFileSize = 64 << 20;
const fileChunkSize = 40 << 10;
let events = [];
let state = { fileTransfer: null };
let storedDownloadRecord = null;
function validTransferFileName(value) { return value === "manual.pdf"; }
function validFileDownloadRecord(record) { return record && record.encryptionKey?.extractable === false; }
async function fileDownloadMetadata(operation, slot, value) { events.push({ operation, slot, value }); return operation === "get" ? storedDownloadRecord : undefined; }
async function deleteFileDownload(slot) { events.push({ deleted: slot }); }
function updateFileProgress(label, offset, size) { events.push({ progress: [label, offset, size] }); }
function formatFileSize(value) { return String(value); }
` + loadDownload + adoption + `
function check(condition, message) { if (!condition) throw new Error(message); }
(async () => {
  const transfer = {
    direction: "download", transferID: "transfer", name: "manual.pdf", size: fileChunkSize + 7,
    resumeContext: { deviceID: "studio-mac", fingerprint: "SHA256:" + "C".repeat(43) },
    resumeSlot: "file-download-v1:" + "B".repeat(43), resumeToken: "", downloadRecord: null,
    received: 0, cancelRequested: false,
  };
  state.fileTransfer = transfer;
  const payload = {
    name: "manual.pdf", size: fileChunkSize + 7, digest: "a".repeat(64), resumeToken: "A".repeat(43),
    offset: 0, expiresAt: Math.floor(Date.now() / 1000) + 3600, resumed: false,
  };
  await acceptDownloadResumeReady(transfer, payload);
  const putIndex = events.findIndex(event => event.operation === "put");
  check(events[0]?.deleted === transfer.resumeSlot && putIndex === 1 && events[putIndex].value.token === payload.resumeToken, "download authorization was not persisted after orphan cleanup");
  check(events[putIndex].value.encryptionKey.extractable === false, "download chunk key is extractable");
  check(events[putIndex].value.encryptionKey.usages.includes("encrypt") && events[putIndex].value.encryptionKey.usages.includes("decrypt"), "download key usages are incomplete");
  check(transfer.downloadRecord === events[putIndex].value && transfer.received === 0, "download did not adopt the committed record exactly");
  check(events.findIndex(event => event.progress) > putIndex, "progress changed before persistence");

  const saved = { ...events[putIndex].value, received: fileChunkSize };
  const resumed = { ...transfer, downloadRecord: saved, resumeToken: saved.token, received: saved.received };
  state.fileTransfer = resumed;
  await acceptDownloadResumeReady(resumed, { ...payload, offset: fileChunkSize, resumed: true });
  check(resumed.received === fileChunkSize, "persisted resume offset was not adopted");

  let rejected = false;
  try { await acceptDownloadResumeReady(resumed, { ...payload, offset: fileChunkSize, resumed: true, digest: "b".repeat(64) }); }
  catch { rejected = true; }
  check(rejected, "mismatched digest was adopted");

  events = [];
  storedDownloadRecord = { ...saved, name: "manual.pdf", expiresAt: Math.floor(Date.now() / 1000) + 3600 };
  const stale = await loadFileDownload(transfer.resumeContext, transfer.resumeSlot, { name: "manual.pdf", size: saved.size + 1 });
  check(stale === storedDownloadRecord, "same-name source replacement skipped stale host authorization invalidation");
  check(!events.some(event => event.deleted), "same-name source replacement deleted local proof before the Agent could invalidate its host authorization");
})().catch(error => { console.error(error); process.exit(1); });
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("resumable download contract failed: %v\n%s", err, output)
	}
}

func TestStatefulNativeInputContractsAreEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, contract := range []string{
		"remotePressedKeys: new Map()", "remotePressedButtons: new Set()", "releaseRemoteInputs()",
		`window.addEventListener("blur", releaseRemoteInputs)`, `document.addEventListener("visibilitychange"`,
		`elements.stage.addEventListener("pointercancel", handlePointerCancel)`, "supportedKeyboardCode(event.code)",
		`"MetaLeft"`, `"ControlRight"`, `sendInput({ kind: "key", code, key, down: false }, true)`,
		`["INPUT", "TEXTAREA", "SELECT", "BUTTON"]`, "editableInputTarget(event.target)",
		"!modifierKeyboardCode(code)", "!state.remotePressedKeys.has(event.code)",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("stateful native input contract %q is missing", contract)
		}
	}
	if strings.Contains(app, `state.mode !== "control" || event.metaKey`) {
		t.Fatal("browser still drops all Meta/Command combinations")
	}
}

func TestCommittedUnicodeCloudKeyboardContractsAreEmbedded(t *testing.T) {
	indexData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	index, app := string(indexData), string(appData)
	for _, contract := range []string{
		`id="cloud-keyboard-card"`, `id="cloud-keyboard-text"`, `maxlength="256"`, `id="cloud-keyboard-send"`,
		"不发送拼音候选、输入法状态、换行或 Tab", "不读取或改写两端剪贴板", "文字会保留到 Agent 返回加密执行确认",
		"输入接口已接受", "不代表当前应用已经采用",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("cloud keyboard markup contract %q is missing", contract)
		}
	}
	for _, contract := range []string{
		"function validCloudKeyboardText(text)", "Array.from(text).length > 256", "utf8.encode(text).length > 1024", `!/[\p{Cc}\p{Zl}\p{Zp}]/u.test(text)`,
		`sendInput({ kind: "text", text, requestId: requestID })`, "remoteInputReady()", "正在等待被控端执行确认", "文字暂时保留",
		`event.key === "Enter" && (event.ctrlKey || event.metaKey) && !event.isComposing`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("cloud keyboard behavior contract %q is missing", contract)
		}
	}

	start := strings.Index(app, "function validCloudKeyboardText(text)")
	if start < 0 {
		t.Fatal("cannot isolate cloud keyboard validator")
	}
	end := strings.Index(app[start:], "\n\n\tfunction validKeyChord(codes)")
	if end < 0 {
		t.Fatal("cannot isolate cloud keyboard validator")
	}
	validator := app[start : start+end]
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the cloud keyboard contract test")
	}
	script := "const utf8 = new TextEncoder();\n" + validator + `
const checks = [
  ["中文 Café 👨‍👩‍👧‍👦", true], ["", false], ["line\nbreak", false], ["tab\tbreak", false], ["line\u2028break", false],
  ["a".repeat(256), true], ["a".repeat(257), false], ["界".repeat(256), true], ["😀".repeat(256), true], ["😀".repeat(257), false],
];
for (const [value, want] of checks) if (validCloudKeyboardText(value) !== want) throw new Error("validator mismatch: " + JSON.stringify(value) + " want=" + want);
`
	if output, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("cloud keyboard validator contract failed: %v\n%s", err, output)
	}
}

func TestAtomicKeyChordContractsAreEmbedded(t *testing.T) {
	indexData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	index, app := string(indexData), string(appData)
	for _, contract := range []string{
		`id="key-chord-card"`, `id="key-chord-buttons"`, "同一次输入事务中按下、反向释放",
		"独立加密元数据回报", "输入接口已接受", "不代表目标应用响应",
		"不开放宏、脚本或任意命令", "不能发送 Windows 安全注意序列（Ctrl+Alt+Delete）",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("key chord markup contract %q is missing", contract)
		}
	}
	for _, contract := range []string{
		"function validKeyChord(codes)", "function keyChordPresets(platform)", "function sendKeyChord(codes, label)",
		`sendInput({ kind: "key_chord", codes, requestId: requestID })`, "state.remotePressedKeys.size", "正在等待被控端执行确认",
		`["ControlLeft", "ShiftLeft", "Escape"]`, `["MetaLeft", "AltLeft", "Escape"]`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("key chord behavior contract %q is missing", contract)
		}
	}
}

func TestEncryptedInputExecutionReceiptContracts(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, contract := range []string{
		"pendingInputActions: new Map()", `payload?.type === "input_receipt"`, "function acceptInputReceipt(payload)",
		`keys !== "reason,requestId,sessionId,status,type"`, "function newInputRequestID()", "new Uint8Array(16)",
		"queue_full", "authorization_changed", "screen_unavailable", "input_unavailable", "input_invalid", "backend_failed",
		"(payload.status === \"applied\") !== (payload.reason === \"applied\")", "clearPendingInputActions()", "8000",
		"未收到执行确认；文字已保留，结果未知", "不代表当前应用已经采用",
		`pending.kind === "pointer_click" || pending.kind === "wheel_step"`, "updateTouchControlUI()",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("input receipt contract %q is missing", contract)
		}
	}

	start := strings.Index(app, "const inputReceiptReasons")
	if start < 0 {
		t.Fatal("cannot isolate input receipt behavior")
	}
	end := strings.Index(app[start:], "\n\tfunction updateKeyChordUI()")
	if end < 0 {
		t.Fatal("cannot isolate input receipt behavior")
	}
	behavior := app[start : start+end]
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the input receipt contract test")
	}
	script := `
const requestA = "AQEBAQEBAQEBAQEBAQEBAQ";
const requestB = "AgICAgICAgICAgICAgICAg";
const context = { ready: true };
const state = { sessionID: "session-one", secure: context, pendingInputActions: new Map() };
const elements = {
  keyChordStatus: { textContent: "" }, cloudKeyboardStatus: { textContent: "" },
  cloudKeyboardText: { value: "中文" },
  touchHint: { span: { textContent: "" } },
};
let chordUpdates = 0, textUpdates = 0, touchUpdates = 0;
function updateKeyChordUI() { chordUpdates += 1; }
function updateCloudKeyboardUI() { textUpdates += 1; }
function updateTouchControlUI() { touchUpdates += 1; }
function $(selector, root) { if (selector === "span" && root === elements.touchHint) return root.span; throw new Error("unexpected selector"); }
function validWakeTargetID(value) { return /^[A-Za-z0-9_-]{22}$/.test(value); }
function toBase64URL() { throw new Error("not used"); }
const crypto = { getRandomValues() { throw new Error("not used"); } };
function check(value, message) { if (!value) throw new Error(message); }
` + behavior + `
state.pendingInputActions.set(requestA, { kind: "key_chord", label: "Spotlight", context, timer: 0 });
acceptInputReceipt({ type: "input_receipt", sessionId: "session-one", requestId: requestA, status: "applied", reason: "applied" });
check(!state.pendingInputActions.has(requestA) && chordUpdates === 1 && elements.keyChordStatus.textContent.includes("输入接口接受") && elements.keyChordStatus.textContent.includes("不代表应用响应"), "chord success was not adopted");

state.pendingInputActions.set(requestB, { kind: "text", text: "中文", context, timer: 0 });
acceptInputReceipt({ type: "input_receipt", sessionId: "session-one", requestId: requestB, status: "rejected", reason: "queue_full" });
check(elements.cloudKeyboardText.value === "中文" && textUpdates === 1 && elements.cloudKeyboardStatus.textContent.includes("队列已满") && elements.cloudKeyboardStatus.textContent.includes("文字已保留"), "text failure did not preserve content");

state.pendingInputActions.set(requestB, { kind: "text", text: "中文", context, timer: 0 });
acceptInputReceipt({ type: "input_receipt", sessionId: "session-one", requestId: requestB, status: "applied", reason: "applied" });
check(elements.cloudKeyboardText.value === "" && textUpdates === 2 && elements.cloudKeyboardStatus.textContent.includes("不代表当前应用"), "text success was not adopted");

state.pendingInputActions.set(requestA, { kind: "pointer_click", label: "右键", context, timer: 0 });
acceptInputReceipt({ type: "input_receipt", sessionId: "session-one", requestId: requestA, status: "applied", reason: "applied" });
check(touchUpdates === 1 && elements.touchHint.span.textContent.includes("右键") && elements.touchHint.span.textContent.includes("输入接口接受"), "touch action receipt was not adopted");

let rejected = 0;
for (const payload of [
  { type: "input_receipt", sessionId: "session-one", requestId: requestA, status: "applied", reason: "queue_full" },
  { type: "input_receipt", sessionId: "session-one", requestId: requestA, status: "rejected", reason: "private_native_error" },
  { type: "input_receipt", sessionId: "session-one", requestId: requestA, status: "applied", reason: "applied", error: "secret" },
]) { try { acceptInputReceipt(payload); } catch { rejected += 1; } }
check(rejected === 3, "malformed or free-form receipts were accepted");
`
	if output, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("input receipt behavior contract failed: %v\n%s", err, output)
	}
}

func TestEncryptedHostInputPauseStatusGatesViewerInput(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, contract := range []string{
		"remoteInputPaused: false", "remoteInputPauseKnown: false", `payload?.type === "input_pause_status"`,
		"function acceptInputPauseStatus(payload)", `Object.keys(payload).sort().join(",") !== "paused,sessionId,type"`,
		"function remoteInputReady()", "state.remoteInputPauseKnown && !state.remoteInputPaused",
		"if (payload.paused) releaseRemoteInputs()", "正在通过加密会话确认远程键鼠状态",
		"画面与会话保持连接；等待被控端本机恢复", "键鼠控制 · 状态确认中", "!remoteInputReady()",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("encrypted input pause contract %q is missing", contract)
		}
	}
}

func TestEncryptedViewerInputFocusRequestNeedsHostApproval(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	indexData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	app, index := string(appData), string(indexData)
	for _, contract := range []string{
		`inputFocusRequestStatus: "idle"`, `function requestInputFocus()`,
		`type: "input_focus_request", sessionId: state.sessionID, requestId: requestID`,
		`crypto.getRandomValues(new Uint8Array(16))`, `state.remoteInputPauseKnown`, `state.remoteInputPaused`,
		`payload?.type === "input_focus_request_status"`, `function acceptInputFocusRequestStatus(payload)`,
		`Object.keys(payload).sort().join(",") !== "requestId,sessionId,status,type"`,
		`new Set(["pending", "approved", "denied", "expired", "withdrawn", "silenced", "disabled", "canceled", "unavailable"])`,
		`payload.requestId !== state.inputFocusRequestID`, `}, 125000)`, `未收到确认，不会自动重试`,
		`function cancelInputFocusRequest()`, `type: "input_focus_request_cancel", sessionId: state.sessionID, requestId: requestID`,
		`state.inputFocusRequestStatus = "withdrawing"`, `操作权请求已撤回；当前操作者没有改变`,
		`inputFocusRequestSilenced: false`, `Host 已静音本次会话的后续操作权请求`, `Host 当前不接收操作权请求`, `现有授权保持不变`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("Viewer operator request contract %q is missing", contract)
		}
	}
	for _, contract := range []string{
		`id="input-focus-request-card"`, `id="input-focus-request-status"`, `id="input-focus-request-button"`, `id="input-focus-request-cancel"`,
		"请求不会改变 Grant、输入门或当前操作者", "只有 Host 明确批准后才会签发新的 15 分钟独占租约", "不会自动重试，也不会按连接顺序接管",
		"Host 也可拒绝并静音本次会话的后续请求，但不会撤销既有授权",
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("Viewer operator request UI contract %q is missing", contract)
		}
	}
}

func TestAuthenticatedDirtyRectCompositionContractsAreEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, contract := range []string{
		"openfield-screen-v2", "decodeScreenFrame", "screenFrameHeaderSize = 64",
		"maxScreenJPEGPatches = 8", "jpegPatches", "decodeJPEGFrame", "画面多区域并集无效",
		"screenCaptureID", "frame.captureID !== context.screenCaptureID + 1",
		`drawing.drawImage(decoded, frame.x, frame.y, frame.width, frame.height)`,
		`drawing.drawImage(item.image, item.patch.x, item.patch.y, item.patch.width, item.patch.height)`,
		`type: "screen_keyframe"`, "screenKeyFrameRequestedAt", "maxScreenCanvasPixels",
		"enqueueScreenPayload", "JPEG + DirtyRects", "screenDiagnosticSnapshot",
		"screenKeyFrames", "screenDeltaFrames", "screenPatchFrames", "screenPatchRegions", "screenCoverageTotal",
		"keyframeRecoveryRequests", "keyframeRecoveryRetries", "lastKeyframeRecoveryReason",
		"captureFrame", "clocked", "observeAVMediaClock", "A/V 端点前沿",
		"alignAVVideoPlayback", "synchronizeAudioPlayback", "avPlaybackMaximumVideoWaitMilliseconds = 80", "A/V 播放同步",
		`drop.reason === "pressure" ? "webrtc-reassembly-pressure" : "webrtc-frame-size"`,
		"displayEpoch", "displayIndex", "resetScreenBase", "secure_session", "metadataFromViewerAAD", "metadataToViewerAAD",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("incremental screen contract %q is missing", contract)
		}
	}
	applyStart := strings.Index(app, "async function applyScreenFrame(frame, sequence, context, transportEpoch)")
	applyEnd := strings.Index(app[applyStart:], "\n\tfunction resetScreenBase(")
	if applyStart < 0 || applyEnd < 0 {
		t.Fatal("cannot isolate authenticated screen application")
	}
	apply := app[applyStart : applyStart+applyEnd]
	decoded := strings.Index(apply, "const decoded =")
	align := strings.Index(apply, "await alignAVVideoPlayback(")
	resize := strings.Index(apply, "canvas.width = frame.canvasWidth")
	draw := strings.Index(apply, "drawing.drawImage(")
	complete := strings.Index(apply, "completeAVVideoPlayback(")
	observe := strings.Index(apply, `observeAVMediaClock("video"`)
	if decoded < 0 || align <= decoded || resize <= align || draw <= resize || complete <= draw || observe <= complete {
		t.Fatal("A/V playback wait/measurement is not ordered around authenticated decode and successful Canvas composition")
	}
	multiDecodeStart := strings.Index(app, "async function decodeJPEGFrameUnchecked(frame, registerAbandon)")
	if multiDecodeStart < 0 {
		t.Fatal("cannot isolate atomic JPEG patch decoder")
	}
	multiDecodeEnd := strings.Index(app[multiDecodeStart:], "\n\tasync function decodeJPEGFrame(")
	if multiDecodeEnd < 0 {
		t.Fatal("cannot isolate atomic JPEG patch decoder")
	}
	multiDecode := app[multiDecodeStart : multiDecodeStart+multiDecodeEnd]
	decodePatch := strings.Index(multiDecode, "await decodeJPEG(patch.data, registerAbandon)")
	returnPatches := strings.Index(multiDecode, "return decoded")
	applyDecode := strings.Index(apply, "await decodeJPEGFrame(frame, context, transportEpoch)")
	applyPatches := strings.Index(apply, "for (const item of decoded) drawing.drawImage")
	if decodePatch < 0 || returnPatches <= decodePatch || applyDecode < 0 || applyPatches <= applyDecode {
		t.Fatal("multi-patch JPEGs are not all decoded before one synchronous Canvas commit")
	}
	if strings.Contains(app, "openfield-screen-v1") || strings.Contains(app, "naturalWidth") || strings.Contains(app, "naturalHeight") {
		t.Fatal("obsolete full-image screen contract remains embedded")
	}
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlData)
	if !strings.Contains(html, `<canvas id="remote-screen"`) || strings.Contains(html, `<img id="remote-screen"`) {
		t.Fatal("remote screen is not a compositing canvas")
	}
	if !strings.Contains(html, "每个 Viewer 会话独立选择显示器") || strings.Contains(html, "多人会话期间 Agent 会拒绝切换") {
		t.Fatal("display picker does not describe independent per-Viewer selection")
	}
	if !strings.Contains(html, "Relay 目录画面尺寸") || !strings.Contains(app, "0.3.27 起不再上报") {
		t.Fatal("device detail does not explain encrypted-session-only resolution")
	}
}

func TestAuthenticatedH264WebCodecsFallbackContractsAreEmbedded(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, contract := range []string{
		`screenCodecH264 = "h264-annexb"`, "inspectAnnexB", "units.idr !== keyFrame",
		"h264CodecString", "VideoDecoder.isConfigSupported", `hardwareAcceleration: "prefer-hardware"`,
		"new EncodedVideoChunk", `type: frame.keyFrame ? "key" : "delta"`, "closeScreenDecoder",
		"negotiateScreenCodec", `type: "screen_codec"`, "acceptScreenCodecStatus",
		"requestJPEGCodecFallback", `requestScreenKeyFrame(context, "codec-fallback")`,
		`videoDecoderFailed(context, frame.codec, "decoder_rejected")`,
		"应用层 E2EE H.264", "H.264 Annex B · VideoToolbox",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("authenticated H.264 browser contract %q is missing", contract)
		}
	}
	if strings.Contains(app, "addTrack(") || strings.Contains(app, "ontrack") {
		t.Fatal("H.264 alpha bypasses the application-encrypted screen channel through an unbound media track")
	}
	if strings.Contains(app, `requestJPEGCodecFallback(context, "decoder_failed")`) {
		t.Fatal("H.264 decode failures can overwrite a specific fixed fallback reason with a duplicate generic negotiation")
	}
}

func TestSingleUseRecoveryCodeAccountFlowsAreEmbedded(t *testing.T) {
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html, app := string(htmlData), string(appData)
	for _, control := range []string{
		`id="recovery-code-form"`,
		`id="recovery-code-result"`, `id="copy-recovery-codes"`, `id="dismiss-recovery-codes"`,
		"请立即保存，离开后无法再次查看", "数据库、审计与日志只保存摘要或使用结果",
	} {
		if !strings.Contains(html, control) {
			t.Errorf("recovery code control %q is missing", control)
		}
	}
	for _, contract := range []string{
		`recoveryCodePlaintexts: []`, `fetch("/api/v1/auth/recovery-codes", { cache: "no-store" })`,
		`fetch("/api/v1/auth/recovery-codes/rotate"`, `method: "DELETE"`,
		`state.recoveryCodePlaintexts = []`, `elements.recoveryCodeList.replaceChildren()`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("recovery code client contract %q is missing", contract)
		}
	}
	// Email verification codes are the only sign-in method.
	for _, removed := range []string{`data-login-method=`, `"/api/v1/auth/recovery"`, `"/api/v1/auth/login"`, `id="admin-password"`} {
		if strings.Contains(html, removed) || strings.Contains(app, removed) {
			t.Errorf("legacy sign-in path %q is still embedded", removed)
		}
	}
}

func TestRecentAuthenticationAccountControlsAreEmbedded(t *testing.T) {
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html, app := string(htmlData), string(appData)
	for _, control := range []string{
		"近期身份确认", `id="reauthentication-state"`, `id="reauthentication-expiry"`,
		`id="reauthentication-email-form"`, `id="reauthentication-email-code"`, `id="reauthentication-send-code"`, `id="reauthenticate-email"`,
		`id="reauthenticate-passkey"`, `id="reauthenticate-oidc"`, `id="reauthentication-totp-form"`,
		"用发到账号邮箱的验证码重新证明本人操作", "近期认证与登录 MFA 策略是两个独立状态",
	} {
		if !strings.Contains(html, control) {
			t.Errorf("recent authentication control %q is missing", control)
		}
	}
	for _, contract := range []string{
		`fetch("/api/v1/auth/reauth"`, `fetch("/api/v1/auth/reauth/email-code"`, `fetch("/api/v1/auth/reauth/email"`,
		`fetch("/api/v1/auth/reauth/passkey/begin"`, `fetch("/api/v1/auth/reauth/passkey/finish"`,
		`fetch("/api/v1/auth/reauth/totp"`, `fetch("/api/v1/auth/oidc/reauth/begin"`,
		`"oidc-reauth-success"`, `"auth.oidc_reauthenticate"`,
		`response.status === 428`, `recent_authentication_required`, `allowCredentials: (publicKey.allowCredentials || [])`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("recent authentication client contract %q is missing", contract)
		}
	}
	for _, obsolete := range []string{`id="current-password"`, `id="recovery-current-password"`, `id="passkey-current-password"`} {
		if strings.Contains(html, obsolete) {
			t.Errorf("obsolete duplicated password control %q remains embedded", obsolete)
		}
	}
}

func TestDeviceTrustMutationStepUpControlsAreEmbedded(t *testing.T) {
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html, app := string(htmlData), string(appData)
	for _, control := range []string{
		"修改账号凭据或设备信任前", "首次登记和撤销需要近期确认", "近期确认后生成 10 分钟",
	} {
		if !strings.Contains(html, control) {
			t.Errorf("device trust step-up control %q is missing", control)
		}
	}
	for _, contract := range []string{
		"async function manageLocalViewerIdentity()", "登记控制设备身份失败：",
		`managementResponseError(response, payload, operation)`,
		"fetch(`/api/v1/devices/${encodeURIComponent(deviceID)}/revoke`, { method: \"POST\" })",
		`fetch("/api/v1/enrollment-tokens?purpose=external", { method: "POST" })`,
		"fetch(`/api/v1/viewer-identities/${encodeURIComponent(viewerID)}/revoke`, { method: \"POST\" })",
		"state.config.authenticationRequired && !requireRecentAuthenticationInUI()",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("device trust step-up client contract %q is missing", contract)
		}
	}
}

func TestAgentIdentityRotationContinuityIsVerifiedBeforeRepinning(t *testing.T) {
	data, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(data)
	start := strings.Index(app, "async function reconcilePinnedDeviceKey(device, canCommit = () => true)")
	if start < 0 {
		t.Fatal("device key rotation reconciliation is missing")
	}
	end := strings.Index(app[start:], "\n\tasync function startSecureSession()")
	if end < 0 {
		t.Fatal("device key rotation reconciliation boundary is missing")
	}
	reconcile := app[start : start+end]
	for _, contract := range []string{
		"rotation?.previousKey !== current", "rotation.publicKey === rotation.previousKey",
		`crypto.subtle.importKey("raw", previousRaw, "Ed25519"`, `crypto.subtle.verify("Ed25519"`,
		"current !== expected", "saveDeviceKey(device.id, expected)",
	} {
		if !strings.Contains(reconcile, contract) {
			t.Errorf("device key continuity contract %q is missing", contract)
		}
	}
	if !strings.Contains(app, "openfield-agent-key-rotation-v1") {
		t.Fatal("browser uses no canonical Agent key rotation payload domain")
	}
	verify := strings.Index(reconcile, `crypto.subtle.verify("Ed25519"`)
	repin := strings.Index(reconcile, "saveDeviceKey(device.id, expected)")
	if verify < 0 || repin < 0 || repin < verify {
		t.Fatal("browser repins the Agent identity before verifying continuity")
	}
	if !strings.Contains(app, "await reconcilePinnedDeviceKey(state.device, () => connectionPreparationCanContinue(attempt, preparationContext))") || !strings.Contains(app, `"device.key.rotate": "轮换设备身份密钥"`) {
		t.Fatal("connect flow or audit label omits Agent identity rotation")
	}
}

func TestSessionQualityPreferenceIsEncryptedAndHostBounded(t *testing.T) {
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html, app := string(htmlData), string(appData)
	for _, control := range []string{
		`id="session-quality"`, `value="host">跟随主机`, `value="clarity">清晰优先`, `value="smooth">流畅优先`,
		`id="session-frame-rate"`, `value="15">最高 15 FPS`, `value="8">最高 8 FPS`, `value="4">最高 4 FPS`,
		`id="session-bandwidth"`, `value="4096">最高 4 Mbps`, `value="2048">最高 2 Mbps`, `value="1024">最高 1 Mbps`, `value="512">最高 512 kbps`,
		`id="session-resolution"`, `value="native">原始分辨率`, `value="1440p">最高 1440p`, `value="1080p">最高 1080p`, `value="720p">最高 720p`,
	} {
		if !strings.Contains(html, control) {
			t.Errorf("session quality control %q is missing", control)
		}
	}
	for _, contract := range []string{
		`async function selectStreamPreference()`, `type: "screen_quality", sessionId: state.sessionID, streamPreference: preference, frameRatePreference, bandwidthPreferenceKbps, resolutionPreference`,
		`queueMetadataPayload(context, {`, `type: "screen_quality"`,
		`const preferences = ["host", "clarity", "smooth"]`, `viewer_preference`,
		`elements.streamPreference.addEventListener("change", selectStreamPreference)`,
		`elements.streamFrameRate.addEventListener("change", selectStreamPreference)`,
		`elements.streamBandwidth.addEventListener("change", selectStreamPreference)`,
		`elements.streamResolution.addEventListener("change", selectStreamPreference)`,
		`const resolutionLimits = { native: 0, "1440p": 2560, "1080p": 1920, "720p": 1280 }`,
		`payload.effectiveMaxDimension !== expectedLimit`,
		`function effectiveResolutionLabel(maxDimension)`, `effectiveResolutionLabel(diagnostics.effectiveMaxDimension)`,
		`会话选择 ${frameRateLabel} / ${bandwidthLabel} / ${streamResolutionLabel(diagnostics.resolutionPreference)}`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("session quality client contract %q is missing", contract)
		}
	}
	if strings.Contains(app, `type: "screen_quality", mode:`) {
		t.Fatal("Viewer quality request can write the host stream mode")
	}
}

func TestReceiverDeliveryFeedbackIsEncryptedBoundedAndCannotRaiseHostLimits(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(appData)
	for _, contract := range []string{
		`function sendScreenDeliveryFeedback()`, `type: "screen_delivery_feedback"`, `"secure_feedback"`,
		`feedbackIntervalMs: intervalMs`, `receivedBytes, receivedFrames`, `frameGaps: Math.min(frameGaps, 128)`,
		`displayEpoch: context.displayEpoch`, `lastCaptureId: context.screenCaptureID`,
		`const networkLimits = [0, 2560, 1920, 1280]`, `payload.networkPressureLevel > payload.pressureLevel`,
		`payload.effectiveMaxDimension !== expectedLimit`, `network_congestion: "接收端网络压力"`,
		`sender_transport_pressure: "发送侧传输压力"`, `payload.senderTransportPressureLevel > payload.pressureLevel`,
		`payload.senderTransportMaxDimension !== networkLimits[payload.senderTransportPressureLevel]`,
		`payload.senderTransportPressureLevel !== payload.pressureLevel`, `const senderLimit = payload.senderTransportMaxDimension`,
		`发送实测 ${diagnostics.agentObservedSendKbps} kbps`,
		`metadataSendQueue: Promise.resolve()`, `state.metadataSendQueue = task.catch(() => {})`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("receiver feedback browser contract %q is missing", contract)
		}
	}
}

func TestPasskeyManagementIsAvailableToEveryAccountRole(t *testing.T) {
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html, app := string(htmlData), string(appData)
	for _, contract := range []string{
		`class="management-card passkey-card" data-roles="owner admin member auditor"`,
		"为当前账号添加 Touch ID、安全密钥或设备解锁",
		`if (roleAllowed("owner", "admin", "member", "auditor")) tasks.push(loadPasskeys());`,
		`fetch("/api/v1/auth/passkeys", { cache: "no-store" })`,
		`fetch("/api/v1/auth/passkeys/register/begin"`,
		"fetch(`/api/v1/auth/passkeys/${encodeURIComponent(id)}`, { method: \"DELETE\" })",
	} {
		if !strings.Contains(html+app, contract) {
			t.Errorf("multi-user Passkey contract %q is missing", contract)
		}
	}
	if strings.Contains(html, `class="management-card passkey-card" data-roles="owner"`) {
		t.Fatal("Passkey management is still restricted to the owner in the embedded UI")
	}
}

func TestTOTPStrongAuthenticationControlsAreEmbedded(t *testing.T) {
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html, app := string(htmlData), string(appData)
	for _, control := range []string{
		"认证器与强认证", `id="totp-status"`, `id="begin-totp-enrollment"`, `id="disable-totp"`,
		`id="totp-secret"`, `id="totp-uri"`, `id="totp-enrollment-code"`,
		"OPENFIELD_TOTP_KEY", "一次性灾备登录入口",
	} {
		if !strings.Contains(html, control) {
			t.Errorf("TOTP control %q is missing", control)
		}
	}
	for _, contract := range []string{
		`fetch("/api/v1/auth/totp", { cache: "no-store" })`, `fetch("/api/v1/auth/totp/begin"`,
		`fetch("/api/v1/auth/totp/finish"`, `strong_recent_authentication_required`,
		`state.totpEnrollment = null`, `elements.totpSecret.textContent = "--"`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("TOTP client contract %q is missing", contract)
		}
	}
}

func TestAccountContextIsServerBoundAndExplicitlyAdoptedAcrossTabs(t *testing.T) {
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	styleData, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	html, app, styles := string(htmlData), string(appData), string(styleData)
	for _, contract := range []string{
		`id="account-context-card" role="alertdialog" aria-modal="true"`,
		`id="adopt-account-context" type="button"`,
		"不会重放连接或设置操作", "账号、角色或登录会话任一变化都会触发此边界",
		`.account-context-card[hidden] { display: none; }`,
	} {
		if !strings.Contains(html+styles, contract) {
			t.Errorf("account context adoption control %q is missing", contract)
		}
	}
	for _, contract := range []string{
		`const accountContextHeader = "X-OpenField-Account-Context"`,
		`target.pathname !== "/api/v1/config" && expected`,
		`headers.set(accountContextHeader, expected)`,
		`response.headers.get(accountContextHeader)`,
		`throw new AccountContextChangedError(reason)`,
		`reason = response.status === 401 && !actual ? "session-invalidated" : "context-changed"`,
		`title: "登录会话已失效，旧权限已清空"`, `重新授权不会恢复旧登录或旧远控会话`,
		`const accountContextChannelName = "openfield-account-context-v1"`,
		`const message = Object.freeze({ version: 1, type: "context-changed", eventId: accountContextEventID() })`,
		`Object.keys(message).sort().join(",") === "eventId,type,version"`,
		`localStorage.removeItem(accountContextStorageKey)`,
		`const response = await browserFetch("/api/v1/config"`,
		`elements.adoptAccountContext.addEventListener("click", adoptCurrentAccountContext)`,
		`elements.appShell.toggleAttribute("inert", show || !elements.nativeHandoffGate.hidden)`,
		`elements.appShell.setAttribute("aria-hidden", "true")`,
		`elements.appShell.removeAttribute("aria-hidden")`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("account context client contract %q is missing", contract)
		}
	}
	if strings.Count(app, "window.fetch") != 1 {
		t.Fatal("account API calls can bypass or recursively enter the account-bound fetch wrapper")
	}

	invalidateStart := strings.Index(app, "function invalidateAccountContext(")
	invalidateEnd := strings.Index(app[invalidateStart:], "\n\tfunction accountContextEventID(")
	if invalidateStart < 0 || invalidateEnd < 0 {
		t.Fatal("cannot isolate account context invalidation")
	}
	invalidate := app[invalidateStart : invalidateStart+invalidateEnd]
	for _, contract := range []string{"setAccountContextGate(true, reason)", "state.config.authenticated = false", "disconnect(false)", "showAuthGate(true)"} {
		if !strings.Contains(invalidate, contract) {
			t.Errorf("account context invalidation omits %q", contract)
		}
	}
	if strings.Index(invalidate, "setAccountContextGate(true, reason)") > strings.Index(invalidate, "showAuthGate(true)") {
		t.Fatal("old account workspace is exposed before the account-context gate is raised")
	}

	adoptStart := strings.Index(app, "async function adoptCurrentAccountContext(")
	adoptEnd := strings.Index(app[adoptStart:], "\n\tfunction showAuthGate(")
	if adoptStart < 0 || adoptEnd < 0 {
		t.Fatal("cannot isolate explicit account context adoption")
	}
	adopt := app[adoptStart : adoptStart+adoptEnd]
	loadConfigAt := strings.Index(adopt, "await loadConfig(")
	loadWorkspaceAt := strings.Index(adopt, "await loadAuthorizedWorkspace(")
	hideGateAt := strings.Index(adopt, "setAccountContextGate(false)")
	if loadConfigAt < 0 || loadWorkspaceAt < loadConfigAt || hideGateAt < loadWorkspaceAt {
		t.Fatal("current account is revealed before its config and authorized workspace are fully adopted")
	}
	for _, forbidden := range []string{"connect(", ".click(", ".submit(", "location.reload("} {
		if strings.Contains(adopt, forbidden) {
			t.Errorf("account adoption replays a forbidden old-page operation %q", forbidden)
		}
	}

	segmentStart := strings.Index(app, "class AccountContextChangedError")
	segmentEnd := strings.Index(app, "\n\tclass AccountProblemError")
	if segmentStart < 0 || segmentEnd <= segmentStart {
		t.Fatal("cannot isolate account-bound fetch implementation")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the account context contract test")
	}
	script := `
global.location = { href: "https://relay.example/", origin: "https://relay.example" };
const contextA = "v1." + "A".repeat(43);
const contextB = "v1." + "B".repeat(43);
let serverContext = contextA;
let serverStatus = 200;
const observed = [];
global.window = {
  fetch: async (input, init = {}) => {
    const url = new URL(input instanceof Request ? input.url : String(input), location.href);
    const headers = new Headers(input instanceof Request ? input.headers : undefined);
    new Headers(init.headers || undefined).forEach((value, name) => headers.set(name, value));
    observed.push({ path: url.pathname, context: headers.get("X-OpenField-Account-Context") });
    return new Response("{}", {
	  status: serverStatus,
      headers: serverContext ? { "X-OpenField-Account-Context": serverContext } : {},
    });
  },
};
const state = { config: { authenticationRequired: true, authenticated: true, accountContext: contextA } };
` + app[segmentStart:segmentEnd] + `
let invalidations = 0;
let invalidationReason = "";
function invalidateAccountContext(source, reason) {
  if (source !== "response") throw new Error("unexpected invalidation source");
  invalidations += 1;
	  invalidationReason = reason;
}
function check(condition, message) { if (!condition) throw new Error(message); }
(async () => {
  await fetch("/api/v1/devices", { headers: { Accept: "application/json" } });
  check(observed[0].context === contextA, "adopted account context was not bound to the request");
  serverContext = contextB;
  let rejected = false;
  try { await fetch("/api/v1/devices"); } catch (error) { rejected = error instanceof AccountContextChangedError; }
	check(rejected && invalidations === 1 && invalidationReason === "context-changed", "wrong-account response was adopted instead of invalidating the page");
  await fetch("/api/v1/config");
  check(observed[2].context === null, "config resynchronization was incorrectly bound to the stale account");
  state.config.authenticated = false;
  serverContext = "";
  await fetch("/api/v1/auth/login", { method: "POST" });
  check(observed[3].context === null, "anonymous login was bound to a previous account context");
	state.config.authenticated = true;
	serverStatus = 401;
	let invalidatedSession = false;
	try { await fetch("/api/v1/devices"); } catch (error) { invalidatedSession = error instanceof AccountContextChangedError && error.reason === "session-invalidated"; }
	check(invalidatedSession && invalidationReason === "session-invalidated", "revoked session was not projected as a distinct failure-close reason");
})().catch(error => { console.error(error); process.exit(1); });
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("account context browser contract failed: %v\n%s", err, output)
	}
}

func TestPictureInPictureIsScreenOnlySessionBoundAndLateSafe(t *testing.T) {
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	styleData, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	html, app, styles := string(htmlData), string(appData), string(styleData)
	for _, contract := range []string{
		`id="picture-in-picture-button" type="button" disabled`,
		`id="picture-in-picture-video" muted playsinline aria-hidden="true" hidden`,
		"进入此页会在本地准备一条静音画面流；只有你点击后才请求系统小窗",
		"画面只来自本次已认证画布",
		"不包含系统声音，也不在小窗内接收键鼠、剪贴板、文件或终端操作",
		`.picture-in-picture-card video[hidden] { display: none; }`,
	} {
		if !strings.Contains(html+styles, contract) {
			t.Errorf("picture-in-picture control %q is missing", contract)
		}
	}
	for _, contract := range []string{
		`state.sessionID === sessionID && state.secure === secureContext && secureContext?.ready`,
		`state.sessionCapabilities.includes("screen")`,
		`const stream = elements.screen.captureStream(15)`,
		`if (videoTracks.length !== 1 || audioTracks.length !== 0)`,
		`video.srcObject === stream && video.readyState > 0`,
		`state.pictureInPictureSecureContext = secureContext`,
		`const request = elements.pictureInPictureVideo.requestPictureInPicture()`,
		`if (selected === "display" && !elements.sessionPanel.hidden) void preparePictureInPictureMedia()`,
		`else if (selected !== "display") discardPreparedPictureInPictureMedia()`,
		`else {` + "\n\t\t\tdiscardPreparedPictureInPictureMedia()",
		`elements.pictureInPictureVideo.addEventListener("leavepictureinpicture"`,
		`if (!narrowed.includes("screen")) {`,
		`window.addEventListener("beforeunload", () => { accountContextChannel?.close(); closePictureInPicture();`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("picture-in-picture client contract %q is missing", contract)
		}
	}

	segmentStart := strings.Index(app, "function pictureInPictureSupported()")
	segmentEnd := strings.Index(app, "\n\tconst sessionPanelViews")
	if segmentStart < 0 || segmentEnd <= segmentStart {
		t.Fatal("cannot isolate picture-in-picture implementation")
	}
	segment := app[segmentStart:segmentEnd]
	for _, forbidden := range []string{"fetch(", "new WebSocket", "state.socket", "sendInput(", "queueControlPayload(", "queueClipboardPayload("} {
		if strings.Contains(segment, forbidden) {
			t.Errorf("picture-in-picture implementation contains forbidden network or input primitive %q", forbidden)
		}
	}
	disconnectStart := strings.Index(app, "function disconnect(showNotice = true)")
	disconnectEnd := strings.Index(app[disconnectStart:], "\n\tfunction setMode(")
	if disconnectStart < 0 || disconnectEnd < 0 {
		t.Fatal("cannot isolate disconnect lifecycle")
	}
	disconnect := app[disconnectStart : disconnectStart+disconnectEnd]
	closeAt := strings.Index(disconnect, "closePictureInPicture()")
	clearSessionAt := strings.Index(disconnect, `state.sessionID = ""`)
	if closeAt < 0 || clearSessionAt < 0 || closeAt > clearSessionAt {
		t.Fatal("disconnect does not close picture-in-picture before clearing the session binding")
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the picture-in-picture contract test")
	}
	script := `
const secureContext = { ready: true };
const state = {
  sessionID: "session-a", secure: secureContext, sessionCapabilities: ["screen"],
  pictureInPictureStream: null, pictureInPictureSessionID: "", pictureInPictureSecureContext: null,
  pictureInPicturePreparation: null, pictureInPicturePreparing: false, pictureInPictureOpening: false,
};
const tracks = [];
let capturedFPS = 0;
let requestCount = 0;
let toastCount = 0;
let userActivation = false;
let resolveSecondPlay = null;
function makeStream() {
  const track = { stopped: 0, stop() { this.stopped += 1; } };
  tracks.push(track);
  return { getTracks: () => [track], getVideoTracks: () => [track], getAudioTracks: () => [] };
}

const classList = values => ({ contains: value => values.includes(value) });
const video = {
  srcObject: null, muted: true, playsInline: true, readyState: 0,
  async play() { this.readyState = 1; }, pause() {},
  requestPictureInPicture() {
    if (!userActivation) throw new Error("request lost transient user activation");
    requestCount += 1; document.pictureInPictureElement = video; return Promise.resolve(video);
  },
};
const elements = {
  screen: { width: 1280, height: 720, classList: classList(["is-visible"]), captureStream(fps) { capturedFPS = fps; return makeStream(); } },
  session: { classList: classList(["is-open"]) },
  pictureInPictureVideo: video,
  pictureInPictureButton: { disabled: true, textContent: "", attributes: {}, setAttribute(name, value) { this.attributes[name] = value; } },
  pictureInPictureStatus: { textContent: "" },
};
const document = {
  pictureInPictureEnabled: true,
  pictureInPictureElement: null,
  async exitPictureInPicture() { this.pictureInPictureElement = null; },
};
function toast() { toastCount += 1; }
` + segment + `
function check(condition, message) { if (!condition) throw new Error(message); }
(async () => {
  renderPictureInPicture();
  check(!elements.pictureInPictureButton.disabled && elements.pictureInPictureButton.textContent === "准备小窗" && elements.pictureInPictureStatus.textContent === "需要准备 · 仅画面", "ready screen did not expose explicit local preparation");
  await preparePictureInPictureMedia();
  check(!elements.pictureInPictureButton.disabled && elements.pictureInPictureButton.textContent === "打开小窗" && elements.pictureInPictureStatus.textContent === "可用 · 仅画面", "prepared media did not enable the screen-only open action");
  discardPreparedPictureInPictureMedia();
  check(tracks[0].stopped === 1 && state.pictureInPictureStream === null && elements.pictureInPictureButton.textContent === "准备小窗", "leaving the display surface retained inactive prepared media");
  await preparePictureInPictureMedia();
  userActivation = true;
  const opening = togglePictureInPicture();
  userActivation = false;
  await opening;
  check(capturedFPS === 15 && requestCount === 1, "picture-in-picture did not use the bounded local canvas stream");
  check(document.pictureInPictureElement === video && state.pictureInPictureSessionID === "session-a" && state.pictureInPictureSecureContext === secureContext, "picture-in-picture was not bound to the exact secure session");
  check(elements.pictureInPictureButton.attributes["aria-pressed"] === "true", "active picture-in-picture state is not exposed accessibly");
  closePictureInPicture();
  check(tracks[1].stopped === 1 && video.srcObject === null && state.pictureInPictureSessionID === "", "closing picture-in-picture retained local media state");

  state.sessionID = "session-a";
  video.readyState = 0;
  video.play = () => new Promise(resolve => { resolveSecondPlay = () => { video.readyState = 1; resolve(); }; });
  const pending = preparePictureInPictureMedia();
  await Promise.resolve();
  check(typeof resolveSecondPlay === "function", "late-session test did not reach local video preparation");
  state.sessionID = "session-b";
  resolveSecondPlay();
  await pending;
  check(requestCount === 1, "a changed session requested picture-in-picture after a late play continuation");
  check(tracks[2].stopped === 1 && state.pictureInPictureStream === null && video.srcObject === null, "late picture-in-picture media survived the session change");
  check(toastCount === 0, "a stale session failure was surfaced as a current-session problem");
})().catch(error => { console.error(error); process.exit(1); });
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("picture-in-picture browser contract failed: %v\n%s", err, output)
	}
}

func TestInPageSessionDockIsScreenBoundWatchOnlyAndReversible(t *testing.T) {
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	styleData, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	html, app, styles := string(htmlData), string(appData), string(styleData)
	for _, contract := range []string{
		`id="session-dock-label" hidden>页内小窗 · 仅观看</span>`,
		`id="session-dock-button" type="button" aria-label="缩小为页内小窗，仅观看" aria-pressed="false"`,
		`title="缩小为页内小窗；进入后会切回只看" disabled`,
		`.session.is-open.is-docked { inset: auto calc(18px + env(safe-area-inset-right)) calc(18px + env(safe-area-inset-bottom)) auto;`,
		`.session.is-docked .session-panel { display: none; }`,
		`.session.is-docked .session-body { flex-direction: row; }`,
	} {
		if !strings.Contains(html+styles, contract) {
			t.Errorf("in-page session dock control %q is missing", contract)
		}
	}
	for _, contract := range []string{
		`sessionDocked: false`,
		`function sessionDockContextIsCurrent(sessionID, secureContext)`,
		`state.sessionID === sessionID && state.secure === secureContext && secureContext?.ready`,
		`state.sessionCapabilities.includes("screen")`,
		`state.sessionDocked = next`,
		`document.body.classList.toggle("session-docked", next)`,
		`elements.stage.tabIndex = next ? -1 : 0`,
		`closePictureInPicture()`,
		`setSessionPanelOpen(false)`,
		`setMode("watch", true, false)`,
		`Promise.resolve(document.exitFullscreen())`,
		`document.body.style.overflow = ""`,
		`const visible = (toolOnly || Boolean(open)) && !state.sessionDocked`,
		`!state.sessionDocked && state.mode === "control"`,
		`if (state.sessionDocked) return;`,
		`setSessionDocked(false, false)`,
		`elements.sessionDockButton.addEventListener("click", toggleSessionDock)`,
		`setSessionDocked(false);` + "\n\t\t\treturn;",
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("in-page session dock client contract %q is missing", contract)
		}
	}

	segmentStart := strings.Index(app, "function sessionDockContextIsCurrent(sessionID, secureContext)")
	segmentEnd := strings.Index(app, "\n\tfunction pictureInPictureSupported()")
	if segmentStart < 0 || segmentEnd <= segmentStart {
		t.Fatal("cannot isolate in-page session dock implementation")
	}
	segment := app[segmentStart:segmentEnd]
	for _, forbidden := range []string{"fetch(", "new WebSocket", "captureStream(", "requestPictureInPicture(", "sendInput(", "state.socket", "window.open("} {
		if strings.Contains(segment, forbidden) {
			t.Errorf("in-page session dock contains forbidden network, input, or secondary-window primitive %q", forbidden)
		}
	}
	inputStart := strings.Index(app, "function remoteInputReady()")
	inputEnd := strings.Index(app[inputStart:], "\n\n\t  function sendInput(")
	if inputStart < 0 || inputEnd < 0 {
		t.Fatal("cannot isolate remote input gate")
	}
	inputGate := app[inputStart : inputStart+inputEnd]

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the in-page session dock contract test")
	}
	script := `
const secureContext = { ready: true };
const state = {
  sessionID: "session-a", secure: secureContext, sessionCapabilities: ["screen"],
  sessionDocked: false, mode: "control", remoteInputPauseKnown: true, remoteInputPaused: false,
  remotePressedKeys: new Map(), remotePressedButtons: new Set(), activeTouchPointerID: null,
};
function makeClassList(values) {
  const set = new Set(values);
  return { add: value => set.add(value), remove: value => set.delete(value), contains: value => set.has(value), toggle(value, enabled) { if (enabled) set.add(value); else set.delete(value); }, has: value => set.has(value) };
}
function makeStyle() { const values = new Map(); return { setProperty(k,v){ values.set(k,v); }, removeProperty(k){ values.delete(k); } }; }
const sessionClassList = makeClassList(["is-open"]);
const screenClassList = makeClassList(["is-visible"]);
const bodyClassList = makeClassList([]);
const button = { disabled: true, attributes: {}, title: "", focused: 0, setAttribute(name, value) { this.attributes[name] = value; }, focus() { this.focused += 1; } };
const elements = {
  session: { classList: sessionClassList, style: makeStyle(), attributes: {}, setAttribute(name, value) { this.attributes[name] = value; } },
  screen: { classList: screenClassList, width: 1280, height: 720 },
  stage: { tabIndex: 0 }, sessionDockButton: button, sessionDockLabel: { hidden: true },
};
let closePiPCount = 0;
let panelCloseCount = 0;
let modeCalls = [];
let pictureRenders = 0;
let fullscreenExitCount = 0;
function closePictureInPicture() { closePiPCount += 1; }
function setSessionPanelOpen(open) { if (open === false) panelCloseCount += 1; }
function setMode(mode, notify, enforce) { state.mode = mode; modeCalls.push([mode, notify, enforce]); }
function renderPictureInPicture() { pictureRenders += 1; }
function releaseRemoteInputs() { state.remotePressedKeys.clear(); state.remotePressedButtons.clear(); state.activeTouchPointerID = null; }
function applicationDataChannelReady() { return true; }
const window = { innerWidth: 1280, innerHeight: 720 };
const document = {
  body: { style: { overflow: "hidden" }, classList: bodyClassList }, fullscreenElement: {},
  exitFullscreen() { fullscreenExitCount += 1; this.fullscreenElement = null; return Promise.resolve(); },
};
` + segment + "\n" + inputGate + `
function check(condition, message) { if (!condition) throw new Error(message); }
(async () => {
  renderSessionDock();
  check(!button.disabled && button.attributes["aria-pressed"] === "false", "ready authenticated canvas did not enable docking");
  check(remoteInputReady(), "control should be ready before docking");
  check(setSessionDocked(true), "ready session refused to dock");
  check(state.sessionDocked && sessionClassList.has("is-docked") && bodyClassList.has("session-docked"), "dock state was not projected to the session and page layout");
  check(state.mode === "watch" && !remoteInputReady(), "docking did not reduce the session to watch-only");
  check(closePiPCount === 1 && panelCloseCount === 1 && fullscreenExitCount === 1, "docking did not close competing surfaces");
  check(elements.stage.tabIndex === -1 && document.body.style.overflow === "", "docking retained remote focus or the full-page scroll lock");
  check(!elements.sessionDockLabel.hidden && button.attributes["aria-pressed"] === "true" && button.disabled === false, "docked state is not accessible or reversible");
  check(modeCalls.length === 1 && modeCalls[0][0] === "watch" && modeCalls[0][1] === true, "docking did not explicitly publish watch mode");
  check(setSessionDocked(false), "docked session refused to expand");
  check(!state.sessionDocked && !sessionClassList.has("is-docked") && !bodyClassList.has("session-docked") && state.mode === "watch", "expansion restored control or retained the dock layout without a fresh user action");
  check(elements.stage.tabIndex === 0 && document.body.style.overflow === "hidden" && button.focused === 1, "expansion did not restore the full session shell safely");
  check(!remoteInputReady(), "expanded session bypassed the explicit control choice");
  state.mode = "control";
  check(remoteInputReady(), "manual control choice after expansion remained blocked");

  state.sessionDocked = false;
  state.mode = "watch";
  screenClassList.toggle("is-visible", false);
  const sideEffects = [closePiPCount, panelCloseCount, modeCalls.length, fullscreenExitCount];
  check(!setSessionDocked(true), "stale or missing canvas was allowed to dock");
  check(!state.sessionDocked && JSON.stringify(sideEffects) === JSON.stringify([closePiPCount, panelCloseCount, modeCalls.length, fullscreenExitCount]), "rejected dock request changed session state");
  check(pictureRenders >= 2, "dock transitions did not reconcile the system picture-in-picture surface");
})().catch(error => { console.error(error); process.exit(1); });
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("in-page session dock browser contract failed: %v\n%s", err, output)
	}
}

func TestSessionModeHasOneVisualAndAccessibleTruth(t *testing.T) {
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	styleData, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	html, app, styles := string(htmlData), string(appData), string(styleData)
	for _, contract := range []string{
		`data-mode="watch" class="is-active" aria-pressed="true"`,
		`data-mode="control" aria-pressed="false"`,
		`id="control-hint" role="status" aria-live="polite" aria-atomic="true" aria-hidden="false"`,
		`id="touch-control-hint" role="status" aria-live="polite" aria-atomic="true" aria-hidden="true" hidden`,
		`.control-hint[hidden] { display: none; }`,
		`.touch-control-hint[hidden] { display: none; }`,
	} {
		if !strings.Contains(html+styles, contract) {
			t.Errorf("session mode semantic contract %q is missing", contract)
		}
	}
	start := strings.Index(app, "function setMode(mode, notify = true, enforceCapability = true)")
	if start < 0 {
		t.Fatal("cannot find session mode projection")
	}
	end := strings.Index(app[start:], "\n\n  function startStats()")
	if end < 0 {
		t.Fatal("cannot isolate session mode projection")
	}
	segment := app[start : start+end]
	for _, contract := range []string{
		`button.setAttribute("aria-pressed", String(active))`,
		`elements.hint.hidden = effectiveControl`,
		`elements.hint.setAttribute("aria-hidden", String(effectiveControl))`,
		`elements.touchHint.hidden = !touchControl`,
		`elements.touchHint.setAttribute("aria-hidden", String(!touchControl))`,
	} {
		if !strings.Contains(segment, contract) {
			t.Errorf("session mode projection is missing %q", contract)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the session mode semantic contract test")
	}
	script := `
const state = {
  sessionCapabilities: ["screen", "control"], sessionDocked: false, mode: "watch",
  remoteInputPauseKnown: true, remoteInputPaused: false, socket: null,
};
const window = { coarse: false, matchMedia() { return { matches: this.coarse }; } };
function makeClassList() {
  const values = new Set();
  return { toggle(name, enabled) { if (enabled) values.add(name); else values.delete(name); }, contains(name) { return values.has(name); } };
}
function makeButton(mode) {
  return { dataset: { mode }, classList: makeClassList(), attributes: {}, disabled: false, title: "", setAttribute(name, value) { this.attributes[name] = value; } };
}
const watchButton = makeButton("watch");
const controlButton = makeButton("control");
const hintKbd = { textContent: "" };
const hintText = { textContent: "" };
const elements = {
  session: {}, stage: { classList: makeClassList(), focusCount: 0, focus() { this.focusCount += 1; } },
  hint: { classList: makeClassList(), hidden: false, attributes: {}, setAttribute(name, value) { this.attributes[name] = value; } },
  touchHint: { hidden: true, attributes: {}, setAttribute(name, value) { this.attributes[name] = value; } },
  touchTools: { hidden: true, attributes: {}, setAttribute(name, value) { this.attributes[name] = value; } },
  panelMode: { textContent: "" },
};
function $$(selector) { if (selector === "[data-mode]") return [watchButton, controlButton]; throw new Error("unexpected selector " + selector); }
function $(selector) {
  if (selector === '[data-mode="control"]') return controlButton;
  if (selector === "kbd") return hintKbd;
  if (selector === "span") return hintText;
  throw new Error("unexpected selector " + selector);
}
let releaseCount = 0;
function releaseRemoteInputs() { releaseCount += 1; }
function renderSessionCapabilityMatrix() {}
function updateTouchControlUI() {}
` + segment + `
function check(condition, message) { if (!condition) throw new Error(message); }
setMode("watch", false);
check(watchButton.attributes["aria-pressed"] === "true" && controlButton.attributes["aria-pressed"] === "false", "watch mode did not expose one pressed button");
check(!elements.hint.hidden && elements.hint.attributes["aria-hidden"] === "false" && hintKbd.textContent === "只看模式", "watch guidance was not visible and semantic");
check(!elements.stage.classList.contains("is-control") && elements.panelMode.textContent === "只看", "watch state disagreed across stage and panel");

setMode("control", false);
check(watchButton.attributes["aria-pressed"] === "false" && controlButton.attributes["aria-pressed"] === "true", "control mode did not expose one pressed button");
check(elements.hint.hidden && elements.hint.attributes["aria-hidden"] === "true", "stale watch guidance remained visible to assistive technology during control");
check(elements.stage.classList.contains("is-control") && elements.panelMode.textContent === "键鼠控制" && elements.stage.focusCount === 1, "effective control state disagreed across stage and panel");
check(elements.touchHint.hidden && elements.touchHint.attributes["aria-hidden"] === "true", "fine-pointer control exposed touch-only guidance");

window.coarse = true;
setMode("control", false);
check(!elements.touchHint.hidden && elements.touchHint.attributes["aria-hidden"] === "false", "coarse-pointer control did not expose touch guidance");
check(!elements.touchTools.hidden && elements.touchTools.attributes["aria-hidden"] === "false", "coarse-pointer control did not expose touch tools");

state.remoteInputPaused = true;
setMode("control", false);
check(controlButton.attributes["aria-pressed"] === "true" && !elements.hint.hidden && elements.hint.attributes["aria-hidden"] === "false", "paused control lost the selected mode or hid its execution warning");
check(hintKbd.textContent === "被控端已暂停" && elements.panelMode.textContent === "键鼠控制 · 本机暂停", "paused control warning disagreed with the panel truth");
check(elements.touchHint.hidden && elements.touchHint.attributes["aria-hidden"] === "true", "paused control retained actionable touch guidance");
check(elements.touchTools.hidden && elements.touchTools.attributes["aria-hidden"] === "true", "paused control retained actionable touch tools");

setMode("watch", false);
check(releaseCount === 1 && watchButton.attributes["aria-pressed"] === "true", "leaving control did not release input and select watch");
state.remoteInputPaused = false;
state.sessionDocked = true;
setMode("control", false, false);
check(controlButton.disabled && !elements.hint.hidden && hintKbd.textContent === "页内小窗" && elements.panelMode.textContent === "页内小窗 · 仅观看", "docked control request did not remain visibly and semantically watch-only");

state.sessionDocked = false;
state.sessionCapabilities = ["screen"];
setMode("control", false);
check(state.mode === "watch" && watchButton.attributes["aria-pressed"] === "true" && controlButton.disabled, "missing control grant exposed a selected or enabled control mode");
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("session mode semantic browser contract failed: %v\n%s", err, output)
	}
}

func TestSingleTouchDirectControlFailsClosed(t *testing.T) {
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	styleData, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	html, app, styles := string(htmlData), string(appData), string(styleData)
	for _, contract := range []string{
		`轻触=左键点击 · 拖动=左键拖动`,
		`.screen-stage.is-control { touch-action: none; }`,
		`elements.stage.addEventListener("pointerdown", handlePointerDown)`,
		`elements.stage.addEventListener("pointerup", handlePointerUp)`,
		`elements.stage.addEventListener("pointercancel", handlePointerCancel)`,
		`elements.stage.addEventListener("lostpointercapture", handleLostPointerCapture)`,
	} {
		if !strings.Contains(html+app+styles, contract) {
			t.Errorf("single-touch direct-control contract %q is missing", contract)
		}
	}

	pointerStart := strings.Index(app, "function handlePointerMove(event)")
	pointerEnd := strings.Index(app[pointerStart:], "\n\n\tfunction supportedKeyboardCode(code)")
	if pointerStart < 0 || pointerEnd < 0 {
		t.Fatal("cannot isolate pointer input state machine")
	}
	pointerSegment := app[pointerStart : pointerStart+pointerEnd]
	releaseStart := strings.Index(app, "function releaseRemoteInputs()")
	releaseEnd := strings.Index(app[releaseStart:], "\n\n  function toast(message")
	if releaseStart < 0 || releaseEnd < 0 {
		t.Fatal("cannot isolate remote input release state machine")
	}
	releaseSegment := app[releaseStart : releaseStart+releaseEnd]

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the single-touch contract test")
	}
	script := `
const state = {
  mode: "control", sessionDocked: false, remoteInputPauseKnown: true, remoteInputPaused: false,
  activeTouchPointerID: null, pendingPointer: null, pointerFrame: 0,
  remotePressedKeys: new Map(), remotePressedButtons: new Set(), lastRemotePoint: { x: .5, y: .5 },
  secure: { ready: true },
};
const sent = [];
const captures = [];
const cancelledFrames = [];
const frameCallbacks = new Map();
let nextFrame = 1;
const elements = { stage: { setPointerCapture(id) { captures.push(id); } }, touchTools: { contains() { return false; } } };
function remoteInputReady() { return !state.sessionDocked && state.mode === "control" && state.remoteInputPauseKnown && !state.remoteInputPaused; }
function remotePoint(event) { return { x: event.clientX / 100, y: event.clientY / 100 }; }
function sendInput(payload, forceRelease = false) { sent.push({ ...payload, forceRelease }); return true; }
function requestAnimationFrame(callback) { const id = nextFrame++; frameCallbacks.set(id, callback); return id; }
function cancelAnimationFrame(id) { cancelledFrames.push(id); frameCallbacks.delete(id); }
function runFrame(id) { const callback = frameCallbacks.get(id); frameCallbacks.delete(id); callback(); }
function modifierKeyboardCode(code) { return /^(Shift|Control|Alt|Meta)(Left|Right)$/u.test(code); }
function updateTouchControlUI() {}
function event(pointerId, isPrimary = true, pointerType = "touch", button = 0, x = 20, y = 30) {
  return { pointerId, isPrimary, pointerType, button, clientX: x, clientY: y, prevented: 0, preventDefault() { this.prevented += 1; } };
}

` + pointerSegment + "\n" + releaseSegment + `
function check(condition, message) { if (!condition) throw new Error(message); }

const primary = event(11);
handlePointerDown(primary);
check(primary.prevented === 1 && state.activeTouchPointerID === 11 && state.remotePressedButtons.has(0), "primary touch did not become the sole left-button owner");
check(captures.join() === "11" && sent.length === 1 && sent[0].kind === "pointer_down" && sent[0].button === 0, "primary touch did not emit one captured left-button down");

const secondary = event(12, false);
handlePointerDown(secondary);
handlePointerMove(secondary);
handlePointerCancel(secondary);
check(secondary.prevented === 0 && sent.length === 1 && state.activeTouchPointerID === 11 && state.remotePressedButtons.has(0), "secondary touch mutated or released the primary touch");
const hybridMouse = event(90, true, "mouse", 2);
handlePointerDown(hybridMouse);
handlePointerMove(hybridMouse);
handlePointerUp(hybridMouse);
check(hybridMouse.prevented === 0 && sent.length === 1 && state.activeTouchPointerID === 11 && state.remotePressedButtons.size === 1, "hybrid mouse input bypassed active touch ownership");

const move = event(11, true, "touch", 0, 40, 60);
handlePointerMove(move);
const moveFrame = state.pointerFrame;
check(move.prevented === 1 && moveFrame > 0 && sent.length === 1, "primary touch move was not coalesced");
runFrame(moveFrame);
check(sent.length === 2 && sent[1].kind === "pointer_move" && sent[1].x === .4 && sent[1].y === .6, "coalesced primary move was not emitted");

const up = event(11, true, "touch", 0, 45, 65);
handlePointerUp(up);
check(up.prevented === 1 && state.activeTouchPointerID === null && !state.remotePressedButtons.size, "primary touch up did not clear ownership");
check(sent.at(-1).kind === "pointer_up" && sent.at(-1).button === 0 && !sent.at(-1).forceRelease, "primary touch up did not emit a normal left-button release");

handlePointerDown(event(21));
state.remoteInputPaused = true;
const pausedUp = event(21);
handlePointerUp(pausedUp);
check(state.activeTouchPointerID === null && !state.remotePressedButtons.size, "paused touch up left local input ownership stuck");
check(sent.at(-1).kind === "pointer_up" && sent.at(-1).forceRelease, "paused touch up did not use the forced release path");

state.remoteInputPaused = false;
handlePointerDown(event(31));
handlePointerMove(event(31));
const pendingFrame = state.pointerFrame;
handlePointerCancel(event(31));
check(state.activeTouchPointerID === null && state.pendingPointer === null && state.pointerFrame === 0, "touch cancellation retained active or pending pointer state");
check(cancelledFrames.includes(pendingFrame) && sent.at(-1).kind === "pointer_up" && sent.at(-1).forceRelease, "touch cancellation did not cancel stale motion and force release");

handlePointerDown(event(41));
handleLostPointerCapture(event(42, false));
check(state.activeTouchPointerID === 41 && state.remotePressedButtons.has(0), "unowned capture loss released the active touch");
handleLostPointerCapture(event(41));
check(state.activeTouchPointerID === null && !state.remotePressedButtons.size && sent.at(-1).forceRelease, "owned capture loss failed closed");

const document = { activeElement: elements.stage };
const mouse = (button, buttons) => ({...event(51, true, "mouse", button), buttons});
const sequence = () => sent.map(item => item.kind + item.button).join();
for (const locked of [false, true]) {
  state.webInput = {locked: () => locked, reset() {}};
  captures.length = sent.length = 0;
  handlePointerDown(mouse(0, 1));
  handlePointerMove(mouse(2, 3));
  handlePointerMove(mouse(0, 2));
  handlePointerUp(mouse(2, 0));
  check(sequence() === "pointer_down0,pointer_down2,pointer_up0,pointer_up2", "chorded release order lost");
  check(captures.length === Number(!locked), "chord changed pointer capture");
  check(!state.remotePressedButtons.size && state.activeMousePointerID === null, "chord retained mouse ownership");

  sent.length = 0;
  handlePointerDown(mouse(2, 2));
  handlePointerMove(mouse(1, 6));
  handlePointerUp(mouse(1, 0)); // A coalesced move omitted the right-button release.
  check(sequence() === "pointer_down2,pointer_down1,pointer_up1,pointer_up2", "last release left stale buttons");
  check(!state.remotePressedButtons.size, "missed release retained mouse state");

  sent.length = 0;
  handlePointerDown(mouse(0, 1));
  handlePointerMove(mouse(2, 3));
  handlePointerCancel(mouse(-1, 0));
  handlePointerUp(mouse(2, 0));
  check(sequence() === "pointer_down0,pointer_down2,pointer_up0,pointer_up2", "cancel did not release each button once");
  check(sent.slice(-2).every(item => item.forceRelease) && state.activeMousePointerID === null, "cancel retained mouse ownership");
}
`
	command := exec.Command(node, "-e", script)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("single-touch direct-control browser contract failed: %v\n%s", err, output)
	}
}

func TestExplicitTouchMouseToolsUseReceiptedTransactions(t *testing.T) {
	htmlData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	styleData, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	html, app, styles := string(htmlData), string(appData), string(styleData)
	for _, contract := range []string{
		`id="touch-control-tools" role="group" aria-label="触控辅助鼠标操作" aria-hidden="true" hidden`,
		`id="touch-right-click" type="button" data-touch-input="right_click"`,
		`data-touch-input="scroll_up" aria-label="向上滚动一步"`,
		`data-touch-input="scroll_down" aria-label="向下滚动一步"`,
		`.touch-control-tools button { min-width: 58px; min-height: 44px;`,
		`elements.touchTools.addEventListener("click"`,
		`input: { kind: "pointer_click", ...state.lastTouchRemotePoint, button: 2 }`,
		`input: { kind: "wheel_step", deltaY: -120 }`,
		`input: { kind: "wheel_step", deltaY: 120 }`,
	} {
		if !strings.Contains(html+app+styles, contract) {
			t.Errorf("explicit touch tool contract %q is missing", contract)
		}
	}

	start := strings.Index(app, "function updateTouchControlUI()")
	end := strings.Index(app[start:], "\n\n\t  function sendInput(input")
	if start < 0 || end < 0 {
		t.Fatal("cannot isolate explicit touch tool state machine")
	}
	behavior := app[start : start+end]
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the explicit touch tool contract test")
	}
	script := `
const requestIDs = ["AQEBAQEBAQEBAQEBAQEBAQ", "AgICAgICAgICAgICAgICAg", "AwMDAwMDAwMDAwMDAwMDAw"];
const state = {
  sessionCapabilities: ["screen", "control"], secure: { ready: true }, mode: "control", sessionDocked: false,
  remoteInputPauseKnown: true, remoteInputPaused: false, pendingInputActions: new Map(),
  remotePressedButtons: new Set(), activeTouchPointerID: null, lastRemotePoint: { x: .25, y: .75 }, lastTouchRemotePoint: null,
};
function button() { return { disabled: false }; }
const touchSpan = { textContent: "" };
const elements = {
  touchTools: {}, touchHint: {}, touchRightClick: button(), touchScrollUp: button(), touchScrollDown: button(),
  stage: { focusCount: 0, focus() { this.focusCount += 1; } },
};
function $(selector, root) { if (selector === "span" && root === elements.touchHint) return touchSpan; throw new Error("unexpected selector"); }
function remoteInputReady() { return !state.sessionDocked && state.mode === "control" && state.remoteInputPauseKnown && !state.remoteInputPaused; }
function pendingInputAction(kind) { for (const action of state.pendingInputActions.values()) if (action.kind === kind) return action; return null; }
function pendingTouchInputAction() { return pendingInputAction("pointer_click") || pendingInputAction("wheel_step"); }
function beginPendingInputAction(kind, detail) { const id = requestIDs.shift(); state.pendingInputActions.set(id, { kind, ...detail }); return id; }
function finishPendingInputAction(id) { state.pendingInputActions.delete(id); }
const sent = [];
function sendInput(input) { sent.push(input); return true; }
function check(condition, message) { if (!condition) throw new Error(message); }
` + behavior + `
updateTouchControlUI();
check(elements.touchRightClick.disabled && !elements.touchScrollUp.disabled && touchSpan.textContent.includes("先轻触定位"), "right click was enabled before the first touch point");
state.lastTouchRemotePoint = { x: .25, y: .75 };
updateTouchControlUI();
check(!elements.touchRightClick.disabled && touchSpan.textContent.includes("轻触=左键点击"), "ready touch tools were not enabled after touch positioning");

sendTouchControlAction("right_click");
check(sent.length === 1 && JSON.stringify(sent[0]) === JSON.stringify({ kind: "pointer_click", x: .25, y: .75, button: 2, requestId: "AQEBAQEBAQEBAQEBAQEBAQ" }), "right click was not one exact receipted command at the last remote point");
check(elements.touchRightClick.disabled && touchSpan.textContent.includes("右键") && touchSpan.textContent.includes("等待被控端"), "pending right click did not single-flight or expose execution truth");

state.pendingInputActions.clear();
sendTouchControlAction("scroll_up");
check(sent.length === 2 && sent[1].kind === "wheel_step" && sent[1].deltaY === -120 && sent[1].requestId === "AgICAgICAgICAgICAgICAg", "scroll up was not one fixed receipted step");
state.pendingInputActions.clear();
sendTouchControlAction("scroll_down");
check(sent.length === 3 && sent[2].kind === "wheel_step" && sent[2].deltaY === 120 && sent[2].requestId === "AwMDAwMDAwMDAwMDAwMDAw", "scroll down was not one fixed receipted step");

state.pendingInputActions.clear();
state.remotePressedButtons.add(0);
updateTouchControlUI();
sendTouchControlAction("right_click");
check(elements.touchRightClick.disabled && sent.length === 3 && touchSpan.textContent.includes("完成当前单指拖动"), "held drag allowed an explicit touch action");
`
	if output, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("explicit touch mouse tool browser contract failed: %v\n%s", err, output)
	}
}

func TestSessionVisualViewportTracksVisibleGeometryAndReleasesHeldInput(t *testing.T) {
	appData, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	styleData, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	app, styles := string(appData), string(styleData)
	for _, contract := range []string{
		`.session { position: fixed; top: 0; left: 0; width: 100vw; height: 100vh; height: 100dvh;`,
		`.session.has-visual-viewport { top: var(--session-viewport-top); left: var(--session-viewport-left); width: var(--session-viewport-width); height: var(--session-viewport-height); }`,
		`env(safe-area-inset-top)`,
		`bottom: calc(16px + env(safe-area-inset-bottom))`,
		`window.addEventListener("resize", syncSessionVisualViewport)`,
		`window.visualViewport.addEventListener("resize", syncSessionVisualViewport)`,
		`window.visualViewport.addEventListener("scroll", syncSessionVisualViewport)`,
		`document.body.style.overflow = "hidden";` + "\n\t\tsyncSessionVisualViewport();",
		`syncSessionVisualViewport();`,
		`clearSessionVisualViewport();`,
	} {
		if !strings.Contains(app+styles, contract) {
			t.Errorf("visual viewport contract %q is missing", contract)
		}
	}

	start := strings.Index(app, `let sessionVisualViewportSignature = "";`)
	end := strings.Index(app[start:], "\n\n\tfunction setSessionDocked")
	if start < 0 || end < 0 {
		t.Fatal("cannot isolate session visual viewport state machine")
	}
	behavior := app[start : start+end]
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the visual viewport contract test")
	}
	script := `
function check(condition, message) { if (!condition) throw new Error(message); }
function classList() { const values = new Set(); return { add(v){values.add(v)}, remove(v){values.delete(v)}, toggle(v,on){if(on)values.add(v);else values.delete(v)}, contains(v){return values.has(v)} }; }
function style() { const values = new Map(); return { setProperty(k,v){values.set(k,v)}, removeProperty(k){values.delete(k)}, get(k){return values.get(k)}, size(){return values.size} }; }
const elements = { session: { classList: classList(), style: style() } };
const state = { sessionDocked: false, remotePressedKeys: new Map(), remotePressedButtons: new Set(), activeTouchPointerID: null };
const window = { innerWidth: 800, innerHeight: 600, visualViewport: { offsetTop: 20, offsetLeft: 2, width: 390, height: 500 } };
let releases = 0;
function releaseRemoteInputs() { releases += 1; state.remotePressedKeys.clear(); state.remotePressedButtons.clear(); state.activeTouchPointerID = null; }
` + behavior + `
syncSessionVisualViewport();
check(!elements.session.classList.contains("has-visual-viewport") && elements.session.style.size() === 0, "closed session adopted visual viewport");

elements.session.classList.add("is-open");
syncSessionVisualViewport();
check(elements.session.classList.contains("has-visual-viewport"), "open session did not adopt visual viewport");
check(!elements.session.classList.contains("is-compact-viewport"), "500px visual height incorrectly entered compact mode");
check(elements.session.style.get("--session-viewport-top") === "20px" && elements.session.style.get("--session-viewport-left") === "2px", "visual viewport offsets were not projected");
check(elements.session.style.get("--session-viewport-width") === "390px" && elements.session.style.get("--session-viewport-height") === "500px", "visual viewport dimensions were not projected");

state.remotePressedButtons.add(0);
window.visualViewport.height = 310;
syncSessionVisualViewport();
check(releases === 1 && state.remotePressedButtons.size === 0, "geometry change did not release held input before remapping");
check(elements.session.style.get("--session-viewport-height") === "310px", "new visual height was not adopted");
check(elements.session.classList.contains("is-compact-viewport"), "short visual viewport did not enter compact mode");
syncSessionVisualViewport();
check(releases === 1, "unchanged geometry released input again");

state.remotePressedKeys.set("ShiftLeft", "Shift");
window.visualViewport.width = NaN;
syncSessionVisualViewport();
check(releases === 2, "visual-to-layout fallback did not release held input");
check(!elements.session.classList.contains("has-visual-viewport") && elements.session.style.size() === 0, "invalid visual viewport did not use CSS fallback");
check(!elements.session.classList.contains("is-compact-viewport"), "600px layout fallback retained compact mode");
state.remotePressedKeys.set("AltLeft", "Alt");
window.innerHeight = 440;
syncSessionVisualViewport();
check(releases === 3, "short fallback layout resize did not release held input");
check(elements.session.classList.contains("is-compact-viewport"), "short layout fallback did not enter compact mode");
state.remotePressedKeys.set("ControlLeft", "Control");
window.innerHeight = 540;
syncSessionVisualViewport();
check(releases === 4, "tall fallback layout resize did not release held input");
check(!elements.session.classList.contains("is-compact-viewport"), "tall layout fallback retained compact mode");

state.sessionDocked = true;
syncSessionVisualViewport();
check(!elements.session.classList.contains("has-visual-viewport") && elements.session.style.size() === 0, "docked session retained fullscreen viewport overrides");
check(!elements.session.classList.contains("is-compact-viewport"), "docked session retained compact viewport mode");
`
	if output, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("session visual viewport browser contract failed: %v\n%s", err, output)
	}
}

func TestMobileSessionCommandRailKeepsDisconnectOutsideScroller(t *testing.T) {
	indexData, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	styleData, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	index, styles := string(indexData), string(styleData)
	actionsStart := strings.Index(index, `<div class="session-actions">`)
	if actionsStart < 0 {
		t.Fatal("session command rail is missing")
	}
	fullscreenOffset := strings.Index(index[actionsStart:], `id="fullscreen-button"`)
	if fullscreenOffset < 0 {
		t.Fatal("fullscreen action is missing from the command rail")
	}
	actionsEndOffset := strings.Index(index[actionsStart+fullscreenOffset:], "</div>")
	if actionsEndOffset < 0 {
		t.Fatal("session command rail closing element is missing")
	}
	actionsEnd := actionsStart + fullscreenOffset + actionsEndOffset
	disconnect := strings.Index(index, `id="disconnect-button"`)
	headerEndOffset := strings.Index(index[actionsStart:], "</header>")
	if disconnect <= actionsEnd || headerEndOffset < 0 || disconnect >= actionsStart+headerEndOffset {
		t.Fatal("disconnect must be a session-header sibling after the scrollable command rail")
	}
	for _, contract := range []string{
		`.session-actions { grid-column: 1 / -1; width: 100%; min-width: 0; justify-content: flex-start; gap: 6px; overflow-x: auto; overflow-y: hidden;`,
		`.session-actions .session-icon,.disconnect-button { width: 44px; min-width: 44px; height: 44px;`,
		`.disconnect-button { grid-column: 2; grid-row: 1; align-self: center; }`,
		`.session.is-compact-viewport .session-bar { height: auto; min-height: 54px; display: grid; grid-template-columns: minmax(72px,112px) minmax(0,1fr) 44px;`,
		`.session.is-compact-viewport .session-actions { grid-column: 2; grid-row: 1;`,
		`.session.is-compact-viewport .disconnect-button { grid-column: 3; grid-row: 1; align-self: center; }`,
		`.session.is-docked.is-compact-viewport .session-bar { display: flex; }`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("mobile session command rail contract %q is missing", contract)
		}
	}
}

func TestDeviceDetailExposesAgentVantageTURNProbeWithoutCredentialFields(t *testing.T) {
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
		`id="device-relay-agent-probe" data-roles="owner admin"`,
		`id="probe-device-relay-data-plane"`,
		`需要近期身份确认和在线 Agent`,
		`页面与审计不会收到凭据、候选地址或原始网络错误`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("Agent-vantage probe markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`async function probeDeviceRelayDataPlane()`,
		`fetch("/api/v1/auth/providers/relay-runtime/agent-data-plane-probes"`,
		`body: JSON.stringify({deviceId: deviceID})`,
		`probe?.vantage === "agent"`,
		`["credentials", "allocation", "echo"].includes(probe.stage)`,
		`provider.relay_agent_data_plane_probe`,
		`Server 不会代替 Agent 运行并把结果标成终端视角`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("Agent-vantage probe behavior is missing %q", contract)
		}
	}
	for _, forbidden := range []string{
		`payload.probe.offererServers`, `payload.probe.answererServers`, `payload.probe.requestId`,
		`payload.probe.candidate`, `payload.probe.error`,
	} {
		if strings.Contains(app, forbidden) {
			t.Errorf("browser consumes forbidden Agent probe field %q", forbidden)
		}
	}
}
