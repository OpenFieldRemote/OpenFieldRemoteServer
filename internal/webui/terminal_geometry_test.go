package webui

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestTerminalGeometryIsLayoutDerivedAndReceiptBacked(t *testing.T) {
	modulePayload, err := assets.ReadFile("static/terminal_geometry.js")
	if err != nil {
		t.Fatal(err)
	}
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
	module, index, app, styles := string(modulePayload), string(indexPayload), string(appPayload), string(stylesPayload)

	for _, contract := range []string{
		`id="terminal-focus" type="button" aria-pressed="false"`,
		`<script src="/terminal_geometry.js" defer></script>`,
		`只有 Agent 成功调用本机 resize 并回传固定尺寸后才显示“已确认”`,
		`专注只扩大当前卡片，不申请新权限或浏览器全屏`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("terminal geometry markup is missing %q", contract)
		}
	}
	moduleAt := strings.Index(index, `<script src="/terminal_geometry.js" defer></script>`)
	appAt := strings.Index(index, `<script src="/app.js" defer></script>`)
	if moduleAt < 0 || appAt < 0 || moduleAt > appAt {
		t.Fatal("terminal geometry module must load before the application")
	}
	for _, contract := range []string{
		`.terminal-card.is-focused { position: fixed;`,
		`.terminal-card.is-focused #terminal-output { flex: 1 1 220px;`,
		`.terminal-card.is-focused #terminal-resume-list,.terminal-card.is-focused > p { display: none; }`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("terminal focus styling is missing %q", contract)
		}
	}
	for _, forbidden := range []string{
		"fetch(", "WebSocket", "localStorage", "sessionStorage", "indexedDB", "document.", "location.", "navigator.",
		"Date.", "Math.random", "crypto.", "setTimeout", "setInterval",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("terminal geometry state machine contains authority, persistence, time, or network primitive %q", forbidden)
		}
	}
	for _, contract := range []string{
		`function measureTerminalGeometry()`, `context.measureText("MMMMMMMMMM").width / 10`,
		`function requestTerminalGeometryUpdate()`, `type: "terminal_resize", columns: geometry.columns, rows: geometry.rows`,
		`function subscribeTerminalResizeReceipts()`, `type: "terminal_receipts"`, `case "terminal_receipts_enabled":`,
		`state.terminalReceiptNegotiating && payload.errorCode === "invalid_terminal_request"`,
		`case "terminal_resized":`, `api.expireResize(pending)`, `被控端未回执`, `被控端版本不提供回执`,
		`function setTerminalFocused(focused)`, `event.key === "Escape" && state.terminalFocused`, `event.stopImmediatePropagation()`,
		`}, true);`,
		`new ResizeObserver(scheduleTerminalGeometryUpdate).observe(elements.terminalOutput)`,
		`queueTerminalPayload({ type: "terminal_open", columns: geometry.columns, rows: geometry.rows })`,
		`state.terminalGeometry = terminalGeometryAPI()?.acceptResume(state.terminalGeometry)`,
		`resetTerminalGeometry()`,
		`!["type", "reason", "exitCode"].includes(key)`,
		`payload.reason !== "exited"`, `payload.exitCode > 2147483647`, `退出码 ${payload.exitCode}`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("terminal geometry integration is missing %q", contract)
		}
	}
	if strings.Contains(app, `queueTerminalPayload({ type: "terminal_open", columns: 100, rows: 30 })`) {
		t.Fatal("terminal open still uses the legacy fixed geometry")
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the terminal geometry executable contract")
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	modulePath := filepath.Join(filepath.Dir(source), "static", "terminal_geometry.js")
	script := `
const api = require(process.argv[1]);
function check(value, message) { if (!value) throw new Error(message); }
const derived = api.derive({width:818,height:308,cellWidth:8,lineHeight:14.5,paddingX:18,paddingY:18});
check(derived.columns === 100 && derived.rows === 20, "layout derivation is wrong");
check(Object.isFrozen(derived), "derived geometry is mutable");
const minimum = api.derive({width:1,height:1,cellWidth:20,lineHeight:20,paddingX:0,paddingY:0});
const maximum = api.derive({width:99999,height:99999,cellWidth:1,lineHeight:1,paddingX:0,paddingY:0});
check(minimum.columns === 20 && minimum.rows === 5, "minimum geometry was not clamped");
check(maximum.columns === 400 && maximum.rows === 200, "maximum geometry was not clamped");
check(api.derive({width:818,height:308,cellWidth:8,lineHeight:14.5,paddingX:18,paddingY:18,deviceID:"secret"}) === null, "unknown measurement field was accepted");
check(api.derive({width:0,height:308,cellWidth:8,lineHeight:14.5,paddingX:18,paddingY:18}) === null, "hidden geometry was accepted");

const closed = api.createTracker();
check(api.validTracker(closed) && Object.isFrozen(closed) && closed.phase === "closed", "initial tracker is invalid");
const opening = api.requestOpen(closed, derived);
check(opening.phase === "opening" && api.acceptOpen(opening, {columns:99,rows:20}) === null, "mismatched open receipt was accepted");
const opened = api.acceptOpen(opening, derived);
check(opened.phase === "open" && api.sameGeometry(opened.applied, derived), "open receipt was not applied");
check(api.requestResize(opened, derived) === null, "unchanged layout requested a resize");
const requestedGeometry = {columns:120,rows:40};
const resizing = api.requestResize(opened, requestedGeometry);
check(resizing.phase === "resizing" && api.requestResize(resizing, {columns:121,rows:40}) === null, "in-flight resize was replaced");
check(api.acceptResize(resizing, {columns:119,rows:40}) === null, "mismatched resize receipt was accepted");
const resized = api.acceptResize(resizing, requestedGeometry);
check(resized.phase === "open" && resized.applied.columns === 120 && resized.applied.rows === 40, "resize receipt was not applied");
const timedOut = api.expireResize(api.requestResize(resized, {columns:100,rows:30}));
check(timedOut.phase === "open" && timedOut.applied.columns === 120, "unconfirmed resize overwrote confirmed geometry");

const resuming = api.requestResume(api.createTracker());
check(resuming.phase === "opening" && resuming.requested === null, "resume tracker is invalid");
const resumed = api.acceptResume(resuming);
check(resumed.phase === "open" && resumed.applied === null, "resume invented a confirmed geometry");
check(api.requestResize(resumed, api.fallback()).phase === "resizing", "resumed terminal did not request current layout");
check(!api.validTracker({...resized, sessionID:"secret"}), "identifier-bearing tracker was accepted");
`
	command := exec.Command(node, "-e", script, modulePath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("terminal geometry executable contract failed: %v\n%s", err, output)
	}
}
