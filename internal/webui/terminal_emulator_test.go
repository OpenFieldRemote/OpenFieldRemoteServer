package webui

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestTerminalEmulatorIsBoundedPureAndExecutable(t *testing.T) {
	payload, err := assets.ReadFile("static/terminal_emulator.js")
	if err != nil {
		t.Fatal(err)
	}
	module := string(payload)
	for _, forbidden := range []string{
		"fetch(", "WebSocket", "XMLHttpRequest", "EventSource", "localStorage", "sessionStorage", "indexedDB",
		"document.", "location.", "navigator.", "Date.", "Math.random", "crypto.", "setTimeout", "setInterval",
		"innerHTML", "outerHTML", "eval(", "Function(",
	} {
		if strings.Contains(module, forbidden) {
			t.Errorf("terminal emulator contains authority, persistence, execution, time, or DOM primitive %q", forbidden)
		}
	}
	for _, contract := range []string{
		"maxScrollbackRows = 1000", "maxControlBytes = 4096", "maxRepliesPerFeed = 8", "maxAutomaticReplies = 64",
		"maxSnapshotRuns = 8192", "maxCellTextLength = 32",
		"case 1049:", "case 2004:", `"\x1b[?1;2c"`,
		"characterWidth", "encodeKey", "encodePaste", "snapshot", "alternateActive",
	} {
		if !strings.Contains(module, contract) {
			t.Errorf("terminal emulator contract is missing %q", contract)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the terminal emulator executable contract")
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	modulePath := filepath.Join(filepath.Dir(source), "static", "terminal_emulator.js")
	script := `
const api = require(process.argv[1]);
function check(value, message) { if (!value) throw new Error(message); }
function text(snapshot, row) { return snapshot.lines[row].map(run => run.text).join(""); }
const terminal = api.create(20, 5);
check(terminal && Object.isFrozen(terminal), "terminal API is not frozen");
check(api.create(19, 5) === null && api.create(20, 201) === null, "invalid geometry was accepted");
check(terminal.feed("hello\r\nworld").length === 0, "plain output generated a reply");
let snapshot = terminal.snapshot();
check(Object.isFrozen(snapshot) && Object.isFrozen(snapshot.lines) && Object.isFrozen(snapshot.lines[0][0].attributes), "snapshot is mutable");
check(text(snapshot, 0).startsWith("hello") && text(snapshot, 1).startsWith("world"), "CR/LF rendering failed");

check(terminal.feed("\x1b[3").length === 0, "partial CSI replied");
terminal.feed("1;1mRED\x1b[0m\x1b[2;1HWIDE界e\u0301");
snapshot = terminal.snapshot();
check(snapshot.lines[1].some(run => run.attributes.fg === "index:1" && run.attributes.bold), "split SGR was not applied");
check(text(snapshot, 1).includes("WIDE界é"), "wide or combining text was lost");
check(api.characterWidth("界") === 2 && api.characterWidth("\u0301") === 0, "cell width contract failed");
const wideCursor = api.create(20, 5);
wideCursor.feed("界\x1b[1;2H");
const wideCursorSnapshot = wideCursor.snapshot();
check(text(wideCursorSnapshot, 0).startsWith("界") && wideCursorSnapshot.lines[0].filter(run => run.cursor).length === 1, "cursor on a wide continuation cell disappeared");

terminal.feed("\x1b[2J\x1b[Hone\x1b[2;1Htwo\x1b[1;2H\x1b[P");
snapshot = terminal.snapshot();
check(text(snapshot, 0).startsWith("oe") && text(snapshot, 1).startsWith("two"), "cursor/delete/erase sequence failed");
terminal.feed("\x1b[?1049hALT\x1b[?25l\x1b[?1h\x1b[?2004h");
snapshot = terminal.snapshot();
check(snapshot.alternate && !snapshot.cursor.visible && snapshot.modes.applicationCursor && snapshot.modes.bracketedPaste, "alternate screen modes failed");
check(text(snapshot, 0).startsWith("ALT"), "alternate screen text failed");
terminal.feed("\x1b]52;c;ATTACK\x07\x1b]8;;https://example.invalid\x1b\\SAFE\x1b]8;;\x1b\\");
snapshot = terminal.snapshot();
check(text(snapshot, 0).startsWith("ALTSAFE") && !text(snapshot, 0).includes("ATTACK") && !text(snapshot, 0).includes("https"), "OSC content escaped into the screen");
terminal.feed("\x1bPmalicious-device-control\x1b\\VISIBLE");
check(text(terminal.snapshot(), 0).startsWith("ALTSAFEVISIBLE"), "DCS was not bounded and ignored");
terminal.feed("\x1b[?1049l");
snapshot = terminal.snapshot();
check(!snapshot.alternate && text(snapshot, 0).startsWith("oe"), "primary screen was not restored");

const replies = terminal.feed("\x1b[c\x1b[5n\x1b[6n".repeat(4));
check(replies.length === 8 && replies[0] === "\x1b[?1;2c" && replies[1] === "\x1b[0n" && /^\x1b\[[1-5];[1-9][0-9]*R$/.test(replies[2]), "DA/DSR allowlist or reply bound failed");
const replyBoundTerminal = api.create(20, 5);
let replyCount = 0;
for (let index = 0; index < 20; index += 1) replyCount += replyBoundTerminal.feed("\x1b[6n".repeat(16)).length;
check(replyCount === api.maxAutomaticReplies && replyBoundTerminal.feed("\x1b[6n").length === 0, "terminal-lifetime reply budget failed");
check(terminal.resize(40, 10) && !terminal.resize(401, 10), "resize bounds failed");
snapshot = terminal.snapshot();
check(snapshot.columns === 40 && snapshot.rows === 10 && snapshot.lines.length === 10, "screen resize failed");

terminal.reset();
for (let index = 0; index < 1100; index += 1) terminal.feed("line\r\n");
check(terminal.snapshot().scrollbackRows === api.maxScrollbackRows, "scrollback was not bounded");

const styled = api.create(400, 200);
const styledOutput = ("\x1b[31mX\x1b[32mY").repeat(5000);
for (let offset = 0; offset < styledOutput.length; offset += 60000) styled.feed(styledOutput.slice(offset, offset + 60000));
check(styled.snapshot().lines.reduce((total, line) => total + line.length, 0) <= api.maxSnapshotRuns, "snapshot style runs were not bounded");
const combining = api.create(20, 5);
combining.feed("x" + "\u0301".repeat(100));
check(text(combining.snapshot(), 0).length <= api.maxCellTextLength + 19, "combining marks grew a cell without bound");

const normalModes = {applicationCursor:false, bracketedPaste:false};
const appModes = {applicationCursor:true, bracketedPaste:true};
check(api.encodeKey({key:"ArrowUp",ctrl:false,alt:false,shift:false,meta:false}, normalModes) === "\x1b[A", "normal cursor key failed");
check(api.encodeKey({key:"ArrowUp",ctrl:false,alt:false,shift:false,meta:false}, appModes) === "\x1bOA", "application cursor key failed");
check(api.encodeKey({key:"c",ctrl:true,alt:false,shift:false,meta:false}, appModes) === "\x03", "control key failed");
check(api.encodeKey({key:"x",ctrl:false,alt:true,shift:false,meta:false}, appModes) === "\x1bx", "alt key failed");
check(api.encodeKey({key:"x",ctrl:false,alt:false,shift:false,meta:true}, appModes) === "", "platform shortcut was captured");
check(api.encodeKey({key:"x",ctrl:false,alt:false,shift:false,meta:false,sessionID:"secret"}, appModes) === null, "unknown key field was accepted");
check(api.encodePaste("a\r\nb", appModes) === "\x1b[200~a\nb\x1b[201~", "bracketed paste failed");
check(api.encodePaste("bad\x00paste", appModes) === null, "NUL paste was accepted");
`
	command := exec.Command(node, "-e", script, modulePath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("terminal emulator executable contract failed: %v\n%s", err, output)
	}
}

func TestTerminalEmulatorIntegrationIsExplicitTextOnlyAndRawInputBounded(t *testing.T) {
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
		`id="terminal-render-mode" type="button" aria-pressed="false"`,
		`<script src="/terminal_emulator.js" defer></script>`,
		`OSC 标题、超链接、剪贴板和未知设备控制不会执行`,
		`交互模式把 Escape 发送到远端并用 Shift+Escape 退出专注`,
		`当前交互基线不是完整全屏 TUI 或 xterm 兼容声明`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("terminal emulator markup is missing %q", contract)
		}
	}
	emulatorAt := strings.Index(index, `<script src="/terminal_emulator.js" defer></script>`)
	geometryAt := strings.Index(index, `<script src="/terminal_geometry.js" defer></script>`)
	appAt := strings.Index(index, `<script src="/app.js" defer></script>`)
	if emulatorAt < 0 || geometryAt < 0 || appAt < 0 || emulatorAt > appAt || geometryAt > appAt {
		t.Fatal("terminal modules must load before the application")
	}
	for _, contract := range []string{
		`.terminal-card.is-interactive #terminal-output { white-space: pre;`,
		`.terminal-card .terminal-row { display: block;`,
		`.terminal-card .terminal-cursor { color: #07110c !important;`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("terminal emulator styling is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`function terminalEmulatorAPI()`, `function renderTerminalOutput()`,
		`document.createElement("span")`, `span.textContent = run.text`, `elements.terminalOutput.replaceChildren(fragment)`,
		`function feedTerminalEmulator(text)`, `state.terminalEmulator.feed(text)`, `for (const reply of replies) sendTerminalRawText(reply)`,
		`function handleTerminalInteractiveKey(event, directPrintable)`, `terminalEmulatorAPI()?.encodeKey({`,
		`event.ctrlKey && event.shiftKey`, `function pasteTerminalInteractive(event)`, `.encodePaste(value, terminalEmulatorModes())`,
		`addEventListener("compositionstart"`, `addEventListener("compositionend"`,
		`state.terminalInteractive && !event.shiftKey && elements.terminalCard.contains(event.target)`,
		`resizeTerminalEmulator(geometry)`, `state.terminalEmulator?.reset()`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("terminal emulator integration is missing %q", contract)
		}
	}
	feedAt := strings.Index(app, "feedTerminalEmulator(text);")
	if feedAt < 0 {
		t.Fatal("authenticated output does not feed the terminal emulator")
	}
	lineFallbackAt := strings.Index(app[feedAt:], `.replace(/\x1b\]`)
	if lineFallbackAt < 0 {
		t.Fatal("authenticated output must feed the emulator while retaining the line-oriented fallback")
	}
	if strings.Contains(app[appIndex(app, "function renderTerminalOutput()", t):appIndex(app, "function scheduleTerminalRender()", t)], "innerHTML") {
		t.Fatal("terminal renderer must not use HTML parsing")
	}
}

func appIndex(source, needle string, t *testing.T) int {
	t.Helper()
	index := strings.Index(source, needle)
	if index < 0 {
		t.Fatalf("cannot find %q", needle)
	}
	return index
}
