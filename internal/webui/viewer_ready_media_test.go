package webui

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestViewerReadyMediaContractIsCapabilityBoundAndExecutable(t *testing.T) {
	modulePayload, err := assets.ReadFile("static/viewer_ready_media.js")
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
	module, index, app := string(modulePayload), string(indexPayload), string(appPayload)
	for _, forbidden := range []string{"fetch(", "WebSocket", "localStorage", "sessionStorage", "indexedDB", "document.", "location.", "navigator."} {
		if strings.Contains(module, forbidden) {
			t.Errorf("Viewer-ready media validator contains authority or persistence primitive %q", forbidden)
		}
	}
	moduleAt := strings.Index(index, `<script src="/viewer_ready_media.js" defer></script>`)
	appAt := strings.Index(index, `<script src="/app.js" defer></script>`)
	if moduleAt < 0 || appAt < 0 || moduleAt > appAt {
		t.Fatal("Viewer-ready media validator must load before app.js")
	}
	for _, contract := range []string{
		`globalThis.OpenFieldViewerReadyMedia?.resolve({`,
		`negotiationValid: validNegotiationID(negotiationID)`,
		`iceServerCount: iceSnapshot.servers.length`,
		`!Number.isSafeInteger(expiresAt) || !mediaPlan`,
		`state.sessionICEServers = mediaPlan.retainICE ? iceSnapshot.servers : []`,
		`state.rtcNegotiationID = mediaPlan.negotiationID`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("Viewer-ready media integration is missing %q", contract)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not available for the Viewer-ready media executable contract")
	}
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate test source")
	}
	modulePath := filepath.Join(filepath.Dir(source), "static", "viewer_ready_media.js")
	script := `
const api = require(process.argv[1]);
function check(value, message) { if (!value) throw new Error(message); }
function ready(overrides = {}) {
  return {
    capabilities: ["terminal"], negotiationID: "", negotiationValid: false,
    iceServerCount: 0, iceExpiresAt: 0, iceRenewAt: 0, ...overrides,
  };
}
const terminal = api.resolve(ready());
check(terminal && terminal.screen === false && terminal.retainICE === false && terminal.negotiationID === "", "terminal-only zero-media plan was rejected");
check(Object.isFrozen(terminal), "terminal-only media plan is mutable");
check(api.resolve(ready({capabilities: ["files"]})), "files-only zero-media plan was rejected");
check(api.resolve(ready({capabilities: ["ports"]})), "ports-only zero-media plan was rejected");
check(api.resolve(ready({capabilities: ["wake", "power"]})), "screen-free tool plan was rejected");
check(api.resolve(ready({negotiationID: "neg_0123456789abcdef", negotiationValid: true})) === null, "terminal-only negotiation identity was accepted");
check(api.resolve(ready({iceServerCount: 1})) === null, "terminal-only ICE server was accepted");
check(api.resolve(ready({iceExpiresAt: 100, iceRenewAt: 75})) === null, "terminal-only ICE schedule was accepted");

const screen = api.resolve(ready({capabilities: ["screen"], negotiationID: "neg_0123456789abcdef", negotiationValid: true}));
check(screen && screen.screen === true && screen.retainICE === true && screen.negotiationID === "neg_0123456789abcdef", "screen media plan was rejected");
check(api.resolve(ready({capabilities: ["screen", "terminal"], negotiationID: "neg_0123456789abcdef", negotiationValid: true, iceServerCount: 2, iceExpiresAt: 100, iceRenewAt: 75})), "screen plus terminal media plan was rejected");
check(api.resolve(ready({capabilities: ["screen"]})) === null, "screen session without negotiation identity was accepted");
check(api.resolve(ready({capabilities: ["terminal", "screen"], negotiationID: "neg_0123456789abcdef", negotiationValid: true})) === null, "noncanonical capabilities were accepted");
check(api.resolve({...ready(), unexpected: true}) === null, "unknown input field was accepted");
check(api.resolve(ready({iceServerCount: -1})) === null, "negative ICE count was accepted");
`
	command := exec.Command(node, "-e", script, modulePath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("Viewer-ready media executable contract failed: %v\n%s", err, output)
	}
}
