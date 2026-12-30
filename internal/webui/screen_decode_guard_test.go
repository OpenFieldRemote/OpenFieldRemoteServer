package webui

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestScreenDecodeGuardHasNoAmbientApplicationAuthority(t *testing.T) {
	payload, err := assets.ReadFile("static/screen_decode_guard.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(payload)
	for _, forbidden := range []string{
		"document", "fetch(", "WebSocket", "localStorage", "sessionStorage", "indexedDB", "crypto.subtle", "eval(", "Function(",
	} {
		if strings.Contains(source, forbidden) {
			t.Errorf("screen decode guard unexpectedly contains %q", forbidden)
		}
	}
	for _, contract := range []string{
		"decodeTimeoutMilliseconds = 2500", `frozenResult("timeout")`, `frozenResult("stale")`,
		"safely(dispose, value)", "safely(abandon)", "timeoutMilliseconds > 10000", "Object.freeze",
	} {
		if !strings.Contains(source, contract) {
			t.Errorf("screen decode guard is missing %q", contract)
		}
	}
}

func TestScreenDecodeGuardExecutableContract(t *testing.T) {
	if runtime.GOOS == "js" {
		t.Skip("Node is not available under js")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is not available")
	}
	modulePath, err := filepath.Abs("static/screen_decode_guard.js")
	if err != nil {
		t.Fatal(err)
	}
	script := `
const assert = require("node:assert/strict");
const guard = require(process.argv[1]);

(async () => {
  assert.equal(Object.isFrozen(guard), true);
  assert.equal(guard.decodeTimeoutMilliseconds, 2500);

  const value = { close() {} };
  const success = await guard.run(() => value);
  assert.equal(success.status, "success");
  assert.equal(success.value, value);
  assert.equal(Object.isFrozen(success), true);

  let staleDisposed = 0;
  const stale = await guard.run(() => value, { isCurrent: () => false, dispose: candidate => { assert.equal(candidate, value); staleDisposed++; } });
  assert.equal(stale.status, "stale");
  assert.equal(staleDisposed, 1);

  let timerCallback;
  let timerDelay = 0;
  let cleared = 0;
  let abandoned = 0;
  let timedOut = 0;
  let lateDisposed = 0;
  let resolveLate;
  const latePromise = new Promise(resolve => { resolveLate = resolve; });
  const pending = guard.run(() => latePromise, {
    setTimer: (callback, delay) => { timerCallback = callback; timerDelay = delay; return 17; },
    clearTimer: handle => { assert.equal(handle, 17); cleared++; },
    abandon: () => { abandoned++; },
    onTimeout: () => { timedOut++; },
    dispose: candidate => { assert.equal(candidate, value); lateDisposed++; },
  });
  await Promise.resolve();
  assert.equal(timerDelay, 2500);
  timerCallback();
  const timeout = await pending;
  assert.equal(timeout.status, "timeout");
  assert.equal(abandoned, 1);
  assert.equal(timedOut, 1);
  assert.equal(cleared, 1);
  resolveLate(value);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(lateDisposed, 1);
  timerCallback();
  assert.equal(abandoned, 1);
  assert.equal(timedOut, 1);

  const failure = new Error("decode failed");
  const rejected = await guard.run(() => { throw failure; });
  assert.equal(rejected.status, "error");
  assert.equal(rejected.error, failure);

  let currentCheckDisposed = 0;
  const currentFailure = new Error("lease check failed");
  const currentError = await guard.run(() => value, {
    isCurrent: () => { throw currentFailure; },
    dispose: () => { currentCheckDisposed++; },
  });
  assert.equal(currentError.status, "error");
  assert.equal(currentError.error, currentFailure);
  assert.equal(currentCheckDisposed, 1);

  await assert.rejects(() => guard.run(null), TypeError);
  await assert.rejects(() => guard.run(() => value, { timeoutMilliseconds: 0 }), RangeError);
  await assert.rejects(() => guard.run(() => value, { timeoutMilliseconds: 10001 }), RangeError);
})().catch(error => { console.error(error); process.exitCode = 1; });
`
	command := exec.Command(node, "-e", script, modulePath)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("screen decode guard executable contract failed: %v\n%s", err, output)
	}
}

func TestScreenDecodeGuardIsIntegratedBeforeViewerApplication(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	index, app := string(indexPayload), string(appPayload)
	guardIndex := strings.Index(index, `<script src="/screen_decode_guard.js" defer></script>`)
	appIndex := strings.Index(index, `<script src="/app.js" defer></script>`)
	if guardIndex < 0 || appIndex < 0 || guardIndex > appIndex {
		t.Fatal("screen decode guard is not loaded before app.js")
	}
	for _, contract := range []string{
		"screenDisplayLeaseIsCurrent", "window.OpenFieldScreenDecodeGuard", "guard.decodeTimeoutMilliseconds !== 2500",
		"isCurrent: () => screenDisplayLeaseIsCurrent(context, transportEpoch)", "dispose: disposeDecodedScreenFrame",
		"abandon: () => abandonDecode()", `image.src = ""`, "disposeDecodedScreenFrame(decoded)",
		`failSecureSession("screen_decode_timeout")`, "applyScreenFrame(frame, record.sequence, context, transportEpoch)",
		"playbackAlignment === false || !screenDisplayLeaseIsCurrent(context, transportEpoch)",
		`invalidateScreenDisplayLease(state.secure, "画面传输路径已切换")`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("screen decode integration contract is missing %q", contract)
		}
	}
	applyStart := strings.Index(app, "async function applyScreenFrame(frame, sequence, context, transportEpoch)")
	applyEnd := strings.Index(app[applyStart:], "\n\tfunction resetScreenBase(")
	if applyStart < 0 || applyEnd < 0 {
		t.Fatal("cannot isolate display-lease-protected Canvas application")
	}
	apply := app[applyStart : applyStart+applyEnd]
	decode := strings.Index(apply, "const decoded =")
	leaseAfterDecode := strings.Index(apply[decode:], "!screenDisplayLeaseIsCurrent(context, transportEpoch)")
	align := strings.Index(apply, "await alignAVVideoPlayback(")
	leaseAfterAlign := strings.Index(apply[align:], "!screenDisplayLeaseIsCurrent(context, transportEpoch)")
	draw := strings.Index(apply, "drawing.drawImage(")
	if decode < 0 || leaseAfterDecode < 0 || align <= decode || leaseAfterAlign < 0 || draw <= align+leaseAfterAlign {
		t.Fatal("display lease is not rechecked after decode and A/V wait before Canvas drawing")
	}
}
