package webui

import (
	"strings"
	"testing"
)

func TestNativeAuthenticationHandoffIsExplicitExactAndDoesNotReceivePollAuthority(t *testing.T) {
	indexPayload, err := assets.ReadFile("static/index.html")
	if err != nil {
		t.Fatal(err)
	}
	appPayload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	intentPayload, err := assets.ReadFile("static/native_handoff_intent.js")
	if err != nil {
		t.Fatal(err)
	}
	stylesPayload, err := assets.ReadFile("static/styles.css")
	if err != nil {
		t.Fatal(err)
	}
	index, app, intent, styles := string(indexPayload), string(appPayload), string(intentPayload), string(stylesPayload)
	for _, contract := range []string{
		`id="native-handoff-gate" hidden`, `role="alertdialog" aria-modal="true"`, `id="native-handoff-account"`,
		`id="native-handoff-client"`, `id="native-handoff-operation"`, `id="native-handoff-recent"`,
		`id="native-handoff-device"`, `id="native-handoff-operand"`,
		`id="native-handoff-expiry"`, `id="native-handoff-approve"`, `id="native-handoff-deny"`,
		`系统不会自动批准`, `浏览器只收到公开请求 ID`,
	} {
		if !strings.Contains(index, contract) {
			t.Errorf("native authentication handoff markup is missing %q", contract)
		}
	}
	for _, contract := range []string{
		`const nativeHandoffIDPattern = /^[A-Za-z0-9_-]{22}$/u`,
		`Object.keys(payload).sort().join(",") !== "accountMatches,clientName,createdAt,expiresAt,handoffId,intent,intentDigest,operation,requireRecent,username"`,
		`globalThis.OpenFieldNativeHandoffIntent?.valid(operation, intent) === true`,
		`/^[A-Za-z0-9_-]{43}$/u.test(payload.intentDigest)`,
		`payload.expiresAt - payload.createdAt === 120`, `payload.accountMatches === (principalUsername.toLocaleLowerCase("en-US") === payload.username.toLocaleLowerCase("en-US"))`,
		`sessionStorage.setItem(nativeHandoffStorageKey, JSON.stringify({ id, capturedAt: Date.now() }))`,
		"history.replaceState(null, \"\", `${location.pathname}${location.search}`)",
		`if (!request || state.nativeHandoffStatus !== "review" || !request.accountMatches || request.requireRecent && !recentAuthenticationIsValid())`,
		`/approve`, `/deny`, `response.status !== 204`, `state.nativeHandoffReviewPaused = true`,
		`系统不会自动批准`, `await loadNativeHandoff()`,
		`!await globalThis.OpenFieldNativeHandoffIntent.verify(payload.operation, payload.intent, payload.intentDigest)`,
	} {
		if !strings.Contains(app, contract) {
			t.Errorf("native authentication handoff behavior is missing %q", contract)
		}
	}
	if !strings.Contains(intent, `subtle.digest("SHA-256", payload)`) || !strings.Contains(intent, `openfield-native-intent-v1\n${operation}\n`) {
		t.Error("native authentication handoff does not independently recompute the canonical intent digest")
	}
	if strings.Contains(app, "pollToken") {
		t.Error("Web UI must never receive or persist the native poll token")
	}
	for _, contract := range []string{
		`.native-handoff-gate { position: fixed;`, `.native-handoff-details { display: grid;`,
		`.native-handoff-status.is-danger`, `.native-handoff-actions { display: grid;`,
	} {
		if !strings.Contains(styles, contract) {
			t.Errorf("native authentication handoff style is missing %q", contract)
		}
	}
}

func TestNativeAuthenticationHandoffCannotAutoApproveDuringLoadOrReauthentication(t *testing.T) {
	payload, err := assets.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(payload)
	loadStart := strings.Index(app, "async function loadNativeHandoff()")
	loadEnd := strings.Index(app, "\n\tfunction nativeHandoffFailureMessage(")
	if loadStart < 0 || loadEnd <= loadStart {
		t.Fatal("cannot isolate native handoff loader")
	}
	loader := app[loadStart:loadEnd]
	for _, forbidden := range []string{"approveNativeHandoff(", `"/approve"`, "requestSubmit(", ".click("} {
		if strings.Contains(loader, forbidden) {
			t.Errorf("native handoff loader contains automatic approval primitive %q", forbidden)
		}
	}
	recentStart := strings.Index(app, "function renderRecentAuthentication()")
	recentEnd := strings.Index(app, "\n\tasync function loadRecentAuthentication()")
	if recentStart < 0 || recentEnd <= recentStart {
		t.Fatal("cannot isolate recent authentication renderer")
	}
	recent := app[recentStart:recentEnd]
	if strings.Contains(recent, "approveNativeHandoff(") || !strings.Contains(recent, "renderNativeHandoff()") {
		t.Error("recent authentication must only reopen the review surface, never approve the request")
	}
}
