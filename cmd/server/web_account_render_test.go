package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/webui"
)

func TestHostedAccountPagesUseEmbeddedAssets(t *testing.T) {
	handler := securityHeaders(webui.Handler())
	render := func(path string) string {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://fixture.example.org"+path, nil))
		csp := w.Header().Get("Content-Security-Policy")
		if w.Code != 200 || !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
			t.Fatalf("unexpected response for %s: %d", path, w.Code)
		}
		return w.Body.String()
	}
	for _, path := range []string{"/account", "/account/email", "/account/sessions", "/history", "/download"} {
		html := render(path)
		if !strings.Contains(html, `src="/web_account.js?v=`) || !strings.Contains(html, `href="/web_account.css?v=`) || strings.Contains(html, "<script>") {
			t.Errorf("%s missing account entry point or contains inline code", path)
		}
	}
	script := render("/web_account.js")
	for _, required := range []string{"profile()", "verifyMailbox(", "loginInventory()", "historyPage()", "download()", "/api/v1/clients/qr", "current", "email", "logins", "history?days=", "escape(event.device)", "escape(item.name", "updateUser("} {
		if !strings.Contains(script, required) {
			t.Errorf("missing account rendering or API binding %q", required)
		}
	}
}
