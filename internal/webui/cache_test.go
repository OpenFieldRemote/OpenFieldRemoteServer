package webui

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestEmbeddedRoutes(t *testing.T) {
	h := Handler()
	for _, paths := range [][]string{
		{"/", "/login", "/login/code", "/devices", "/devices/sample", "/assist", "/session/sample", "/account", "/account/email", "/account/sessions", "/history", "/download", "/invite/sample"},
		{"/admin/", "/admin", "/admin/setup", "/admin/setup/check", "/admin/members", "/admin/members/invite", "/admin/members/sample", "/admin/devices", "/admin/devices/sample", "/admin/sessions", "/admin/logs", "/admin/network", "/admin/security", "/admin/clients", "/admin/maintenance", "/admin/about"},
	} {
		var expected string
		for _, p := range paths {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
			if p == paths[0] {
				expected = rec.Body.String()
			}
			if rec.Code != 200 || rec.Body.String() != expected || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") || rec.Header().Get("Cache-Control") != "no-cache" || rec.Header().Get("ETag") == "" {
				t.Errorf("missing or unexpected page for %s", p)
			}
		}
		if !regexp.MustCompile(`src="/(?:admin/admin|app)\.js\?v=[a-f0-9]{64}"`).MatchString(expected) {
			t.Errorf("missing versioned script for %s", paths[0])
		}
	}
	for _, p := range []string{"/admin/missing.js", "/devices/foo/bar", "/api/v1/missing", "/service-worker.js"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("unexpected route %s", p)
		}
	}
}

func TestEmbeddedGzipCache(t *testing.T) {
	h := Handler()
	get := func(method, p, encoding, tag string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(method, p, nil)
		r.Header.Set("Accept-Encoding", encoding)
		r.Header.Set("If-None-Match", tag)
		h.ServeHTTP(rec, r)
		return rec
	}
	for _, p := range []string{"/app.js", "/styles.css", "/admin/admin.js", "/admin/admin.css"} {
		raw := get("GET", p, "*;q=1, gzip;q=0", "")
		if raw.Code != 200 || raw.Header().Get("Content-Encoding") != "" || raw.Header().Get("ETag") == "" {
			t.Fatalf("missing raw %s", p)
		}
		url := p + "?v=" + represent(raw.Body.Bytes()).hash
		compressed := get("GET", url, "br, Gzip; q=0.9", "")
		headers := compressed.Header()
		if compressed.Code != 200 || headers.Get("Content-Encoding") != "gzip" || headers.Get("Cache-Control") != "public, max-age=31536000, immutable" || headers.Get("Vary") != "Accept-Encoding" || headers.Get("ETag") == raw.Header().Get("ETag") || compressed.Body.Len() >= raw.Body.Len() {
			t.Fatalf("unexpected compressed %s headers %v", p, headers)
		}
		t.Logf("%s %d -> %d bytes", p, raw.Body.Len(), compressed.Body.Len())
		reader, err := gzip.NewReader(compressed.Body)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := io.ReadAll(reader)
		reader.Close()
		if err != nil || !bytes.Equal(decoded, raw.Body.Bytes()) {
			t.Fatalf("corrupt gzip %s", p)
		}
		if rec := get("GET", url, "gzip", headers.Get("ETag")); rec.Code != 304 || rec.Body.Len() != 0 {
			t.Errorf("cache miss for %s", p)
		}
		if rec := get("HEAD", p+"?v=wrong", "gzip", ""); rec.Header().Get("Cache-Control") != "no-cache" || rec.Body.Len() != 0 {
			t.Errorf("unexpected stale version caching for %s", p)
		}
	}
}
