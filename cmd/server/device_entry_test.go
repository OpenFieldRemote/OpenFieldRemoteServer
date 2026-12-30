package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDeviceEntryRedirectsBrowsersOnly(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	const website = "https://www.example.test/"
	h := deviceEntryMiddleware("go.example.test", website, next)
	for _, tc := range []struct {
		host, path string
		redirect   bool
	}{
		{"go.example.test", "/", true},
		{"GO.example.test:443", "/a/ABCD2345", true},
		{"go.example.test", "/administrator", true},
		{"go.example.test", "/devices", true},
		{"go.example.test", "/admin/", false},
		{"go.example.test", "/admin/admin.js", false},
		{"go.example.test", "/openfield-logo.svg", false},
		{"go.example.test", "/apiary", true},
		{"go.example.test", "/api/v1/server-info", false},
		{"go.example.test", "/ws/agent", false},
		{"go.example.test", "/healthz", false},
		{"other.example.test", "/", false},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "https://"+tc.host+tc.path, nil))
		if got := w.Code == http.StatusFound && w.Header().Get("Location") == website; got != tc.redirect || (!got && w.Code != http.StatusTeapot) {
			t.Errorf("%s%s: status %d, location %q", tc.host, tc.path, w.Code, w.Header().Get("Location"))
		}
	}
	w := httptest.NewRecorder()
	deviceEntryMiddleware("", website, next).ServeHTTP(w, httptest.NewRequest("GET", "https://go.example.test/", nil))
	if w.Code != http.StatusTeapot {
		t.Error("redirect must be opt-in")
	}
}
