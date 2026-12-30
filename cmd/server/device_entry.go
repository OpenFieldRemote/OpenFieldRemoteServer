package main

import (
	"net"
	"net/http"
	"strings"
)

// deviceEntryMiddleware keeps one host name for devices: the API, the
// WebSockets, the health check and the admin console work there, and a browser
// opening anything else is sent to the website. An empty host or website disables it.
func deviceEntryMiddleware(host, website string, next http.Handler) http.Handler {
	host = strings.ToLower(strings.TrimSpace(host))
	website = strings.TrimSpace(website)
	if host == "" || website == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.Host
		if h, _, err := net.SplitHostPort(name); err == nil {
			name = h
		}
		if strings.ToLower(name) != host || deviceEntryPath(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, website, http.StatusFound)
	})
}

func deviceEntryPath(path string) bool {
	return path == "/healthz" || path == "/admin" || strings.HasPrefix(path, "/admin/") || path == "/openfield-logo.svg" || strings.HasPrefix(path, "/api/") ||
		strings.HasPrefix(path, "/ws/") || strings.HasPrefix(path, "/.well-known/")
}
