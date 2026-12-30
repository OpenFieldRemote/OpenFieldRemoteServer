package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/proxytrust"
)

func TestUntrustedPeerCannotSpoofForwardedHTTPSLogin(t *testing.T) {
	resolver, err := proxytrust.Parse("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	manager := &fakeIdentity{enabled: true, token: "token"}
	handler := trustedProxyMiddleware(resolver, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loginLocalAdmin(w, r, manager)
	}))
	request := httptest.NewRequest(http.MethodPost, "http://remote.example/api/v1/auth/login", strings.NewReader(`{"password":"correct horse battery staple"}`))
	request.RemoteAddr = "203.0.113.8:42000"
	request.Header.Set("Origin", "http://remote.example")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-For", "198.51.100.20")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUpgradeRequired || manager.authCalls != 0 {
		t.Fatalf("status=%d authCalls=%d", recorder.Code, manager.authCalls)
	}
}

func TestTrustedProxyProvidesHTTPSAndEffectiveClientIP(t *testing.T) {
	resolver, err := proxytrust.Parse("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	manager := &fakeIdentity{enabled: true, token: "token"}
	handler := trustedProxyMiddleware(resolver, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loginLocalAdmin(w, r, manager)
	}))
	request := httptest.NewRequest(http.MethodPost, "http://remote.example/api/v1/auth/login", strings.NewReader(`{"password":"correct horse battery staple","clientName":"Proxy browser"}`))
	request.RemoteAddr = "10.1.2.3:42000"
	request.Host = "remote.example"
	request.Header.Set("Origin", "https://remote.example")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-For", "203.0.113.99, 198.51.100.20")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || manager.authCalls != 1 || manager.authRemoteAddr != "198.51.100.20" {
		t.Fatalf("status=%d calls=%d remote=%q body=%s", recorder.Code, manager.authCalls, manager.authRemoteAddr, recorder.Body.String())
	}
	cookies := recorder.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure {
		t.Fatalf("cookies=%+v", cookies)
	}
}

func TestTrustedProxyRejectsAmbiguousProtoAndLosesLoopbackBypass(t *testing.T) {
	for _, test := range []struct {
		name       string
		resolver   string
		remoteAddr string
		proto      string
		forwarded  string
	}{
		{name: "ambiguous proto", resolver: "10.0.0.0/8", remoteAddr: "10.1.2.3:42000", proto: "https,http", forwarded: "198.51.100.20"},
		{name: "trusted loopback proxy", resolver: "127.0.0.1", remoteAddr: "127.0.0.1:42000"},
	} {
		t.Run(test.name, func(t *testing.T) {
			resolver, err := proxytrust.Parse(test.resolver)
			if err != nil {
				t.Fatal(err)
			}
			manager := &fakeIdentity{enabled: true, token: "token"}
			handler := trustedProxyMiddleware(resolver, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				loginLocalAdmin(w, r, manager)
			}))
			request := httptest.NewRequest(http.MethodPost, "http://remote.example/api/v1/auth/login", strings.NewReader(`{"password":"correct horse battery staple"}`))
			request.RemoteAddr = test.remoteAddr
			request.Header.Set("Origin", "http://remote.example")
			if test.proto != "" {
				request.Header.Set("X-Forwarded-Proto", test.proto)
			}
			if test.forwarded != "" {
				request.Header.Set("X-Forwarded-For", test.forwarded)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusUpgradeRequired || manager.authCalls != 0 {
				t.Fatalf("status=%d calls=%d", recorder.Code, manager.authCalls)
			}
		})
	}
}

func TestSameOriginIncludesExternalScheme(t *testing.T) {
	httpsRequest := httptest.NewRequest(http.MethodPost, "https://remote.example/api", nil)
	httpsRequest.Header.Set("Origin", "http://remote.example")
	if sameOrigin(httpsRequest) {
		t.Fatal("cross-scheme HTTP origin was accepted for HTTPS request")
	}

	resolver, _ := proxytrust.Parse("10.0.0.0/8")
	handler := trustedProxyMiddleware(resolver, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !sameOrigin(r) {
			http.Error(w, "origin denied", http.StatusForbidden)
			return
		}
		writeJSON(w, http.StatusOK, proxyConfig(r))
	}))
	request := httptest.NewRequest(http.MethodGet, "http://remote.example/api/v1/config", nil)
	request.RemoteAddr = "10.1.2.3:42000"
	request.Header.Set("Origin", "https://remote.example")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-For", "198.51.100.20")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"secureSource":"forwarded"`) ||
		!strings.Contains(recorder.Body.String(), `"clientIpSource":"forwarded"`) || strings.Contains(recorder.Body.String(), "198.51.100.20") {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestHSTSRequiresDirectTLSOrTrustedForwardedHTTPS(t *testing.T) {
	tests := []struct {
		name       string
		resolver   string
		remoteAddr string
		tls        bool
		proto      string
		wantHSTS   bool
	}{
		{name: "direct TLS", remoteAddr: "203.0.113.8:42000", tls: true, wantHSTS: true},
		{name: "trusted forwarded HTTPS", resolver: "10.0.0.0/8", remoteAddr: "10.1.2.3:42000", proto: "https", wantHSTS: true},
		{name: "plain backend", resolver: "10.0.0.0/8", remoteAddr: "10.1.2.3:42000"},
		{name: "untrusted spoof", resolver: "10.0.0.0/8", remoteAddr: "203.0.113.8:42000", proto: "https"},
		{name: "ambiguous trusted proto", resolver: "10.0.0.0/8", remoteAddr: "10.1.2.3:42000", proto: "https,http"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resolver, err := proxytrust.Parse(test.resolver)
			if err != nil {
				t.Fatal(err)
			}
			handler := trustedProxyMiddleware(resolver, securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})))
			target := "http://remote.example/healthz"
			if test.tls {
				target = "https://remote.example/healthz"
			}
			request := httptest.NewRequest(http.MethodGet, target, nil)
			request.RemoteAddr = test.remoteAddr
			if test.proto != "" {
				request.Header.Set("X-Forwarded-Proto", test.proto)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			got := recorder.Header().Get("Strict-Transport-Security")
			if test.wantHSTS && got != "max-age=31536000" || !test.wantHSTS && got != "" {
				t.Fatalf("HSTS=%q want=%t", got, test.wantHSTS)
			}
		})
	}
}
