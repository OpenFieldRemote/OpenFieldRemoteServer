package main

import (
	"context"
	"net/http"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/proxytrust"
)

type requestNetworkContextKey struct{}

type proxyPublicConfiguration struct {
	Configured           bool   `json:"configured"`
	TrustedRanges        int    `json:"trustedRanges"`
	DirectPeerTrusted    bool   `json:"directPeerTrusted"`
	SecureSource         string `json:"secureSource"`
	LocalBypass          bool   `json:"localBypass"`
	ClientIPSource       string `json:"clientIpSource"`
	ForwardedProtoStatus string `json:"forwardedProtoStatus"`
	ForwardedForStatus   string `json:"forwardedForStatus"`
}

func trustedProxyMiddleware(resolver proxytrust.Resolver, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := resolver.Resolve(r)
		ctx := context.WithValue(r.Context(), requestNetworkContextKey{}, info)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func requestNetworkInfo(r *http.Request) proxytrust.RequestInfo {
	if info, ok := r.Context().Value(requestNetworkContextKey{}).(proxytrust.RequestInfo); ok {
		return info
	}
	// Handlers invoked directly in tests or embeddings use the secure default:
	// TLS and the direct peer are visible, forwarded headers are not trusted.
	return (proxytrust.Resolver{}).Resolve(r)
}

func proxyConfig(r *http.Request) proxyPublicConfiguration {
	info := requestNetworkInfo(r)
	return proxyPublicConfiguration{
		Configured: info.Configured, TrustedRanges: info.TrustedRanges, DirectPeerTrusted: info.DirectPeerTrusted,
		SecureSource: info.SecureSource, LocalBypass: info.LocalBypass, ClientIPSource: info.ClientIPSource,
		ForwardedProtoStatus: info.ForwardedProtoStatus, ForwardedForStatus: info.ForwardedForStatus,
	}
}

func secureRequest(r *http.Request) bool { return requestNetworkInfo(r).Secure }

func localRequest(r *http.Request) bool { return requestNetworkInfo(r).LocalBypass }

func requestRemoteIP(r *http.Request) string { return requestNetworkInfo(r).ClientIP }
