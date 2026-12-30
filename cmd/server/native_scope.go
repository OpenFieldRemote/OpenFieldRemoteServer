package main

import (
	"context"
	"errors"
	"net/http"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/nativeauthscope"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
)

type nativeScopeContextKey struct{}

type nativeScopeAuditFunc func(r *http.Request, operation, outcome, reason string)

func nativeOperationScopeMiddleware(manager consoleIdentity, scopes *nativeauthscope.Store, audit nativeScopeAuditFunc, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if manager == nil || scopes == nil || !manager.Enabled() {
			next.ServeHTTP(w, r)
			return
		}
		cookie, err := r.Cookie(sessionCookieName)
		if err != nil || cookie.Value == "" {
			next.ServeHTTP(w, r)
			return
		}
		scope, scoped, lookupErr := scopes.Lookup(cookie.Value)
		if !scoped {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if errors.Is(lookupErr, nativeauthscope.ErrExpired) {
			manager.Revoke(cookie.Value)
			if audit != nil {
				audit(r, scope.Operation, "denied", "expired")
			}
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error": "native operation scope expired", "code": "native_operation_scope_expired",
			})
			return
		}
		requested := r.Header.Get(nativeauthscope.Header)
		reason := ""
		switch {
		case lookupErr != nil:
			reason = "lookup"
		case requested == "" || requested != scope.Operation:
			reason = "operation_header"
		case requestRemoteIP(r) != scope.Source:
			reason = "source"
		case !nativeauthscope.AllowsHTTPRequest(scope.Operation, r.Method, r.URL.Path):
			reason = "route"
		}
		if reason != "" {
			if audit != nil {
				audit(r, scope.Operation, "denied", reason)
			}
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "native operation scope denied", "code": "native_operation_scope_denied",
			})
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), nativeScopeContextKey{}, scope))
		next.ServeHTTP(w, r)
	})
}

func nativeOperationScope(r *http.Request) (nativeauthscope.Scope, bool) {
	if r == nil {
		return nativeauthscope.Scope{}, false
	}
	scope, ok := r.Context().Value(nativeScopeContextKey{}).(nativeauthscope.Scope)
	return scope, ok
}

func nativeViewerRequestAllowed(r *http.Request, request relay.AccountViewerRequest) bool {
	scope, scoped := nativeOperationScope(r)
	return !scoped || scope.Intent.DeviceID == request.DeviceID &&
		nativeauthscope.AllowsViewerRequest(scope.Operation, request.Mode, request.Capabilities)
}
