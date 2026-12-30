package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
)

func TestFixedAccessEndpoint(t *testing.T) {
	handler := fixedAccessHandler(relay.New(""))
	for _, tc := range []struct {
		body, origin string
		status       int
	}{
		{`{"deviceId":"sample-device","password":"unexpected"}`, "", http.StatusBadRequest},
		{`{"deviceId":"../other"}`, "", http.StatusBadRequest},
		{`{"deviceId":"sample-device"}`, "https://elsewhere.test", http.StatusForbidden},
		{`{"deviceId":"sample-device"}`, "", http.StatusConflict},
	} {
		r := httptest.NewRequest(http.MethodPost, "https://127.0.0.1/api/v1/assist/fixed", strings.NewReader(tc.body))
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.status || strings.Contains(w.Body.String(), "unexpected") {
			t.Fatalf("status %d, wanted %d", w.Code, tc.status)
		}
	}
}
