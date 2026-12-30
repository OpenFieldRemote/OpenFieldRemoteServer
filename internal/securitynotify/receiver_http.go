package securitynotify

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	ReceiverPath       = "/v1/security-events"
	ReceiverHealthPath = "/healthz"
	receiverMaxActive  = 8
	receiverMaxHeaders = 16 << 10
)

type HTTPReceiver struct {
	store       *ReceiverStore
	tokenDigest [sha256.Size]byte
	tokenLength int
	active      chan struct{}
}

func NewHTTPReceiver(store *ReceiverStore, tokenFile string) (*HTTPReceiver, error) {
	if store == nil {
		return nil, errors.New("security event receiver store is required")
	}
	token, err := readToken(tokenFile)
	if err != nil {
		return nil, err
	}
	return &HTTPReceiver{
		store: store, tokenDigest: sha256.Sum256([]byte(token)), tokenLength: len(token),
		active: make(chan struct{}, receiverMaxActive),
	}, nil
}

func (r *HTTPReceiver) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("X-Content-Type-Options", "nosniff")
	response.Header().Set("Referrer-Policy", "no-referrer")
	if request.URL.RawQuery != "" || request.URL.RawPath != "" || request.URL.ForceQuery {
		writeReceiverProblem(response, http.StatusBadRequest, "invalid_request")
		return
	}
	switch request.URL.Path {
	case ReceiverHealthPath:
		if request.Method != http.MethodGet {
			response.Header().Set("Allow", http.MethodGet)
			writeReceiverProblem(response, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		if _, err := r.store.State(request.Context()); err != nil {
			writeReceiverProblem(response, http.StatusServiceUnavailable, "storage_unavailable")
			return
		}
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(map[string]any{"status": "ok", "version": ReceiverStateVersion})
		return
	case ReceiverPath:
		r.serveBatch(response, request)
		return
	default:
		writeReceiverProblem(response, http.StatusNotFound, "not_found")
	}
}

func (r *HTTPReceiver) serveBatch(response http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		response.Header().Set("Allow", http.MethodPost)
		writeReceiverProblem(response, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	authorization, singleAuthorization := receiverHeader(request, "Authorization")
	if !singleAuthorization || !authorizedToken(authorization, r.tokenLength, r.tokenDigest) {
		response.Header().Set("WWW-Authenticate", `Bearer realm="openfield-security-events"`)
		writeReceiverProblem(response, http.StatusUnauthorized, "unauthorized")
		return
	}
	contentType, singleContentType := receiverHeader(request, "Content-Type")
	contentDigest, singleContentDigest := receiverHeader(request, "Content-Digest")
	idempotencyKey, singleIdempotencyKey := receiverHeader(request, "Idempotency-Key")
	if !singleContentType || contentType != ContentType || !singleContentDigest || contentDigest == "" ||
		!singleIdempotencyKey || !validBatchID(idempotencyKey) || len(request.Header.Values("Content-Encoding")) != 0 ||
		request.ContentLength == 0 || request.ContentLength > maxRequestBytes {
		writeReceiverProblem(response, http.StatusBadRequest, "invalid_request")
		return
	}
	select {
	case r.active <- struct{}{}:
		defer func() { <-r.active }()
	default:
		writeReceiverProblem(response, http.StatusServiceUnavailable, "receiver_busy")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(response, request.Body, maxRequestBytes))
	if err != nil || len(body) == 0 {
		writeReceiverProblem(response, http.StatusBadRequest, "invalid_request")
		return
	}
	_, _, err = r.store.Accept(request.Context(), body, contentDigest, idempotencyKey)
	switch {
	case err == nil:
		response.WriteHeader(http.StatusNoContent)
	case errors.Is(err, ErrReceiverInvalid):
		writeReceiverProblem(response, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, ErrReceiverConflict):
		writeReceiverProblem(response, http.StatusConflict, "batch_conflict")
	default:
		writeReceiverProblem(response, http.StatusServiceUnavailable, "storage_unavailable")
	}
}

func receiverHeader(request *http.Request, name string) (string, bool) {
	if request == nil {
		return "", false
	}
	values := request.Header.Values(name)
	returnValue := ""
	if len(values) == 1 {
		returnValue = values[0]
	}
	return returnValue, len(values) == 1
}

func authorizedToken(value string, tokenLength int, tokenDigest [sha256.Size]byte) bool {
	const prefix = "Bearer "
	if len(value) != len(prefix)+tokenLength || !strings.HasPrefix(value, prefix) {
		return false
	}
	digest := sha256.Sum256([]byte(strings.TrimPrefix(value, prefix)))
	return subtle.ConstantTimeCompare(digest[:], tokenDigest[:]) == 1
}

func writeReceiverProblem(response http.ResponseWriter, status int, code string) {
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(map[string]string{"code": code})
}

func ReceiverHTTPServer(address string, handler http.Handler, certificate tls.Certificate) *http.Server {
	return &http.Server{
		Addr: address, Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: receiverMaxHeaders,
		TLSConfig:      &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}},
	}
}
