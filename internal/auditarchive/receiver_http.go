package auditarchive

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

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/auditexport"
)

const (
	CheckpointReceiverPath       = "/v1/checkpoints"
	CheckpointReceiverHealthPath = "/healthz"
	ArchiveReplicaReceiverPath   = "/v1/archive-segments"
	ArchiveReplicaContentType    = "application/vnd.openfield.audit-archive-segment+json;version=1"
	checkpointReceiverMaxActive  = 8
	archiveReplicaMaxActive      = 2
	checkpointReceiverMaxHeaders = 16 << 10
)

// CheckpointReceiver exposes the narrow authenticated HTTP boundary for one
// CheckpointReceiverStore. It retains only a token digest and never returns
// receiver filesystem paths, trust keys, endpoint credentials, or envelope
// bytes in status/error responses.
type CheckpointReceiver struct {
	store              *CheckpointReceiverStore
	tokenDigest        [sha256.Size]byte
	tokenLength        int
	active             chan struct{}
	archive            *ArchiveReplicaStore
	archiveTokenDigest [sha256.Size]byte
	archiveTokenLength int
	archiveActive      chan struct{}
}

func NewCheckpointReceiver(store *CheckpointReceiverStore, tokenFile string) (*CheckpointReceiver, error) {
	if store == nil {
		return nil, errors.New("audit checkpoint receiver store is required")
	}
	token, err := readCheckpointToken(tokenFile)
	if err != nil {
		return nil, err
	}
	return &CheckpointReceiver{
		store: store, tokenDigest: sha256.Sum256([]byte(token)), tokenLength: len(token),
		active: make(chan struct{}, checkpointReceiverMaxActive), archiveActive: make(chan struct{}, archiveReplicaMaxActive),
	}, nil
}

// EnableArchiveReplica adds the sensitive full-segment endpoint with a
// separate bearer token. It must be called during startup before serving.
func (r *CheckpointReceiver) EnableArchiveReplica(store *ArchiveReplicaStore, tokenFile string) error {
	if r == nil || store == nil {
		return errors.New("audit archive replica store is required")
	}
	if r.archive != nil {
		return errors.New("audit archive replica endpoint is already configured")
	}
	token, err := readCheckpointToken(tokenFile)
	if err != nil {
		return err
	}
	r.archive = store
	r.archiveTokenDigest = sha256.Sum256([]byte(token))
	r.archiveTokenLength = len(token)
	return nil
}

func (r *CheckpointReceiver) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	response.Header().Set("X-Content-Type-Options", "nosniff")
	response.Header().Set("Referrer-Policy", "no-referrer")
	if request.URL.RawQuery != "" || request.URL.RawPath != "" || request.URL.ForceQuery {
		writeCheckpointReceiverProblem(response, http.StatusBadRequest, "invalid_request")
		return
	}
	switch request.URL.Path {
	case CheckpointReceiverHealthPath:
		if request.Method != http.MethodGet {
			response.Header().Set("Allow", http.MethodGet)
			writeCheckpointReceiverProblem(response, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(map[string]any{"status": "ok", "version": CheckpointReceiverStateVersion})
		return
	case CheckpointReceiverPath:
		r.serveCheckpoint(response, request)
		return
	case ArchiveReplicaReceiverPath:
		if r.archive == nil {
			writeCheckpointReceiverProblem(response, http.StatusNotFound, "not_found")
			return
		}
		r.serveArchiveReplica(response, request)
		return
	default:
		writeCheckpointReceiverProblem(response, http.StatusNotFound, "not_found")
		return
	}
}

func (r *CheckpointReceiver) serveCheckpoint(response http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		response.Header().Set("Allow", http.MethodPost)
		writeCheckpointReceiverProblem(response, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	authorization, hasSingleAuthorization := checkpointReceiverHeader(request, "Authorization")
	if !hasSingleAuthorization || !authorizedReceiverToken(authorization, r.tokenLength, r.tokenDigest) {
		response.Header().Set("WWW-Authenticate", `Bearer realm="openfield-audit-checkpoint"`)
		writeCheckpointReceiverProblem(response, http.StatusUnauthorized, "unauthorized")
		return
	}
	contentDigest, idempotencyKey, ok := checkpointReceiverRequestHeaders(request, CheckpointContentType, maxCheckpointRequestBytes)
	if !ok {
		writeCheckpointReceiverProblem(response, http.StatusBadRequest, "invalid_request")
		return
	}
	select {
	case r.active <- struct{}{}:
		defer func() { <-r.active }()
	default:
		writeCheckpointReceiverProblem(response, http.StatusServiceUnavailable, "receiver_busy")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(response, request.Body, maxCheckpointRequestBytes))
	if err != nil || len(body) == 0 {
		writeCheckpointReceiverProblem(response, http.StatusBadRequest, "invalid_request")
		return
	}
	_, _, err = r.store.Accept(body, contentDigest, idempotencyKey)
	switch {
	case err == nil:
		response.WriteHeader(http.StatusNoContent)
	case errors.Is(err, ErrCheckpointReceiverInvalid):
		writeCheckpointReceiverProblem(response, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, ErrCheckpointReceiverRejected), errors.Is(err, ErrCheckpointReceiverConflict):
		writeCheckpointReceiverProblem(response, http.StatusConflict, "checkpoint_rejected")
	default:
		writeCheckpointReceiverProblem(response, http.StatusServiceUnavailable, "storage_unavailable")
	}
}

func (r *CheckpointReceiver) serveArchiveReplica(response http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		response.Header().Set("Allow", http.MethodPost)
		writeCheckpointReceiverProblem(response, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	authorization, hasSingleAuthorization := checkpointReceiverHeader(request, "Authorization")
	if !hasSingleAuthorization || !authorizedReceiverToken(authorization, r.archiveTokenLength, r.archiveTokenDigest) {
		response.Header().Set("WWW-Authenticate", `Bearer realm="openfield-audit-archive-replica"`)
		writeCheckpointReceiverProblem(response, http.StatusUnauthorized, "unauthorized")
		return
	}
	contentDigest, idempotencyKey, ok := checkpointReceiverRequestHeaders(request, ArchiveReplicaContentType, auditexport.MaxBytes)
	if !ok {
		writeCheckpointReceiverProblem(response, http.StatusBadRequest, "invalid_request")
		return
	}
	select {
	case r.archiveActive <- struct{}{}:
		defer func() { <-r.archiveActive }()
	default:
		writeCheckpointReceiverProblem(response, http.StatusServiceUnavailable, "receiver_busy")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(response, request.Body, auditexport.MaxBytes))
	if err != nil || len(body) == 0 {
		writeCheckpointReceiverProblem(response, http.StatusBadRequest, "invalid_request")
		return
	}
	_, _, err = r.archive.Accept(body, contentDigest, idempotencyKey)
	switch {
	case err == nil:
		response.WriteHeader(http.StatusNoContent)
	case errors.Is(err, ErrArchiveReplicaInvalid):
		writeCheckpointReceiverProblem(response, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, ErrArchiveReplicaRejected), errors.Is(err, ErrArchiveReplicaConflict):
		writeCheckpointReceiverProblem(response, http.StatusConflict, "archive_rejected")
	default:
		writeCheckpointReceiverProblem(response, http.StatusServiceUnavailable, "storage_unavailable")
	}
}

func checkpointReceiverRequestHeaders(request *http.Request, contentType string, maxBodyBytes int64) (string, string, bool) {
	actualContentType, hasSingleContentType := checkpointReceiverHeader(request, "Content-Type")
	idempotencyKey, hasSingleIdempotencyKey := checkpointReceiverHeader(request, "Idempotency-Key")
	contentDigest, hasSingleContentDigest := checkpointReceiverHeader(request, "Content-Digest")
	valid := hasSingleContentType && actualContentType == contentType &&
		len(request.Header.Values("Content-Encoding")) == 0 && hasSingleIdempotencyKey && idempotencyKey != "" &&
		hasSingleContentDigest && contentDigest != "" && request.ContentLength != 0 && request.ContentLength <= maxBodyBytes
	return contentDigest, idempotencyKey, valid
}

func checkpointReceiverHeader(request *http.Request, name string) (string, bool) {
	if request == nil {
		return "", false
	}
	values := request.Header.Values(name)
	if len(values) != 1 {
		return "", false
	}
	return values[0], true
}

func authorizedReceiverToken(value string, tokenLength int, tokenDigest [sha256.Size]byte) bool {
	const prefix = "Bearer "
	if len(value) != len(prefix)+tokenLength || !strings.HasPrefix(value, prefix) {
		return false
	}
	digest := sha256.Sum256([]byte(strings.TrimPrefix(value, prefix)))
	return subtle.ConstantTimeCompare(digest[:], tokenDigest[:]) == 1
}

func writeCheckpointReceiverProblem(response http.ResponseWriter, status int, code string) {
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(map[string]string{"code": code})
}

// LoadCheckpointReceiverTLSCertificate loads a bounded regular certificate
// and owner-private key. On Windows the portable FileMode boundary cannot
// validate DACL ownership; that remains an explicit deployment gate.
func LoadCheckpointReceiverTLSCertificate(certificateFile, privateKeyFile string) (tls.Certificate, error) {
	certificatePEM, err := readCheckpointRegularFile(certificateFile, maxCheckpointCABytes, false)
	if err != nil {
		return tls.Certificate{}, errors.New("audit checkpoint receiver TLS certificate cannot be loaded")
	}
	privateKeyPEM, err := readCheckpointRegularFile(privateKeyFile, maxCheckpointCABytes, true)
	if err != nil {
		return tls.Certificate{}, errors.New("audit checkpoint receiver TLS private key cannot be loaded")
	}
	certificate, err := tls.X509KeyPair(certificatePEM, privateKeyPEM)
	if err != nil {
		return tls.Certificate{}, errors.New("audit checkpoint receiver TLS certificate and private key do not match")
	}
	return certificate, nil
}

func CheckpointReceiverHTTPServer(address string, handler http.Handler, certificate tls.Certificate) *http.Server {
	return &http.Server{
		Addr: address, Handler: handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second,
		MaxHeaderBytes: checkpointReceiverMaxHeaders,
		TLSConfig:      &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}},
	}
}
