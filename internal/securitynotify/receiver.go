package securitynotify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	ReceiverStateFormat  = "openfield-security-event-receiver-state"
	ReceiverStateVersion = 1
	maxReceiverBatches   = 100000
)

var (
	ErrReceiverInvalid  = errors.New("security event receiver request is invalid")
	ErrReceiverConflict = errors.New("security event receiver request conflicts with retained state")
	ErrReceiverStorage  = errors.New("security event receiver storage failed")
)

// ReceiverState is deliberately aggregate-only. The opaque instance and
// batch references and the retained event bodies stay inside the database.
type ReceiverState struct {
	Format          string     `json:"format"`
	Version         int        `json:"version"`
	AcceptedBatches int64      `json:"acceptedBatches"`
	AcceptedEvents  int64      `json:"acceptedEvents"`
	LastAcceptedAt  *time.Time `json:"lastAcceptedAt,omitempty"`
}

type ReceiverStore struct {
	db                            *sql.DB
	now                           func() time.Time
	maxBatches                    int64
	readOnly                      bool
	hasExportSequence             bool
	hasErasureFollowUps           bool
	hasErasureFollowUpCorrections bool
}

func OpenReceiverStore(databasePath string, now func() time.Time) (*ReceiverStore, error) {
	resolved, err := prepareReceiverDatabase(databasePath)
	if err != nil {
		return nil, err
	}
	database, err := sql.Open("sqlite", resolved)
	if err != nil {
		return nil, errors.New("open security event receiver database")
	}
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	store := &ReceiverStore{db: database, now: now, maxBatches: maxReceiverBatches}
	if store.now == nil {
		store.now = time.Now
	}
	if err := store.configure(context.Background()); err != nil {
		_ = database.Close()
		return nil, err
	}
	if err := os.Chmod(resolved, 0o600); err != nil {
		_ = database.Close()
		return nil, errors.New("protect security event receiver database")
	}
	return store, nil
}

func OpenReceiverStoreReadOnly(databasePath string) (*ReceiverStore, error) {
	resolved, err := inspectReceiverDatabase(databasePath)
	if err != nil {
		return nil, err
	}
	database, err := sql.Open("sqlite", "file:"+resolved+"?mode=ro")
	if err != nil {
		return nil, errors.New("open security event receiver database read-only")
	}
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	store := &ReceiverStore{db: database, now: time.Now, maxBatches: maxReceiverBatches, readOnly: true}
	if _, err := database.ExecContext(context.Background(), "PRAGMA query_only = ON"); err != nil {
		_ = database.Close()
		return nil, errors.New("make security event receiver status connection read-only")
	}
	if _, err := database.ExecContext(context.Background(), "PRAGMA busy_timeout = 5000"); err != nil {
		_ = database.Close()
		return nil, errors.New("configure security event receiver read-only timeout")
	}
	hasExportSequence, err := receiverExportSequenceAvailable(context.Background(), database)
	if err != nil {
		_ = database.Close()
		return nil, err
	}
	store.hasExportSequence = hasExportSequence
	hasErasureFollowUps, err := receiverErasureFollowUpsAvailable(context.Background(), database)
	if err != nil {
		_ = database.Close()
		return nil, err
	}
	store.hasErasureFollowUps = hasErasureFollowUps
	hasErasureFollowUpCorrections, err := receiverErasureFollowUpCorrectionsAvailable(context.Background(), database)
	if err != nil {
		_ = database.Close()
		return nil, err
	}
	store.hasErasureFollowUpCorrections = hasErasureFollowUpCorrections
	if err := store.validate(context.Background()); err != nil {
		_ = database.Close()
		return nil, err
	}
	return store, nil
}

func (s *ReceiverStore) configure(ctx context.Context) error {
	for _, statement := range []string{
		"PRAGMA journal_mode = DELETE",
		"PRAGMA synchronous = FULL",
		"PRAGMA busy_timeout = 5000",
		"PRAGMA foreign_keys = ON",
	} {
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("configure security event receiver database: %w", err)
		}
	}
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS receiver_state (
		singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
		format TEXT NOT NULL,
		version INTEGER NOT NULL,
		instance_ref TEXT NOT NULL,
		accepted_batches INTEGER NOT NULL CHECK(accepted_batches >= 0),
		accepted_events INTEGER NOT NULL CHECK(accepted_events >= 0),
		last_accepted_at INTEGER
	)`); err != nil {
		return fmt.Errorf("create security event receiver state: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS received_batches (
		batch_id TEXT PRIMARY KEY,
		receiver_sequence INTEGER NOT NULL UNIQUE CHECK(receiver_sequence >= 1),
		instance_ref TEXT NOT NULL,
		content_digest TEXT NOT NULL,
		body_sha256 TEXT NOT NULL,
		body BLOB NOT NULL,
		event_count INTEGER NOT NULL CHECK(event_count BETWEEN 1 AND 100),
		received_at INTEGER NOT NULL
	)`); err != nil {
		return fmt.Errorf("create security event receiver batches: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO receiver_state(
		singleton, format, version, instance_ref, accepted_batches, accepted_events, last_accepted_at
	) VALUES(1, ?, ?, '', 0, 0, NULL)`, ReceiverStateFormat, ReceiverStateVersion); err != nil {
		return fmt.Errorf("initialize security event receiver state: %w", err)
	}
	if err := s.ensureReceiverExportSequence(ctx); err != nil {
		return err
	}
	if err := s.ensureErasureFollowUps(ctx); err != nil {
		return err
	}
	if err := s.ensureErasureFollowUpCorrections(ctx); err != nil {
		return err
	}
	return s.validate(ctx)
}

func (s *ReceiverStore) ensureReceiverExportSequence(ctx context.Context) error {
	hasExportSequence, err := receiverExportSequenceAvailable(ctx, s.db)
	if err != nil {
		return err
	}
	if !hasExportSequence {
		return errors.New("security event receiver schema is incompatible")
	}
	s.hasExportSequence = true
	return nil
}

func receiverExportSequenceAvailable(ctx context.Context, query interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) (bool, error) {
	rows, err := query.QueryContext(ctx, `PRAGMA table_info(received_batches)`)
	if err != nil {
		return false, errors.New("inspect security event receiver schema")
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var columnID, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&columnID, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			return false, errors.New("read security event receiver schema")
		}
		if name == "receiver_sequence" {
			found = true
		}
	}
	if err := rows.Err(); err != nil {
		return false, errors.New("read security event receiver schema")
	}
	return found, nil
}

func (s *ReceiverStore) validate(ctx context.Context) error {
	var format, instanceRef string
	var version int
	var acceptedBatches, acceptedEvents, actualBatches, actualEvents int64
	if err := s.db.QueryRowContext(ctx, `SELECT format, version, instance_ref, accepted_batches, accepted_events
		FROM receiver_state WHERE singleton=1`).Scan(&format, &version, &instanceRef, &acceptedBatches, &acceptedEvents); err != nil {
		return errors.New("read security event receiver state")
	}
	if format != ReceiverStateFormat || version != ReceiverStateVersion || acceptedBatches < 0 || acceptedEvents < 0 ||
		(instanceRef != "" && !validPseudonym(instanceRef)) {
		return errors.New("security event receiver state is incompatible")
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(event_count), 0) FROM received_batches`).Scan(&actualBatches, &actualEvents); err != nil {
		return errors.New("inspect security event receiver batches")
	}
	if actualBatches != acceptedBatches || actualEvents != acceptedEvents || actualBatches > s.maxBatches {
		return errors.New("security event receiver state does not match retained batches")
	}
	if instanceRef == "" && actualBatches != 0 {
		return errors.New("security event receiver instance is not pinned")
	}
	var mismatched int
	if instanceRef != "" {
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM received_batches WHERE instance_ref<>?`, instanceRef).Scan(&mismatched); err != nil || mismatched != 0 {
			return errors.New("security event receiver batches cross instance boundary")
		}
	}
	if s.hasExportSequence && actualBatches > 0 {
		var sequenceCount, distinctSequences, minimumSequence, maximumSequence int64
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(receiver_sequence), COUNT(DISTINCT receiver_sequence), MIN(receiver_sequence), MAX(receiver_sequence)
			FROM received_batches`).Scan(&sequenceCount, &distinctSequences, &minimumSequence, &maximumSequence); err != nil {
			return errors.New("inspect security event receiver export sequence")
		}
		if sequenceCount != actualBatches || distinctSequences != actualBatches || minimumSequence != 1 || maximumSequence != actualBatches {
			return errors.New("security event receiver export sequence is not continuous")
		}
	}
	return nil
}

func (s *ReceiverStore) Accept(ctx context.Context, body []byte, contentDigest, idempotencyKey string) (ReceiverState, bool, error) {
	if s == nil || s.db == nil || s.readOnly {
		return ReceiverState{}, false, ErrReceiverStorage
	}
	batch, bodySHA256, err := validateReceivedBatch(body, contentDigest, idempotencyKey)
	if err != nil {
		return ReceiverState{}, false, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ReceiverState{}, false, fmt.Errorf("%w: start transaction", ErrReceiverStorage)
	}
	defer tx.Rollback()
	var retainedDigest, retainedBodySHA256 string
	var retainedBody []byte
	err = tx.QueryRowContext(ctx, `SELECT content_digest, body_sha256, body FROM received_batches WHERE batch_id=?`, batch.BatchID).
		Scan(&retainedDigest, &retainedBodySHA256, &retainedBody)
	if err == nil {
		if retainedDigest != contentDigest || retainedBodySHA256 != bodySHA256 || !bytes.Equal(retainedBody, body) {
			return ReceiverState{}, false, ErrReceiverConflict
		}
		state, err := receiverState(ctx, tx)
		if err != nil {
			return ReceiverState{}, false, err
		}
		if err := tx.Commit(); err != nil {
			return ReceiverState{}, false, fmt.Errorf("%w: commit duplicate", ErrReceiverStorage)
		}
		return state, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ReceiverState{}, false, fmt.Errorf("%w: lookup batch", ErrReceiverStorage)
	}
	var pinnedInstance string
	var acceptedBatches int64
	if err := tx.QueryRowContext(ctx, `SELECT instance_ref, accepted_batches FROM receiver_state WHERE singleton=1`).Scan(&pinnedInstance, &acceptedBatches); err != nil {
		return ReceiverState{}, false, fmt.Errorf("%w: read state", ErrReceiverStorage)
	}
	if pinnedInstance != "" && pinnedInstance != batch.InstanceRef {
		return ReceiverState{}, false, ErrReceiverConflict
	}
	if acceptedBatches >= s.maxBatches {
		return ReceiverState{}, false, fmt.Errorf("%w: receiver capacity reached", ErrReceiverStorage)
	}
	receivedAt := s.now().UTC().Truncate(time.Second)
	if _, err := tx.ExecContext(ctx, `INSERT INTO received_batches(
		batch_id, receiver_sequence, instance_ref, content_digest, body_sha256, body, event_count, received_at
	) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`, batch.BatchID, acceptedBatches+1, batch.InstanceRef, contentDigest, bodySHA256, body, len(batch.Events), receivedAt.Unix()); err != nil {
		return ReceiverState{}, false, fmt.Errorf("%w: retain batch", ErrReceiverStorage)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE receiver_state SET
		instance_ref=CASE WHEN instance_ref='' THEN ? ELSE instance_ref END,
		accepted_batches=accepted_batches+1, accepted_events=accepted_events+?, last_accepted_at=?
		WHERE singleton=1`, batch.InstanceRef, len(batch.Events), receivedAt.Unix()); err != nil {
		return ReceiverState{}, false, fmt.Errorf("%w: advance state", ErrReceiverStorage)
	}
	if err := insertErasureFollowUps(ctx, tx, batch, receivedAt); err != nil {
		return ReceiverState{}, false, err
	}
	state, err := receiverState(ctx, tx)
	if err != nil {
		return ReceiverState{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return ReceiverState{}, false, fmt.Errorf("%w: commit batch", ErrReceiverStorage)
	}
	return state, false, nil
}

func (s *ReceiverStore) State(ctx context.Context) (ReceiverState, error) {
	if s == nil || s.db == nil {
		return ReceiverState{}, ErrReceiverStorage
	}
	return receiverState(ctx, s.db)
}

func (s *ReceiverStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

type receiverStateQuery interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func receiverState(ctx context.Context, query receiverStateQuery) (ReceiverState, error) {
	var format string
	var version int
	var batches, events int64
	var last sql.NullInt64
	if err := query.QueryRowContext(ctx, `SELECT format, version, accepted_batches, accepted_events, last_accepted_at
		FROM receiver_state WHERE singleton=1`).Scan(&format, &version, &batches, &events, &last); err != nil {
		return ReceiverState{}, fmt.Errorf("%w: read aggregate state", ErrReceiverStorage)
	}
	if format != ReceiverStateFormat || version != ReceiverStateVersion || batches < 0 || events < 0 {
		return ReceiverState{}, fmt.Errorf("%w: invalid aggregate state", ErrReceiverStorage)
	}
	state := ReceiverState{Format: format, Version: version, AcceptedBatches: batches, AcceptedEvents: events}
	if last.Valid {
		value := time.Unix(last.Int64, 0).UTC()
		state.LastAcceptedAt = &value
	}
	return state, nil
}

func validateReceivedBatch(body []byte, contentDigest, idempotencyKey string) (Batch, string, error) {
	if len(body) == 0 || len(body) > maxRequestBytes || !validBatchID(idempotencyKey) {
		return Batch{}, "", ErrReceiverInvalid
	}
	digest := sha256.Sum256(body)
	expectedDigest := "sha-256=:" + base64.StdEncoding.EncodeToString(digest[:]) + ":"
	if contentDigest != expectedDigest {
		return Batch{}, "", ErrReceiverInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var batch Batch
	if err := decoder.Decode(&batch); err != nil {
		return Batch{}, "", ErrReceiverInvalid
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Batch{}, "", ErrReceiverInvalid
	}
	canonical, err := json.Marshal(batch)
	if err != nil || !bytes.Equal(canonical, body) || batch.Format != Format || batch.Version != Version ||
		batch.BatchID != idempotencyKey || !validPseudonym(batch.InstanceRef) || len(batch.Events) < 1 || len(batch.Events) > maxDeliveryBatchSize {
		return Batch{}, "", ErrReceiverInvalid
	}
	for _, event := range batch.Events {
		if !validReceivedEvent(event) {
			return Batch{}, "", ErrReceiverInvalid
		}
	}
	return batch, hex.EncodeToString(digest[:]), nil
}

var accountEventCategories = map[string]string{
	"password_login": "login", "recovery_login": "login", "passkey_login": "login", "oidc_login": "login", "totp_login": "login",
	"oidc_backchannel_logout": "session", "logout": "session", "login_session_revoked": "session", "other_login_sessions_revoked": "session",
	"password_reauthentication": "verification", "passkey_reauthentication": "verification", "totp_reauthentication": "verification", "oidc_reauthentication": "verification",
	"password_changed": "credential", "recovery_codes_rotated": "credential", "recovery_codes_revoked": "credential", "passkey_registered": "credential", "passkey_revoked": "credential", "totp_enrollment_started": "credential", "totp_enrollment_finished": "credential", "totp_disabled": "credential",
	"account_inventory_exported": "export",
	"security_reset_prepared":    "administration", "security_reset_approved": "administration", "security_reset_cancelled": "administration", "security_reset_created": "administration", "security_reset_completed": "administration", "account_administration_changed": "administration",
	"account_erasure_applied": "lifecycle",
}

var reviewSuccessCodes = map[string]bool{
	"recovery_login": true, "oidc_backchannel_logout": true, "recovery_codes_revoked": true, "passkey_revoked": true, "totp_disabled": true,
	"account_inventory_exported": true, "security_reset_prepared": true, "security_reset_approved": true, "security_reset_cancelled": true,
	"security_reset_created": true, "security_reset_completed": true, "account_administration_changed": true,
	"account_erasure_applied": true,
}

func validReceivedEvent(event Event) bool {
	if event.OccurredAt.IsZero() || event.OccurredAt.Location() != time.UTC || !validPseudonym(event.SubjectRef) {
		return false
	}
	if event.Scope == "device" {
		return event.Category == "remote_access" && event.Code == "authorization_denied" && event.Outcome == "denied"
	}
	category, ok := accountEventCategories[event.Code]
	if event.Scope != "account" || !ok || category != event.Category {
		return false
	}
	if event.Code == "account_erasure_applied" {
		return event.Outcome == "success"
	}
	switch event.Outcome {
	case "denied", "rate_limited", "error":
		return true
	case "success":
		return reviewSuccessCodes[event.Code]
	default:
		return false
	}
}

func validPseudonym(value string) bool {
	const prefix = "hmac-sha256-"
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, prefix))
	return err == nil && len(decoded) == sha256.Size
}

func prepareReceiverDatabase(path string) (string, error) {
	if err := validateReceiverDatabasePath(path); err != nil {
		return "", err
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", errors.New("create security event receiver directory")
	}
	info, err := os.Lstat(directory)
	if err != nil || !privateDirectoryInfo(info) {
		return "", errors.New("security event receiver directory must be owner-private")
	}
	existing, err := os.Lstat(path)
	if err == nil {
		if !privateFileInfo(existing) {
			return "", errors.New("security event receiver database must be a private regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("inspect security event receiver database")
	} else {
		file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err != nil {
			return "", errors.New("create security event receiver database")
		}
		if err := file.Close(); err != nil {
			return "", errors.New("close new security event receiver database")
		}
	}
	return path, nil
}

func inspectReceiverDatabase(path string) (string, error) {
	if err := validateReceiverDatabasePath(path); err != nil {
		return "", err
	}
	directory, err := os.Lstat(filepath.Dir(path))
	if err != nil || !privateDirectoryInfo(directory) {
		return "", errors.New("security event receiver directory must be owner-private")
	}
	file, err := os.Lstat(path)
	if err != nil || !privateFileInfo(file) {
		return "", errors.New("security event receiver database must be an existing private regular file")
	}
	return path, nil
}

func validateReceiverDatabasePath(path string) error {
	if strings.TrimSpace(path) == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.ContainsAny(path, "?#") {
		return errors.New("security event receiver database path must be a clean absolute path")
	}
	return nil
}
