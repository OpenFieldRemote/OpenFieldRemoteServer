// Package store owns OpenField's durable single-instance state.
package store

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/protocol"
	_ "modernc.org/sqlite"
)

var (
	ErrNotFound                  = errors.New("record not found")
	ErrDeviceRevoked             = errors.New("device is revoked")
	ErrDeviceKeyMismatch         = errors.New("device public key does not match")
	ErrDeviceSettings            = errors.New("device settings are invalid")
	ErrDeviceTrustPolicy         = errors.New("device trust policy is invalid")
	ErrDeviceTrustPolicyConflict = errors.New("device trust policy revision changed")
	ErrEnrollmentDenied          = errors.New("enrollment token is invalid, expired, or already used")
	ErrViewerRevoked             = errors.New("viewer identity is revoked")
	ErrViewerKeyMismatch         = errors.New("viewer public key does not match")
	ErrPasskeyExists             = errors.New("passkey credential already exists")
	ErrPasskeyLimit              = errors.New("passkey credential limit reached")
	ErrPasskeyCounter            = errors.New("passkey signature counter is invalid")
	ErrRecoveryCodesRequired     = errors.New("at least one unused recovery code is required before enabling TOTP")
	ErrTOTPStepReplay            = errors.New("TOTP time step was already used")
)

const ownerID = "owner"

const MaxDeviceTrustPolicyBatchTargets = 100
const MaxDeviceTrustPolicyPlanEntries = 1000

type Store struct {
	db   *sql.DB
	path string
	now  func() time.Time
}

type Instance struct {
	ID        string    `json:"id"`
	LineageID string    `json:"lineageId"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type Device struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Alias           string     `json:"alias"`
	Group           string     `json:"group"`
	Notes           string     `json:"notes"`
	Favorite        bool       `json:"favorite"`
	Platform        string     `json:"platform"`
	Version         string     `json:"version"`
	PublicKey       []byte     `json:"-"`
	KeyFingerprint  string     `json:"keyFingerprint"`
	Status          string     `json:"status"`
	CreatedAt       time.Time  `json:"createdAt"`
	LastSeenAt      time.Time  `json:"lastSeenAt"`
	LastConnectedAt *time.Time `json:"lastConnectedAt,omitempty"`
	RevokedAt       *time.Time `json:"revokedAt,omitempty"`
	SettingsAt      *time.Time `json:"settingsAt,omitempty"`
}

type DeviceSettings struct {
	Alias    string `json:"alias"`
	Group    string `json:"group"`
	Notes    string `json:"notes"`
	Favorite bool   `json:"favorite"`
}

// DeviceTrustPolicy is the center's desired, revisioned maximum. Revision 1
// with Configured=false is the virtual signed-removal baseline for a device
// that has no explicit row yet; the first explicit mutation starts at 2.
type DeviceTrustPolicy struct {
	DeviceID            string     `json:"deviceId"`
	Configured          bool       `json:"configured"`
	Enforced            bool       `json:"enforced"`
	MaxTrustLease       string     `json:"maxTrustLease,omitempty"`
	MaxSessionDuration  string     `json:"maxSessionDuration,omitempty"`
	AllowedCapabilities []string   `json:"allowedCapabilities"`
	Revision            int64      `json:"revision"`
	UpdatedAt           *time.Time `json:"updatedAt,omitempty"`
	UpdatedBy           string     `json:"updatedBy,omitempty"`
}

type DevicePolicyCeilings struct {
	MaxSessionDuration  string
	AllowedCapabilities []string
}

// DeviceTrustPolicyComplianceTarget is the durable half of one current
// compliance observation. The Agent public key is deliberately excluded from
// JSON; callers may use it only to verify an acknowledgement captured from the
// live Hub.
type DeviceTrustPolicyComplianceTarget struct {
	DeviceID            string            `json:"deviceId"`
	AgentPublicKey      []byte            `json:"-"`
	AgentKeyFingerprint string            `json:"agentKeyFingerprint"`
	TeamTrustPolicy     DeviceTrustPolicy `json:"teamTrustPolicy"`
}

// DeviceTrustPolicyBatchTarget binds a bulk mutation to the exact revision
// an administrator reviewed. A stale target aborts the whole transaction.
type DeviceTrustPolicyBatchTarget struct {
	DeviceID         string `json:"deviceId"`
	ExpectedRevision int64  `json:"expectedRevision"`
}

// DeviceTrustPolicyBatchResult is either a non-persistent preview or the
// durable result of an all-or-nothing batch mutation.
type DeviceTrustPolicyBatchResult struct {
	DeviceID         string            `json:"deviceId"`
	PreviousRevision int64             `json:"previousRevision"`
	Changed          bool              `json:"changed"`
	TeamTrustPolicy  DeviceTrustPolicy `json:"teamTrustPolicy"`
}

// DeviceTrustPolicyPlanEntry is one heterogeneous desired state in a
// declarative policy-as-code plan. It deliberately excludes current revision,
// actor and timestamps so the same canonical plan remains stable in Git.
type DeviceTrustPolicyPlanEntry struct {
	DeviceID            string
	Enforced            bool
	MaxTrustLease       string
	MaxSessionDuration  string
	AllowedCapabilities []string
}

// DeviceTrustPolicyPlanTarget binds one reviewed plan entry to the exact
// revision returned by preview. Every target is checked before one transaction
// commits, so a stale device aborts the heterogeneous plan atomically.
type DeviceTrustPolicyPlanTarget struct {
	Policy           DeviceTrustPolicyPlanEntry
	ExpectedRevision int64
}

// DeviceTrustPolicyReceipt is durable historical evidence that the enrolled
// Agent identity accepted a policy signed by PolicyKeyID. It is not a current
// execution, clock, disk-state, or fleet-compliance attestation.
type DeviceTrustPolicyReceipt struct {
	DeviceID                    string    `json:"deviceId"`
	PolicyKeyID                 string    `json:"policyKeyId"`
	Revision                    int64     `json:"revision"`
	PolicyExpiresAt             time.Time `json:"policyExpiresAt"`
	State                       string    `json:"state"`
	EffectiveMaxTrustLease      string    `json:"effectiveMaxTrustLease"`
	PolicyVersion               int       `json:"policyVersion"`
	EffectiveMaxSessionDuration string    `json:"effectiveMaxSessionDuration,omitempty"`
	EffectiveCapabilities       []string  `json:"effectiveCapabilities"`
	AcceptedAt                  time.Time `json:"acceptedAt"`
	RecordedAt                  time.Time `json:"recordedAt"`
	PortableEvidenceAvailable   bool      `json:"portableEvidenceAvailable"`
	AgentPublicKey              []byte    `json:"-"`
	AgentSignature              []byte    `json:"-"`
}

type DeviceKeyRotation struct {
	Sequence          int64
	PreviousPublicKey []byte
	PublicKey         []byte
	Signature         []byte
	RotatedAt         time.Time
}

type EnrollmentToken struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
	ExpiresAt time.Time `json:"expiresAt"`
	MaxUses   int       `json:"maxUses"`
	Uses      int       `json:"uses"`
	CreatedBy string    `json:"createdBy"`
}

type ViewerIdentity struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	PublicKey      []byte     `json:"-"`
	KeyFingerprint string     `json:"keyFingerprint"`
	Status         string     `json:"status"`
	CreatedAt      time.Time  `json:"createdAt"`
	LastSeenAt     time.Time  `json:"lastSeenAt"`
	RevokedAt      *time.Time `json:"revokedAt,omitempty"`
}

type AuditEvent struct {
	ID         string         `json:"id"`
	OccurredAt time.Time      `json:"occurredAt"`
	ActorType  string         `json:"actorType"`
	ActorID    string         `json:"actorId,omitempty"`
	Action     string         `json:"action"`
	TargetType string         `json:"targetType,omitempty"`
	TargetID   string         `json:"targetId,omitempty"`
	Outcome    string         `json:"outcome"`
	RemoteIP   string         `json:"remoteIp,omitempty"`
	Metadata   map[string]any `json:"metadata,omitempty"`
}

func Open(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("database path is empty")
	}
	if path != ":memory:" {
		resolved, err := ResolveDatabasePath(path)
		if err != nil {
			return nil, err
		}
		path = resolved
		directory := filepath.Dir(path)
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return nil, fmt.Errorf("create data directory: %w", err)
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}
	// PRAGMAs are connection-scoped. A single connection is sufficient for the
	// small control plane and makes their application deterministic.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	store := &Store{db: db, path: path, now: time.Now}
	if err := store.configureAndMigrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	if path != ":memory:" {
		if err := os.Chmod(path, 0o600); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("protect sqlite database: %w", err)
		}
	}
	return store, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) configureAndMigrate(ctx context.Context) error {
	if err := s.rejectNewerSchema(ctx); err != nil {
		return err
	}
	for _, statement := range []string{
		"PRAGMA foreign_keys = ON",
		"PRAGMA journal_mode = WAL",
		"PRAGMA busy_timeout = 5000",
	} {
		if _, err := s.db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("configure sqlite: %w", err)
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("start schema initialization: %w", err)
	}
	defer tx.Rollback()
	var tableCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_schema WHERE type='table'`).Scan(&tableCount); err != nil {
		return fmt.Errorf("inspect existing schema: %w", err)
	}
	if tableCount > 0 {
		var hasSchemaTable int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name='schema_migrations'`).Scan(&hasSchemaTable); err != nil {
			return fmt.Errorf("inspect existing schema: %w", err)
		}
		if hasSchemaTable == 0 {
			return errors.New("database is not empty and has no OpenField schema")
		}
		var existingVersion int
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&existingVersion); err != nil {
			return fmt.Errorf("read schema version: %w", err)
		}
		if existingVersion != CurrentSchemaVersion {
			return fmt.Errorf("unsupported database schema %d; this build only supports a fresh database or schema %d", existingVersion, CurrentSchemaVersion)
		}
		if err := validateCurrentSchema(ctx, tx); err != nil {
			return fmt.Errorf("database schema %d is malformed: %w", existingVersion, err)
		}
		// Existing schema 37 databases predate the verified self-erasure
		// receipt. Replace only the affected guard, atomically with its creation.
		var guard string
		if err := tx.QueryRowContext(ctx, "SELECT sql FROM sqlite_schema WHERE type='trigger' AND name='erased_user_require_tombstone'").Scan(&guard); err != nil {
			return err
		}
		if !strings.Contains(guard, "account.self_erase") {
			if _, err := tx.ExecContext(ctx, "DROP TRIGGER erased_user_require_tombstone"); err != nil {
				return err
			}
			for _, sql := range accountErasureApprovalTriggerStatements() {
				if _, err := tx.ExecContext(ctx, sql); err != nil {
					return err
				}
			}
		}
		for _, statement := range append(resumeTokenSchemaStatements(), historyEndIndex, emailAccountIndex, emailSendTimeIndex, mailOutboxSchema, personalDeviceSchema, enrollmentLoginSchema, removedDeviceSchema, toolOrderSchema) {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("initialize login and history tables: %w", err)
			}
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit schema initialization: %w", err)
		}
		return nil
	}
	statements := []string{
		`CREATE TABLE schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS instances (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS instance_lineages (
			instance_id TEXT PRIMARY KEY REFERENCES instances(id) ON DELETE RESTRICT,
			lineage_id TEXT NOT NULL UNIQUE CHECK (
				length(lineage_id) = 36 AND substr(lineage_id, 1, 4) = 'ofi-' AND
				lineage_id NOT GLOB '*[^A-Za-z0-9_-]*'
			),
			created_at INTEGER NOT NULL CHECK (created_at > 0)
		)`,
		`CREATE TABLE IF NOT EXISTS relay_provider_selections (
			selection_key TEXT PRIMARY KEY CHECK (selection_key = 'active'),
			provider_id TEXT NOT NULL CHECK (length(provider_id) BETWEEN 1 AND 32),
			revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
			updated_at INTEGER NOT NULL CHECK (updated_at > 0),
			updated_by TEXT NOT NULL CHECK (length(updated_by) BETWEEN 1 AND 128)
		)`,
		`CREATE TABLE IF NOT EXISTS relay_monitor_samples (
			id TEXT PRIMARY KEY CHECK (length(id) = 22 AND id NOT GLOB '*[^A-Za-z0-9_-]*'),
			source_revision INTEGER NOT NULL CHECK (source_revision BETWEEN 1 AND 9007199254740991),
			reserved_at INTEGER NOT NULL CHECK (reserved_at > 0),
			completed_at INTEGER,
			outcome TEXT NOT NULL CHECK (outcome IN ('pending', 'passed', 'failed', 'suppressed')),
			stage TEXT NOT NULL CHECK (stage IN ('', 'complete', 'credentials', 'allocation', 'echo', 'busy', 'interrupted')),
			schedule_interval_seconds INTEGER NOT NULL DEFAULT 0 CHECK (schedule_interval_seconds BETWEEN 0 AND 86400),
			schedule_daily_budget INTEGER NOT NULL DEFAULT 0 CHECK (schedule_daily_budget BETWEEN 0 AND 288),
			CHECK ((outcome = 'pending' AND completed_at IS NULL AND stage = '') OR
				(outcome != 'pending' AND completed_at IS NOT NULL AND completed_at >= reserved_at AND stage != '')),
			CHECK ((outcome = 'passed' AND stage = 'complete') OR
				(outcome = 'failed' AND stage IN ('credentials', 'allocation', 'echo')) OR
				(outcome = 'suppressed' AND stage IN ('credentials', 'busy', 'interrupted')) OR outcome = 'pending')
		)`,
		`CREATE TABLE IF NOT EXISTS relay_agent_monitor_samples (
			id TEXT PRIMARY KEY CHECK (length(id) = 22 AND id NOT GLOB '*[^A-Za-z0-9_-]*'),
			source_revision INTEGER NOT NULL CHECK (source_revision BETWEEN 1 AND 9007199254740991),
			schedule_interval_seconds INTEGER NOT NULL CHECK (schedule_interval_seconds BETWEEN 300 AND 86400),
			schedule_daily_budget INTEGER NOT NULL CHECK (schedule_daily_budget BETWEEN 1 AND 288),
			reserved_at INTEGER NOT NULL CHECK (reserved_at > 0),
			completed_at INTEGER,
			outcome TEXT NOT NULL CHECK (outcome IN ('pending', 'passed', 'failed', 'suppressed')),
			stage TEXT NOT NULL CHECK (stage IN ('', 'complete', 'credentials', 'allocation', 'echo', 'busy', 'interrupted', 'local_policy', 'local_budget', 'offline', 'delivery', 'no_eligible')),
			CHECK ((outcome = 'pending' AND completed_at IS NULL AND stage = '') OR
				(outcome != 'pending' AND completed_at IS NOT NULL AND completed_at >= reserved_at AND stage != '')),
			CHECK ((outcome = 'passed' AND stage = 'complete') OR
				(outcome = 'failed' AND stage IN ('credentials', 'allocation', 'echo')) OR
				(outcome = 'suppressed' AND stage IN ('credentials', 'busy', 'interrupted', 'local_policy', 'local_budget', 'offline', 'delivery', 'no_eligible')) OR outcome = 'pending')
		)`,
		`CREATE TABLE IF NOT EXISTS relay_viewer_monitor_samples (
			id TEXT PRIMARY KEY CHECK (length(id) = 22 AND id NOT GLOB '*[^A-Za-z0-9_-]*'),
			source_revision INTEGER NOT NULL CHECK (source_revision BETWEEN 1 AND 9007199254740991),
			schedule_interval_seconds INTEGER NOT NULL CHECK (schedule_interval_seconds BETWEEN 300 AND 86400),
			schedule_daily_budget INTEGER NOT NULL CHECK (schedule_daily_budget BETWEEN 1 AND 288),
			reserved_at INTEGER NOT NULL CHECK (reserved_at > 0),
			completed_at INTEGER,
			outcome TEXT NOT NULL CHECK (outcome IN ('pending', 'passed', 'failed', 'suppressed')),
			stage TEXT NOT NULL CHECK (stage IN ('', 'complete', 'credentials', 'allocation', 'echo', 'unsupported', 'busy', 'interrupted', 'local_policy', 'visibility', 'delivery')),
			CHECK ((outcome = 'pending' AND completed_at IS NULL AND stage = '') OR
				(outcome != 'pending' AND completed_at IS NOT NULL AND completed_at >= reserved_at AND stage != '')),
			CHECK ((outcome = 'passed' AND stage = 'complete') OR
				(outcome = 'failed' AND stage IN ('credentials', 'allocation', 'echo')) OR
				(outcome = 'suppressed' AND stage IN ('credentials', 'unsupported', 'busy', 'interrupted', 'local_policy', 'visibility', 'delivery')) OR outcome = 'pending')
		)`,
		`CREATE TABLE IF NOT EXISTS relay_monitor_alerts (
			id TEXT PRIMARY KEY CHECK (length(id) = 22 AND id NOT GLOB '*[^A-Za-z0-9_-]*'),
			source_revision INTEGER NOT NULL CHECK (source_revision BETWEEN 1 AND 9007199254740991),
			schedule_interval_seconds INTEGER NOT NULL CHECK (schedule_interval_seconds BETWEEN 300 AND 86400),
			schedule_daily_budget INTEGER NOT NULL CHECK (schedule_daily_budget BETWEEN 1 AND 288),
			kind TEXT NOT NULL CHECK (kind IN ('slo_missing', 'evidence_insufficient')),
			opened_at INTEGER NOT NULL CHECK (opened_at > 0),
			resolved_at INTEGER,
			resolution TEXT NOT NULL CHECK (resolution IN ('', 'meeting', 'superseded', 'source_changed')),
			CHECK ((resolved_at IS NULL AND resolution = '') OR
				(resolved_at IS NOT NULL AND resolved_at >= opened_at AND resolution != ''))
		)`,
		`CREATE TABLE IF NOT EXISTS relay_monitor_alert_state (
			state_key TEXT PRIMARY KEY CHECK (state_key = 'current'),
			source_revision INTEGER NOT NULL CHECK (source_revision BETWEEN 1 AND 9007199254740991),
			schedule_interval_seconds INTEGER NOT NULL CHECK (schedule_interval_seconds BETWEEN 300 AND 86400),
			schedule_daily_budget INTEGER NOT NULL CHECK (schedule_daily_budget BETWEEN 1 AND 288),
			last_slo_state TEXT NOT NULL CHECK (last_slo_state IN ('insufficient', 'meeting', 'missing')),
			active_alert_id TEXT REFERENCES relay_monitor_alerts(id) ON DELETE RESTRICT,
			updated_at INTEGER NOT NULL CHECK (updated_at > 0)
		)`,
		`CREATE TABLE IF NOT EXISTS relay_monitor_alert_events (
			sequence INTEGER PRIMARY KEY AUTOINCREMENT CHECK (sequence > 0),
			alert_id TEXT NOT NULL CHECK (length(alert_id) = 22 AND alert_id NOT GLOB '*[^A-Za-z0-9_-]*'),
			source_revision INTEGER NOT NULL CHECK (source_revision BETWEEN 1 AND 9007199254740991),
			schedule_interval_seconds INTEGER NOT NULL CHECK (schedule_interval_seconds BETWEEN 300 AND 86400),
			schedule_daily_budget INTEGER NOT NULL CHECK (schedule_daily_budget BETWEEN 1 AND 288),
			event_kind TEXT NOT NULL CHECK (event_kind IN ('open', 'resolved')),
			alert_kind TEXT NOT NULL CHECK (alert_kind IN ('slo_missing', 'evidence_insufficient')),
			slo_state TEXT NOT NULL CHECK (slo_state IN ('insufficient', 'meeting', 'missing', 'unknown')),
			occurred_at INTEGER NOT NULL CHECK (occurred_at > 0),
			resolution TEXT NOT NULL CHECK (resolution IN ('', 'meeting', 'superseded', 'source_changed')),
			CHECK ((event_kind='open' AND resolution='' AND
				((alert_kind='slo_missing' AND slo_state='missing') OR (alert_kind='evidence_insufficient' AND slo_state='insufficient'))) OR
				(event_kind='resolved' AND resolution!='' AND
				((resolution='meeting' AND slo_state='meeting') OR
				 (resolution='superseded' AND slo_state IN ('missing', 'insufficient')) OR
				 (resolution='source_changed' AND slo_state='unknown'))))
		)`,
		`CREATE TABLE IF NOT EXISTS relay_operations_delivery_cursors (
			endpoint_id TEXT PRIMARY KEY CHECK (length(endpoint_id)=64 AND endpoint_id NOT GLOB '*[^0-9a-f]*'),
			pseudonym_key BLOB NOT NULL CHECK (length(pseudonym_key)=32),
			event_sequence INTEGER NOT NULL CHECK (event_sequence >= 0),
			initialized_at INTEGER NOT NULL CHECK (initialized_at > 0),
			updated_at INTEGER NOT NULL CHECK (updated_at >= initialized_at)
		)`,
		`CREATE TABLE IF NOT EXISTS relay_operations_outbox (
			endpoint_id TEXT NOT NULL REFERENCES relay_operations_delivery_cursors(endpoint_id) ON DELETE RESTRICT,
			event_sequence INTEGER NOT NULL REFERENCES relay_monitor_alert_events(sequence) ON DELETE RESTRICT,
			delivery_id TEXT NOT NULL UNIQUE CHECK (length(delivery_id)=55 AND substr(delivery_id,1,12)='hmac-sha256-' AND delivery_id NOT GLOB '*[^A-Za-z0-9_-]*'),
			body BLOB NOT NULL CHECK (length(body) BETWEEN 1 AND 65536),
			status TEXT NOT NULL CHECK (status IN ('pending', 'delivered', 'dead')),
			attempts INTEGER NOT NULL CHECK (attempts BETWEEN 0 AND 8),
			created_at INTEGER NOT NULL CHECK (created_at > 0),
			updated_at INTEGER NOT NULL CHECK (updated_at >= created_at),
			next_attempt_at INTEGER NOT NULL CHECK (next_attempt_at >= created_at),
			last_attempt_at INTEGER,
			delivered_at INTEGER,
			last_error_code TEXT CHECK (last_error_code IS NULL OR last_error_code IN ('transport_error', 'receiver_rejected', 'provider_invalid', 'endpoint_changed')),
			PRIMARY KEY(endpoint_id, event_sequence),
			CHECK ((attempts=0 AND last_attempt_at IS NULL) OR (attempts>0 AND last_attempt_at IS NOT NULL)),
			CHECK ((status='pending' AND delivered_at IS NULL AND attempts<8) OR
				(status='delivered' AND delivered_at IS NOT NULL AND last_error_code IS NULL) OR
				(status='dead' AND delivered_at IS NULL AND last_error_code IS NOT NULL))
		)`,
		`CREATE TABLE IF NOT EXISTS users (
			id TEXT PRIMARY KEY,
			username TEXT NOT NULL UNIQUE,
			display_name TEXT NOT NULL,
			role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'auditor')),
			password_salt BLOB NOT NULL,
			password_digest BLOB NOT NULL,
			password_iterations INTEGER NOT NULL,
			disabled INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
			security_reset_required INTEGER NOT NULL DEFAULT 0 CHECK (security_reset_required IN (0, 1)),
			erased_at INTEGER,
			erasure_approval_id TEXT UNIQUE,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			CHECK ((erased_at IS NULL) = (erasure_approval_id IS NULL))
		)`,
		`CREATE TABLE IF NOT EXISTS server_settings (
			key TEXT PRIMARY KEY CHECK (length(key) BETWEEN 1 AND 64),
			value TEXT NOT NULL CHECK (length(value) BETWEEN 1 AND 65536),
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS email_login_codes (
			email TEXT PRIMARY KEY CHECK (length(email) BETWEEN 3 AND 64),
			code_hash BLOB CHECK (code_hash IS NULL OR length(code_hash) = 32),
			locale TEXT NOT NULL DEFAULT '' CHECK (length(locale) <= 16),
			issued_at INTEGER,
			expires_at INTEGER,
			failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
			locked_until INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS email_code_sends (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			email TEXT NOT NULL CHECK (length(email) BETWEEN 3 AND 64),
			remote_ip TEXT NOT NULL CHECK (length(remote_ip) <= 64),
			sent_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS devices (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			platform TEXT NOT NULL,
			version TEXT NOT NULL,
			public_key BLOB NOT NULL,
			key_fingerprint TEXT NOT NULL,
			status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
			created_at INTEGER NOT NULL,
			last_seen_at INTEGER NOT NULL,
			revoked_at INTEGER,
			last_connected_at INTEGER
		)`,
		`CREATE TABLE IF NOT EXISTS enrollment_tokens (
			id TEXT PRIMARY KEY,
			secret_hash BLOB NOT NULL UNIQUE,
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			max_uses INTEGER NOT NULL CHECK (max_uses > 0),
			uses INTEGER NOT NULL DEFAULT 0 CHECK (uses >= 0),
			created_by TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS viewer_identities (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			public_key BLOB NOT NULL,
			key_fingerprint TEXT NOT NULL,
			status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
			created_at INTEGER NOT NULL,
			last_seen_at INTEGER NOT NULL,
			revoked_at INTEGER
		)`,
		`CREATE TABLE IF NOT EXISTS device_settings (
			device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
			alias TEXT NOT NULL DEFAULT '',
			group_name TEXT NOT NULL DEFAULT '',
			notes TEXT NOT NULL DEFAULT '',
			favorite INTEGER NOT NULL DEFAULT 0 CHECK (favorite IN (0, 1)),
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS device_trust_policies (
			device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
			enforced INTEGER NOT NULL CHECK (enforced IN (0, 1)),
			max_trust_lease TEXT NOT NULL CHECK (max_trust_lease IN ('', '8h', '7d', '30d', 'manual')),
			max_session_duration TEXT NOT NULL CHECK (max_session_duration IN ('', '30m', '1h', '4h', 'manual')),
			allowed_capabilities_json TEXT NOT NULL,
			revision INTEGER NOT NULL CHECK (revision >= 2),
			updated_at INTEGER NOT NULL,
			updated_by TEXT NOT NULL,
			CHECK ((enforced = 1 AND max_trust_lease != '' AND max_session_duration != '') OR (enforced = 0 AND max_trust_lease = '' AND max_session_duration = ''))
		)`,
		`CREATE TABLE IF NOT EXISTS device_trust_policy_receipts (
			device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
			policy_key_id TEXT NOT NULL CHECK (length(policy_key_id) = 51 AND substr(policy_key_id, 1, 8) = 'ed25519-'),
			revision INTEGER NOT NULL CHECK (revision >= 1),
			policy_expires_at INTEGER NOT NULL,
			state TEXT NOT NULL CHECK (state IN ('enforced', 'removed')),
			effective_max_trust_lease TEXT NOT NULL CHECK (effective_max_trust_lease IN ('8h', '7d', '30d', 'manual')),
			policy_version INTEGER NOT NULL CHECK (policy_version = 2),
			effective_max_session_duration TEXT NOT NULL CHECK (effective_max_session_duration IN ('30m', '1h', '4h', 'manual')),
			effective_capabilities_json TEXT NOT NULL,
			accepted_at INTEGER NOT NULL,
			recorded_at INTEGER NOT NULL,
			agent_public_key BLOB,
			agent_signature BLOB,
			PRIMARY KEY (device_id, policy_key_id, revision),
			CHECK (policy_expires_at > accepted_at),
			CHECK ((agent_public_key IS NULL AND agent_signature IS NULL) OR
				(length(agent_public_key) = 32 AND length(agent_signature) = 64))
		)`,
		`CREATE TABLE IF NOT EXISTS device_key_rotations (
			device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
			sequence INTEGER NOT NULL CHECK (sequence > 0),
			previous_public_key BLOB NOT NULL CHECK (length(previous_public_key) = 32),
			public_key BLOB NOT NULL CHECK (length(public_key) = 32),
			signature BLOB NOT NULL CHECK (length(signature) = 64),
			rotated_at INTEGER NOT NULL,
			PRIMARY KEY (device_id, sequence),
			UNIQUE (device_id, public_key),
			CHECK (previous_public_key != public_key)
		)`,
		`CREATE TABLE IF NOT EXISTS audit_events (
			id TEXT PRIMARY KEY,
			occurred_at INTEGER NOT NULL,
			actor_type TEXT NOT NULL,
			actor_id TEXT NOT NULL,
			action TEXT NOT NULL,
			target_type TEXT NOT NULL,
			target_id TEXT NOT NULL,
			outcome TEXT NOT NULL,
			remote_ip TEXT NOT NULL,
			metadata_json TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS audit_event_archive_sequences (
			sequence INTEGER PRIMARY KEY AUTOINCREMENT,
			audit_id TEXT NOT NULL UNIQUE REFERENCES audit_events(id) ON DELETE RESTRICT
		)`,
		`CREATE TABLE IF NOT EXISTS user_recovery_codes (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			batch_id TEXT NOT NULL,
			secret_hash BLOB NOT NULL UNIQUE CHECK (length(secret_hash) = 32),
			created_at INTEGER NOT NULL,
			used_at INTEGER
		)`,
		`CREATE TABLE IF NOT EXISTS webauthn_users (
			user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
			user_handle BLOB NOT NULL UNIQUE CHECK (length(user_handle) = 32),
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS passkey_credentials (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES webauthn_users(user_id) ON DELETE CASCADE,
			rp_id TEXT NOT NULL CHECK (length(rp_id) BETWEEN 1 AND 253),
			credential_id BLOB NOT NULL UNIQUE CHECK (length(credential_id) BETWEEN 1 AND 1023),
			name TEXT NOT NULL,
			public_key BLOB NOT NULL CHECK (length(public_key) BETWEEN 1 AND 4096),
			algorithm INTEGER NOT NULL CHECK (algorithm IN (-7, -8, -257)),
			sign_count INTEGER NOT NULL DEFAULT 0 CHECK (sign_count BETWEEN 0 AND 4294967295),
			transports_json TEXT NOT NULL,
			backup_eligible INTEGER NOT NULL CHECK (backup_eligible IN (0, 1)),
			backup_state INTEGER NOT NULL CHECK (backup_state IN (0, 1)),
			created_at INTEGER NOT NULL,
			last_used_at INTEGER,
			CHECK (backup_state = 0 OR backup_eligible = 1)
		)`,
		`CREATE TABLE IF NOT EXISTS user_totp (
			user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
			secret_ciphertext BLOB NOT NULL CHECK (length(secret_ciphertext) BETWEEN 49 AND 128),
			algorithm TEXT NOT NULL CHECK (algorithm = 'SHA1'),
			digits INTEGER NOT NULL CHECK (digits = 6),
			period_seconds INTEGER NOT NULL CHECK (period_seconds = 30),
			last_used_step INTEGER NOT NULL DEFAULT -1 CHECK (last_used_step >= -1),
			enabled_at INTEGER NOT NULL,
			last_used_at INTEGER,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS team_invitations (
			id TEXT PRIMARY KEY,
			secret_hash BLOB NOT NULL UNIQUE CHECK (length(secret_hash) = 32),
			username TEXT NOT NULL CHECK (length(username) BETWEEN 1 AND 128),
			display_name TEXT NOT NULL CHECK (length(display_name) BETWEEN 1 AND 256),
			role TEXT NOT NULL CHECK (role IN ('admin', 'member', 'auditor')),
			expires_at INTEGER NOT NULL,
			created_at INTEGER NOT NULL,
			created_by TEXT NOT NULL REFERENCES users(id),
			consumed_at INTEGER,
			revoked_at INTEGER,
			accepted_user_id TEXT REFERENCES users(id),
			CHECK (expires_at > created_at),
			CHECK (consumed_at IS NULL OR revoked_at IS NULL),
			CHECK ((accepted_user_id IS NULL) = (consumed_at IS NULL))
		)`,
		`CREATE TABLE IF NOT EXISTS device_groups (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			name_key TEXT NOT NULL UNIQUE,
			description TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			created_by TEXT NOT NULL REFERENCES users(id)
		)`,
		`CREATE TABLE IF NOT EXISTS device_group_memberships (
			group_id TEXT NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
			device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
			created_at INTEGER NOT NULL,
			created_by TEXT NOT NULL REFERENCES users(id),
			PRIMARY KEY (group_id, device_id)
		)`,
		`CREATE TABLE IF NOT EXISTS user_device_access (
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
			access TEXT NOT NULL CHECK (access IN ('view', 'control')),
			created_at INTEGER NOT NULL,
			created_by TEXT NOT NULL REFERENCES users(id),
			PRIMARY KEY (user_id, device_id)
		)`,
		`CREATE TABLE IF NOT EXISTS user_group_access (
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			group_id TEXT NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
			access TEXT NOT NULL CHECK (access IN ('view', 'control')),
			created_at INTEGER NOT NULL,
			created_by TEXT NOT NULL REFERENCES users(id),
			PRIMARY KEY (user_id, group_id)
		)`,
		`CREATE TABLE IF NOT EXISTS viewer_identity_owners (
			viewer_id TEXT PRIMARY KEY REFERENCES viewer_identities(id) ON DELETE CASCADE,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS team_invitation_device_access (
			invitation_id TEXT NOT NULL REFERENCES team_invitations(id) ON DELETE CASCADE,
			device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
			access TEXT NOT NULL CHECK (access IN ('view', 'control')),
			PRIMARY KEY (invitation_id, device_id)
		)`,
		`CREATE TABLE IF NOT EXISTS team_invitation_group_access (
			invitation_id TEXT NOT NULL REFERENCES team_invitations(id) ON DELETE CASCADE,
			group_id TEXT NOT NULL REFERENCES device_groups(id) ON DELETE CASCADE,
			access TEXT NOT NULL CHECK (access IN ('view', 'control')),
			PRIMARY KEY (invitation_id, group_id)
		)`,
		`CREATE TABLE IF NOT EXISTS account_security_resets (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			secret_hash BLOB NOT NULL UNIQUE CHECK (length(secret_hash) = 32),
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			created_by TEXT NOT NULL REFERENCES users(id),
			consumed_at INTEGER,
			revoked_at INTEGER,
			CHECK (expires_at > created_at),
			CHECK (consumed_at IS NULL OR revoked_at IS NULL)
		)`,
		`CREATE TABLE IF NOT EXISTS account_security_reset_approvals (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			status TEXT NOT NULL CHECK (status IN ('pending', 'issued', 'cancelled', 'expired')),
			reset_lifetime_seconds INTEGER NOT NULL CHECK (reset_lifetime_seconds BETWEEN 3600 AND 86400),
			prepared_by TEXT NOT NULL REFERENCES users(id),
			prepared_authentication_method TEXT NOT NULL CHECK (prepared_authentication_method IN ('totp', 'passkey')),
			prepared_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			approved_by TEXT REFERENCES users(id),
			approved_authentication_method TEXT CHECK (approved_authentication_method IS NULL OR approved_authentication_method IN ('totp', 'passkey')),
			approved_at INTEGER,
			cancelled_by TEXT REFERENCES users(id),
			cancelled_at INTEGER,
			reset_id TEXT UNIQUE REFERENCES account_security_resets(id),
			CHECK (expires_at > prepared_at),
			CHECK ((approved_by IS NULL) = (approved_at IS NULL)),
			CHECK ((cancelled_by IS NULL) = (cancelled_at IS NULL)),
			CHECK (approved_by IS NULL OR approved_by != prepared_by),
			CHECK (prepared_by != user_id),
			CHECK (approved_by IS NULL OR approved_by != user_id),
			CHECK ((status='pending' AND approved_by IS NULL AND cancelled_by IS NULL AND reset_id IS NULL) OR status!='pending'),
			CHECK ((status='issued' AND approved_by IS NOT NULL AND cancelled_by IS NULL AND reset_id IS NOT NULL) OR status!='issued'),
			CHECK ((status='cancelled' AND approved_by IS NULL AND cancelled_by IS NOT NULL AND reset_id IS NULL) OR status!='cancelled'),
			CHECK ((status='expired' AND approved_by IS NULL AND cancelled_by IS NULL AND reset_id IS NULL) OR status!='expired')
		)`,
		`CREATE TABLE IF NOT EXISTS account_security_review_cursors (
			user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
			audit_sequence INTEGER NOT NULL CHECK (audit_sequence >= 0),
			reviewed_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS account_erasure_approvals (
			id TEXT PRIMARY KEY CHECK (length(id) = 33 AND substr(id, 1, 17) = 'erasure-approval-' AND id NOT GLOB '*[^A-Za-z0-9_-]*'),
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
			state_token TEXT NOT NULL CHECK (length(state_token) = 50 AND substr(state_token, 1, 7) = 'sha256-'),
			schema_version INTEGER NOT NULL CHECK (schema_version >= 36),
			retention_policy_id TEXT NOT NULL CHECK (length(retention_policy_id) = 50 AND substr(retention_policy_id, 1, 7) = 'sha256-'),
			retention_disclosure_version INTEGER NOT NULL CHECK (retention_disclosure_version >= 2),
			rows_to_erase INTEGER NOT NULL CHECK (rows_to_erase >= 0),
			rows_to_pseudonymize INTEGER NOT NULL CHECK (rows_to_pseudonymize >= 1),
			rows_retained INTEGER NOT NULL CHECK (rows_retained >= 0),
			status TEXT NOT NULL CHECK (status IN ('pending', 'applied', 'cancelled', 'expired', 'superseded')),
			prepared_by TEXT NOT NULL REFERENCES users(id),
			prepared_authentication_method TEXT NOT NULL CHECK (prepared_authentication_method IN ('totp', 'passkey')),
			prepared_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			approved_by TEXT REFERENCES users(id),
			approved_authentication_method TEXT CHECK (approved_authentication_method IS NULL OR approved_authentication_method IN ('totp', 'passkey')),
			approved_at INTEGER,
			cancelled_by TEXT REFERENCES users(id),
			cancelled_at INTEGER,
			tombstone_username TEXT,
			CHECK (expires_at > prepared_at),
			CHECK (prepared_by != user_id),
			CHECK ((approved_by IS NULL) = (approved_at IS NULL)),
			CHECK ((cancelled_by IS NULL) = (cancelled_at IS NULL)),
			CHECK (approved_by IS NULL OR (approved_by != prepared_by AND approved_by != user_id)),
			CHECK ((status='pending' AND approved_by IS NULL AND cancelled_by IS NULL AND tombstone_username IS NULL) OR status!='pending'),
			CHECK ((status='applied' AND approved_by IS NOT NULL AND cancelled_by IS NULL AND tombstone_username IS NOT NULL) OR status!='applied'),
			CHECK ((status='cancelled' AND approved_by IS NULL AND cancelled_by IS NOT NULL AND tombstone_username IS NULL) OR status!='cancelled'),
			CHECK ((status IN ('expired', 'superseded') AND approved_by IS NULL AND cancelled_by IS NULL AND tombstone_username IS NULL) OR status NOT IN ('expired', 'superseded'))
		)`,
		`CREATE TABLE IF NOT EXISTS security_notification_webhook_cursors (
			endpoint_id TEXT PRIMARY KEY CHECK (length(endpoint_id) = 64 AND endpoint_id NOT GLOB '*[^0-9a-f]*'),
			pseudonym_key BLOB NOT NULL CHECK (length(pseudonym_key) = 32),
			audit_sequence INTEGER NOT NULL CHECK (audit_sequence >= 0),
			initialized_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			last_success_at INTEGER,
			consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures BETWEEN 0 AND 1000000),
			next_attempt_at INTEGER NOT NULL,
			last_error_code TEXT CHECK (last_error_code IS NULL OR last_error_code IN ('transport-error', 'receiver-rejected', 'cursor-conflict')),
			CHECK (updated_at >= initialized_at),
			CHECK (last_success_at IS NULL OR last_success_at >= initialized_at)
		)`,
		`CREATE TABLE IF NOT EXISTS oidc_subject_mappings (
			id TEXT PRIMARY KEY,
			subject_hash BLOB NOT NULL UNIQUE CHECK (length(subject_hash) = 32),
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			created_at INTEGER NOT NULL,
			created_by TEXT NOT NULL REFERENCES users(id)
		)`,
		`CREATE TABLE IF NOT EXISTS team_host_policy_plan_approvals (
			id TEXT PRIMARY KEY,
			file_sha256 TEXT NOT NULL CHECK (length(file_sha256) = 64),
			policies_sha256 TEXT NOT NULL CHECK (length(policies_sha256) = 64),
			revisions_sha256 TEXT NOT NULL CHECK (length(revisions_sha256) = 64),
			target_count INTEGER NOT NULL CHECK (target_count BETWEEN 1 AND 1000),
			status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'applied', 'cancelled', 'expired', 'superseded')),
			prepared_by TEXT NOT NULL REFERENCES users(id),
			prepared_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			approved_by TEXT REFERENCES users(id),
			approved_at INTEGER,
			applied_by TEXT REFERENCES users(id),
			applied_at INTEGER,
			cancelled_by TEXT REFERENCES users(id),
			cancelled_at INTEGER,
			signature_sha256 TEXT CHECK (signature_sha256 IS NULL OR length(signature_sha256) = 64),
			signing_key_id TEXT,
			signature_expires_at INTEGER,
			CHECK (expires_at > prepared_at),
			CHECK ((status = 'pending' AND approved_by IS NULL AND approved_at IS NULL) OR status != 'pending'),
			CHECK ((approved_by IS NULL) = (approved_at IS NULL)),
			CHECK ((applied_by IS NULL) = (applied_at IS NULL)),
			CHECK ((cancelled_by IS NULL) = (cancelled_at IS NULL)),
			CHECK (status NOT IN ('approved', 'applied') OR approved_by IS NOT NULL),
			CHECK (status != 'applied' OR applied_by IS NOT NULL),
			CHECK (status != 'cancelled' OR cancelled_by IS NOT NULL),
			CHECK (approved_by IS NULL OR approved_by != prepared_by),
			CHECK ((signature_sha256 IS NULL) = (signing_key_id IS NULL)),
			CHECK ((signature_sha256 IS NULL) = (signature_expires_at IS NULL)),
			CHECK (signature_expires_at IS NULL OR signature_expires_at >= expires_at)
		)`,
		`CREATE TABLE IF NOT EXISTS team_policy_templates (
			id TEXT PRIMARY KEY CHECK (length(id) = 32 AND substr(id, 1, 16) = 'policy-template-' AND id NOT GLOB '*[^A-Za-z0-9_-]*'),
			name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 320),
			name_key TEXT NOT NULL UNIQUE CHECK (length(name_key) BETWEEN 1 AND 320),
			enforced INTEGER NOT NULL CHECK (enforced IN (0, 1)),
			max_trust_lease TEXT NOT NULL CHECK (max_trust_lease IN ('', '8h', '7d', '30d', 'manual')),
			max_session_duration TEXT NOT NULL CHECK (max_session_duration IN ('', '30m', '1h', '4h', 'manual')),
			allowed_capabilities_json TEXT NOT NULL CHECK (length(allowed_capabilities_json) BETWEEN 2 AND 256),
			revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
			created_at INTEGER NOT NULL CHECK (created_at > 0),
			updated_at INTEGER NOT NULL CHECK (updated_at >= created_at),
			updated_by TEXT NOT NULL CHECK (length(updated_by) BETWEEN 1 AND 128),
			CHECK ((enforced = 1 AND max_trust_lease != '' AND max_session_duration != '') OR
				(enforced = 0 AND max_trust_lease = '' AND max_session_duration = '' AND allowed_capabilities_json = '[]'))
		)`,
		`CREATE TABLE IF NOT EXISTS team_host_policy_rollouts (
			id TEXT PRIMARY KEY CHECK (length(id) = 31 AND substr(id, 1, 15) = 'policy-rollout-' AND id NOT GLOB '*[^A-Za-z0-9_-]*'),
			approval_id TEXT NOT NULL UNIQUE REFERENCES team_host_policy_plan_approvals(id) ON DELETE RESTRICT,
			file_sha256 TEXT NOT NULL CHECK (length(file_sha256) = 64),
			policies_sha256 TEXT NOT NULL CHECK (length(policies_sha256) = 64),
			revisions_sha256 TEXT NOT NULL CHECK (length(revisions_sha256) = 64),
			target_count INTEGER NOT NULL CHECK (target_count BETWEEN 1 AND 1000),
			targets_json TEXT NOT NULL CHECK (length(targets_json) BETWEEN 2 AND 1048576),
			status TEXT NOT NULL CHECK (status IN ('scheduled', 'applied', 'cancelled', 'failed', 'expired')),
			scheduled_for INTEGER NOT NULL,
			scheduled_by TEXT NOT NULL REFERENCES users(id),
			created_at INTEGER NOT NULL,
			completed_at INTEGER,
			failure_code TEXT CHECK (failure_code IS NULL OR failure_code IN ('stale_revision', 'invalid_binding')),
			delivery_status TEXT NOT NULL CHECK (delivery_status IN ('not_ready', 'pending', 'completed')),
			delivery_attempts INTEGER NOT NULL DEFAULT 0 CHECK (delivery_attempts BETWEEN 0 AND 1000000),
			last_delivery_at INTEGER,
			delivered_at INTEGER,
			applied_results_json TEXT CHECK (applied_results_json IS NULL OR length(applied_results_json) BETWEEN 2 AND 1048576),
			CHECK (scheduled_for >= created_at),
			CHECK ((status = 'scheduled' AND completed_at IS NULL) OR (status != 'scheduled' AND completed_at IS NOT NULL)),
			CHECK ((status = 'failed') = (failure_code IS NOT NULL)),
			CHECK ((status = 'applied' AND delivery_status IN ('pending', 'completed')) OR (status != 'applied' AND delivery_status = 'not_ready')),
			CHECK ((delivery_status = 'completed') = (delivered_at IS NOT NULL)),
			CHECK (last_delivery_at IS NULL OR delivery_attempts > 0)
		)`,
		historyEndIndex, mailOutboxSchema, personalDeviceSchema, enrollmentLoginSchema, removedDeviceSchema, toolOrderSchema,
		`CREATE INDEX IF NOT EXISTS audit_events_time_idx ON audit_events(occurred_at DESC)`,
		emailAccountIndex,
		emailSendTimeIndex,
		`CREATE INDEX IF NOT EXISTS email_code_sends_email_idx ON email_code_sends(email, sent_at)`,
		`CREATE INDEX IF NOT EXISTS email_code_sends_ip_idx ON email_code_sends(remote_ip, sent_at)`,
		`CREATE INDEX IF NOT EXISTS relay_monitor_samples_revision_time_idx ON relay_monitor_samples(source_revision, reserved_at DESC)`,
		`CREATE INDEX IF NOT EXISTS relay_agent_monitor_samples_revision_time_idx ON relay_agent_monitor_samples(source_revision, reserved_at DESC)`,
		`CREATE INDEX IF NOT EXISTS relay_viewer_monitor_samples_revision_time_idx ON relay_viewer_monitor_samples(source_revision, reserved_at DESC)`,
		`CREATE INDEX IF NOT EXISTS relay_monitor_alerts_scope_time_idx ON relay_monitor_alerts(source_revision, schedule_interval_seconds, schedule_daily_budget, opened_at DESC)`,
		`CREATE INDEX IF NOT EXISTS relay_monitor_alert_events_time_idx ON relay_monitor_alert_events(sequence DESC, occurred_at DESC)`,
		`CREATE INDEX IF NOT EXISTS relay_operations_outbox_due_idx ON relay_operations_outbox(endpoint_id, status, next_attempt_at, event_sequence)`,
		`CREATE INDEX IF NOT EXISTS user_recovery_codes_batch_idx ON user_recovery_codes(user_id, batch_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS passkey_credentials_user_rp_idx ON passkey_credentials(user_id, rp_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS devices_status_idx ON devices(status, last_seen_at DESC)`,
		`CREATE INDEX IF NOT EXISTS device_key_rotations_time_idx ON device_key_rotations(device_id, rotated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS viewer_identities_status_idx ON viewer_identities(status, last_seen_at DESC)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS team_invitations_open_username_idx ON team_invitations(lower(username)) WHERE consumed_at IS NULL AND revoked_at IS NULL`,
		`CREATE INDEX IF NOT EXISTS device_group_memberships_device_idx ON device_group_memberships(device_id, group_id)`,
		`CREATE INDEX IF NOT EXISTS user_device_access_device_idx ON user_device_access(device_id, user_id)`,
		`CREATE INDEX IF NOT EXISTS user_group_access_group_idx ON user_group_access(group_id, user_id)`,
		`CREATE INDEX IF NOT EXISTS team_invitation_device_access_device_idx ON team_invitation_device_access(device_id, invitation_id)`,
		`CREATE INDEX IF NOT EXISTS team_invitation_group_access_group_idx ON team_invitation_group_access(group_id, invitation_id)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS account_security_resets_open_user_idx ON account_security_resets(user_id) WHERE consumed_at IS NULL AND revoked_at IS NULL`,
		`CREATE INDEX IF NOT EXISTS account_security_resets_expiry_idx ON account_security_resets(expires_at) WHERE consumed_at IS NULL AND revoked_at IS NULL`,
		`CREATE UNIQUE INDEX IF NOT EXISTS account_security_reset_approvals_open_user_idx ON account_security_reset_approvals(user_id) WHERE status='pending'`,
		`CREATE INDEX IF NOT EXISTS account_security_reset_approvals_status_idx ON account_security_reset_approvals(status, expires_at, prepared_at DESC)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS account_erasure_approvals_open_user_idx ON account_erasure_approvals(user_id) WHERE status='pending'`,
		`CREATE INDEX IF NOT EXISTS account_erasure_approvals_status_idx ON account_erasure_approvals(status, expires_at, prepared_at DESC)`,
		`CREATE INDEX IF NOT EXISTS oidc_subject_mappings_user_idx ON oidc_subject_mappings(user_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS team_host_policy_plan_approvals_open_idx ON team_host_policy_plan_approvals(status, expires_at, prepared_at DESC)`,
		`CREATE INDEX IF NOT EXISTS team_host_policy_plan_approvals_digest_idx ON team_host_policy_plan_approvals(file_sha256, revisions_sha256, prepared_at DESC)`,
		`CREATE INDEX IF NOT EXISTS team_host_policy_rollouts_due_idx ON team_host_policy_rollouts(status, scheduled_for, id)`,
		`CREATE INDEX IF NOT EXISTS team_host_policy_rollouts_delivery_idx ON team_host_policy_rollouts(delivery_status, completed_at, id)`,
		`CREATE TRIGGER IF NOT EXISTS instance_lineage_reject_update BEFORE UPDATE ON instance_lineages
		BEGIN SELECT RAISE(ABORT, 'instance lineage is immutable'); END`,
		`CREATE TRIGGER IF NOT EXISTS instance_lineage_reject_delete BEFORE DELETE ON instance_lineages
		BEGIN SELECT RAISE(ABORT, 'instance lineage is immutable'); END`,
	}
	statements = append(statements, accountErasureApprovalTriggerStatements()...)
	statements = append(statements, accountSecurityResetApprovalStrongTriggerStatements()...)
	statements = append(statements, auditArchiveTriggerStatements()...)
	statements = append(statements, resumeTokenSchemaStatements()...)
	for _, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("create schema: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES(?, ?)`, CurrentSchemaVersion, s.now().UTC().Unix()); err != nil {
		return fmt.Errorf("record schema version: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit schema initialization: %w", err)
	}
	return nil
}

func sameStringList(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func (s *Store) rejectNewerSchema(ctx context.Context) error {
	var table string
	err := s.db.QueryRowContext(ctx, `SELECT name FROM sqlite_schema WHERE type='table' AND name='schema_migrations'`).Scan(&table)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect existing schema: %w", err)
	}
	var version int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		return fmt.Errorf("read existing schema version: %w", err)
	}
	if version > CurrentSchemaVersion {
		return fmt.Errorf("database schema %d is newer than supported schema %d", version, CurrentSchemaVersion)
	}
	return nil
}

func (s *Store) EnsureInstance(ctx context.Context, name string) (Instance, bool, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "OpenFieldRemote"
	}
	if !ValidInstanceName(name) {
		return Instance{}, false, errors.New("instance name must contain 1 to 80 visible characters")
	}
	now := s.now().UTC()
	result, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO instances(id, name, created_at, updated_at) VALUES('default', ?, ?, ?)`, name, now.Unix(), now.Unix())
	if err != nil {
		return Instance{}, false, fmt.Errorf("initialize instance: %w", err)
	}
	rows, _ := result.RowsAffected()
	if err := s.ensureInstanceLineage(ctx, "default"); err != nil {
		return Instance{}, false, err
	}
	instance, err := s.Instance(ctx)
	return instance, rows == 1, err
}

func (s *Store) Instance(ctx context.Context) (Instance, error) {
	var item Instance
	var created, updated int64
	err := s.db.QueryRowContext(ctx, `SELECT instances.id, instance_lineages.lineage_id, instances.name, instances.created_at, instances.updated_at
		FROM instances JOIN instance_lineages ON instance_lineages.instance_id=instances.id WHERE instances.id='default'`).
		Scan(&item.ID, &item.LineageID, &item.Name, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return Instance{}, ErrNotFound
	}
	if err != nil {
		return Instance{}, fmt.Errorf("load instance: %w", err)
	}
	if !ValidInstanceLineageID(item.LineageID) {
		return Instance{}, errors.New("load instance: invalid deployment lineage")
	}
	item.CreatedAt = time.Unix(created, 0).UTC()
	item.UpdatedAt = time.Unix(updated, 0).UTC()
	return item, nil
}

func (s *Store) ensureInstanceLineage(ctx context.Context, instanceID string) error {
	var existing string
	err := s.db.QueryRowContext(ctx, `SELECT lineage_id FROM instance_lineages WHERE instance_id=?`, instanceID).Scan(&existing)
	if err == nil {
		if !ValidInstanceLineageID(existing) {
			return errors.New("load instance lineage: invalid deployment lineage")
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("load instance lineage: %w", err)
	}
	lineageID, err := newInstanceLineageID()
	if err != nil {
		return fmt.Errorf("generate instance lineage: %w", err)
	}
	result, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO instance_lineages(instance_id, lineage_id, created_at)
		SELECT id, ?, created_at FROM instances WHERE id=?`, lineageID, instanceID)
	if err != nil {
		return fmt.Errorf("initialize instance lineage: %w", err)
	}
	if rows, _ := result.RowsAffected(); rows == 0 {
		if err := s.db.QueryRowContext(ctx, `SELECT lineage_id FROM instance_lineages WHERE instance_id=?`, instanceID).Scan(&existing); err != nil {
			return fmt.Errorf("confirm instance lineage: %w", err)
		}
		if !ValidInstanceLineageID(existing) {
			return errors.New("confirm instance lineage: invalid deployment lineage")
		}
	}
	return nil
}

func (s *Store) UpdateInstanceName(ctx context.Context, name string) (Instance, error) {
	name = strings.TrimSpace(name)
	if !ValidInstanceName(name) {
		return Instance{}, errors.New("instance name must contain 1 to 80 visible characters")
	}
	now := s.now().UTC().Unix()
	result, err := s.db.ExecContext(ctx, `UPDATE instances SET name=?, updated_at=? WHERE id='default'`, name, now)
	if err != nil {
		return Instance{}, fmt.Errorf("update instance name: %w", err)
	}
	rows, _ := result.RowsAffected()
	if rows != 1 {
		return Instance{}, ErrNotFound
	}
	return s.Instance(ctx)
}

// ValidInstanceName defines the user-visible identity label accepted by both
// durable storage and the Server mutation boundary.
func ValidInstanceName(name string) bool {
	return name != "" && utf8.ValidString(name) && utf8.RuneCountInString(name) <= 80 &&
		name == strings.TrimSpace(name) && strings.IndexFunc(name, func(character rune) bool {
		return unicode.IsControl(character) || unicode.Is(unicode.Cf, character) ||
			character == '\u2028' || character == '\u2029'
	}) < 0
}

// ValidInstanceLineageID accepts the immutable 192-bit public lineage label.
// It identifies one backup/restore lineage but is not an authentication key.
func ValidInstanceLineageID(value string) bool {
	if len(value) != 36 || !strings.HasPrefix(value, "ofi-") {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, "ofi-"))
	return err == nil && len(raw) == 24 && "ofi-"+base64.RawURLEncoding.EncodeToString(raw) == value
}

func newInstanceLineageID() (string, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "ofi-" + base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func instanceLineageTriggerNames() []string {
	return []string{"instance_lineage_reject_update", "instance_lineage_reject_delete"}
}

func (s *Store) OwnerCredential(ctx context.Context) (identity.Credential, error) {
	var credential identity.Credential
	err := s.db.QueryRowContext(ctx, `SELECT id, username, display_name, role, password_salt, password_digest, password_iterations FROM users WHERE id=? AND disabled=0 AND security_reset_required=0`, ownerID).Scan(
		&credential.UserID, &credential.Username, &credential.DisplayName, &credential.Role,
		&credential.Salt, &credential.Digest, &credential.Iterations,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return identity.Credential{}, ErrNotFound
	}
	if err != nil {
		return identity.Credential{}, fmt.Errorf("load owner credential: %w", err)
	}
	return credential, nil
}

func (s *Store) CreateOwner(ctx context.Context, credential identity.Credential) error {
	if credential.UserID != ownerID || credential.Role != "owner" || credential.Username == "" || credential.DisplayName == "" ||
		credential.Iterations < 1 || len(credential.Salt) < 16 || len(credential.Digest) != sha256.Size {
		return errors.New("owner credential is invalid")
	}
	now := s.now().UTC().Unix()
	_, err := s.db.ExecContext(ctx, `INSERT INTO users(id, username, display_name, role, password_salt, password_digest, password_iterations, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		credential.UserID, credential.Username, credential.DisplayName, credential.Role,
		credential.Salt, credential.Digest, credential.Iterations, now, now,
	)
	if err != nil {
		return fmt.Errorf("create owner: %w", err)
	}
	return nil
}

func (s *Store) UpdateOwnerCredential(ctx context.Context, credential identity.Credential) error {
	if credential.UserID != ownerID {
		return errors.New("owner credential has invalid user ID")
	}
	return s.UpdateUserCredential(ctx, credential)
}

// UpdateUserCredential atomically replaces one active local user's password
// verifier and revokes that same user's recovery codes. Principal fields are
// deliberately not accepted from the caller: username, display name, and role
// remain under the team-management workflow.
func (s *Store) UpdateUserCredential(ctx context.Context, credential identity.Credential) error {
	if strings.TrimSpace(credential.UserID) == "" || credential.Iterations < 1 || len(credential.Salt) < 16 || len(credential.Digest) != sha256.Size {
		return errors.New("user credential is invalid")
	}
	now := s.now().UTC().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("start user credential update: %w", err)
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE users SET password_salt=?, password_digest=?, password_iterations=?, updated_at=? WHERE id=? AND disabled=0 AND security_reset_required=0`,
		credential.Salt, credential.Digest, credential.Iterations, now, credential.UserID)
	if err != nil {
		return fmt.Errorf("update user credential: %w", err)
	}
	rows, _ := result.RowsAffected()
	if rows != 1 {
		return ErrNotFound
	}
	// Password replacement is a recovery event. Invalidate every previously
	// printed recovery code so a stale paper/exported copy cannot outlive the
	// newly established password.
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_recovery_codes WHERE user_id=?`, credential.UserID); err != nil {
		return fmt.Errorf("revoke user recovery codes: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit user credential update: %w", err)
	}
	return nil
}

// EnsureBootstrapEnrollment records a deployment-supplied token exactly once.
// A consumed token remains consumed across restarts; changing the secret creates
// a new one-time token.
func (s *Store) EnsureBootstrapEnrollment(ctx context.Context, secret string, lifetime time.Duration) (bool, error) {
	if secret == "" {
		return false, nil
	}
	if lifetime <= 0 {
		lifetime = 30 * 24 * time.Hour
	}
	hash := sha256.Sum256([]byte(secret))
	now := s.now().UTC()
	id := "bootstrap-" + hex.EncodeToString(hash[:8])
	result, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO enrollment_tokens(id, secret_hash, created_at, expires_at, max_uses, uses, created_by) VALUES(?, ?, ?, ?, 1, 0, 'environment')`, id, hash[:], now.Unix(), now.Add(lifetime).Unix())
	if err != nil {
		return false, fmt.Errorf("initialize bootstrap enrollment: %w", err)
	}
	rows, _ := result.RowsAffected()
	return rows == 1, nil
}

func (s *Store) CreateEnrollmentToken(ctx context.Context, createdBy string, lifetime time.Duration) (string, EnrollmentToken, error) {
	return s.createEnrollmentToken(ctx, createdBy, "", lifetime)
}

func (s *Store) createEnrollmentToken(ctx context.Context, createdBy, login string, lifetime time.Duration) (string, EnrollmentToken, error) {
	if lifetime <= 0 || lifetime > 24*time.Hour {
		return "", EnrollmentToken{}, errors.New("enrollment token lifetime must be within 24 hours")
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", EnrollmentToken{}, err
	}
	secret := base64.RawURLEncoding.EncodeToString(raw[:])
	hash := sha256.Sum256([]byte(secret))
	now := s.now().UTC()
	item := EnrollmentToken{
		ID: "join-" + hex.EncodeToString(hash[:8]), CreatedAt: now,
		ExpiresAt: now.Add(lifetime), MaxUses: 1, CreatedBy: createdBy,
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", EnrollmentToken{}, err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO enrollment_tokens(id, secret_hash, created_at, expires_at, max_uses, uses, created_by) VALUES(?, ?, ?, ?, 1, 0, ?)`,
		item.ID, hash[:], item.CreatedAt.Unix(), item.ExpiresAt.Unix(), createdBy)
	if err != nil {
		return "", EnrollmentToken{}, fmt.Errorf("create enrollment token: %w", err)
	}
	if login != "" {
		if _, err = tx.ExecContext(ctx, "INSERT INTO enrollment_logins(token_id,login_id) VALUES(?,?)", item.ID, login); err != nil {
			return "", EnrollmentToken{}, err
		}
	}
	return secret, item, tx.Commit()
}

func (s *Store) ListEnrollmentTokens(ctx context.Context) ([]EnrollmentToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, created_at, expires_at, max_uses, uses, created_by FROM enrollment_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list enrollment tokens: %w", err)
	}
	defer rows.Close()
	items := make([]EnrollmentToken, 0)
	for rows.Next() {
		var item EnrollmentToken
		var created, expires int64
		if err := rows.Scan(&item.ID, &created, &expires, &item.MaxUses, &item.Uses, &item.CreatedBy); err != nil {
			return nil, err
		}
		item.CreatedAt = time.Unix(created, 0).UTC()
		item.ExpiresAt = time.Unix(expires, 0).UTC()
		items = append(items, item)
	}
	return items, rows.Err()
}

// AuthorizeDevice verifies a known device key or atomically consumes a
// one-time enrollment token before creating a new device identity.
func (s *Store) AuthorizeDevice(ctx context.Context, device Device, token string, allowOpenEnrollment bool) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var existingKey []byte
	var status string
	err = tx.QueryRowContext(ctx, `SELECT public_key, status FROM devices WHERE id=?`, device.ID).Scan(&existingKey, &status)
	if err == nil {
		if status == "revoked" {
			return false, ErrDeviceRevoked
		}
		if !bytesEqual(existingKey, device.PublicKey) {
			return false, ErrDeviceKeyMismatch
		}
		now := s.now().UTC().Unix()
		if token != "" {
			if err := bindKnownHost(ctx, tx, device.ID, token, now); err != nil {
				return false, err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE devices SET name=?, platform=?, version=?, last_seen_at=? WHERE id=?`, device.Name, device.Platform, device.Version, now, device.ID); err != nil {
			return false, err
		}
		return false, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	// The account that created the token owns the new device: a member who
	// signs in on their own Mac sees and controls it from their other devices.
	var enrolledBy string
	if !allowOpenEnrollment {
		if token == "" {
			return false, ErrEnrollmentDenied
		}
		hash := sha256.Sum256([]byte(token))
		now := s.now().UTC().Unix()
		if err := tx.QueryRowContext(ctx, `SELECT created_by FROM enrollment_tokens WHERE secret_hash=? AND uses < max_uses AND expires_at > ?`, hash[:], now).Scan(&enrolledBy); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return false, ErrEnrollmentDenied
			}
			return false, err
		}
		result, err := tx.ExecContext(ctx, `UPDATE enrollment_tokens SET uses=uses+1 WHERE secret_hash=? AND uses < max_uses AND expires_at > ?`, hash[:], now)
		if err != nil {
			return false, err
		}
		rows, _ := result.RowsAffected()
		if rows != 1 {
			return false, ErrEnrollmentDenied
		}
	}
	now := s.now().UTC()
	fingerprint := fingerprint(device.PublicKey)
	_, err = tx.ExecContext(ctx, `INSERT INTO devices(id, name, platform, version, public_key, key_fingerprint, status, created_at, last_seen_at) VALUES(?, ?, ?, ?, ?, ?, 'active', ?, ?)`,
		device.ID, device.Name, device.Platform, device.Version, device.PublicKey, fingerprint, now.Unix(), now.Unix())
	if err != nil {
		return false, err
	}
	if enrolledBy != "" && enrolledBy != "environment" {
		hash := sha256.Sum256([]byte(token))
		if _, err := tx.ExecContext(ctx, `UPDATE enrollment_logins SET device_id=? WHERE token_id=(SELECT id FROM enrollment_tokens WHERE secret_hash=?)`, device.ID, hash[:]); err != nil {
			return false, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_device_access(user_id, device_id, access, created_at, created_by)
			SELECT id, ?, 'control', ?, id FROM users WHERE id=?`, device.ID, now.Unix(), enrolledBy); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// AuthorizeDeviceKeyRotation atomically replaces a known active Agent key
// only when the currently stored key signed the durable continuity
// certificate and the connecting replacement key has already proven
// possession to the Relay. Repeating the same committed transition is
// idempotent so an Agent can recover when the ready response was lost.
func (s *Store) AuthorizeDeviceKeyRotation(ctx context.Context, device Device, previousPublicKey, signature []byte) (bool, error) {
	if len(device.PublicKey) != ed25519.PublicKeySize || len(previousPublicKey) != ed25519.PublicKeySize ||
		len(signature) != ed25519.SignatureSize || bytesEqual(device.PublicKey, previousPublicKey) {
		return false, ErrDeviceKeyMismatch
	}
	previousEncoded := base64.RawURLEncoding.EncodeToString(previousPublicKey)
	currentEncoded := base64.RawURLEncoding.EncodeToString(device.PublicKey)
	if !ed25519.Verify(ed25519.PublicKey(previousPublicKey), protocol.AgentKeyRotationPayload(device.ID, previousEncoded, currentEncoded), signature) {
		return false, ErrDeviceKeyMismatch
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var existingKey []byte
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT public_key, status FROM devices WHERE id=?`, device.ID).Scan(&existingKey, &status); errors.Is(err, sql.ErrNoRows) {
		return false, ErrEnrollmentDenied
	} else if err != nil {
		return false, err
	}
	if status == "revoked" {
		return false, ErrDeviceRevoked
	}
	now := s.now().UTC().Unix()
	if bytesEqual(existingKey, device.PublicKey) {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT 1 FROM device_key_rotations WHERE device_id=? AND previous_public_key=? AND public_key=? AND signature=?`,
			device.ID, previousPublicKey, device.PublicKey, signature).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
			return false, ErrDeviceKeyMismatch
		} else if err != nil {
			return false, err
		}
		result, err := tx.ExecContext(ctx, `UPDATE devices SET name=?, platform=?, version=?, last_seen_at=? WHERE id=? AND status='active'`,
			device.Name, device.Platform, device.Version, now, device.ID)
		if err != nil {
			return false, err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return false, err
		}
		if rows != 1 {
			return false, ErrDeviceRevoked
		}
		return false, tx.Commit()
	}
	if !bytesEqual(existingKey, previousPublicKey) {
		return false, ErrDeviceKeyMismatch
	}
	var sequence int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(sequence), 0) + 1 FROM device_key_rotations WHERE device_id=?`, device.ID).Scan(&sequence); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO device_key_rotations(device_id, sequence, previous_public_key, public_key, signature, rotated_at) VALUES(?, ?, ?, ?, ?, ?)`,
		device.ID, sequence, previousPublicKey, device.PublicKey, signature, now); err != nil {
		return false, fmt.Errorf("record device key rotation: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE devices SET name=?, platform=?, version=?, public_key=?, key_fingerprint=?, last_seen_at=? WHERE id=? AND status='active' AND public_key=?`,
		device.Name, device.Platform, device.Version, device.PublicKey, fingerprint(device.PublicKey), now, device.ID, previousPublicKey)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if rows != 1 {
		return false, ErrDeviceRevoked
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// ListDeviceKeyRotations returns the newest bounded continuity chain in
// ascending order. The database retains the complete history; the Web payload
// is capped to keep a compromised/local looping Agent from inflating every
// device-directory response without bound.
func (s *Store) ListDeviceKeyRotations(ctx context.Context, deviceID string, limit int) ([]DeviceKeyRotation, error) {
	if deviceID == "" || limit < 1 || limit > 64 {
		return nil, ErrNotFound
	}
	rows, err := s.db.QueryContext(ctx, `SELECT sequence, previous_public_key, public_key, signature, rotated_at FROM (
		SELECT sequence, previous_public_key, public_key, signature, rotated_at
		FROM device_key_rotations WHERE device_id=? ORDER BY sequence DESC LIMIT ?
	) ORDER BY sequence`, deviceID, limit)
	if err != nil {
		return nil, fmt.Errorf("list device key rotations: %w", err)
	}
	defer rows.Close()
	items := make([]DeviceKeyRotation, 0)
	for rows.Next() {
		var item DeviceKeyRotation
		var rotatedAt int64
		if err := rows.Scan(&item.Sequence, &item.PreviousPublicKey, &item.PublicKey, &item.Signature, &rotatedAt); err != nil {
			return nil, err
		}
		item.RotatedAt = time.Unix(rotatedAt, 0).UTC()
		items = append(items, item)
	}
	return items, rows.Err()
}

const deviceColumns = `d.id, d.name, d.platform, d.version, d.public_key, d.key_fingerprint, d.status,
		d.created_at, d.last_seen_at, d.last_connected_at, d.revoked_at, COALESCE(ds.alias, ''), COALESCE(ds.group_name, ''),
		COALESCE(ds.notes, ''), COALESCE(ds.favorite, 0), ds.updated_at`
const deviceTables = ` FROM devices d LEFT JOIN device_settings ds ON ds.device_id=d.id`
const deviceOrder = ` ORDER BY COALESCE(ds.favorite, 0) DESC, COALESCE(NULLIF(ds.alias, ''), d.name), d.id`

func scanDevice(rows *sql.Rows, extra ...any) (Device, error) {
	var item Device
	var created, seen int64
	var connected, revoked, settingsAt sql.NullInt64
	var favorite int
	fields := []any{&item.ID, &item.Name, &item.Platform, &item.Version, &item.PublicKey, &item.KeyFingerprint, &item.Status,
		&created, &seen, &connected, &revoked, &item.Alias, &item.Group, &item.Notes, &favorite, &settingsAt}
	if err := rows.Scan(append(fields, extra...)...); err != nil {
		return Device{}, err
	}
	item.Favorite = favorite == 1
	item.CreatedAt = time.Unix(created, 0).UTC()
	item.LastSeenAt = time.Unix(seen, 0).UTC()
	if connected.Valid {
		value := time.Unix(connected.Int64, 0).UTC()
		item.LastConnectedAt = &value
	}
	if revoked.Valid {
		value := time.Unix(revoked.Int64, 0).UTC()
		item.RevokedAt = &value
	}
	if settingsAt.Valid {
		value := time.Unix(settingsAt.Int64, 0).UTC()
		item.SettingsAt = &value
	}

	return item, nil
}

func (s *Store) ListDevices(ctx context.Context) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+deviceColumns+deviceTables+deviceOrder)
	if err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}
	defer rows.Close()
	items := make([]Device, 0)
	for rows.Next() {
		item, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// MarkDeviceConnected records a successfully authorized remote desktop
// session. Agent heartbeats and failed connection attempts must not call it.
func (s *Store) MarkDeviceConnected(ctx context.Context, id string) error {
	if id == "" {
		return ErrNotFound
	}
	now := s.now().UTC().Unix()
	result, err := s.db.ExecContext(ctx, `UPDATE devices SET last_connected_at=? WHERE id=? AND status='active'`, now, id)
	if err != nil {
		return fmt.Errorf("mark device connected: %w", err)
	}
	rows, _ := result.RowsAffected()
	if rows != 1 {
		return ErrNotFound
	}
	return nil
}

// UpdateDeviceSettings persists owner-controlled presentation metadata without
// changing the name or platform asserted by the authenticated Agent.
func (s *Store) UpdateDeviceSettings(ctx context.Context, id string, settings DeviceSettings) (Device, error) {
	settings.Alias = strings.TrimSpace(settings.Alias)
	settings.Group = strings.TrimSpace(settings.Group)
	settings.Notes = strings.TrimSpace(settings.Notes)
	if id == "" || utf8.RuneCountInString(settings.Alias) > 80 || utf8.RuneCountInString(settings.Group) > 40 || utf8.RuneCountInString(settings.Notes) > 500 {
		return Device{}, ErrDeviceSettings
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Device{}, err
	}
	defer tx.Rollback()
	var exists int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM devices WHERE id=?`, id).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return Device{}, ErrNotFound
	} else if err != nil {
		return Device{}, err
	}
	favorite := 0
	if settings.Favorite {
		favorite = 1
	}
	now := s.now().UTC().Unix()
	if _, err := tx.ExecContext(ctx, `INSERT INTO device_settings(device_id, alias, group_name, notes, favorite, updated_at)
		VALUES(?, ?, ?, ?, ?, ?)
		ON CONFLICT(device_id) DO UPDATE SET alias=excluded.alias, group_name=excluded.group_name,
		notes=excluded.notes, favorite=excluded.favorite, updated_at=excluded.updated_at`,
		id, settings.Alias, settings.Group, settings.Notes, favorite, now); err != nil {
		return Device{}, fmt.Errorf("update device settings: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Device{}, err
	}
	items, err := s.ListDevices(ctx)
	if err != nil {
		return Device{}, err
	}
	for _, item := range items {
		if item.ID == id {
			return item, nil
		}
	}
	return Device{}, ErrNotFound
}

// DeviceTrustPolicy returns an explicit row or the virtual revision-1 signed
// removal baseline. The virtual baseline ensures the first later mutation can
// never be replayed behind an Agent that already observed "no team maximum".
func (s *Store) DeviceTrustPolicy(ctx context.Context, deviceID string) (DeviceTrustPolicy, error) {
	if deviceID == "" {
		return DeviceTrustPolicy{}, ErrNotFound
	}
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM devices WHERE id=?`, deviceID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return DeviceTrustPolicy{}, ErrNotFound
	} else if err != nil {
		return DeviceTrustPolicy{}, fmt.Errorf("inspect device trust policy target: %w", err)
	}
	var policy DeviceTrustPolicy
	var enforced int
	var updatedAt int64
	var capabilitiesJSON string
	err := s.db.QueryRowContext(ctx, `SELECT device_id, enforced, max_trust_lease, max_session_duration, allowed_capabilities_json, revision, updated_at, updated_by
		FROM device_trust_policies WHERE device_id=?`, deviceID).
		Scan(&policy.DeviceID, &enforced, &policy.MaxTrustLease, &policy.MaxSessionDuration, &capabilitiesJSON, &policy.Revision, &updatedAt, &policy.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return DeviceTrustPolicy{DeviceID: deviceID, Revision: 1, AllowedCapabilities: []string{}}, nil
	}
	if err != nil {
		return DeviceTrustPolicy{}, fmt.Errorf("read device trust policy: %w", err)
	}
	policy.Configured = true
	policy.Enforced = enforced == 1
	if err := decodePolicyCapabilities(capabilitiesJSON, &policy.AllowedCapabilities); err != nil {
		return DeviceTrustPolicy{}, fmt.Errorf("read device trust policy capabilities: %w", err)
	}
	value := time.Unix(updatedAt, 0).UTC()
	policy.UpdatedAt = &value
	return policy, nil
}

// UpdateDeviceTrustPolicy changes desired team policy without ever deleting
// its monotonic revision history. Identical requests are idempotent.
func (s *Store) UpdateDeviceTrustPolicy(ctx context.Context, deviceID, actorID string, enforced bool, maxTrustLease string, ceilingInput ...DevicePolicyCeilings) (DeviceTrustPolicy, bool, error) {
	ceilings, valid := normalizeDeviceTrustPolicy(enforced, maxTrustLease, ceilingInput)
	if deviceID == "" || actorID == "" || utf8.RuneCountInString(actorID) > 128 || !valid {
		return DeviceTrustPolicy{}, false, ErrDeviceTrustPolicy
	}
	capabilitiesJSON, _ := json.Marshal(ceilings.AllowedCapabilities)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return DeviceTrustPolicy{}, false, err
	}
	defer tx.Rollback()
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM devices WHERE id=?`, deviceID).Scan(&status); errors.Is(err, sql.ErrNoRows) {
		return DeviceTrustPolicy{}, false, ErrNotFound
	} else if err != nil {
		return DeviceTrustPolicy{}, false, err
	}
	if status != "active" {
		return DeviceTrustPolicy{}, false, ErrNotFound
	}
	var currentEnforced int
	var currentMax, currentDuration, currentCapabilitiesJSON, currentActor string
	var revision, currentUpdatedAt int64
	err = tx.QueryRowContext(ctx, `SELECT enforced, max_trust_lease, max_session_duration, allowed_capabilities_json, revision, updated_at, updated_by
		FROM device_trust_policies WHERE device_id=?`, deviceID).
		Scan(&currentEnforced, &currentMax, &currentDuration, &currentCapabilitiesJSON, &revision, &currentUpdatedAt, &currentActor)
	now := s.now().UTC()
	if errors.Is(err, sql.ErrNoRows) {
		revision = 2
		_, err = tx.ExecContext(ctx, `INSERT INTO device_trust_policies(device_id, enforced, max_trust_lease, max_session_duration, allowed_capabilities_json, revision, updated_at, updated_by)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?)`, deviceID, boolInt(enforced), maxTrustLease, ceilings.MaxSessionDuration, string(capabilitiesJSON), revision, now.Unix(), actorID)
	} else if err != nil {
		return DeviceTrustPolicy{}, false, err
	} else if currentEnforced == boolInt(enforced) && currentMax == maxTrustLease && currentDuration == ceilings.MaxSessionDuration && currentCapabilitiesJSON == string(capabilitiesJSON) {
		if err := tx.Commit(); err != nil {
			return DeviceTrustPolicy{}, false, err
		}
		updated := time.Unix(currentUpdatedAt, 0).UTC()
		return DeviceTrustPolicy{
			DeviceID: deviceID, Configured: true, Enforced: enforced, MaxTrustLease: maxTrustLease,
			MaxSessionDuration: ceilings.MaxSessionDuration, AllowedCapabilities: append([]string(nil), ceilings.AllowedCapabilities...),
			Revision: revision, UpdatedAt: &updated, UpdatedBy: currentActor,
		}, false, nil
	} else {
		if revision == int64(^uint64(0)>>1) {
			return DeviceTrustPolicy{}, false, errors.New("device trust policy revision is exhausted")
		}
		revision++
		_, err = tx.ExecContext(ctx, `UPDATE device_trust_policies SET enforced=?, max_trust_lease=?, max_session_duration=?, allowed_capabilities_json=?, revision=?, updated_at=?, updated_by=?
			WHERE device_id=?`, boolInt(enforced), maxTrustLease, ceilings.MaxSessionDuration, string(capabilitiesJSON), revision, now.Unix(), actorID, deviceID)
	}
	if err != nil {
		return DeviceTrustPolicy{}, false, fmt.Errorf("update device trust policy: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return DeviceTrustPolicy{}, false, err
	}
	return DeviceTrustPolicy{
		DeviceID: deviceID, Configured: true, Enforced: enforced, MaxTrustLease: maxTrustLease,
		MaxSessionDuration: ceilings.MaxSessionDuration, AllowedCapabilities: append([]string(nil), ceilings.AllowedCapabilities...),
		Revision: revision, UpdatedAt: &now, UpdatedBy: actorID,
	}, true, nil
}

// PreviewDeviceTrustPolicyBatch validates an exact set of active device
// revisions and returns the revisions that an atomic apply would create. It
// commits no rows and is safe to repeat.
func (s *Store) PreviewDeviceTrustPolicyBatch(ctx context.Context, targets []DeviceTrustPolicyBatchTarget, enforced bool, maxTrustLease string, ceilingInput ...DevicePolicyCeilings) ([]DeviceTrustPolicyBatchResult, error) {
	return s.deviceTrustPolicyBatch(ctx, targets, "", enforced, maxTrustLease, false, ceilingInput...)
}

// UpdateDeviceTrustPolicyBatch applies one desired policy to an exact set of
// active device revisions in a single transaction. Any stale, missing,
// revoked, duplicate, or invalid target leaves every device unchanged.
func (s *Store) UpdateDeviceTrustPolicyBatch(ctx context.Context, targets []DeviceTrustPolicyBatchTarget, actorID string, enforced bool, maxTrustLease string, ceilingInput ...DevicePolicyCeilings) ([]DeviceTrustPolicyBatchResult, error) {
	if actorID == "" || utf8.RuneCountInString(actorID) > 128 {
		return nil, ErrDeviceTrustPolicy
	}
	return s.deviceTrustPolicyBatch(ctx, targets, actorID, enforced, maxTrustLease, true, ceilingInput...)
}

// DeviceTrustPolicyBatchSnapshot returns one ordered, exact-revision snapshot
// of active device policies without writing any rows. It is used to prepare a
// whole batch of signed probes before the first network delivery is attempted.
func (s *Store) DeviceTrustPolicyBatchSnapshot(ctx context.Context, targets []DeviceTrustPolicyBatchTarget) ([]DeviceTrustPolicy, error) {
	if err := validateDeviceTrustPolicyBatchTargets(targets); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	policies := make([]DeviceTrustPolicy, 0, len(targets))
	for _, target := range targets {
		current, err := deviceTrustPolicyInTx(ctx, tx, target.DeviceID)
		if err != nil {
			return nil, err
		}
		if current.Revision != target.ExpectedRevision {
			return nil, fmt.Errorf("%w: %s expected %d, found %d", ErrDeviceTrustPolicyConflict, target.DeviceID, target.ExpectedRevision, current.Revision)
		}
		policies = append(policies, current)
	}
	return policies, nil
}

func (s *Store) deviceTrustPolicyBatch(ctx context.Context, targets []DeviceTrustPolicyBatchTarget, actorID string, enforced bool, maxTrustLease string, apply bool, ceilingInput ...DevicePolicyCeilings) ([]DeviceTrustPolicyBatchResult, error) {
	ceilings, valid := normalizeDeviceTrustPolicy(enforced, maxTrustLease, ceilingInput)
	if !valid {
		return nil, ErrDeviceTrustPolicy
	}
	capabilitiesJSON, _ := json.Marshal(ceilings.AllowedCapabilities)
	if err := validateDeviceTrustPolicyBatchTargets(targets); err != nil {
		return nil, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := s.now().UTC()
	results := make([]DeviceTrustPolicyBatchResult, 0, len(targets))
	for _, target := range targets {
		current, err := deviceTrustPolicyInTx(ctx, tx, target.DeviceID)
		if err != nil {
			return nil, err
		}
		if current.Revision != target.ExpectedRevision {
			return nil, fmt.Errorf("%w: %s expected %d, found %d", ErrDeviceTrustPolicyConflict, target.DeviceID, target.ExpectedRevision, current.Revision)
		}

		changed := !current.Configured || current.Enforced != enforced || current.MaxTrustLease != maxTrustLease ||
			current.MaxSessionDuration != ceilings.MaxSessionDuration || !samePolicyCapabilities(current.AllowedCapabilities, ceilings.AllowedCapabilities)
		projected := current
		if changed {
			if current.Revision == int64(^uint64(0)>>1) {
				return nil, errors.New("device trust policy revision is exhausted")
			}
			projected = DeviceTrustPolicy{
				DeviceID: target.DeviceID, Configured: true, Enforced: enforced,
				MaxTrustLease: maxTrustLease, MaxSessionDuration: ceilings.MaxSessionDuration,
				AllowedCapabilities: append([]string(nil), ceilings.AllowedCapabilities...), Revision: current.Revision + 1,
			}
			if apply {
				projected.UpdatedAt = &now
				projected.UpdatedBy = actorID
				if current.Configured {
					_, err = tx.ExecContext(ctx, `UPDATE device_trust_policies
						SET enforced=?, max_trust_lease=?, max_session_duration=?, allowed_capabilities_json=?, revision=?, updated_at=?, updated_by=? WHERE device_id=?`,
						boolInt(enforced), maxTrustLease, ceilings.MaxSessionDuration, string(capabilitiesJSON), projected.Revision, now.Unix(), actorID, target.DeviceID)
				} else {
					_, err = tx.ExecContext(ctx, `INSERT INTO device_trust_policies(device_id, enforced, max_trust_lease, max_session_duration, allowed_capabilities_json, revision, updated_at, updated_by)
						VALUES(?, ?, ?, ?, ?, ?, ?, ?)`, target.DeviceID, boolInt(enforced), maxTrustLease, ceilings.MaxSessionDuration, string(capabilitiesJSON), projected.Revision, now.Unix(), actorID)
				}
				if err != nil {
					return nil, fmt.Errorf("update device trust policy batch: %w", err)
				}
			}
		}
		results = append(results, DeviceTrustPolicyBatchResult{
			DeviceID: target.DeviceID, PreviousRevision: current.Revision,
			Changed: changed, TeamTrustPolicy: projected,
		})
	}

	if apply {
		if err := tx.Commit(); err != nil {
			return nil, err
		}
	}
	return results, nil
}

// DeviceTrustPolicyPlanSnapshot returns the current desired policy for every
// active device from one read transaction. Results use canonical device-ID
// order and contain virtual revision-1 removals for devices without a row.
func (s *Store) DeviceTrustPolicyPlanSnapshot(ctx context.Context) ([]DeviceTrustPolicy, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT id FROM devices WHERE status='active' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	deviceIDs := make([]string, 0)
	for rows.Next() {
		var deviceID string
		if err := rows.Scan(&deviceID); err != nil {
			rows.Close()
			return nil, err
		}
		deviceIDs = append(deviceIDs, deviceID)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	policies := make([]DeviceTrustPolicy, 0, len(deviceIDs))
	for _, deviceID := range deviceIDs {
		policy, err := deviceTrustPolicyInTx(ctx, tx, deviceID)
		if err != nil {
			return nil, err
		}
		policies = append(policies, policy)
	}
	return policies, nil
}

// DeviceTrustPolicyComplianceSnapshot returns active device identities and
// their current desired policies from one read transaction. Results are in
// canonical device-ID order. The live connection/acknowledgement half is
// sampled separately by Relay and must be reported as an observation interval,
// never as an atomic database-and-network snapshot.
func (s *Store) DeviceTrustPolicyComplianceSnapshot(ctx context.Context) ([]DeviceTrustPolicyComplianceTarget, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT id, public_key, key_fingerprint FROM devices WHERE status='active' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	targets := make([]DeviceTrustPolicyComplianceTarget, 0)
	for rows.Next() {
		var target DeviceTrustPolicyComplianceTarget
		if err := rows.Scan(&target.DeviceID, &target.AgentPublicKey, &target.AgentKeyFingerprint); err != nil {
			rows.Close()
			return nil, err
		}
		target.AgentPublicKey = append([]byte(nil), target.AgentPublicKey...)
		targets = append(targets, target)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for index := range targets {
		policy, err := deviceTrustPolicyInTx(ctx, tx, targets[index].DeviceID)
		if err != nil {
			return nil, err
		}
		targets[index].TeamTrustPolicy = policy
	}
	return targets, nil
}

// PreviewDeviceTrustPolicyPlan evaluates a heterogeneous declarative plan in
// one transaction without writing rows. The returned previous revisions are
// the exact CAS inputs that a later apply must carry.
func (s *Store) PreviewDeviceTrustPolicyPlan(ctx context.Context, entries []DeviceTrustPolicyPlanEntry) ([]DeviceTrustPolicyBatchResult, error) {
	return s.deviceTrustPolicyPlan(ctx, entries, nil, "", false)
}

// UpdateDeviceTrustPolicyPlan atomically applies heterogeneous policies after
// checking every previewed revision. Missing, revoked, duplicate, reordered or
// stale targets leave all device policies unchanged.
func (s *Store) UpdateDeviceTrustPolicyPlan(ctx context.Context, targets []DeviceTrustPolicyPlanTarget, actorID string) ([]DeviceTrustPolicyBatchResult, error) {
	if actorID == "" || utf8.RuneCountInString(actorID) > 128 || len(targets) == 0 || len(targets) > MaxDeviceTrustPolicyPlanEntries {
		return nil, ErrDeviceTrustPolicy
	}
	entries := make([]DeviceTrustPolicyPlanEntry, 0, len(targets))
	expected := make(map[string]int64, len(targets))
	for _, target := range targets {
		entries = append(entries, target.Policy)
		if target.ExpectedRevision < 1 {
			return nil, ErrDeviceTrustPolicy
		}
		expected[target.Policy.DeviceID] = target.ExpectedRevision
	}
	return s.deviceTrustPolicyPlan(ctx, entries, expected, actorID, true)
}

func (s *Store) deviceTrustPolicyPlan(ctx context.Context, entries []DeviceTrustPolicyPlanEntry, expected map[string]int64, actorID string, apply bool) ([]DeviceTrustPolicyBatchResult, error) {
	if err := validateDeviceTrustPolicyPlanEntries(entries); err != nil {
		return nil, err
	}
	if expected != nil && len(expected) != len(entries) {
		return nil, ErrDeviceTrustPolicy
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	results, err := deviceTrustPolicyPlanInTx(ctx, tx, entries, expected, actorID, apply, s.now().UTC())
	if err != nil {
		return nil, err
	}
	if apply {
		if err := tx.Commit(); err != nil {
			return nil, err
		}
	}
	return results, nil
}

// deviceTrustPolicyPlanInTx evaluates and optionally applies a validated plan
// inside its caller's transaction. A non-nil expected map always enables CAS
// checks, including prepare/approve operations that intentionally do not yet
// mutate desired policy rows.
func deviceTrustPolicyPlanInTx(ctx context.Context, tx *sql.Tx, entries []DeviceTrustPolicyPlanEntry, expected map[string]int64, actorID string, apply bool, now time.Time) ([]DeviceTrustPolicyBatchResult, error) {
	results := make([]DeviceTrustPolicyBatchResult, 0, len(entries))
	for _, entry := range entries {
		ceilings, valid := normalizeDeviceTrustPolicy(entry.Enforced, entry.MaxTrustLease, []DevicePolicyCeilings{{
			MaxSessionDuration: entry.MaxSessionDuration, AllowedCapabilities: entry.AllowedCapabilities,
		}})
		if !valid {
			return nil, ErrDeviceTrustPolicy
		}
		current, err := deviceTrustPolicyInTx(ctx, tx, entry.DeviceID)
		if err != nil {
			return nil, err
		}
		if expected != nil && current.Revision != expected[entry.DeviceID] {
			return nil, fmt.Errorf("%w: %s expected %d, found %d", ErrDeviceTrustPolicyConflict, entry.DeviceID, expected[entry.DeviceID], current.Revision)
		}
		changed := current.Enforced != entry.Enforced || current.MaxTrustLease != entry.MaxTrustLease ||
			current.MaxSessionDuration != ceilings.MaxSessionDuration || !samePolicyCapabilities(current.AllowedCapabilities, ceilings.AllowedCapabilities)
		if entry.Enforced && !current.Configured {
			changed = true
		}
		projected := current
		if changed {
			if current.Revision == int64(^uint64(0)>>1) {
				return nil, errors.New("device trust policy revision is exhausted")
			}
			projected = DeviceTrustPolicy{
				DeviceID: entry.DeviceID, Configured: true, Enforced: entry.Enforced,
				MaxTrustLease: entry.MaxTrustLease, MaxSessionDuration: ceilings.MaxSessionDuration,
				AllowedCapabilities: append([]string(nil), ceilings.AllowedCapabilities...), Revision: current.Revision + 1,
			}
			if apply {
				projected.UpdatedAt, projected.UpdatedBy = &now, actorID
				capabilitiesJSON, _ := json.Marshal(ceilings.AllowedCapabilities)
				if current.Configured {
					_, err = tx.ExecContext(ctx, `UPDATE device_trust_policies
						SET enforced=?, max_trust_lease=?, max_session_duration=?, allowed_capabilities_json=?, revision=?, updated_at=?, updated_by=? WHERE device_id=?`,
						boolInt(entry.Enforced), entry.MaxTrustLease, ceilings.MaxSessionDuration, string(capabilitiesJSON), projected.Revision, now.Unix(), actorID, entry.DeviceID)
				} else {
					_, err = tx.ExecContext(ctx, `INSERT INTO device_trust_policies(device_id, enforced, max_trust_lease, max_session_duration, allowed_capabilities_json, revision, updated_at, updated_by)
						VALUES(?, ?, ?, ?, ?, ?, ?, ?)`, entry.DeviceID, boolInt(entry.Enforced), entry.MaxTrustLease, ceilings.MaxSessionDuration, string(capabilitiesJSON), projected.Revision, now.Unix(), actorID)
				}
				if err != nil {
					return nil, fmt.Errorf("apply device trust policy plan: %w", err)
				}
			}
		}
		results = append(results, DeviceTrustPolicyBatchResult{
			DeviceID: entry.DeviceID, PreviousRevision: current.Revision, Changed: changed, TeamTrustPolicy: projected,
		})
	}
	return results, nil
}

func validateDeviceTrustPolicyPlanEntries(entries []DeviceTrustPolicyPlanEntry) error {
	if len(entries) == 0 || len(entries) > MaxDeviceTrustPolicyPlanEntries {
		return ErrDeviceTrustPolicy
	}
	previous := ""
	for _, entry := range entries {
		if entry.DeviceID == "" || utf8.RuneCountInString(entry.DeviceID) > 128 || strings.ContainsAny(entry.DeviceID, "\x00\r\n") ||
			(previous != "" && entry.DeviceID <= previous) {
			return ErrDeviceTrustPolicy
		}
		if _, valid := normalizeDeviceTrustPolicy(entry.Enforced, entry.MaxTrustLease, []DevicePolicyCeilings{{
			MaxSessionDuration: entry.MaxSessionDuration, AllowedCapabilities: entry.AllowedCapabilities,
		}}); !valid {
			return ErrDeviceTrustPolicy
		}
		previous = entry.DeviceID
	}
	return nil
}

func validateDeviceTrustPolicyBatchTargets(targets []DeviceTrustPolicyBatchTarget) error {
	if len(targets) == 0 || len(targets) > MaxDeviceTrustPolicyBatchTargets {
		return ErrDeviceTrustPolicy
	}
	seen := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		if target.DeviceID == "" || utf8.RuneCountInString(target.DeviceID) > 128 || target.ExpectedRevision < 1 {
			return ErrDeviceTrustPolicy
		}
		if _, duplicate := seen[target.DeviceID]; duplicate {
			return ErrDeviceTrustPolicy
		}
		seen[target.DeviceID] = struct{}{}
	}
	return nil
}

func deviceTrustPolicyInTx(ctx context.Context, tx *sql.Tx, deviceID string) (DeviceTrustPolicy, error) {
	var status string
	if err := tx.QueryRowContext(ctx, `SELECT status FROM devices WHERE id=?`, deviceID).Scan(&status); errors.Is(err, sql.ErrNoRows) {
		return DeviceTrustPolicy{}, ErrNotFound
	} else if err != nil {
		return DeviceTrustPolicy{}, err
	}
	if status != "active" {
		return DeviceTrustPolicy{}, ErrNotFound
	}
	current := DeviceTrustPolicy{DeviceID: deviceID, Revision: 1, AllowedCapabilities: []string{}}
	var currentEnforced int
	var updatedAt int64
	var capabilitiesJSON string
	err := tx.QueryRowContext(ctx, `SELECT enforced, max_trust_lease, max_session_duration, allowed_capabilities_json, revision, updated_at, updated_by
		FROM device_trust_policies WHERE device_id=?`, deviceID).
		Scan(&currentEnforced, &current.MaxTrustLease, &current.MaxSessionDuration, &capabilitiesJSON, &current.Revision, &updatedAt, &current.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return current, nil
	}
	if err != nil {
		return DeviceTrustPolicy{}, err
	}
	current.Configured = true
	current.Enforced = currentEnforced == 1
	if err := decodePolicyCapabilities(capabilitiesJSON, &current.AllowedCapabilities); err != nil {
		return DeviceTrustPolicy{}, fmt.Errorf("read device trust policy capabilities: %w", err)
	}
	updated := time.Unix(updatedAt, 0).UTC()
	current.UpdatedAt = &updated
	return current, nil
}

func normalizeDeviceTrustPolicy(enforced bool, maxTrustLease string, inputs []DevicePolicyCeilings) (DevicePolicyCeilings, bool) {
	if len(inputs) > 1 {
		return DevicePolicyCeilings{}, false
	}
	ceilings := DevicePolicyCeilings{
		MaxSessionDuration:  "manual",
		AllowedCapabilities: protocol.SessionCapabilities(true, true, true, true, true, true, true, true),
	}
	if len(inputs) == 1 {
		ceilings = inputs[0]
		ceilings.AllowedCapabilities = append([]string(nil), inputs[0].AllowedCapabilities...)
	}
	if !enforced {
		if maxTrustLease != "" || len(inputs) == 1 && (ceilings.MaxSessionDuration != "" || len(ceilings.AllowedCapabilities) != 0) {
			return DevicePolicyCeilings{}, false
		}
		return DevicePolicyCeilings{}, true
	}
	switch maxTrustLease {
	case "8h", "7d", "30d", "manual":
	default:
		return DevicePolicyCeilings{}, false
	}
	switch ceilings.MaxSessionDuration {
	case "30m", "1h", "4h", "manual":
	default:
		return DevicePolicyCeilings{}, false
	}
	normalized, valid := protocol.NormalizeCapabilities(ceilings.AllowedCapabilities)
	if !valid || !samePolicyCapabilities(normalized, ceilings.AllowedCapabilities) {
		return DevicePolicyCeilings{}, false
	}
	ceilings.AllowedCapabilities = normalized
	return ceilings, true
}

func decodePolicyCapabilities(value string, destination *[]string) error {
	var capabilities []string
	if err := json.Unmarshal([]byte(value), &capabilities); err != nil {
		return err
	}
	if capabilities == nil {
		capabilities = []string{}
	}
	if len(capabilities) > 0 {
		normalized, valid := protocol.NormalizeCapabilities(capabilities)
		if !valid || !samePolicyCapabilities(normalized, capabilities) {
			return ErrDeviceTrustPolicy
		}
	}
	*destination = capabilities
	return nil
}

func samePolicyCapabilities(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

// RecordDeviceTrustPolicyReceipt records bounded historical readiness evidence
// for a signer key. The row is deliberately independent from the device's
// current desired policy and current online acknowledgement.
func (s *Store) RecordDeviceTrustPolicyReceipt(ctx context.Context, receipt DeviceTrustPolicyReceipt) (bool, error) {
	if receipt.EffectiveCapabilities == nil {
		receipt.EffectiveCapabilities = []string{}
	}
	capabilitiesJSON, _ := json.Marshal(receipt.EffectiveCapabilities)
	ack := protocol.TeamTrustPolicyAck{Version: receipt.PolicyVersion, DeviceID: receipt.DeviceID, Revision: receipt.Revision,
		PolicyKeyID: receipt.PolicyKeyID, PolicyExpiresAt: receipt.PolicyExpiresAt.UTC().Unix(), EffectiveMaxTrustLease: receipt.EffectiveMaxTrustLease,
		EffectiveMaxSessionDuration: receipt.EffectiveMaxSessionDuration, EffectiveCapabilities: append([]string(nil), receipt.EffectiveCapabilities...),
		State: receipt.State, AcceptedAt: receipt.AcceptedAt.UTC().Unix()}
	if receipt.DeviceID == "" || !validTeamPolicyKeyID(receipt.PolicyKeyID) || receipt.Revision < 1 ||
		receipt.PolicyExpiresAt.IsZero() || receipt.AcceptedAt.IsZero() ||
		!receipt.PolicyExpiresAt.After(receipt.AcceptedAt) ||
		(receipt.State != "enforced" && receipt.State != "removed") ||
		!validEffectiveTrustLease(receipt.EffectiveMaxTrustLease) || !validPolicyReceiptExecution(receipt) ||
		len(receipt.AgentPublicKey) != ed25519.PublicKeySize || len(receipt.AgentSignature) != ed25519.SignatureSize ||
		!ed25519.Verify(ed25519.PublicKey(receipt.AgentPublicKey), protocol.TeamTrustPolicyAckPayload(ack), receipt.AgentSignature) {
		return false, ErrDeviceTrustPolicy
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var status string
	var enrolledPublicKey []byte
	if err := tx.QueryRowContext(ctx, `SELECT status, public_key FROM devices WHERE id=?`, receipt.DeviceID).Scan(&status, &enrolledPublicKey); errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	} else if err != nil {
		return false, fmt.Errorf("inspect device trust policy receipt target: %w", err)
	}
	if status != "active" {
		return false, ErrNotFound
	}
	if !bytesEqual(enrolledPublicKey, receipt.AgentPublicKey) {
		return false, ErrDeviceKeyMismatch
	}
	var latestRevision sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT MAX(revision) FROM device_trust_policy_receipts WHERE device_id=? AND policy_key_id=?`, receipt.DeviceID, receipt.PolicyKeyID).Scan(&latestRevision); err != nil {
		return false, fmt.Errorf("inspect latest device trust policy receipt: %w", err)
	}
	if latestRevision.Valid && receipt.Revision < latestRevision.Int64 {
		return false, nil
	}
	now := s.now().UTC()
	result, err := tx.ExecContext(ctx, `INSERT INTO device_trust_policy_receipts(
		device_id, policy_key_id, revision, policy_expires_at, state, effective_max_trust_lease,
		policy_version, effective_max_session_duration, effective_capabilities_json, accepted_at, recorded_at, agent_public_key, agent_signature)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(device_id, policy_key_id, revision) DO UPDATE SET
			policy_expires_at=excluded.policy_expires_at,
			state=excluded.state,
			effective_max_trust_lease=excluded.effective_max_trust_lease,
			policy_version=excluded.policy_version,
			effective_max_session_duration=excluded.effective_max_session_duration,
			effective_capabilities_json=excluded.effective_capabilities_json,
			accepted_at=excluded.accepted_at,
			recorded_at=excluded.recorded_at,
			agent_public_key=excluded.agent_public_key,
			agent_signature=excluded.agent_signature
		WHERE excluded.state = device_trust_policy_receipts.state
				AND excluded.effective_max_trust_lease = device_trust_policy_receipts.effective_max_trust_lease
				AND excluded.policy_version = device_trust_policy_receipts.policy_version
				AND excluded.effective_max_session_duration = device_trust_policy_receipts.effective_max_session_duration
				AND excluded.effective_capabilities_json = device_trust_policy_receipts.effective_capabilities_json
				AND (excluded.accepted_at > device_trust_policy_receipts.accepted_at
					OR (excluded.accepted_at = device_trust_policy_receipts.accepted_at
						AND excluded.policy_expires_at > device_trust_policy_receipts.policy_expires_at))`,
		receipt.DeviceID, receipt.PolicyKeyID, receipt.Revision, receipt.PolicyExpiresAt.UTC().Unix(), receipt.State,
		receipt.EffectiveMaxTrustLease, receipt.PolicyVersion, receipt.EffectiveMaxSessionDuration,
		string(capabilitiesJSON), receipt.AcceptedAt.UTC().Unix(), now.Unix(), receipt.AgentPublicKey, receipt.AgentSignature)
	if err != nil {
		return false, fmt.Errorf("record device trust policy receipt: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("inspect device trust policy receipt result: %w", err)
	}
	if changed > 0 {
		if _, err := tx.ExecContext(ctx, `DELETE FROM device_trust_policy_receipts
			WHERE device_id=? AND rowid NOT IN (
				SELECT rowid FROM device_trust_policy_receipts WHERE device_id=?
				ORDER BY accepted_at DESC, recorded_at DESC, policy_key_id, revision DESC LIMIT 32
			)`, receipt.DeviceID, receipt.DeviceID); err != nil {
			return false, fmt.Errorf("bound device trust policy receipts: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return changed > 0, nil
}

// ListDeviceTrustPolicyReceipts returns at most 32 most recently accepted
// signer receipts. It includes revoked devices for historical audit views.
func (s *Store) ListDeviceTrustPolicyReceipts(ctx context.Context, deviceID string, limit int) ([]DeviceTrustPolicyReceipt, error) {
	if deviceID == "" {
		return nil, ErrNotFound
	}
	if limit <= 0 || limit > 32 {
		limit = 32
	}
	var exists int
	if err := s.db.QueryRowContext(ctx, `SELECT 1 FROM devices WHERE id=?`, deviceID).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, fmt.Errorf("inspect device trust policy receipt target: %w", err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT device_id, policy_key_id, revision, policy_expires_at,
		state, effective_max_trust_lease, policy_version, effective_max_session_duration, effective_capabilities_json, accepted_at, recorded_at,
		agent_public_key, agent_signature
		FROM device_trust_policy_receipts WHERE device_id=?
		ORDER BY accepted_at DESC, recorded_at DESC, policy_key_id, revision DESC LIMIT ?`, deviceID, limit)
	if err != nil {
		return nil, fmt.Errorf("list device trust policy receipts: %w", err)
	}
	defer rows.Close()
	receipts := make([]DeviceTrustPolicyReceipt, 0)
	for rows.Next() {
		receipt, err := scanDeviceTrustPolicyReceipt(rows)
		if err != nil {
			return nil, fmt.Errorf("read device trust policy receipt: %w", err)
		}
		receipts = append(receipts, receipt)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list device trust policy receipts: %w", err)
	}
	return receipts, nil
}

type deviceTrustPolicyReceiptScanner interface{ Scan(...any) error }

func scanDeviceTrustPolicyReceipt(scanner deviceTrustPolicyReceiptScanner) (DeviceTrustPolicyReceipt, error) {
	var receipt DeviceTrustPolicyReceipt
	var expiresAt, acceptedAt, recordedAt int64
	var capabilitiesJSON string
	if err := scanner.Scan(&receipt.DeviceID, &receipt.PolicyKeyID, &receipt.Revision, &expiresAt,
		&receipt.State, &receipt.EffectiveMaxTrustLease, &receipt.PolicyVersion, &receipt.EffectiveMaxSessionDuration,
		&capabilitiesJSON, &acceptedAt, &recordedAt, &receipt.AgentPublicKey, &receipt.AgentSignature); err != nil {
		return DeviceTrustPolicyReceipt{}, err
	}
	receipt.PolicyExpiresAt = time.Unix(expiresAt, 0).UTC()
	receipt.AcceptedAt = time.Unix(acceptedAt, 0).UTC()
	receipt.RecordedAt = time.Unix(recordedAt, 0).UTC()
	receipt.PortableEvidenceAvailable = len(receipt.AgentPublicKey) == ed25519.PublicKeySize && len(receipt.AgentSignature) == ed25519.SignatureSize
	if err := decodePolicyCapabilities(capabilitiesJSON, &receipt.EffectiveCapabilities); err != nil {
		return DeviceTrustPolicyReceipt{}, err
	}
	return receipt, nil
}

func validTeamPolicyKeyID(keyID string) bool {
	const prefix = "ed25519-"
	if len(keyID) != len(prefix)+43 || !strings.HasPrefix(keyID, prefix) {
		return false
	}
	encoded := strings.TrimPrefix(keyID, prefix)
	digest, err := base64.RawURLEncoding.DecodeString(encoded)
	return err == nil && len(digest) == sha256.Size && base64.RawURLEncoding.EncodeToString(digest) == encoded
}

func validEffectiveTrustLease(value string) bool {
	switch value {
	case "8h", "7d", "30d", "manual":
		return true
	default:
		return false
	}
}

func validPolicyReceiptExecution(receipt DeviceTrustPolicyReceipt) bool {
	switch receipt.PolicyVersion {
	case 2:
		switch receipt.EffectiveMaxSessionDuration {
		case "30m", "1h", "4h", "manual":
		default:
			return false
		}
		normalized, valid := protocol.NormalizeCapabilities(receipt.EffectiveCapabilities)
		return valid && samePolicyCapabilities(normalized, receipt.EffectiveCapabilities)
	default:
		return false
	}
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (s *Store) RevokeDevice(ctx context.Context, id string) (bool, error) {
	_, err := s.RevokeHost(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// RegisterViewerIdentity records an authenticated account's browser identity.
// Re-registering the same public key is idempotent; changing a key under an
// existing ID or reviving a revoked identity is rejected.
func (s *Store) RegisterViewerIdentity(ctx context.Context, viewer ViewerIdentity) (bool, ViewerIdentity, error) {
	return s.registerViewerIdentity(ctx, ownerID, false, viewer)
}

// RegisterViewerIdentityForUser records a Viewer key only for an enabled,
// durable user and binds that key to the user in the same transaction. The
// legacy owner wrapper remains tolerant of passwordless/demo stores so existing
// single-owner deployments can initialize before an owner row exists.
func (s *Store) RegisterViewerIdentityForUser(ctx context.Context, userID string, viewer ViewerIdentity) (bool, ViewerIdentity, error) {
	return s.registerViewerIdentity(ctx, userID, true, viewer)
}

func (s *Store) registerViewerIdentity(ctx context.Context, userID string, requireUser bool, viewer ViewerIdentity) (bool, ViewerIdentity, error) {
	viewer.Name = strings.TrimSpace(viewer.Name)
	if userID == "" || viewer.ID == "" || viewer.Name == "" || utf8.RuneCountInString(viewer.Name) > 80 || len(viewer.PublicKey) != 32 {
		return false, ViewerIdentity{}, errors.New("viewer identity is invalid")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, ViewerIdentity{}, err
	}
	defer tx.Rollback()
	userExists, err := enabledUserExists(ctx, tx, userID)
	if err != nil {
		return false, ViewerIdentity{}, err
	}
	if requireUser && !userExists {
		return false, ViewerIdentity{}, ErrAccessDenied
	}
	var existingKey []byte
	var status string
	err = tx.QueryRowContext(ctx, `SELECT public_key, status FROM viewer_identities WHERE id=?`, viewer.ID).Scan(&existingKey, &status)
	now := s.now().UTC()
	if err == nil {
		if status == "revoked" {
			return false, ViewerIdentity{}, ErrViewerRevoked
		}
		if !bytesEqual(existingKey, viewer.PublicKey) {
			return false, ViewerIdentity{}, ErrViewerKeyMismatch
		}
		if err := bindViewerOwner(ctx, tx, viewer.ID, userID, userExists, now.Unix()); err != nil {
			return false, ViewerIdentity{}, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE viewer_identities SET name=?, last_seen_at=? WHERE id=?`, viewer.Name, now.Unix(), viewer.ID); err != nil {
			return false, ViewerIdentity{}, err
		}
		if err := tx.Commit(); err != nil {
			return false, ViewerIdentity{}, err
		}
		loaded, err := s.ViewerIdentity(ctx, viewer.ID)
		return false, loaded, err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, ViewerIdentity{}, err
	}
	viewer.KeyFingerprint = fingerprint(viewer.PublicKey)
	_, err = tx.ExecContext(ctx, `INSERT INTO viewer_identities(id, name, public_key, key_fingerprint, status, created_at, last_seen_at) VALUES(?, ?, ?, ?, 'active', ?, ?)`,
		viewer.ID, viewer.Name, viewer.PublicKey, viewer.KeyFingerprint, now.Unix(), now.Unix())
	if err != nil {
		return false, ViewerIdentity{}, err
	}
	if err := bindViewerOwner(ctx, tx, viewer.ID, userID, userExists, now.Unix()); err != nil {
		return false, ViewerIdentity{}, err
	}
	if err := tx.Commit(); err != nil {
		return false, ViewerIdentity{}, err
	}
	viewer.Status, viewer.CreatedAt, viewer.LastSeenAt = "active", now, now
	return true, viewer, nil
}

func enabledUserExists(ctx context.Context, tx *sql.Tx, userID string) (bool, error) {
	var enabled int
	err := tx.QueryRowContext(ctx, `SELECT CASE WHEN disabled=0 AND security_reset_required=0 THEN 1 ELSE 0 END FROM users WHERE id=?`, userID).Scan(&enabled)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return enabled == 1, nil
}

func bindViewerOwner(ctx context.Context, tx *sql.Tx, viewerID, userID string, userExists bool, now int64) error {
	var current string
	err := tx.QueryRowContext(ctx, `SELECT user_id FROM viewer_identity_owners WHERE viewer_id=?`, viewerID).Scan(&current)
	if err == nil {
		if current != userID {
			return ErrAccessDenied
		}
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if !userExists {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO viewer_identity_owners(viewer_id, user_id, created_at) VALUES(?, ?, ?)`, viewerID, userID, now); err != nil {
		return fmt.Errorf("bind viewer identity owner: %w", err)
	}
	return nil
}

func (s *Store) ViewerIdentity(ctx context.Context, id string) (ViewerIdentity, error) {
	var item ViewerIdentity
	var created, seen int64
	var revoked sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT id, name, public_key, key_fingerprint, status, created_at, last_seen_at, revoked_at FROM viewer_identities WHERE id=?`, id).Scan(
		&item.ID, &item.Name, &item.PublicKey, &item.KeyFingerprint, &item.Status, &created, &seen, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return ViewerIdentity{}, ErrNotFound
	}
	if err != nil {
		return ViewerIdentity{}, fmt.Errorf("load viewer identity: %w", err)
	}
	item.CreatedAt, item.LastSeenAt = time.Unix(created, 0).UTC(), time.Unix(seen, 0).UTC()
	if revoked.Valid {
		value := time.Unix(revoked.Int64, 0).UTC()
		item.RevokedAt = &value
	}
	return item, nil
}

func (s *Store) AuthorizeViewerIdentity(ctx context.Context, id string, publicKey []byte) (ViewerIdentity, error) {
	item, err := s.ViewerIdentity(ctx, id)
	if err != nil {
		return ViewerIdentity{}, err
	}
	if item.Status == "revoked" {
		return ViewerIdentity{}, ErrViewerRevoked
	}
	if !bytesEqual(item.PublicKey, publicKey) {
		return ViewerIdentity{}, ErrViewerKeyMismatch
	}
	item.LastSeenAt = s.now().UTC()
	if _, err := s.db.ExecContext(ctx, `UPDATE viewer_identities SET last_seen_at=? WHERE id=? AND status='active'`, item.LastSeenAt.Unix(), id); err != nil {
		return ViewerIdentity{}, fmt.Errorf("touch viewer identity: %w", err)
	}
	return item, nil
}

func (s *Store) AuthorizeViewerIdentityForUser(ctx context.Context, userID, id string, publicKey []byte) (ViewerIdentity, error) {
	var item ViewerIdentity
	var created, seen int64
	var revoked sql.NullInt64
	var disabled, securityResetRequired int
	err := s.db.QueryRowContext(ctx, `SELECT vi.id, vi.name, vi.public_key, vi.key_fingerprint, vi.status, vi.created_at, vi.last_seen_at, vi.revoked_at, u.disabled, u.security_reset_required
		FROM viewer_identities vi JOIN viewer_identity_owners vo ON vo.viewer_id=vi.id JOIN users u ON u.id=vo.user_id
		WHERE vi.id=? AND vo.user_id=?`, id, userID).Scan(&item.ID, &item.Name, &item.PublicKey, &item.KeyFingerprint,
		&item.Status, &created, &seen, &revoked, &disabled, &securityResetRequired)
	if errors.Is(err, sql.ErrNoRows) || disabled != 0 || securityResetRequired != 0 {
		return ViewerIdentity{}, ErrAccessDenied
	}
	if err != nil {
		return ViewerIdentity{}, fmt.Errorf("load owned viewer identity: %w", err)
	}
	if item.Status == "revoked" {
		return ViewerIdentity{}, ErrViewerRevoked
	}
	if !bytesEqual(item.PublicKey, publicKey) {
		return ViewerIdentity{}, ErrViewerKeyMismatch
	}
	item.CreatedAt, item.LastSeenAt = time.Unix(created, 0).UTC(), s.now().UTC()
	if revoked.Valid {
		value := time.Unix(revoked.Int64, 0).UTC()
		item.RevokedAt = &value
	}
	result, err := s.db.ExecContext(ctx, `UPDATE viewer_identities SET last_seen_at=? WHERE id=? AND status='active'
		AND EXISTS (SELECT 1 FROM viewer_identity_owners vo JOIN users u ON u.id=vo.user_id WHERE vo.viewer_id=viewer_identities.id AND vo.user_id=? AND u.disabled=0 AND u.security_reset_required=0)`,
		item.LastSeenAt.Unix(), id, userID)
	if err != nil {
		return ViewerIdentity{}, fmt.Errorf("touch owned viewer identity: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil || rows != 1 {
		return ViewerIdentity{}, ErrAccessDenied
	}
	return item, nil
}

func (s *Store) ListViewerIdentities(ctx context.Context) ([]ViewerIdentity, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, public_key, key_fingerprint, status, created_at, last_seen_at, revoked_at FROM viewer_identities ORDER BY name, id`)
	if err != nil {
		return nil, fmt.Errorf("list viewer identities: %w", err)
	}
	defer rows.Close()
	items := make([]ViewerIdentity, 0)
	for rows.Next() {
		var item ViewerIdentity
		var created, seen int64
		var revoked sql.NullInt64
		if err := rows.Scan(&item.ID, &item.Name, &item.PublicKey, &item.KeyFingerprint, &item.Status, &created, &seen, &revoked); err != nil {
			return nil, err
		}
		item.CreatedAt, item.LastSeenAt = time.Unix(created, 0).UTC(), time.Unix(seen, 0).UTC()
		if revoked.Valid {
			value := time.Unix(revoked.Int64, 0).UTC()
			item.RevokedAt = &value
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) ListViewerIdentitiesForUser(ctx context.Context, userID string) ([]ViewerIdentity, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT vi.id, vi.name, vi.public_key, vi.key_fingerprint, vi.status, vi.created_at, vi.last_seen_at, vi.revoked_at
		FROM viewer_identities vi JOIN viewer_identity_owners vo ON vo.viewer_id=vi.id
		WHERE vo.user_id=? ORDER BY vi.name, vi.id`, userID)
	if err != nil {
		return nil, fmt.Errorf("list owned viewer identities: %w", err)
	}
	defer rows.Close()
	items := make([]ViewerIdentity, 0)
	for rows.Next() {
		var item ViewerIdentity
		var created, seen int64
		var revoked sql.NullInt64
		if err := rows.Scan(&item.ID, &item.Name, &item.PublicKey, &item.KeyFingerprint, &item.Status, &created, &seen, &revoked); err != nil {
			return nil, err
		}
		item.CreatedAt, item.LastSeenAt = time.Unix(created, 0).UTC(), time.Unix(seen, 0).UTC()
		if revoked.Valid {
			value := time.Unix(revoked.Int64, 0).UTC()
			item.RevokedAt = &value
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) RevokeViewerIdentity(ctx context.Context, id string) (bool, error) {
	now := s.now().UTC().Unix()
	result, err := s.db.ExecContext(ctx, `UPDATE viewer_identities SET status='revoked', revoked_at=? WHERE id=? AND status='active'`, now, id)
	if err != nil {
		return false, fmt.Errorf("revoke viewer identity: %w", err)
	}
	rows, _ := result.RowsAffected()
	return rows == 1, nil
}

func (s *Store) RevokeViewerIdentityForUser(ctx context.Context, userID, id string) (bool, error) {
	now := s.now().UTC().Unix()
	result, err := s.db.ExecContext(ctx, `UPDATE viewer_identities SET status='revoked', revoked_at=? WHERE id=? AND status='active'
		AND EXISTS (SELECT 1 FROM viewer_identity_owners WHERE viewer_id=viewer_identities.id AND user_id=?)`, now, id, userID)
	if err != nil {
		return false, fmt.Errorf("revoke owned viewer identity: %w", err)
	}
	rows, _ := result.RowsAffected()
	return rows == 1, nil
}

func (s *Store) RecordAudit(ctx context.Context, event AuditEvent) error {
	return s.insertAudit(ctx, s.db, event)
}

type auditEventExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (s *Store) insertAudit(ctx context.Context, executor auditEventExecutor, event AuditEvent) error {
	if event.OccurredAt.IsZero() {
		event.OccurredAt = s.now().UTC()
	}
	if event.ID == "" {
		id, err := randomID("audit")
		if err != nil {
			return err
		}
		event.ID = id
	}
	metadata, err := json.Marshal(event.Metadata)
	if err != nil {
		return fmt.Errorf("encode audit metadata: %w", err)
	}
	_, err = executor.ExecContext(ctx, `INSERT INTO audit_events(id, occurred_at, actor_type, actor_id, action, target_type, target_id, outcome, remote_ip, metadata_json) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		event.ID, event.OccurredAt.UTC().Unix(), event.ActorType, event.ActorID, event.Action,
		event.TargetType, event.TargetID, event.Outcome, event.RemoteIP, string(metadata))
	if err != nil {
		return fmt.Errorf("record audit event: %w", err)
	}
	return nil
}

func (s *Store) ListAudit(ctx context.Context, limit int) ([]AuditEvent, error) {
	if limit < 1 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, occurred_at, actor_type, actor_id, action, target_type, target_id, outcome, remote_ip, metadata_json FROM audit_events ORDER BY occurred_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit events: %w", err)
	}
	defer rows.Close()
	items := make([]AuditEvent, 0)
	for rows.Next() {
		var item AuditEvent
		var occurred int64
		var metadata string
		if err := rows.Scan(&item.ID, &occurred, &item.ActorType, &item.ActorID, &item.Action, &item.TargetType, &item.TargetID, &item.Outcome, &item.RemoteIP, &metadata); err != nil {
			return nil, err
		}
		item.OccurredAt = time.Unix(occurred, 0).UTC()
		if metadata != "" && metadata != "null" {
			_ = json.Unmarshal([]byte(metadata), &item.Metadata)
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// ListAuditForUser returns the current member/auditor's own account events and
// events whose target is a device, group, or Viewer identity that the user can
// currently see. It intentionally strips source addresses and free-form
// metadata: those fields can contain another operator's session, Viewer, group,
// or network identifiers even when the event target itself is in scope.
func (s *Store) ListAuditForUser(ctx context.Context, userID string, limit int) ([]AuditEvent, error) {
	user, err := s.User(ctx, userID)
	if err != nil || user.Disabled || user.SecurityResetRequired || (user.Role != "member" && user.Role != "auditor") {
		return nil, ErrAccessDenied
	}
	if limit < 1 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := s.db.QueryContext(ctx, `SELECT a.id, a.occurred_at, a.actor_type, a.actor_id, a.action,
		a.target_type, a.target_id, a.outcome,
		CASE
			WHEN a.actor_type='user' AND a.actor_id=? THEN 1
			WHEN a.actor_type='viewer' AND EXISTS (
				SELECT 1 FROM viewer_identity_owners vo WHERE vo.viewer_id=a.actor_id AND vo.user_id=?
			) THEN 1
			WHEN a.actor_type='device' AND a.target_type='device' AND a.actor_id=a.target_id THEN 1
			ELSE 0
		END AS reveal_actor
	FROM audit_events a
	WHERE
		(a.actor_type='user' AND a.actor_id=? AND (
			a.target_type IN ('instance', 'account', 'login_session', 'passkey') OR
			(a.target_type='team_invitation' AND a.action='team.invitation.accept')
		)) OR
		(a.target_type='user' AND a.target_id=?) OR
		(a.target_type='viewer_identity' AND EXISTS (
			SELECT 1 FROM viewer_identity_owners vo WHERE vo.viewer_id=a.target_id AND vo.user_id=?
		)) OR
		(a.target_type='device' AND EXISTS (
			SELECT 1 FROM devices d
			WHERE d.id=a.target_id AND d.status='active' AND (
				EXISTS (SELECT 1 FROM user_device_access da WHERE da.user_id=? AND da.device_id=d.id) OR
				EXISTS (
					SELECT 1 FROM user_group_access ga
					JOIN device_group_memberships gm ON gm.group_id=ga.group_id
					WHERE ga.user_id=? AND gm.device_id=d.id
				)
			)
		)) OR
		(a.target_type='device_group' AND EXISTS (
			SELECT 1 FROM user_group_access ga WHERE ga.user_id=? AND ga.group_id=a.target_id
		))
	ORDER BY a.occurred_at DESC, a.id DESC LIMIT ?`,
		userID, userID, userID, userID, userID, userID, userID, userID, limit)
	if err != nil {
		return nil, fmt.Errorf("list scoped audit events: %w", err)
	}
	defer rows.Close()
	items := make([]AuditEvent, 0)
	for rows.Next() {
		var item AuditEvent
		var occurred int64
		var revealActor int
		if err := rows.Scan(&item.ID, &occurred, &item.ActorType, &item.ActorID, &item.Action,
			&item.TargetType, &item.TargetID, &item.Outcome, &revealActor); err != nil {
			return nil, err
		}
		item.OccurredAt = time.Unix(occurred, 0).UTC()
		if revealActor == 0 {
			item.ActorID = ""
		}
		// RemoteIP and Metadata deliberately remain their zero values.
		items = append(items, item)
	}
	return items, rows.Err()
}

func fingerprint(publicKey []byte) string {
	hash := sha256.Sum256(publicKey)
	return "SHA256:" + base64.RawURLEncoding.EncodeToString(hash[:])
}

func bytesEqual(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for i := range left {
		difference |= left[i] ^ right[i]
	}
	return difference == 0
}

func randomID(prefix string) (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return prefix + "-" + base64.RawURLEncoding.EncodeToString(raw[:]), nil
}
