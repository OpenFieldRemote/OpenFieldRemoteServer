package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const CurrentSchemaVersion = 37

type DatabaseInfo struct {
	Path              string `json:"path"`
	ArtifactFormat    string `json:"artifactFormat"`
	Encrypted         bool   `json:"encrypted"`
	SchemaVersion     int    `json:"schemaVersion"`
	Integrity         string `json:"integrity"`
	InstanceID        string `json:"instanceId,omitempty"`
	InstanceLineageID string `json:"instanceLineageId,omitempty"`
	InstanceName      string `json:"instanceName,omitempty"`
	Users             int    `json:"users"`
	Devices           int    `json:"devices"`
	DeviceGroups      int    `json:"deviceGroups"`
	OpenInvitations   int    `json:"openInvitations"`
	ViewerIdentities  int    `json:"viewerIdentities"`
	RecoveryCodes     int    `json:"recoveryCodes"`
	Passkeys          int    `json:"passkeys"`
	TOTPConfigured    bool   `json:"totpConfigured"`
	AuditEvents       int    `json:"auditEvents"`
	SizeBytes         int64  `json:"sizeBytes"`
}

type RestoreResult struct {
	Database DatabaseInfo `json:"database"`
	Previous string       `json:"previous,omitempty"`
}

// InspectDatabase opens an existing database read-only, validates its SQLite
// integrity and foreign keys, checks that it is an OpenField schema supported
// by this binary, and returns only non-secret aggregate metadata.
func InspectDatabase(ctx context.Context, path string) (DatabaseInfo, error) {
	resolved, err := ResolveDatabasePath(path)
	if err != nil {
		return DatabaseInfo{}, err
	}
	if resolved == "" || resolved == ":memory:" {
		return DatabaseInfo{}, errors.New("database inspection requires a file path")
	}
	stat, err := os.Stat(resolved)
	if err != nil {
		return DatabaseInfo{}, fmt.Errorf("stat database: %w", err)
	}
	if !stat.Mode().IsRegular() {
		return DatabaseInfo{}, errors.New("database path is not a regular file")
	}

	dsn := (&url.URL{Scheme: "file", Path: resolved, RawQuery: "mode=ro"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return DatabaseInfo{}, fmt.Errorf("open database read-only: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	defer db.Close()
	if _, err := db.ExecContext(ctx, "PRAGMA busy_timeout = 5000"); err != nil {
		return DatabaseInfo{}, fmt.Errorf("configure database inspection: %w", err)
	}

	integrityRows, err := db.QueryContext(ctx, "PRAGMA integrity_check(20)")
	if err != nil {
		return DatabaseInfo{}, fmt.Errorf("check database integrity: %w", err)
	}
	var integrityProblems []string
	for integrityRows.Next() {
		var result string
		if err := integrityRows.Scan(&result); err != nil {
			_ = integrityRows.Close()
			return DatabaseInfo{}, fmt.Errorf("read integrity result: %w", err)
		}
		if result != "ok" {
			integrityProblems = append(integrityProblems, result)
		}
	}
	if err := integrityRows.Close(); err != nil {
		return DatabaseInfo{}, fmt.Errorf("close integrity result: %w", err)
	}
	if len(integrityProblems) > 0 {
		return DatabaseInfo{}, fmt.Errorf("database integrity check failed: %s", strings.Join(integrityProblems, "; "))
	}

	tables, err := databaseTables(ctx, db)
	if err != nil {
		return DatabaseInfo{}, err
	}
	for _, required := range []string{"schema_migrations", "instances", "users", "devices", "enrollment_tokens", "audit_events"} {
		if !tables[required] {
			return DatabaseInfo{}, fmt.Errorf("not an OpenField database: missing table %q", required)
		}
	}
	var schemaVersion int
	if err := db.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&schemaVersion); err != nil {
		return DatabaseInfo{}, fmt.Errorf("read schema version: %w", err)
	}
	if schemaVersion > CurrentSchemaVersion {
		return DatabaseInfo{}, fmt.Errorf("database schema %d is newer than supported schema %d", schemaVersion, CurrentSchemaVersion)
	}
	if schemaVersion != CurrentSchemaVersion {
		return DatabaseInfo{}, fmt.Errorf("unsupported database schema %d; this build only supports schema %d", schemaVersion, CurrentSchemaVersion)
	}
	if err := validateCurrentSchema(ctx, db); err != nil {
		return DatabaseInfo{}, err
	}

	foreignRows, err := db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return DatabaseInfo{}, fmt.Errorf("check database foreign keys: %w", err)
	}
	var foreignProblems []string
	for foreignRows.Next() {
		var table, parent string
		var rowID sql.NullInt64
		var foreignKey int
		if err := foreignRows.Scan(&table, &rowID, &parent, &foreignKey); err != nil {
			_ = foreignRows.Close()
			return DatabaseInfo{}, fmt.Errorf("read foreign key result: %w", err)
		}
		foreignProblems = append(foreignProblems, fmt.Sprintf("%s row %d -> %s key %d", table, rowID.Int64, parent, foreignKey))
	}
	if err := foreignRows.Close(); err != nil {
		return DatabaseInfo{}, fmt.Errorf("close foreign key result: %w", err)
	}
	if len(foreignProblems) > 0 {
		return DatabaseInfo{}, fmt.Errorf("database foreign key check failed: %s", strings.Join(foreignProblems, "; "))
	}

	info := DatabaseInfo{Path: resolved, ArtifactFormat: PlainDatabaseFormat, SchemaVersion: schemaVersion, Integrity: "ok", SizeBytes: stat.Size()}
	err = db.QueryRowContext(ctx, `SELECT instances.id, instance_lineages.lineage_id, instances.name
		FROM instances JOIN instance_lineages ON instance_lineages.instance_id=instances.id WHERE instances.id='default'`).
		Scan(&info.InstanceID, &info.InstanceLineageID, &info.InstanceName)
	if errors.Is(err, sql.ErrNoRows) {
		return DatabaseInfo{}, errors.New("OpenField schema is missing the default instance lineage")
	}
	if err != nil {
		return DatabaseInfo{}, fmt.Errorf("inspect instance lineage: %w", err)
	}
	if !ValidInstanceLineageID(info.InstanceLineageID) {
		return DatabaseInfo{}, errors.New("OpenField schema contains an invalid instance lineage")
	}
	for _, count := range []struct {
		table  string
		target *int
	}{
		{"users", &info.Users},
		{"devices", &info.Devices},
		{"viewer_identities", &info.ViewerIdentities},
		{"device_groups", &info.DeviceGroups},
		{"user_recovery_codes", &info.RecoveryCodes},
		{"passkey_credentials", &info.Passkeys},
		{"audit_events", &info.AuditEvents},
	} {
		*count.target, err = databaseRowCount(ctx, db, count.table)
		if err != nil {
			return DatabaseInfo{}, err
		}
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM team_invitations WHERE consumed_at IS NULL AND revoked_at IS NULL AND expires_at>?`, time.Now().UTC().Unix()).Scan(&info.OpenInvitations); err != nil {
		return DatabaseInfo{}, fmt.Errorf("count open team invitations: %w", err)
	}
	var totpCount int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM user_totp WHERE user_id='owner'").Scan(&totpCount); err != nil {
		return DatabaseInfo{}, fmt.Errorf("count user_totp: %w", err)
	}
	info.TOTPConfigured = totpCount == 1
	return info, nil
}

// schemaQuerier is satisfied by *sql.DB and *sql.Tx.
type schemaQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// validateCurrentSchema checks that an existing database at
// CurrentSchemaVersion has every required table, column, key and trigger.
func validateCurrentSchema(ctx context.Context, db schemaQuerier) error {
	tables, err := databaseTables(ctx, db)
	if err != nil {
		return err
	}
	for table, columns := range requiredDatabaseColumns() {
		if !tables[table] {
			return fmt.Errorf("OpenField schema is missing %s", table)
		}
		present, err := databaseColumns(ctx, db, table)
		if err != nil {
			return err
		}
		for _, column := range columns {
			if !present[column] {
				return fmt.Errorf("OpenField table %q is missing column %q", table, column)
			}
		}
	}
	primaryKey, err := databasePrimaryKeyColumns(ctx, db, "device_trust_policy_receipts")
	if err != nil {
		return err
	}
	if !sameStringList(primaryKey, []string{"device_id", "policy_key_id", "revision"}) {
		return errors.New("OpenField device_trust_policy_receipts primary key is malformed")
	}
	var triggers []string
	triggers = append(triggers, auditArchiveTriggerNames()...)
	triggers = append(triggers, accountSecurityResetApprovalStrongTriggerNames()...)
	triggers = append(triggers, accountErasureApprovalTriggerNames()...)
	triggers = append(triggers, instanceLineageTriggerNames()...)
	for _, trigger := range triggers {
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_schema WHERE type='trigger' AND name=?`, trigger).Scan(&count); err != nil {
			return fmt.Errorf("inspect trigger %q: %w", trigger, err)
		}
		if count != 1 {
			return fmt.Errorf("OpenField schema is missing trigger %q", trigger)
		}
	}
	return nil
}

func databaseTables(ctx context.Context, db schemaQuerier) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, "SELECT name FROM sqlite_schema WHERE type='table'")
	if err != nil {
		return nil, fmt.Errorf("list database tables: %w", err)
	}
	defer rows.Close()
	tables := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		tables[name] = true
	}
	return tables, rows.Err()
}

func databaseRowCount(ctx context.Context, db *sql.DB, table string) (int, error) {
	allowed := map[string]bool{"users": true, "devices": true, "device_groups": true, "viewer_identities": true, "user_recovery_codes": true, "passkey_credentials": true, "audit_events": true}
	if !allowed[table] {
		return 0, errors.New("unsupported database count table")
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&count); err != nil {
		return 0, fmt.Errorf("count %s: %w", table, err)
	}
	return count, nil
}

func databaseColumns(ctx context.Context, db schemaQuerier, table string) (map[string]bool, error) {
	if _, ok := requiredDatabaseColumns()[table]; !ok {
		return nil, errors.New("unsupported database schema table")
	}
	rows, err := db.QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return nil, fmt.Errorf("inspect %s columns: %w", table, err)
	}
	defer rows.Close()
	columns := make(map[string]bool)
	for rows.Next() {
		var id, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&id, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, err
		}
		columns[name] = true
	}
	return columns, rows.Err()
}

func databasePrimaryKeyColumns(ctx context.Context, db schemaQuerier, table string) ([]string, error) {
	if table != "device_trust_policy_receipts" {
		return nil, errors.New("unsupported database primary key table")
	}
	rows, err := db.QueryContext(ctx, "PRAGMA table_info("+table+")")
	if err != nil {
		return nil, fmt.Errorf("inspect %s primary key: %w", table, err)
	}
	defer rows.Close()
	positions := make(map[int]string)
	maxPosition := 0
	for rows.Next() {
		var id, notNull, primaryKey int
		var name, dataType string
		var defaultValue any
		if err := rows.Scan(&id, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
			return nil, err
		}
		if primaryKey > 0 {
			positions[primaryKey] = name
			if primaryKey > maxPosition {
				maxPosition = primaryKey
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	result := make([]string, 0, maxPosition)
	for position := 1; position <= maxPosition; position++ {
		name, ok := positions[position]
		if !ok {
			return nil, errors.New("database primary key is non-contiguous")
		}
		result = append(result, name)
	}
	return result, nil
}

// requiredDatabaseColumns lists the tables and columns InspectDatabase
// requires in a schema CurrentSchemaVersion database.
func requiredDatabaseColumns() map[string][]string {
	return map[string][]string{
		"account_erasure_approvals":             {"id", "user_id", "state_token", "schema_version", "retention_policy_id", "retention_disclosure_version", "rows_to_erase", "rows_to_pseudonymize", "rows_retained", "status", "prepared_by", "prepared_authentication_method", "prepared_at", "expires_at", "approved_by", "approved_authentication_method", "approved_at", "cancelled_by", "cancelled_at", "tombstone_username"},
		"account_security_reset_approvals":      {"id", "user_id", "status", "reset_lifetime_seconds", "prepared_by", "prepared_at", "expires_at", "approved_by", "approved_at", "cancelled_by", "cancelled_at", "reset_id", "prepared_authentication_method", "approved_authentication_method"},
		"account_security_resets":               {"id", "user_id", "secret_hash", "created_at", "expires_at", "created_by", "consumed_at", "revoked_at"},
		"account_security_review_cursors":       {"user_id", "audit_sequence", "reviewed_at"},
		"audit_event_archive_sequences":         {"sequence", "audit_id"},
		"audit_events":                          {"id", "occurred_at", "actor_type", "actor_id", "action", "target_type", "target_id", "outcome", "remote_ip", "metadata_json"},
		"device_group_memberships":              {"group_id", "device_id", "created_at", "created_by"},
		"device_groups":                         {"id", "name", "name_key", "description", "created_at", "updated_at", "created_by"},
		"device_key_rotations":                  {"device_id", "sequence", "previous_public_key", "public_key", "signature", "rotated_at"},
		"device_settings":                       {"device_id", "alias", "group_name", "notes", "favorite", "updated_at"},
		"device_trust_policies":                 {"device_id", "enforced", "max_trust_lease", "revision", "updated_at", "updated_by", "max_session_duration", "allowed_capabilities_json"},
		"device_trust_policy_receipts":          {"device_id", "policy_key_id", "revision", "policy_expires_at", "state", "effective_max_trust_lease", "accepted_at", "recorded_at", "policy_version", "effective_max_session_duration", "effective_capabilities_json", "agent_public_key", "agent_signature"},
		"devices":                               {"id", "name", "platform", "version", "public_key", "key_fingerprint", "status", "created_at", "last_seen_at", "revoked_at", "last_connected_at"},
		"enrollment_tokens":                     {"id", "secret_hash", "created_at", "expires_at", "max_uses", "uses", "created_by"},
		"instance_lineages":                     {"instance_id", "lineage_id", "created_at"},
		"instances":                             {"id", "name", "created_at", "updated_at"},
		"oidc_subject_mappings":                 {"id", "subject_hash", "user_id", "created_at", "created_by"},
		"server_settings":                       {"key", "value", "updated_at"},
		"email_login_codes":                     {"email", "code_hash", "locale", "issued_at", "expires_at", "failed_attempts", "locked_until", "updated_at"},
		"email_code_sends":                      {"id", "email", "remote_ip", "sent_at"},
		"passkey_credentials":                   {"id", "user_id", "rp_id", "credential_id", "name", "public_key", "algorithm", "sign_count", "transports_json", "backup_eligible", "backup_state", "created_at", "last_used_at"},
		"relay_agent_monitor_samples":           {"id", "source_revision", "schedule_interval_seconds", "schedule_daily_budget", "reserved_at", "completed_at", "outcome", "stage"},
		"relay_monitor_alert_events":            {"sequence", "alert_id", "source_revision", "schedule_interval_seconds", "schedule_daily_budget", "event_kind", "alert_kind", "slo_state", "occurred_at", "resolution"},
		"relay_monitor_alert_state":             {"state_key", "source_revision", "schedule_interval_seconds", "schedule_daily_budget", "last_slo_state", "active_alert_id", "updated_at"},
		"relay_monitor_alerts":                  {"id", "source_revision", "schedule_interval_seconds", "schedule_daily_budget", "kind", "opened_at", "resolved_at", "resolution"},
		"relay_monitor_samples":                 {"id", "source_revision", "reserved_at", "completed_at", "outcome", "stage", "schedule_interval_seconds", "schedule_daily_budget"},
		"relay_operations_delivery_cursors":     {"endpoint_id", "pseudonym_key", "event_sequence", "initialized_at", "updated_at"},
		"relay_operations_outbox":               {"endpoint_id", "event_sequence", "delivery_id", "body", "status", "attempts", "created_at", "updated_at", "next_attempt_at", "last_attempt_at", "delivered_at", "last_error_code"},
		"relay_provider_selections":             {"selection_key", "provider_id", "revision", "updated_at", "updated_by"},
		"relay_viewer_monitor_samples":          {"id", "source_revision", "schedule_interval_seconds", "schedule_daily_budget", "reserved_at", "completed_at", "outcome", "stage"},
		"schema_migrations":                     {"version", "applied_at"},
		"security_notification_webhook_cursors": {"endpoint_id", "pseudonym_key", "audit_sequence", "initialized_at", "updated_at", "last_success_at", "consecutive_failures", "next_attempt_at", "last_error_code"},
		"team_host_policy_plan_approvals":       {"id", "file_sha256", "policies_sha256", "revisions_sha256", "target_count", "status", "prepared_by", "prepared_at", "expires_at", "approved_by", "approved_at", "applied_by", "applied_at", "cancelled_by", "cancelled_at", "signature_sha256", "signing_key_id", "signature_expires_at"},
		"team_host_policy_rollouts":             {"id", "approval_id", "file_sha256", "policies_sha256", "revisions_sha256", "target_count", "targets_json", "status", "scheduled_for", "scheduled_by", "created_at", "completed_at", "failure_code", "delivery_status", "delivery_attempts", "last_delivery_at", "delivered_at", "applied_results_json"},
		"team_invitation_device_access":         {"invitation_id", "device_id", "access"},
		"team_invitation_group_access":          {"invitation_id", "group_id", "access"},
		"team_invitations":                      {"id", "secret_hash", "username", "display_name", "role", "expires_at", "created_at", "created_by", "consumed_at", "revoked_at", "accepted_user_id"},
		"team_policy_templates":                 {"id", "name", "name_key", "enforced", "max_trust_lease", "max_session_duration", "allowed_capabilities_json", "revision", "created_at", "updated_at", "updated_by"},
		"user_device_access":                    {"user_id", "device_id", "access", "created_at", "created_by"},
		"user_group_access":                     {"user_id", "group_id", "access", "created_at", "created_by"},
		"user_recovery_codes":                   {"id", "user_id", "batch_id", "secret_hash", "created_at", "used_at"},
		"user_totp":                             {"user_id", "secret_ciphertext", "algorithm", "digits", "period_seconds", "last_used_step", "enabled_at", "last_used_at", "updated_at"},
		"users":                                 {"id", "username", "display_name", "role", "password_salt", "password_digest", "password_iterations", "disabled", "created_at", "updated_at", "security_reset_required", "erased_at", "erasure_approval_id"},
		"viewer_identities":                     {"id", "name", "public_key", "key_fingerprint", "status", "created_at", "last_seen_at", "revoked_at"},
		"viewer_identity_owners":                {"viewer_id", "user_id", "created_at"},
		"webauthn_users":                        {"user_id", "user_handle", "created_at"},
	}
}

// Backup writes a transactionally consistent, standalone SQLite image with
// VACUUM INTO. It is safe while this Store and its WAL are active.
func (s *Store) Backup(ctx context.Context, destination string) (DatabaseInfo, error) {
	if s == nil || s.db == nil || s.path == "" || s.path == ":memory:" {
		return DatabaseInfo{}, errors.New("backup requires a file-backed OpenField store")
	}
	output, err := ResolveDatabasePath(destination)
	if err != nil {
		return DatabaseInfo{}, err
	}
	if output == "" || output == ":memory:" {
		return DatabaseInfo{}, errors.New("backup destination requires a file path")
	}
	if sameDatabasePath(s.path, output) {
		return DatabaseInfo{}, errors.New("backup destination must differ from the source database")
	}
	if _, err := os.Lstat(output); err == nil {
		return DatabaseInfo{}, errors.New("backup destination already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return DatabaseInfo{}, fmt.Errorf("inspect backup destination: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(output), 0o700); err != nil {
		return DatabaseInfo{}, fmt.Errorf("create backup directory: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", output); err != nil {
		_ = os.Remove(output)
		return DatabaseInfo{}, fmt.Errorf("create consistent SQLite backup: %w", err)
	}
	if err := protectAndSyncDatabase(output); err != nil {
		_ = os.Remove(output)
		return DatabaseInfo{}, err
	}
	info, err := InspectDatabase(ctx, output)
	if err != nil {
		_ = os.Remove(output)
		return DatabaseInfo{}, fmt.Errorf("verify created backup: %w", err)
	}
	return info, nil
}

func BackupDatabase(ctx context.Context, source, destination string) (DatabaseInfo, error) {
	resolved, err := ResolveDatabasePath(source)
	if err != nil {
		return DatabaseInfo{}, err
	}
	stat, err := os.Stat(resolved)
	if err != nil {
		return DatabaseInfo{}, fmt.Errorf("stat source database: %w", err)
	}
	if !stat.Mode().IsRegular() {
		return DatabaseInfo{}, errors.New("source database is not a regular file")
	}
	lock, err := AcquireBackupLock(resolved)
	if err != nil {
		return DatabaseInfo{}, err
	}
	defer lock.Close()
	if _, err := InspectDatabase(ctx, resolved); err != nil {
		return DatabaseInfo{}, fmt.Errorf("verify source database: %w", err)
	}
	output, err := ResolveDatabasePath(destination)
	if err != nil {
		return DatabaseInfo{}, err
	}
	if output == "" || output == ":memory:" {
		return DatabaseInfo{}, errors.New("backup destination requires a file path")
	}
	if sameDatabasePath(resolved, output) {
		return DatabaseInfo{}, errors.New("backup destination must differ from the source database")
	}
	if err := os.MkdirAll(filepath.Dir(output), 0o700); err != nil {
		return DatabaseInfo{}, fmt.Errorf("create backup directory: %w", err)
	}
	if err := vacuumDatabase(ctx, resolved, output); err != nil {
		return DatabaseInfo{}, fmt.Errorf("create consistent SQLite backup: %w", err)
	}
	if err := protectAndSyncDatabase(output); err != nil {
		_ = os.Remove(output)
		return DatabaseInfo{}, err
	}
	info, err := InspectDatabase(ctx, output)
	if err != nil {
		_ = os.Remove(output)
		return DatabaseInfo{}, fmt.Errorf("verify created backup: %w", err)
	}
	return info, nil
}

// RestoreDatabase verifies and normalizes the input through VACUUM INTO, then
// atomically installs it. Replacing an existing database is allowed only when
// the OpenField server and all backup jobs have released their lifecycle locks.
// The previous database is checkpointed and moved to a timestamped path.
func RestoreDatabase(ctx context.Context, input, target string, replace bool) (RestoreResult, error) {
	source, err := ResolveDatabasePath(input)
	if err != nil {
		return RestoreResult{}, err
	}
	destination, err := ResolveDatabasePath(target)
	if err != nil {
		return RestoreResult{}, err
	}
	if source == "" || destination == "" || source == ":memory:" || destination == ":memory:" {
		return RestoreResult{}, errors.New("restore requires input and target file paths")
	}
	if sameDatabasePath(source, destination) {
		return RestoreResult{}, errors.New("restore input must differ from the target database")
	}
	if _, err := InspectDatabase(ctx, source); err != nil {
		return RestoreResult{}, fmt.Errorf("verify restore input: %w", err)
	}
	lock, err := AcquireRestoreLock(destination)
	if err != nil {
		return RestoreResult{}, err
	}
	defer lock.Close()

	targetStat, targetErr := os.Stat(destination)
	targetExists := targetErr == nil
	if targetErr != nil && !errors.Is(targetErr, os.ErrNotExist) {
		return RestoreResult{}, fmt.Errorf("stat restore target: %w", targetErr)
	}
	if targetExists && !targetStat.Mode().IsRegular() {
		return RestoreResult{}, errors.New("restore target is not a regular file")
	}
	if targetExists && !replace {
		return RestoreResult{}, errors.New("restore target exists; stop the server and pass -replace to preserve and replace it")
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return RestoreResult{}, fmt.Errorf("create restore directory: %w", err)
	}
	temporary, err := unusedTemporaryPath(filepath.Dir(destination), ".openfield-restore-*.db")
	if err != nil {
		return RestoreResult{}, err
	}
	defer os.Remove(temporary)
	if err := vacuumDatabase(ctx, source, temporary); err != nil {
		return RestoreResult{}, fmt.Errorf("normalize restore input: %w", err)
	}
	if err := protectAndSyncDatabase(temporary); err != nil {
		return RestoreResult{}, err
	}
	if _, err := InspectDatabase(ctx, temporary); err != nil {
		return RestoreResult{}, fmt.Errorf("verify normalized restore image: %w", err)
	}

	var previous string
	if targetExists {
		if err := checkpointDatabase(ctx, destination); err != nil {
			return RestoreResult{}, fmt.Errorf("checkpoint existing database: %w", err)
		}
		if _, err := InspectDatabase(ctx, destination); err != nil {
			return RestoreResult{}, fmt.Errorf("verify existing database before replacement: %w", err)
		}
		previous = destination + ".pre-restore-" + time.Now().UTC().Format("20060102T150405.000000000Z")
		if err := moveDatabaseSet(destination, previous); err != nil {
			return RestoreResult{}, fmt.Errorf("preserve existing database: %w", err)
		}
	}
	if err := os.Rename(temporary, destination); err != nil {
		if previous != "" {
			_ = moveDatabaseSet(previous, destination)
		}
		return RestoreResult{}, fmt.Errorf("install restored database: %w", err)
	}
	if err := protectAndSyncDatabase(destination); err != nil {
		rollbackRestoredDatabase(destination, previous)
		return RestoreResult{}, err
	}
	if err := syncDirectory(filepath.Dir(destination)); err != nil {
		rollbackRestoredDatabase(destination, previous)
		return RestoreResult{}, err
	}
	info, err := InspectDatabase(ctx, destination)
	if err != nil {
		rollbackRestoredDatabase(destination, previous)
		return RestoreResult{}, fmt.Errorf("verify restored database: %w", err)
	}
	return RestoreResult{Database: info, Previous: previous}, nil
}

func vacuumDatabase(ctx context.Context, source, destination string) error {
	if _, err := os.Lstat(destination); err == nil {
		return errors.New("SQLite image destination already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	db, err := sql.Open("sqlite", source)
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	defer db.Close()
	if _, err := db.ExecContext(ctx, "PRAGMA busy_timeout = 5000"); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, "VACUUM INTO ?", destination); err != nil {
		_ = os.Remove(destination)
		return err
	}
	return nil
}

func checkpointDatabase(ctx context.Context, path string) error {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if _, err := db.ExecContext(ctx, "PRAGMA busy_timeout = 5000"); err != nil {
		_ = db.Close()
		return err
	}
	var busy, logFrames, checkpointed int
	err = db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &checkpointed)
	closeErr := db.Close()
	if err != nil {
		return err
	}
	if busy != 0 {
		return fmt.Errorf("database checkpoint is busy (%d of %d frames checkpointed)", checkpointed, logFrames)
	}
	return closeErr
}

func moveDatabaseSet(source, destination string) error {
	if _, err := os.Lstat(destination); err == nil {
		return errors.New("preserved database path already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(source, destination); err != nil {
		return err
	}
	moved := make([]string, 0, 2)
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(source + suffix); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			_ = os.Rename(destination, source)
			return err
		}
		if err := os.Rename(source+suffix, destination+suffix); err != nil {
			for _, rollbackSuffix := range moved {
				_ = os.Rename(destination+rollbackSuffix, source+rollbackSuffix)
			}
			_ = os.Rename(destination, source)
			return err
		}
		moved = append(moved, suffix)
	}
	return nil
}

func protectAndSyncDatabase(path string) error {
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("protect database image: %w", err)
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open database image for sync: %w", err)
	}
	syncErr := file.Sync()
	closeErr := file.Close()
	if syncErr != nil {
		return fmt.Errorf("sync database image: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close database image: %w", closeErr)
	}
	return nil
}

func unusedTemporaryPath(directory, pattern string) (string, error) {
	file, err := os.CreateTemp(directory, pattern)
	if err != nil {
		return "", fmt.Errorf("reserve temporary database path: %w", err)
	}
	path := file.Name()
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	if err := os.Remove(path); err != nil {
		return "", err
	}
	return path, nil
}

func sameDatabasePath(left, right string) bool {
	leftInfo, leftErr := os.Stat(left)
	rightInfo, rightErr := os.Stat(right)
	if leftErr == nil && rightErr == nil && os.SameFile(leftInfo, rightInfo) {
		return true
	}
	return filepath.Clean(left) == filepath.Clean(right)
}

func rollbackRestoredDatabase(destination, previous string) {
	failed := destination + ".failed-restore-" + time.Now().UTC().Format("20060102T150405.000000000Z")
	if _, err := os.Lstat(destination); err == nil {
		_ = moveDatabaseSet(destination, failed)
	}
	if previous != "" {
		_ = moveDatabaseSet(previous, destination)
	}
}
