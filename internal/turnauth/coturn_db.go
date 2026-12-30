package turnauth

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

// SyncCoturnSecretDatabase makes one realm's dynamic turn_secret rows exactly
// match a validated bundle. Inserts happen before deletes in one transaction,
// so an update cannot create an empty accepted-key window. The database is an
// exclusive OpenField-managed boundary for this realm.
func SyncCoturnSecretDatabase(ctx context.Context, databasePath, realm string, bundle SecretBundle) error {
	if err := bundle.Validate(); err != nil {
		return err
	}
	if databasePath == "" || databasePath != filepath.Clean(databasePath) || databasePath == "." || databasePath == ":memory:" {
		return errors.New("coturn SQLite database path must be non-empty, clean, and persistent")
	}
	if err := validateRealm(realm); err != nil {
		return err
	}
	if err := prepareCoturnDatabaseFile(databasePath); err != nil {
		return err
	}
	database, err := sql.Open("sqlite", databasePath)
	if err != nil {
		return fmt.Errorf("open coturn secret database: %w", err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	for _, pragma := range []string{"PRAGMA busy_timeout = 5000", "PRAGMA journal_mode = DELETE", "PRAGMA synchronous = FULL", "PRAGMA secure_delete = ON"} {
		if _, err := database.ExecContext(ctx, pragma); err != nil {
			return fmt.Errorf("configure coturn secret database: %w", err)
		}
	}
	for _, statement := range coturnSQLiteSchema {
		if _, err := database.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("initialize coturn SQLite schema: %w", err)
		}
	}
	accepted := bundle.AcceptedSecrets()
	matches, err := coturnSecretSetMatches(ctx, database, realm, accepted)
	if err != nil {
		return err
	}
	if matches {
		return nil
	}
	transaction, err := database.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin coturn secret synchronization: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = transaction.Rollback()
		}
	}()
	for _, secret := range accepted {
		if _, err := transaction.ExecContext(ctx, `INSERT OR IGNORE INTO turn_secret (realm, value) VALUES (?, ?)`, realm, secret); err != nil {
			return fmt.Errorf("install coturn accepted secret: %w", err)
		}
	}
	var deleteResult sql.Result
	if len(accepted) == 1 {
		deleteResult, err = transaction.ExecContext(ctx, `DELETE FROM turn_secret WHERE realm = ? AND value <> ?`, realm, accepted[0])
	} else {
		deleteResult, err = transaction.ExecContext(ctx, `DELETE FROM turn_secret WHERE realm = ? AND value NOT IN (?, ?)`, realm, accepted[0], accepted[1])
	}
	_ = deleteResult
	if err != nil {
		return fmt.Errorf("remove retired coturn secret: %w", err)
	}
	var count int
	if err := transaction.QueryRowContext(ctx, `SELECT COUNT(*) FROM turn_secret WHERE realm = ?`, realm).Scan(&count); err != nil {
		return fmt.Errorf("verify coturn accepted secrets: %w", err)
	}
	if count != len(accepted) {
		return errors.New("coturn secret synchronization produced an unexpected accepted-key count")
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit coturn secret synchronization: %w", err)
	}
	committed = true
	if err := os.Chmod(databasePath, 0o600); err != nil {
		return fmt.Errorf("protect coturn secret database: %w", err)
	}
	return nil
}

func coturnSecretSetMatches(ctx context.Context, database *sql.DB, realm string, accepted []string) (bool, error) {
	rows, err := database.QueryContext(ctx, `SELECT value FROM turn_secret WHERE realm = ?`, realm)
	if err != nil {
		return false, fmt.Errorf("inspect coturn accepted secrets: %w", err)
	}
	defer rows.Close()
	want := make(map[string]struct{}, len(accepted))
	for _, secret := range accepted {
		want[secret] = struct{}{}
	}
	count := 0
	for rows.Next() {
		var secret string
		if err := rows.Scan(&secret); err != nil {
			return false, fmt.Errorf("read coturn accepted secret: %w", err)
		}
		if _, found := want[secret]; !found {
			return false, nil
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("inspect coturn accepted secrets: %w", err)
	}
	return count == len(want), nil
}

// coturnSQLiteSchema mirrors coturn's published turndb/schema.sql. OpenField
// owns only turn_secret rows for the configured realm, but creating the full
// empty schema keeps the pinned turnserver free to prepare its normal queries.
var coturnSQLiteSchema = []string{
	`CREATE TABLE IF NOT EXISTS turnusers_lt (realm varchar(127) default '', name varchar(512), hmackey char(128), PRIMARY KEY (realm,name))`,
	`CREATE TABLE IF NOT EXISTS turn_secret (realm varchar(127) default '', value varchar(256), primary key (realm,value))`,
	`CREATE TABLE IF NOT EXISTS allowed_peer_ip (realm varchar(127) default '', ip_range varchar(256), primary key (realm,ip_range))`,
	`CREATE TABLE IF NOT EXISTS denied_peer_ip (realm varchar(127) default '', ip_range varchar(256), primary key (realm,ip_range))`,
	`CREATE TABLE IF NOT EXISTS turn_origin_to_realm (origin varchar(127), realm varchar(127), primary key (origin))`,
	`CREATE TABLE IF NOT EXISTS turn_realm_option (realm varchar(127) default '', opt varchar(32), value varchar(128), primary key (realm,opt))`,
	`CREATE TABLE IF NOT EXISTS oauth_key (kid varchar(128), ikm_key varchar(256), timestamp bigint default 0, lifetime integer default 0, as_rs_alg varchar(64) default '', realm varchar(127), primary key (kid))`,
	`CREATE TABLE IF NOT EXISTS admin_user (name varchar(32), realm varchar(127), password varchar(127), primary key (name))`,
}

func validateRealm(realm string) error {
	if realm == "" || len(realm) > 127 || realm != strings.TrimSpace(realm) || !utf8.ValidString(realm) {
		return errors.New("coturn realm must contain 1..127 trimmed UTF-8 bytes")
	}
	for _, value := range realm {
		if unicode.IsControl(value) {
			return errors.New("coturn realm must not contain control characters")
		}
	}
	return nil
}

func prepareCoturnDatabaseFile(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		file, createErr := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if createErr != nil {
			return fmt.Errorf("create coturn secret database: %w", createErr)
		}
		if closeErr := file.Close(); closeErr != nil {
			return fmt.Errorf("close coturn secret database: %w", closeErr)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect coturn secret database: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("coturn secret database must be a regular file")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("protect coturn secret database: %w", err)
	}
	return nil
}
