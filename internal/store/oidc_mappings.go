package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrOIDCSubjectMappingInvalid = errors.New("OIDC subject mapping is invalid")
	ErrOIDCSubjectMappingLimit   = errors.New("OIDC subject mapping limit reached")
)

const maxOIDCSubjectMappingsPerUser = 8

// OIDCSubjectMapping is the non-secret management view of one exact
// issuer/subject binding. The raw subject and its full digest are deliberately
// absent so list APIs, audit events, and UI state cannot disclose them.
type OIDCSubjectMapping struct {
	ID                 string    `json:"id"`
	UserID             string    `json:"userId"`
	SubjectFingerprint string    `json:"subjectFingerprint"`
	CreatedAt          time.Time `json:"createdAt"`
	CreatedBy          string    `json:"createdBy"`
}

// CreateOIDCSubjectMapping binds an already-created local account to exactly
// one provider subject digest. Local role and device scope remain authoritative.
func (s *Store) CreateOIDCSubjectMapping(ctx context.Context, actorID, userID string, subjectHash []byte) (OIDCSubjectMapping, error) {
	actorID, userID = strings.TrimSpace(actorID), strings.TrimSpace(userID)
	if !validOIDCMappingUserID(actorID) || !validOIDCMappingUserID(userID) || len(subjectHash) != 32 {
		return OIDCSubjectMapping{}, ErrOIDCSubjectMappingInvalid
	}
	id, err := randomID("oidc")
	if err != nil {
		return OIDCSubjectMapping{}, err
	}
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OIDCSubjectMapping{}, err
	}
	defer tx.Rollback()
	actorRole, err := activeOIDCMappingRole(ctx, tx, actorID)
	if err != nil || (actorRole != "owner" && actorRole != "admin") {
		return OIDCSubjectMapping{}, ErrAccessDenied
	}
	targetRole, err := activeOIDCMappingRole(ctx, tx, userID)
	if err != nil {
		return OIDCSubjectMapping{}, ErrAccessDenied
	}
	if actorRole == "admin" && targetRole == "owner" {
		return OIDCSubjectMapping{}, ErrAccessDenied
	}
	if actorID != userID {
		if has, err := accountHasDevicesWithTx(ctx, tx, userID); err != nil {
			return OIDCSubjectMapping{}, err
		} else if has {
			return OIDCSubjectMapping{}, ErrAccessDenied
		}
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM oidc_subject_mappings WHERE user_id=?`, userID).Scan(&count); err != nil {
		return OIDCSubjectMapping{}, fmt.Errorf("count OIDC subject mappings: %w", err)
	}
	if count >= maxOIDCSubjectMappingsPerUser {
		return OIDCSubjectMapping{}, ErrOIDCSubjectMappingLimit
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO oidc_subject_mappings(id, subject_hash, user_id, created_at, created_by)
		VALUES(?, ?, ?, ?, ?)`, id, append([]byte(nil), subjectHash...), userID, now.Unix(), actorID); err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return OIDCSubjectMapping{}, ErrTeamConflict
		}
		return OIDCSubjectMapping{}, fmt.Errorf("create OIDC subject mapping: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return OIDCSubjectMapping{}, err
	}
	return OIDCSubjectMapping{ID: id, UserID: userID, SubjectFingerprint: oidcSubjectFingerprint(subjectHash), CreatedAt: now, CreatedBy: actorID}, nil
}

func (s *Store) ListOIDCSubjectMappings(ctx context.Context) ([]OIDCSubjectMapping, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, subject_hash, user_id, created_at, created_by
		FROM oidc_subject_mappings ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, fmt.Errorf("list OIDC subject mappings: %w", err)
	}
	defer rows.Close()
	items := make([]OIDCSubjectMapping, 0)
	for rows.Next() {
		var item OIDCSubjectMapping
		var subjectHash []byte
		var created int64
		if err := rows.Scan(&item.ID, &subjectHash, &item.UserID, &created, &item.CreatedBy); err != nil {
			return nil, err
		}
		if len(subjectHash) != 32 {
			return nil, errors.New("stored OIDC subject digest is malformed")
		}
		item.SubjectFingerprint = oidcSubjectFingerprint(subjectHash)
		item.CreatedAt = time.Unix(created, 0).UTC()
		items = append(items, item)
	}
	return items, rows.Err()
}

// DeleteOIDCSubjectMapping returns the removed mapping so the HTTP layer can
// revoke that local account's current sessions and record a subject-free audit.
func (s *Store) DeleteOIDCSubjectMapping(ctx context.Context, actorID, mappingID string) (OIDCSubjectMapping, error) {
	actorID, mappingID = strings.TrimSpace(actorID), strings.TrimSpace(mappingID)
	if !validOIDCMappingUserID(actorID) || !validOIDCMappingID(mappingID) {
		return OIDCSubjectMapping{}, ErrOIDCSubjectMappingInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return OIDCSubjectMapping{}, err
	}
	defer tx.Rollback()
	actorRole, err := activeOIDCMappingRole(ctx, tx, actorID)
	if err != nil || (actorRole != "owner" && actorRole != "admin") {
		return OIDCSubjectMapping{}, ErrAccessDenied
	}
	var item OIDCSubjectMapping
	var subjectHash []byte
	var targetRole string
	var created int64
	err = tx.QueryRowContext(ctx, `SELECT m.id, m.subject_hash, m.user_id, m.created_at, m.created_by, u.role
		FROM oidc_subject_mappings m JOIN users u ON u.id=m.user_id WHERE m.id=?`, mappingID).
		Scan(&item.ID, &subjectHash, &item.UserID, &created, &item.CreatedBy, &targetRole)
	if errors.Is(err, sql.ErrNoRows) {
		return OIDCSubjectMapping{}, ErrNotFound
	}
	if err != nil {
		return OIDCSubjectMapping{}, fmt.Errorf("load OIDC subject mapping: %w", err)
	}
	if actorRole == "admin" && targetRole == "owner" {
		return OIDCSubjectMapping{}, ErrAccessDenied
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM oidc_subject_mappings WHERE id=?`, mappingID); err != nil {
		return OIDCSubjectMapping{}, fmt.Errorf("delete OIDC subject mapping: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return OIDCSubjectMapping{}, err
	}
	item.SubjectFingerprint = oidcSubjectFingerprint(subjectHash)
	item.CreatedAt = time.Unix(created, 0).UTC()
	return item, nil
}

// UserIDByOIDCSubjectHash resolves only active, non-reset local accounts. The
// same digest can map to at most one account by schema constraint.
func (s *Store) UserIDByOIDCSubjectHash(ctx context.Context, subjectHash []byte) (string, error) {
	if len(subjectHash) != 32 {
		return "", ErrOIDCSubjectMappingInvalid
	}
	var userID string
	err := s.db.QueryRowContext(ctx, `SELECT m.user_id FROM oidc_subject_mappings m
		JOIN users u ON u.id=m.user_id
		WHERE m.subject_hash=? AND u.disabled=0 AND u.security_reset_required=0`, subjectHash).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("resolve OIDC subject mapping: %w", err)
	}
	return userID, nil
}

func activeOIDCMappingRole(ctx context.Context, tx *sql.Tx, userID string) (string, error) {
	var role string
	err := tx.QueryRowContext(ctx, `SELECT role FROM users WHERE id=? AND disabled=0 AND security_reset_required=0`, userID).Scan(&role)
	return role, err
}

func validOIDCMappingUserID(value string) bool {
	return value == ownerID || validUserID(value)
}

func validOIDCMappingID(value string) bool {
	if !strings.HasPrefix(value, "oidc-") || len(value) < 16 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '-' || character == '_' {
			continue
		}
		return false
	}
	return true
}

func oidcSubjectFingerprint(subjectHash []byte) string {
	if len(subjectHash) < 9 {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(subjectHash[:9])
}
