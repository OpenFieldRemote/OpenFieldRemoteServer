package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

const maxAccountControlExposureRows = 4096

// AccountControlExposure is a transactionally consistent, aggregate-only
// projection of one active account's control identities and durable scope
// grants. It cannot hold identity names, keys, fingerprints or resource IDs.
type AccountControlExposure struct {
	Role                    string
	ActiveViewerIdentities  int
	RevokedViewerIdentities int
	DirectViewGrants        int
	DirectControlGrants     int
	GroupViewGrants         int
	GroupControlGrants      int
}

// AccountControlExposure returns only bounded counts for the named account.
// Login sessions, Host-local trust and signed SessionGrants are deliberately
// outside this projection because they have different authorities and
// lifetimes.
func (s *Store) AccountControlExposure(ctx context.Context, userID string) (AccountControlExposure, error) {
	if userID == "" {
		return AccountControlExposure{}, ErrAccessDenied
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return AccountControlExposure{}, fmt.Errorf("start account control exposure snapshot: %w", err)
	}
	defer tx.Rollback()

	var exposure AccountControlExposure
	var disabled, resetRequired int
	if err := tx.QueryRowContext(ctx, `SELECT role, disabled, security_reset_required FROM users WHERE id=?`, userID).
		Scan(&exposure.Role, &disabled, &resetRequired); errors.Is(err, sql.ErrNoRows) {
		return AccountControlExposure{}, ErrAccessDenied
	} else if err != nil {
		return AccountControlExposure{}, fmt.Errorf("load account control exposure user: %w", err)
	}
	if disabled != 0 || resetRequired != 0 || !validRole(exposure.Role) {
		return AccountControlExposure{}, ErrAccessDenied
	}

	var viewerTotal int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN vi.status='active' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN vi.status='revoked' THEN 1 ELSE 0 END), 0)
		FROM viewer_identities vi JOIN viewer_identity_owners vo ON vo.viewer_id=vi.id WHERE vo.user_id=?`, userID).
		Scan(&viewerTotal, &exposure.ActiveViewerIdentities, &exposure.RevokedViewerIdentities); err != nil {
		return AccountControlExposure{}, fmt.Errorf("count account Viewer identities: %w", err)
	}
	if viewerTotal < 0 || viewerTotal > maxAccountControlExposureRows || viewerTotal != exposure.ActiveViewerIdentities+exposure.RevokedViewerIdentities {
		return AccountControlExposure{}, errors.New("stored account Viewer identity count is invalid")
	}

	if err := readAccountControlGrantCounts(ctx, tx, "user_device_access", userID, &exposure.DirectViewGrants, &exposure.DirectControlGrants); err != nil {
		return AccountControlExposure{}, err
	}
	if err := readAccountControlGrantCounts(ctx, tx, "user_group_access", userID, &exposure.GroupViewGrants, &exposure.GroupControlGrants); err != nil {
		return AccountControlExposure{}, err
	}
	// Auditor authorization is always capped to view by the effective-access
	// layer. Preserve direct/group provenance while reporting effective access,
	// including legacy rows left behind by a role change.
	if exposure.Role == "auditor" {
		exposure.DirectViewGrants += exposure.DirectControlGrants
		exposure.DirectControlGrants = 0
		exposure.GroupViewGrants += exposure.GroupControlGrants
		exposure.GroupControlGrants = 0
	}
	if err := tx.Commit(); err != nil {
		return AccountControlExposure{}, fmt.Errorf("finish account control exposure snapshot: %w", err)
	}
	return exposure, nil
}

func readAccountControlGrantCounts(ctx context.Context, tx *sql.Tx, table, userID string, view, control *int) error {
	var total int
	query := `SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN access='view' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN access='control' THEN 1 ELSE 0 END), 0)
		FROM ` + table + ` WHERE user_id=?`
	if err := tx.QueryRowContext(ctx, query, userID).Scan(&total, view, control); err != nil {
		return fmt.Errorf("count account control grants: %w", err)
	}
	if total < 0 || total > maxAccountControlExposureRows || total != *view+*control {
		return errors.New("stored account control grant count is invalid")
	}
	return nil
}
