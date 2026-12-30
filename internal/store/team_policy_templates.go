package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const MaxTeamPolicyTemplates = 32

var ErrTeamPolicyTemplate = errors.New("team policy template is invalid")

// TeamPolicyTemplate is an instance-level form preset. It is deliberately
// independent from devices and policy revisions: reading or mutating it can
// never apply a policy, select a target, or contact an Agent.
type TeamPolicyTemplate struct {
	ID                  string    `json:"id"`
	Name                string    `json:"name"`
	Enforced            bool      `json:"enforced"`
	MaxTrustLease       string    `json:"maxTrustLease"`
	MaxSessionDuration  string    `json:"maxSessionDuration"`
	AllowedCapabilities []string  `json:"allowedCapabilities"`
	Revision            int64     `json:"revision"`
	CreatedAt           time.Time `json:"createdAt"`
	UpdatedAt           time.Time `json:"updatedAt"`
}

func normalizeTeamPolicyTemplate(name string, enforced bool, maxTrustLease, maxSessionDuration string, allowedCapabilities []string) (string, DevicePolicyCeilings, bool) {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 80 || strings.ContainsAny(name, "\r\n\t") {
		return "", DevicePolicyCeilings{}, false
	}
	ceilings, valid := normalizeDeviceTrustPolicy(enforced, maxTrustLease, []DevicePolicyCeilings{{
		MaxSessionDuration: maxSessionDuration, AllowedCapabilities: allowedCapabilities,
	}})
	return name, ceilings, valid
}

func (s *Store) ListTeamPolicyTemplates(ctx context.Context) ([]TeamPolicyTemplate, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, enforced, max_trust_lease, max_session_duration,
		allowed_capabilities_json, revision, created_at, updated_at
		FROM team_policy_templates ORDER BY lower(name), id`)
	if err != nil {
		return nil, fmt.Errorf("list team policy templates: %w", err)
	}
	defer rows.Close()
	items := make([]TeamPolicyTemplate, 0)
	for rows.Next() {
		item, err := scanTeamPolicyTemplate(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) CreateTeamPolicyTemplate(ctx context.Context, name, actorID string, enforced bool, maxTrustLease, maxSessionDuration string, allowedCapabilities []string) (TeamPolicyTemplate, error) {
	name, ceilings, valid := normalizeTeamPolicyTemplate(name, enforced, maxTrustLease, maxSessionDuration, allowedCapabilities)
	if !valid || strings.TrimSpace(actorID) == "" || utf8.RuneCountInString(actorID) > 128 {
		return TeamPolicyTemplate{}, ErrTeamPolicyTemplate
	}
	id, err := randomID("policy-template")
	if err != nil {
		return TeamPolicyTemplate{}, err
	}
	if ceilings.AllowedCapabilities == nil {
		ceilings.AllowedCapabilities = []string{}
	}
	capabilitiesJSON, _ := json.Marshal(ceilings.AllowedCapabilities)
	now := s.now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TeamPolicyTemplate{}, err
	}
	defer tx.Rollback()
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM team_policy_templates`).Scan(&count); err != nil {
		return TeamPolicyTemplate{}, err
	}
	if count >= MaxTeamPolicyTemplates {
		return TeamPolicyTemplate{}, ErrTeamPolicyTemplate
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO team_policy_templates
		(id, name, name_key, enforced, max_trust_lease, max_session_duration, allowed_capabilities_json, revision, created_at, updated_at, updated_by)
		VALUES(?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`, id, name, strings.ToLower(name), boolInt(enforced), maxTrustLease,
		ceilings.MaxSessionDuration, string(capabilitiesJSON), now.Unix(), now.Unix(), actorID)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return TeamPolicyTemplate{}, ErrTeamConflict
		}
		return TeamPolicyTemplate{}, fmt.Errorf("create team policy template: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return TeamPolicyTemplate{}, err
	}
	return TeamPolicyTemplate{ID: id, Name: name, Enforced: enforced, MaxTrustLease: maxTrustLease,
		MaxSessionDuration: ceilings.MaxSessionDuration, AllowedCapabilities: append([]string(nil), ceilings.AllowedCapabilities...),
		Revision: 1, CreatedAt: now, UpdatedAt: now}, nil
}

func (s *Store) UpdateTeamPolicyTemplate(ctx context.Context, id, name, actorID string, expectedRevision int64, enforced bool, maxTrustLease, maxSessionDuration string, allowedCapabilities []string) (TeamPolicyTemplate, error) {
	name, ceilings, valid := normalizeTeamPolicyTemplate(name, enforced, maxTrustLease, maxSessionDuration, allowedCapabilities)
	if !valid || id == "" || strings.TrimSpace(actorID) == "" || utf8.RuneCountInString(actorID) > 128 || expectedRevision < 1 {
		return TeamPolicyTemplate{}, ErrTeamPolicyTemplate
	}
	if ceilings.AllowedCapabilities == nil {
		ceilings.AllowedCapabilities = []string{}
	}
	capabilitiesJSON, _ := json.Marshal(ceilings.AllowedCapabilities)
	now := s.now().UTC()
	result, err := s.db.ExecContext(ctx, `UPDATE team_policy_templates SET name=?, name_key=?, enforced=?, max_trust_lease=?,
		max_session_duration=?, allowed_capabilities_json=?, revision=revision+1, updated_at=?, updated_by=?
		WHERE id=? AND revision=? AND revision<9007199254740991`, name, strings.ToLower(name), boolInt(enforced), maxTrustLease,
		ceilings.MaxSessionDuration, string(capabilitiesJSON), now.Unix(), actorID, id, expectedRevision)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed") {
			return TeamPolicyTemplate{}, ErrTeamConflict
		}
		return TeamPolicyTemplate{}, fmt.Errorf("update team policy template: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return TeamPolicyTemplate{}, err
	}
	if changed != 1 {
		var revision int64
		if err := s.db.QueryRowContext(ctx, `SELECT revision FROM team_policy_templates WHERE id=?`, id).Scan(&revision); errors.Is(err, sql.ErrNoRows) {
			return TeamPolicyTemplate{}, ErrNotFound
		} else if err != nil {
			return TeamPolicyTemplate{}, err
		}
		return TeamPolicyTemplate{}, ErrTeamConflict
	}
	return s.teamPolicyTemplate(ctx, id)
}

func (s *Store) DeleteTeamPolicyTemplate(ctx context.Context, id string, expectedRevision int64) error {
	if id == "" || expectedRevision < 1 {
		return ErrTeamPolicyTemplate
	}
	result, err := s.db.ExecContext(ctx, `DELETE FROM team_policy_templates WHERE id=? AND revision=?`, id, expectedRevision)
	if err != nil {
		return fmt.Errorf("delete team policy template: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed == 1 {
		return nil
	}
	var revision int64
	if err := s.db.QueryRowContext(ctx, `SELECT revision FROM team_policy_templates WHERE id=?`, id).Scan(&revision); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	return ErrTeamConflict
}

func (s *Store) teamPolicyTemplate(ctx context.Context, id string) (TeamPolicyTemplate, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, name, enforced, max_trust_lease, max_session_duration,
		allowed_capabilities_json, revision, created_at, updated_at FROM team_policy_templates WHERE id=?`, id)
	item, err := scanTeamPolicyTemplate(row)
	if errors.Is(err, sql.ErrNoRows) {
		return TeamPolicyTemplate{}, ErrNotFound
	}
	return item, err
}

type teamPolicyTemplateScanner interface{ Scan(...any) error }

func scanTeamPolicyTemplate(row teamPolicyTemplateScanner) (TeamPolicyTemplate, error) {
	var item TeamPolicyTemplate
	var enforced int
	var capabilitiesJSON string
	var createdAt, updatedAt int64
	if err := row.Scan(&item.ID, &item.Name, &enforced, &item.MaxTrustLease, &item.MaxSessionDuration,
		&capabilitiesJSON, &item.Revision, &createdAt, &updatedAt); err != nil {
		return TeamPolicyTemplate{}, err
	}
	item.Enforced = enforced == 1
	if err := decodePolicyCapabilities(capabilitiesJSON, &item.AllowedCapabilities); err != nil {
		return TeamPolicyTemplate{}, fmt.Errorf("read team policy template capabilities: %w", err)
	}
	if _, _, valid := normalizeTeamPolicyTemplate(item.Name, item.Enforced, item.MaxTrustLease, item.MaxSessionDuration, item.AllowedCapabilities); !valid {
		return TeamPolicyTemplate{}, ErrTeamPolicyTemplate
	}
	item.CreatedAt, item.UpdatedAt = time.Unix(createdAt, 0).UTC(), time.Unix(updatedAt, 0).UTC()
	return item, nil
}
