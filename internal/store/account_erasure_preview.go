package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountretention"
)

const AccountErasurePreviewVersion = 2

const (
	AccountErasureDispositionErase               = "erase"
	AccountErasureDispositionPseudonymize        = "pseudonymize"
	AccountErasureDispositionRetainPseudonymized = "retain-pseudonymized"
)

// AccountErasureCategory is an intentionally coarse, count-only projection.
// It never exposes another account's record identifiers, secrets, content, or
// audit metadata to the management surface.
type AccountErasureCategory struct {
	Key         string `json:"key"`
	Disposition string `json:"disposition"`
	RecordCount int    `json:"recordCount"`
}

// AccountErasurePreview describes the current database impact of one local
// Server erasure. ExecutionAvailable means the Store contract is ready; an
// HTTP caller must still enforce dual strong authentication and signed-receipt
// availability before preparing or applying an approval.
type AccountErasurePreview struct {
	Version              int                      `json:"version"`
	GeneratedAt          time.Time                `json:"generatedAt"`
	SchemaVersion        int                      `json:"schemaVersion"`
	User                 User                     `json:"user"`
	StateToken           string                   `json:"stateToken"`
	RetentionPolicyID    string                   `json:"retentionPolicyId"`
	RetentionVersion     int                      `json:"retentionDisclosureVersion"`
	RetentionReady       bool                     `json:"retentionEnforcementReady"`
	AccountStateEligible bool                     `json:"accountStateEligible"`
	ExecutionAvailable   bool                     `json:"executionAvailable"`
	RowsToErase          int                      `json:"rowsToErase"`
	RowsToPseudonymize   int                      `json:"rowsToPseudonymize"`
	RowsRetained         int                      `json:"rowsRetained"`
	BlockingReasons      []string                 `json:"blockingReasons"`
	Categories           []AccountErasureCategory `json:"categories"`
}

// AccountErasurePreview returns one transactionally consistent, non-secret
// dependency inventory for a local account. It performs no writes and does
// not imply that all filesystem, Agent, receiver, backup, or external IdP
// copies are discoverable from SQLite.
func (s *Store) AccountErasurePreview(ctx context.Context, userID string, retentionPolicy ...accountretention.Policy) (AccountErasurePreview, error) {
	policy := accountretention.Policy{}
	if len(retentionPolicy) > 0 {
		policy = retentionPolicy[0]
	}
	if userID == "" || len(retentionPolicy) > 1 || accountretention.ValidatePolicy(policy) != nil {
		return AccountErasurePreview{}, ErrTeamValidation
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return AccountErasurePreview{}, fmt.Errorf("start account erasure preview: %w", err)
	}
	defer tx.Rollback()

	preview, err := s.accountErasurePreviewInTx(ctx, tx, userID, policy)
	if err != nil {
		return AccountErasurePreview{}, err
	}
	if err := tx.Commit(); err != nil {
		return AccountErasurePreview{}, fmt.Errorf("finish account erasure preview: %w", err)
	}
	return preview, nil
}

func (s *Store) accountErasurePreviewInTx(ctx context.Context, tx *sql.Tx, userID string, policy accountretention.Policy) (AccountErasurePreview, error) {
	user, err := accountErasurePreviewUser(ctx, tx, userID)
	if err != nil {
		return AccountErasurePreview{}, err
	}
	var schemaVersion int
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&schemaVersion); err != nil {
		return AccountErasurePreview{}, fmt.Errorf("load account erasure schema version: %w", err)
	}

	authenticationMaterial, err := countAccountErasureRows(ctx, tx, []accountErasureCountQuery{
		{`SELECT COUNT(*) FROM user_recovery_codes WHERE user_id=?`, []any{userID}},
		{`SELECT COUNT(*) FROM webauthn_users WHERE user_id=?`, []any{userID}},
		{`SELECT COUNT(*) FROM passkey_credentials WHERE user_id=?`, []any{userID}},
		{`SELECT COUNT(*) FROM user_totp WHERE user_id=?`, []any{userID}},
		{`SELECT COUNT(*) FROM oidc_subject_mappings WHERE user_id=?`, []any{userID}},
	})
	if err != nil {
		return AccountErasurePreview{}, err
	}
	accountAuthorization, err := countAccountErasureRows(ctx, tx, []accountErasureCountQuery{
		// Viewer ownership is one-to-one. Future erasure must remove both the
		// ownership row and its now-ownerless public identity row.
		{`SELECT COUNT(*) * 2 FROM viewer_identity_owners WHERE user_id=?`, []any{userID}},
		{`SELECT COUNT(*) FROM account_tool_order WHERE user_id=?`, []any{userID}},
		{`SELECT COUNT(*) FROM account_device_settings WHERE user_id=?`, []any{userID}},
		{`SELECT COUNT(*) FROM user_device_access WHERE user_id=?`, []any{userID}},
		{`SELECT COUNT(*) FROM user_group_access WHERE user_id=?`, []any{userID}},
		{`SELECT COUNT(*) FROM account_security_review_cursors WHERE user_id=?`, []any{userID}},
	})
	if err != nil {
		return AccountErasurePreview{}, err
	}
	recoveryWorkflow, err := countAccountErasureRows(ctx, tx, []accountErasureCountQuery{
		{`SELECT COUNT(*) FROM account_security_resets WHERE user_id=?`, []any{userID}},
		{`SELECT COUNT(*) FROM account_security_reset_approvals WHERE user_id=?`, []any{userID}},
	})
	if err != nil {
		return AccountErasurePreview{}, err
	}
	auditHistory, err := countAccountErasureRows(ctx, tx, []accountErasureCountQuery{
		{`SELECT COUNT(*) FROM audit_events WHERE (actor_type='user' AND actor_id=?) OR (target_type IN ('user', 'account') AND target_id=?)`, []any{userID, userID}},
	})
	if err != nil {
		return AccountErasurePreview{}, err
	}
	governanceReferences, err := countAccountErasureRows(ctx, tx, []accountErasureCountQuery{
		{`SELECT COUNT(*) FROM relay_provider_selections WHERE updated_by=?`, []any{userID}},
		{`SELECT COUNT(*) FROM enrollment_tokens WHERE created_by=?`, []any{userID}},
		{`SELECT COUNT(*) FROM device_trust_policies WHERE updated_by=?`, []any{userID}},
		{`SELECT COUNT(*) FROM team_invitations WHERE created_by=? OR accepted_user_id=?`, []any{userID, userID}},
		{`SELECT COUNT(*) FROM device_groups WHERE created_by=?`, []any{userID}},
		{`SELECT COUNT(*) FROM device_group_memberships WHERE created_by=?`, []any{userID}},
		{`SELECT COUNT(*) FROM user_device_access WHERE created_by=? AND user_id<>?`, []any{userID, userID}},
		{`SELECT COUNT(*) FROM user_group_access WHERE created_by=? AND user_id<>?`, []any{userID, userID}},
		{`SELECT COUNT(*) FROM account_security_resets WHERE created_by=? AND user_id<>?`, []any{userID, userID}},
		{`SELECT COUNT(*) FROM account_security_reset_approvals WHERE prepared_by=? OR approved_by=? OR cancelled_by=?`, []any{userID, userID, userID}},
		{`SELECT COUNT(*) FROM oidc_subject_mappings WHERE created_by=? AND user_id<>?`, []any{userID, userID}},
		{`SELECT COUNT(*) FROM team_host_policy_plan_approvals WHERE prepared_by=? OR approved_by=? OR applied_by=? OR cancelled_by=?`, []any{userID, userID, userID, userID}},
		{`SELECT COUNT(*) FROM team_policy_templates WHERE updated_by=?`, []any{userID}},
		{`SELECT COUNT(*) FROM team_host_policy_rollouts WHERE scheduled_by=?`, []any{userID}},
	})
	if err != nil {
		return AccountErasurePreview{}, err
	}

	categories := []AccountErasureCategory{
		{Key: "account-profile", Disposition: AccountErasureDispositionPseudonymize, RecordCount: 1},
		{Key: "authentication-material", Disposition: AccountErasureDispositionErase, RecordCount: authenticationMaterial},
		{Key: "account-authorization", Disposition: AccountErasureDispositionErase, RecordCount: accountAuthorization},
		{Key: "recovery-workflow", Disposition: AccountErasureDispositionErase, RecordCount: recoveryWorkflow},
		{Key: "audit-history", Disposition: AccountErasureDispositionRetainPseudonymized, RecordCount: auditHistory},
		{Key: "governance-references", Disposition: AccountErasureDispositionRetainPseudonymized, RecordCount: governanceReferences},
	}
	eligible := user.ID != ownerID && user.Disabled
	retentionReady := policy.RecoveryWorkflowEnabled()
	blocking := make([]string, 0, 4)
	if user.ID == ownerID {
		blocking = append(blocking, "owner-account-not-erasable")
	}
	if !user.Disabled {
		blocking = append(blocking, "account-must-be-disabled")
	}
	if !retentionReady {
		blocking = append(blocking, "recovery-workflow-retention-not-configured")
	}
	preview := AccountErasurePreview{
		Version: AccountErasurePreviewVersion, GeneratedAt: s.now().UTC(), SchemaVersion: schemaVersion, User: user,
		RetentionPolicyID: accountretention.PolicyID(policy), RetentionVersion: accountretention.Version, RetentionReady: retentionReady,
		AccountStateEligible: eligible, ExecutionAvailable: eligible && retentionReady,
		RowsToErase:        authenticationMaterial + accountAuthorization + recoveryWorkflow,
		RowsToPseudonymize: 1 + auditHistory + governanceReferences,
		RowsRetained:       auditHistory + governanceReferences,
		BlockingReasons:    blocking, Categories: categories,
	}
	preview.StateToken, err = accountErasurePreviewStateToken(preview)
	if err != nil {
		return AccountErasurePreview{}, err
	}
	return preview, nil
}

type accountErasureCountQuery struct {
	statement string
	arguments []any
}

func countAccountErasureRows(ctx context.Context, tx *sql.Tx, queries []accountErasureCountQuery) (int, error) {
	total := 0
	for _, query := range queries {
		var count int
		if err := tx.QueryRowContext(ctx, query.statement, query.arguments...).Scan(&count); err != nil {
			return 0, fmt.Errorf("count account erasure dependencies: %w", err)
		}
		if count < 0 || total > int(^uint(0)>>1)-count {
			return 0, errors.New("account erasure dependency count exceeds platform limits")
		}
		total += count
	}
	return total, nil
}

func accountErasurePreviewUser(ctx context.Context, tx *sql.Tx, userID string) (User, error) {
	var user User
	var disabled, resetRequired int
	var created, updated int64
	err := tx.QueryRowContext(ctx, `SELECT id, username, display_name, role, disabled, security_reset_required, created_at, updated_at FROM users WHERE id=? AND erased_at IS NULL`, userID).
		Scan(&user.ID, &user.Username, &user.DisplayName, &user.Role, &disabled, &resetRequired, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("load account erasure user: %w", err)
	}
	user.Disabled, user.SecurityResetRequired = disabled == 1, resetRequired == 1
	user.CreatedAt, user.UpdatedAt = time.Unix(created, 0).UTC(), time.Unix(updated, 0).UTC()
	return user, nil
}

func accountErasurePreviewStateToken(preview AccountErasurePreview) (string, error) {
	binding := struct {
		Domain               string                   `json:"domain"`
		Version              int                      `json:"version"`
		SchemaVersion        int                      `json:"schemaVersion"`
		RetentionPolicyID    string                   `json:"retentionPolicyId"`
		RetentionVersion     int                      `json:"retentionDisclosureVersion"`
		RetentionReady       bool                     `json:"retentionEnforcementReady"`
		User                 User                     `json:"user"`
		AccountStateEligible bool                     `json:"accountStateEligible"`
		Categories           []AccountErasureCategory `json:"categories"`
	}{
		Domain: "openfield-account-erasure-preview-state-v2", Version: preview.Version,
		SchemaVersion: preview.SchemaVersion, RetentionPolicyID: preview.RetentionPolicyID,
		RetentionVersion: preview.RetentionVersion, RetentionReady: preview.RetentionReady,
		User: preview.User, AccountStateEligible: preview.AccountStateEligible,
		Categories: preview.Categories,
	}
	encoded, err := json.Marshal(binding)
	if err != nil {
		return "", fmt.Errorf("encode account erasure preview state: %w", err)
	}
	digest := sha256.Sum256(encoded)
	return "sha256-" + base64.RawURLEncoding.EncodeToString(digest[:]), nil
}
