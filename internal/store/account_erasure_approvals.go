package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountretention"
)

var (
	ErrAccountErasureApproval         = errors.New("account erasure approval is invalid")
	ErrAccountErasureApprovalConflict = errors.New("an account erasure approval is already pending")
	ErrAccountErasureApprovalExpired  = errors.New("account erasure approval expired")
	ErrAccountErasureDistinctApprover = errors.New("account erasure requires a distinct approver")
	ErrAccountErasureStateChanged     = errors.New("account erasure preview state changed")
	ErrAccountErasureApprovalLimit    = errors.New("account erasure approval limit reached")
)

const (
	AccountErasureApprovalLifetime        = 15 * time.Minute
	MaxOpenAccountErasureApprovals        = 64
	MaxAppliedAccountErasureApprovalItems = 32
)

// AccountErasureApproval is durable, non-secret evidence for one local Server
// tombstoning operation. A pending record is only an authorization proposal;
// no account data is changed until a distinct actor applies it.
type AccountErasureApproval struct {
	ID                           string     `json:"id"`
	UserID                       string     `json:"userId"`
	Username                     string     `json:"username"`
	DisplayName                  string     `json:"displayName"`
	Role                         string     `json:"role"`
	StateToken                   string     `json:"stateToken"`
	SchemaVersion                int        `json:"schemaVersion"`
	RetentionPolicyID            string     `json:"retentionPolicyId"`
	RetentionVersion             int        `json:"retentionDisclosureVersion"`
	RowsToErase                  int        `json:"rowsToErase"`
	RowsToPseudonymize           int        `json:"rowsToPseudonymize"`
	RowsRetained                 int        `json:"rowsRetained"`
	Status                       string     `json:"status"`
	PreparedBy                   string     `json:"preparedBy"`
	PreparedAuthenticationMethod string     `json:"preparedAuthenticationMethod"`
	PreparedAt                   time.Time  `json:"preparedAt"`
	ExpiresAt                    time.Time  `json:"expiresAt"`
	ApprovedBy                   string     `json:"approvedBy,omitempty"`
	ApprovedAuthenticationMethod string     `json:"approvedAuthenticationMethod,omitempty"`
	ApprovedAt                   *time.Time `json:"approvedAt,omitempty"`
	CancelledBy                  string     `json:"cancelledBy,omitempty"`
	CancelledAt                  *time.Time `json:"cancelledAt,omitempty"`
	TombstoneUsername            string     `json:"tombstoneUsername,omitempty"`
}

// PrepareAccountErasureApproval binds a short-lived proposal to the exact
// count-only preview reviewed by the first strongly authenticated actor.
func (s *Store) PrepareAccountErasureApproval(ctx context.Context, preparedBy, authenticationMethod, userID, stateToken, expectedUsername, remoteIP string,
	policy accountretention.Policy) (AccountErasureApproval, error) {
	preparedBy, authenticationMethod, userID, stateToken, expectedUsername = strings.TrimSpace(preparedBy), strings.TrimSpace(authenticationMethod), strings.TrimSpace(userID), strings.TrimSpace(stateToken), strings.TrimSpace(expectedUsername)
	if !validSecurityResetApprovalUserID(preparedBy) || !validUserID(userID) || preparedBy == userID ||
		!validSecurityResetStrongAuthenticationMethod(authenticationMethod) || !validAccountErasureStateToken(stateToken) || !validUsername(expectedUsername) ||
		accountretention.ValidatePolicy(policy) != nil || !policy.RecoveryWorkflowEnabled() {
		return AccountErasureApproval{}, ErrAccountErasureApproval
	}
	id, err := randomID("erasure-approval")
	if err != nil {
		return AccountErasureApproval{}, err
	}
	now := s.now().UTC().Truncate(time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AccountErasureApproval{}, err
	}
	defer tx.Rollback()
	if err := expireAccountErasureApprovals(ctx, tx, now); err != nil {
		return AccountErasureApproval{}, err
	}
	actor, err := securityResetApprovalActorInTx(ctx, tx, preparedBy)
	if err != nil || actor.disabled || actor.resetRequired || (actor.role != "owner" && actor.role != "admin") {
		return AccountErasureApproval{}, ErrAccessDenied
	}
	preview, err := s.accountErasurePreviewInTx(ctx, tx, userID, policy)
	if errors.Is(err, ErrNotFound) {
		return AccountErasureApproval{}, ErrAccessDenied
	}
	if err != nil {
		return AccountErasureApproval{}, err
	}
	if !preview.ExecutionAvailable || preview.StateToken != stateToken || preview.User.Username != normalizeUsername(expectedUsername) {
		return AccountErasureApproval{}, ErrAccountErasureStateChanged
	}
	var existing string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM account_erasure_approvals WHERE user_id=? AND status='pending'`, userID).Scan(&existing); err == nil {
		return AccountErasureApproval{}, ErrAccountErasureApprovalConflict
	} else if !errors.Is(err, sql.ErrNoRows) {
		return AccountErasureApproval{}, fmt.Errorf("inspect pending account erasure approval: %w", err)
	}
	var openCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_erasure_approvals WHERE status='pending'`).Scan(&openCount); err != nil {
		return AccountErasureApproval{}, fmt.Errorf("count pending account erasure approvals: %w", err)
	}
	if openCount >= MaxOpenAccountErasureApprovals {
		return AccountErasureApproval{}, ErrAccountErasureApprovalLimit
	}
	item := AccountErasureApproval{
		ID: id, UserID: userID, Username: preview.User.Username, DisplayName: preview.User.DisplayName, Role: preview.User.Role,
		StateToken: stateToken, SchemaVersion: preview.SchemaVersion, RetentionPolicyID: preview.RetentionPolicyID,
		RetentionVersion: preview.RetentionVersion, RowsToErase: preview.RowsToErase, RowsToPseudonymize: preview.RowsToPseudonymize,
		RowsRetained: preview.RowsRetained, Status: "pending", PreparedBy: preparedBy,
		PreparedAuthenticationMethod: authenticationMethod, PreparedAt: now, ExpiresAt: now.Add(AccountErasureApprovalLifetime),
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO account_erasure_approvals(
		id, user_id, state_token, schema_version, retention_policy_id, retention_disclosure_version,
		rows_to_erase, rows_to_pseudonymize, rows_retained, status, prepared_by,
		prepared_authentication_method, prepared_at, expires_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)`, item.ID, item.UserID, item.StateToken,
		item.SchemaVersion, item.RetentionPolicyID, item.RetentionVersion, item.RowsToErase, item.RowsToPseudonymize,
		item.RowsRetained, item.PreparedBy, item.PreparedAuthenticationMethod, item.PreparedAt.Unix(), item.ExpiresAt.Unix()); err != nil {
		return AccountErasureApproval{}, fmt.Errorf("prepare account erasure approval: %w", err)
	}
	if err := s.insertAudit(ctx, tx, AuditEvent{
		OccurredAt: now, ActorType: "user", ActorID: preparedBy, Action: "team.user.erasure_prepare",
		TargetType: "account_erasure_approval", TargetID: item.ID, Outcome: "success", RemoteIP: remoteIP,
		Metadata: map[string]any{"targetUserId": userID, "stateToken": stateToken, "retentionPolicyId": item.RetentionPolicyID,
			"authenticationMethod": authenticationMethod, "expiresAt": item.ExpiresAt, "rowsToErase": item.RowsToErase,
			"rowsToPseudonymize": item.RowsToPseudonymize, "rowsRetained": item.RowsRetained},
	}); err != nil {
		return AccountErasureApproval{}, fmt.Errorf("audit account erasure preparation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return AccountErasureApproval{}, err
	}
	return item, nil
}

// ApplyAccountErasureApproval revalidates and applies the exact approved
// preview in one transaction. It deletes current authentication,
// authorization, Viewer ownership, and recovery workflow rows; pseudonymizes
// the profile and accepted invitation copies; and preserves opaque governance
// references plus append-only audit history.
func (s *Store) ApplyAccountErasureApproval(ctx context.Context, approvalID, approvedBy, authenticationMethod, stateToken, expectedUsername, remoteIP string,
	policy accountretention.Policy) (AccountErasureApproval, error) {
	approvalID, approvedBy, authenticationMethod, stateToken, expectedUsername = strings.TrimSpace(approvalID), strings.TrimSpace(approvedBy), strings.TrimSpace(authenticationMethod), strings.TrimSpace(stateToken), strings.TrimSpace(expectedUsername)
	if !validAccountErasureApprovalID(approvalID) || !validSecurityResetApprovalUserID(approvedBy) ||
		!validSecurityResetStrongAuthenticationMethod(authenticationMethod) || !validAccountErasureStateToken(stateToken) || !validUsername(expectedUsername) ||
		accountretention.ValidatePolicy(policy) != nil ||
		!policy.RecoveryWorkflowEnabled() {
		return AccountErasureApproval{}, ErrAccountErasureApproval
	}
	now := s.now().UTC().Truncate(time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AccountErasureApproval{}, err
	}
	defer tx.Rollback()
	if err := expireAccountErasureApprovals(ctx, tx, now); err != nil {
		return AccountErasureApproval{}, err
	}
	item, err := accountErasureApprovalInTx(ctx, tx, approvalID)
	if errors.Is(err, ErrNotFound) {
		return AccountErasureApproval{}, ErrAccountErasureApproval
	}
	if err != nil {
		return AccountErasureApproval{}, err
	}
	if item.Status == "expired" {
		return item, ErrAccountErasureApprovalExpired
	}
	if item.Status != "pending" {
		return item, ErrAccountErasureApproval
	}
	if item.StateToken != stateToken || item.Username != normalizeUsername(expectedUsername) {
		return item, ErrAccountErasureStateChanged
	}
	if approvedBy == item.PreparedBy || approvedBy == item.UserID {
		return item, ErrAccountErasureDistinctApprover
	}
	approver, err := securityResetApprovalActorInTx(ctx, tx, approvedBy)
	if err != nil || approver.disabled || approver.resetRequired || (approver.role != "owner" && approver.role != "admin") {
		return item, ErrAccessDenied
	}
	preparer, err := securityResetApprovalActorInTx(ctx, tx, item.PreparedBy)
	if err != nil || preparer.disabled || preparer.resetRequired || (preparer.role != "owner" && preparer.role != "admin") {
		return item, ErrAccountErasureApproval
	}
	if item.RetentionPolicyID != accountretention.PolicyID(policy) || item.RetentionVersion != accountretention.Version || item.SchemaVersion != CurrentSchemaVersion {
		return item, ErrAccountErasureStateChanged
	}
	preview, err := s.accountErasurePreviewInTx(ctx, tx, item.UserID, policy)
	if err != nil {
		return item, ErrAccountErasureStateChanged
	}
	if !preview.ExecutionAvailable || preview.StateToken != item.StateToken || preview.RowsToErase != item.RowsToErase ||
		preview.RowsToPseudonymize != item.RowsToPseudonymize || preview.RowsRetained != item.RowsRetained {
		return item, ErrAccountErasureStateChanged
	}
	tombstoneUsername, err := eraseAccountInTx(ctx, tx, item, now)
	if err != nil {
		return AccountErasureApproval{}, err
	}
	result, err := tx.ExecContext(ctx, `UPDATE account_erasure_approvals SET status='applied', approved_by=?,
		approved_authentication_method=?, approved_at=?, tombstone_username=? WHERE id=? AND status='pending'`,
		approvedBy, authenticationMethod, now.Unix(), tombstoneUsername, item.ID)
	if err != nil {
		return AccountErasureApproval{}, fmt.Errorf("apply account erasure approval: %w", err)
	}
	if rows, _ := result.RowsAffected(); rows != 1 {
		return item, ErrAccountErasureApproval
	}
	if err := s.insertAudit(ctx, tx, AuditEvent{
		OccurredAt: now, ActorType: "user", ActorID: approvedBy, Action: "team.user.erasure_apply",
		TargetType: "user", TargetID: item.UserID, Outcome: "success", RemoteIP: remoteIP,
		Metadata: map[string]any{"approvalId": item.ID, "stateToken": item.StateToken, "retentionPolicyId": item.RetentionPolicyID,
			"preparedBy": item.PreparedBy, "preparedAuthenticationMethod": item.PreparedAuthenticationMethod,
			"approvedAuthenticationMethod": authenticationMethod, "rowsErased": item.RowsToErase,
			"rowsPseudonymized": item.RowsToPseudonymize, "rowsRetained": item.RowsRetained},
	}); err != nil {
		return AccountErasureApproval{}, fmt.Errorf("audit account erasure application: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return AccountErasureApproval{}, err
	}
	item.Status, item.ApprovedBy, item.ApprovedAuthenticationMethod = "applied", approvedBy, authenticationMethod
	item.ApprovedAt, item.TombstoneUsername = approvalTime(now), tombstoneUsername
	item.Username, item.DisplayName, item.Role = tombstoneUsername, "Erased account", "member"
	return item, nil
}

func (s *Store) CancelAccountErasureApproval(ctx context.Context, approvalID, cancelledBy, remoteIP string) (AccountErasureApproval, error) {
	approvalID, cancelledBy = strings.TrimSpace(approvalID), strings.TrimSpace(cancelledBy)
	if !validAccountErasureApprovalID(approvalID) || !validSecurityResetApprovalUserID(cancelledBy) {
		return AccountErasureApproval{}, ErrAccountErasureApproval
	}
	now := s.now().UTC().Truncate(time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AccountErasureApproval{}, err
	}
	defer tx.Rollback()
	if err := expireAccountErasureApprovals(ctx, tx, now); err != nil {
		return AccountErasureApproval{}, err
	}
	item, err := accountErasureApprovalInTx(ctx, tx, approvalID)
	if err != nil {
		return AccountErasureApproval{}, err
	}
	actor, err := securityResetApprovalActorInTx(ctx, tx, cancelledBy)
	if err != nil || actor.disabled || actor.resetRequired || (actor.role != "owner" && actor.role != "admin") {
		return AccountErasureApproval{}, ErrAccessDenied
	}
	if item.Status == "expired" {
		return item, ErrAccountErasureApprovalExpired
	}
	if item.Status != "pending" {
		return item, ErrAccountErasureApproval
	}
	result, err := tx.ExecContext(ctx, `UPDATE account_erasure_approvals SET status='cancelled', cancelled_by=?, cancelled_at=? WHERE id=? AND status='pending'`, cancelledBy, now.Unix(), item.ID)
	if err != nil {
		return AccountErasureApproval{}, err
	}
	if rows, _ := result.RowsAffected(); rows != 1 {
		return item, ErrAccountErasureApproval
	}
	if err := s.insertAudit(ctx, tx, AuditEvent{OccurredAt: now, ActorType: "user", ActorID: cancelledBy,
		Action: "team.user.erasure_cancel", TargetType: "account_erasure_approval", TargetID: item.ID,
		Outcome: "success", RemoteIP: remoteIP, Metadata: map[string]any{"targetUserId": item.UserID}}); err != nil {
		return AccountErasureApproval{}, fmt.Errorf("audit account erasure cancellation: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return AccountErasureApproval{}, err
	}
	item.Status, item.CancelledBy, item.CancelledAt = "cancelled", cancelledBy, approvalTime(now)
	return item, nil
}

func (s *Store) ListOpenAccountErasureApprovals(ctx context.Context) ([]AccountErasureApproval, error) {
	return s.listAccountErasureApprovals(ctx, "pending", MaxOpenAccountErasureApprovals, true)
}

func (s *Store) ListAppliedAccountErasureApprovals(ctx context.Context) ([]AccountErasureApproval, error) {
	return s.listAccountErasureApprovals(ctx, "applied", MaxAppliedAccountErasureApprovalItems, false)
}

func (s *Store) listAccountErasureApprovals(ctx context.Context, status string, limit int, expire bool) ([]AccountErasureApproval, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if expire {
		if err := expireAccountErasureApprovals(ctx, tx, s.now().UTC().Truncate(time.Second)); err != nil {
			return nil, err
		}
	}
	rows, err := tx.QueryContext(ctx, accountErasureApprovalSelect+` WHERE a.status=? ORDER BY COALESCE(a.approved_at, a.prepared_at) DESC, a.id LIMIT ?`, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]AccountErasureApproval, 0)
	for rows.Next() {
		item, err := scanAccountErasureApproval(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return items, nil
}

func (s *Store) GetAccountErasureApproval(ctx context.Context, approvalID string) (AccountErasureApproval, error) {
	if !validAccountErasureApprovalID(strings.TrimSpace(approvalID)) {
		return AccountErasureApproval{}, ErrAccountErasureApproval
	}
	item, err := scanAccountErasureApproval(s.db.QueryRowContext(ctx, accountErasureApprovalSelect+` WHERE a.id=?`, approvalID))
	if errors.Is(err, sql.ErrNoRows) {
		return AccountErasureApproval{}, ErrNotFound
	}
	return item, err
}

const accountErasureApprovalSelect = `SELECT a.id, a.user_id, u.username, u.display_name, u.role,
		a.state_token, a.schema_version, a.retention_policy_id, a.retention_disclosure_version,
		a.rows_to_erase, a.rows_to_pseudonymize, a.rows_retained, a.status, a.prepared_by,
		a.prepared_authentication_method, a.prepared_at, a.expires_at, a.approved_by,
		a.approved_authentication_method, a.approved_at, a.cancelled_by, a.cancelled_at, a.tombstone_username
		FROM account_erasure_approvals a JOIN users u ON u.id=a.user_id`

func accountErasureApprovalInTx(ctx context.Context, tx *sql.Tx, approvalID string) (AccountErasureApproval, error) {
	item, err := scanAccountErasureApproval(tx.QueryRowContext(ctx, accountErasureApprovalSelect+` WHERE a.id=?`, approvalID))
	if errors.Is(err, sql.ErrNoRows) {
		return AccountErasureApproval{}, ErrNotFound
	}
	return item, err
}

func scanAccountErasureApproval(scanner approvalScanner) (AccountErasureApproval, error) {
	var item AccountErasureApproval
	var preparedAt, expiresAt int64
	var approvedBy, approvedMethod, cancelledBy, tombstone sql.NullString
	var approvedAt, cancelledAt sql.NullInt64
	if err := scanner.Scan(&item.ID, &item.UserID, &item.Username, &item.DisplayName, &item.Role,
		&item.StateToken, &item.SchemaVersion, &item.RetentionPolicyID, &item.RetentionVersion,
		&item.RowsToErase, &item.RowsToPseudonymize, &item.RowsRetained, &item.Status, &item.PreparedBy,
		&item.PreparedAuthenticationMethod, &preparedAt, &expiresAt, &approvedBy, &approvedMethod,
		&approvedAt, &cancelledBy, &cancelledAt, &tombstone); err != nil {
		return AccountErasureApproval{}, err
	}
	item.PreparedAt, item.ExpiresAt = time.Unix(preparedAt, 0).UTC(), time.Unix(expiresAt, 0).UTC()
	item.ApprovedBy, item.ApprovedAuthenticationMethod, item.CancelledBy, item.TombstoneUsername = approvedBy.String, approvedMethod.String, cancelledBy.String, tombstone.String
	item.ApprovedAt, item.CancelledAt = nullableApprovalTime(approvedAt), nullableApprovalTime(cancelledAt)
	return item, nil
}

func expireAccountErasureApprovals(ctx context.Context, tx *sql.Tx, now time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE account_erasure_approvals SET status='expired' WHERE status='pending' AND expires_at<=?`, now.Unix())
	return err
}

func validAccountErasureApprovalID(value string) bool {
	return strings.HasPrefix(value, "erasure-approval-") && len(value) == len("erasure-approval-")+16 && validApprovalActor(value)
}

func validAccountErasureStateToken(value string) bool {
	if len(value) != len("sha256-")+43 || !strings.HasPrefix(value, "sha256-") {
		return false
	}
	for _, character := range strings.TrimPrefix(value, "sha256-") {
		if !(character >= 'A' && character <= 'Z') && !(character >= 'a' && character <= 'z') &&
			!(character >= '0' && character <= '9') && character != '-' && character != '_' {
			return false
		}
	}
	return true
}

func accountErasureApprovalTriggerStatements() []string {
	return []string{
		`CREATE TRIGGER IF NOT EXISTS account_erasure_approval_strong_prepare_insert
		BEFORE INSERT ON account_erasure_approvals
		WHEN NEW.prepared_authentication_method NOT IN ('totp', 'passkey')
		BEGIN SELECT RAISE(ABORT, 'strong preparation authentication required'); END`,
		`CREATE TRIGGER IF NOT EXISTS account_erasure_approval_binding_immutable
		BEFORE UPDATE OF user_id, state_token, schema_version, retention_policy_id, retention_disclosure_version,
			rows_to_erase, rows_to_pseudonymize, rows_retained, prepared_by, prepared_authentication_method,
			prepared_at, expires_at ON account_erasure_approvals
		BEGIN SELECT RAISE(ABORT, 'account erasure approval binding is immutable'); END`,
		`CREATE TRIGGER IF NOT EXISTS account_erasure_approval_strong_apply
		BEFORE UPDATE OF status, approved_authentication_method ON account_erasure_approvals
		WHEN NEW.status='applied' AND (NEW.approved_authentication_method IS NULL OR NEW.approved_authentication_method NOT IN ('totp', 'passkey'))
		BEGIN SELECT RAISE(ABORT, 'strong approval authentication required'); END`,
		`CREATE TRIGGER IF NOT EXISTS erased_user_require_tombstone
		BEFORE UPDATE OF erased_at, erasure_approval_id ON users
		WHEN OLD.erased_at IS NULL AND (NEW.erased_at IS NULL OR NEW.erasure_approval_id IS NULL OR NEW.disabled<>1 OR
			NEW.security_reset_required<>1 OR NEW.role<>'member' OR NOT EXISTS (
				SELECT 1 FROM account_erasure_approvals a WHERE a.id=NEW.erasure_approval_id AND a.user_id=OLD.id AND a.status='pending'
                UNION ALL SELECT 1 FROM audit_events v WHERE OLD.role='member' AND OLD.disabled=1 AND v.id=NEW.erasure_approval_id
                 AND v.action='account.self_erase' AND v.actor_type='user' AND v.actor_id=OLD.id
                 AND v.target_type='user' AND v.target_id=OLD.id AND v.outcome='success' AND v.occurred_at=NEW.erased_at))
		BEGIN SELECT RAISE(ABORT, 'account erasure tombstone transition is invalid'); END`,
		`CREATE TRIGGER IF NOT EXISTS erased_user_reject_update
		BEFORE UPDATE ON users WHEN OLD.erased_at IS NOT NULL
		BEGIN SELECT RAISE(ABORT, 'erased account tombstone is immutable'); END`,
		`CREATE TRIGGER IF NOT EXISTS erased_user_reject_delete
		BEFORE DELETE ON users WHEN OLD.erased_at IS NOT NULL
		BEGIN SELECT RAISE(ABORT, 'erased account tombstone is immutable'); END`,
	}
}

func accountErasureApprovalTriggerNames() []string {
	return []string{"account_erasure_approval_strong_prepare_insert", "account_erasure_approval_binding_immutable",
		"account_erasure_approval_strong_apply", "erased_user_require_tombstone", "erased_user_reject_update", "erased_user_reject_delete"}
}

// Shared deletion and pseudonymization boundary for approved administrator
// erasure and verified member self-service on official instances.
func eraseAccountInTx(ctx context.Context, tx *sql.Tx, item AccountErasureApproval, now time.Time) (string, error) {
	var salt [32]byte
	var digest [sha256.Size]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	if _, err := rand.Read(digest[:]); err != nil {
		return "", err
	}
	tombstoneDigest := sha256.Sum256([]byte("openfield-account-erasure-tombstone-v1\x00" + item.ID + "\x00" + item.UserID))
	tombstoneUsername := "erased-" + hex.EncodeToString(tombstoneDigest[:12])

	for _, deletion := range []struct {
		name      string
		statement string
	}{
		{"email login codes", `DELETE FROM email_login_codes WHERE email=(SELECT lower(username) FROM users WHERE id=?)`},
		{"email code sends", `DELETE FROM email_code_sends WHERE email=(SELECT lower(username) FROM users WHERE id=?)`},
		{"resume tokens", `DELETE FROM auth_resume_tokens WHERE user_id=?`},
		{"recovery codes", `DELETE FROM user_recovery_codes WHERE user_id=?`},
		{"Passkeys", `DELETE FROM webauthn_users WHERE user_id=?`},
		{"TOTP", `DELETE FROM user_totp WHERE user_id=?`},
		{"OIDC mappings", `DELETE FROM oidc_subject_mappings WHERE user_id=?`},
		{"tool order", `DELETE FROM account_tool_order WHERE user_id=?`},
		{"device preferences", `DELETE FROM account_device_settings WHERE user_id=?`},
		{"device grants", `DELETE FROM user_device_access WHERE user_id=?`},
		{"group grants", `DELETE FROM user_group_access WHERE user_id=?`},
		{"security review cursor", `DELETE FROM account_security_review_cursors WHERE user_id=?`},
		{"security reset approvals", `DELETE FROM account_security_reset_approvals WHERE user_id=?`},
		{"security resets", `DELETE FROM account_security_resets WHERE user_id=?`},
	} {
		if _, err := tx.ExecContext(ctx, deletion.statement, item.UserID); err != nil {
			return "", fmt.Errorf("erase account %s: %w", deletion.name, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM viewer_identities WHERE id IN (
		SELECT viewer_id FROM viewer_identity_owners WHERE user_id=?)`, item.UserID); err != nil {
		return "", fmt.Errorf("erase account Viewer identities: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE team_invitations SET username=?, display_name=? WHERE accepted_user_id=?`,
		tombstoneUsername, "Erased account", item.UserID); err != nil {
		return "", fmt.Errorf("pseudonymize accepted invitations: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE users SET username=?, display_name='Erased account', role='member',
		password_salt=?, password_digest=?, password_iterations=1, disabled=1, security_reset_required=1,
		erased_at=?, erasure_approval_id=?, updated_at=?
		WHERE id=? AND id<>'owner' AND disabled=1 AND erased_at IS NULL`, tombstoneUsername, salt[:], digest[:], now.Unix(), item.ID, now.Unix(), item.UserID)
	if err != nil {
		return "", fmt.Errorf("pseudonymize account profile: %w", err)
	}
	if rows, _ := result.RowsAffected(); rows != 1 {
		return "", ErrAccountErasureStateChanged
	}
	return tombstoneUsername, nil
}
