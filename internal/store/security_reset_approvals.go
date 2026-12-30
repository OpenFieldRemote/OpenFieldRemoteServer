package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	ErrSecurityResetApproval         = errors.New("account security reset approval is invalid")
	ErrSecurityResetApprovalConflict = errors.New("an account security reset approval is already pending")
	ErrSecurityResetApprovalExpired  = errors.New("account security reset approval expired")
	ErrSecurityResetDistinctApprover = errors.New("account security reset requires a distinct approver")
	ErrSecurityResetApprovalLimit    = errors.New("account security reset approval limit reached")
)

const (
	securityResetApprovalLifetime                 = 15 * time.Minute
	MaxOpenAccountSecurityResetApprovals          = 64
	MaxIssuedAccountSecurityResetApprovalReceipts = 32
	minimumApprovedSecurityResetLinkLifetime      = time.Hour
	maximumApprovedSecurityResetLinkLifetime      = 24 * time.Hour
)

// AccountSecurityResetApproval is the non-secret authorization record for a
// destructive assisted reset. Preparing it does not lock the target, revoke a
// credential, or create a bearer link. Only a second eligible actor can issue
// the reset from the exact pending record.
type AccountSecurityResetApproval struct {
	ID                           string     `json:"id"`
	UserID                       string     `json:"userId"`
	Username                     string     `json:"username"`
	DisplayName                  string     `json:"displayName"`
	Role                         string     `json:"role"`
	Status                       string     `json:"status"`
	ResetLifetimeSeconds         int64      `json:"resetLifetimeSeconds"`
	PreparedBy                   string     `json:"preparedBy"`
	PreparedAuthenticationMethod string     `json:"preparedAuthenticationMethod"`
	PreparedAt                   time.Time  `json:"preparedAt"`
	ExpiresAt                    time.Time  `json:"expiresAt"`
	ApprovedBy                   string     `json:"approvedBy,omitempty"`
	ApprovedAuthenticationMethod string     `json:"approvedAuthenticationMethod,omitempty"`
	ApprovedAt                   *time.Time `json:"approvedAt,omitempty"`
	CancelledBy                  string     `json:"cancelledBy,omitempty"`
	CancelledAt                  *time.Time `json:"cancelledAt,omitempty"`
	ResetID                      string     `json:"resetId,omitempty"`
}

type securityResetApprovalActor struct {
	role          string
	disabled      bool
	resetRequired bool
}

// PrepareAccountSecurityResetApproval creates only a short-lived approval
// record. The target continues to authenticate normally until approval.
func (s *Store) PrepareAccountSecurityResetApproval(ctx context.Context, preparedBy, authenticationMethod, userID string, resetLifetime time.Duration) (AccountSecurityResetApproval, error) {
	preparedBy, authenticationMethod, userID = strings.TrimSpace(preparedBy), strings.TrimSpace(authenticationMethod), strings.TrimSpace(userID)
	if !validSecurityResetApprovalUserID(preparedBy) || !validSecurityResetApprovalUserID(userID) || preparedBy == userID ||
		!validSecurityResetStrongAuthenticationMethod(authenticationMethod) ||
		resetLifetime < minimumApprovedSecurityResetLinkLifetime || resetLifetime > maximumApprovedSecurityResetLinkLifetime || resetLifetime%time.Hour != 0 {
		return AccountSecurityResetApproval{}, ErrSecurityResetApproval
	}
	id, err := randomID("reset-approval")
	if err != nil {
		return AccountSecurityResetApproval{}, err
	}
	now := s.now().UTC().Truncate(time.Second)
	item := AccountSecurityResetApproval{
		ID: id, UserID: userID, Status: "pending", ResetLifetimeSeconds: int64(resetLifetime / time.Second),
		PreparedBy: preparedBy, PreparedAuthenticationMethod: authenticationMethod,
		PreparedAt: now, ExpiresAt: now.Add(securityResetApprovalLifetime),
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AccountSecurityResetApproval{}, err
	}
	defer tx.Rollback()
	if err := expireSecurityResetApprovals(ctx, tx, now); err != nil {
		return AccountSecurityResetApproval{}, err
	}
	actor, err := securityResetApprovalActorInTx(ctx, tx, preparedBy)
	if err != nil || actor.disabled || actor.resetRequired || (actor.role != "owner" && actor.role != "admin") {
		return AccountSecurityResetApproval{}, ErrAccessDenied
	}
	var targetDisabled int
	if err := tx.QueryRowContext(ctx, `SELECT username, display_name, role, disabled FROM users WHERE id=?`, userID).
		Scan(&item.Username, &item.DisplayName, &item.Role, &targetDisabled); errors.Is(err, sql.ErrNoRows) {
		return AccountSecurityResetApproval{}, ErrAccessDenied
	} else if err != nil {
		return AccountSecurityResetApproval{}, fmt.Errorf("load security reset approval target: %w", err)
	}
	if targetDisabled != 0 || !validRole(item.Role) || (item.Role == "owner" && actor.role != "admin") {
		return AccountSecurityResetApproval{}, ErrAccessDenied
	}
	var existing string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM account_security_reset_approvals WHERE user_id=? AND status='pending'`, userID).Scan(&existing); err == nil {
		return AccountSecurityResetApproval{}, ErrSecurityResetApprovalConflict
	} else if !errors.Is(err, sql.ErrNoRows) {
		return AccountSecurityResetApproval{}, fmt.Errorf("inspect pending account security reset approval: %w", err)
	}
	var openCount int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_security_reset_approvals WHERE status='pending'`).Scan(&openCount); err != nil {
		return AccountSecurityResetApproval{}, fmt.Errorf("count pending account security reset approvals: %w", err)
	}
	if openCount >= MaxOpenAccountSecurityResetApprovals {
		return AccountSecurityResetApproval{}, ErrSecurityResetApprovalLimit
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO account_security_reset_approvals
		(id, user_id, status, reset_lifetime_seconds, prepared_by, prepared_authentication_method, prepared_at, expires_at)
		VALUES(?, ?, 'pending', ?, ?, ?, ?, ?)`, item.ID, item.UserID, item.ResetLifetimeSeconds, item.PreparedBy,
		item.PreparedAuthenticationMethod, item.PreparedAt.Unix(), item.ExpiresAt.Unix()); err != nil {
		return AccountSecurityResetApproval{}, fmt.Errorf("prepare account security reset approval: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return AccountSecurityResetApproval{}, err
	}
	return item, nil
}

// ApproveAccountSecurityResetApproval atomically consumes a pending approval,
// locks the target, revokes old reset/OIDC entry points, and creates the only
// plaintext bearer secret. The second actor must differ from both preparer and
// target. Resetting the owner additionally requires both actors to be admins.
func (s *Store) ApproveAccountSecurityResetApproval(ctx context.Context, approvalID, approvedBy, authenticationMethod string) (string, AccountSecurityReset, AccountSecurityResetApproval, error) {
	approvalID, approvedBy, authenticationMethod = strings.TrimSpace(approvalID), strings.TrimSpace(approvedBy), strings.TrimSpace(authenticationMethod)
	if !validSecurityResetApprovalID(approvalID) || !validSecurityResetApprovalUserID(approvedBy) ||
		!validSecurityResetStrongAuthenticationMethod(authenticationMethod) {
		return "", AccountSecurityReset{}, AccountSecurityResetApproval{}, ErrSecurityResetApproval
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", AccountSecurityReset{}, AccountSecurityResetApproval{}, err
	}
	secret := base64.RawURLEncoding.EncodeToString(raw[:])
	digest := sha256.Sum256([]byte(secret))
	resetID, err := randomID("reset")
	if err != nil {
		return "", AccountSecurityReset{}, AccountSecurityResetApproval{}, err
	}
	now := s.now().UTC().Truncate(time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", AccountSecurityReset{}, AccountSecurityResetApproval{}, err
	}
	defer tx.Rollback()
	if err := expireSecurityResetApprovals(ctx, tx, now); err != nil {
		return "", AccountSecurityReset{}, AccountSecurityResetApproval{}, err
	}
	item, err := accountSecurityResetApprovalInTx(ctx, tx, approvalID)
	if errors.Is(err, ErrNotFound) {
		return "", AccountSecurityReset{}, AccountSecurityResetApproval{}, ErrSecurityResetApproval
	}
	if err != nil {
		return "", AccountSecurityReset{}, AccountSecurityResetApproval{}, err
	}
	if item.Status == "expired" {
		return "", AccountSecurityReset{}, item, ErrSecurityResetApprovalExpired
	}
	if item.Status != "pending" {
		return "", AccountSecurityReset{}, item, ErrSecurityResetApproval
	}
	if approvedBy == item.PreparedBy || approvedBy == item.UserID {
		return "", AccountSecurityReset{}, item, ErrSecurityResetDistinctApprover
	}
	approver, err := securityResetApprovalActorInTx(ctx, tx, approvedBy)
	if err != nil || approver.disabled || approver.resetRequired || (approver.role != "owner" && approver.role != "admin") {
		return "", AccountSecurityReset{}, item, ErrAccessDenied
	}
	preparer, err := securityResetApprovalActorInTx(ctx, tx, item.PreparedBy)
	if err != nil || preparer.disabled || preparer.resetRequired || (preparer.role != "owner" && preparer.role != "admin") {
		return "", AccountSecurityReset{}, item, ErrSecurityResetApproval
	}
	var targetDisabled int
	if err := tx.QueryRowContext(ctx, `SELECT username, display_name, role, disabled FROM users WHERE id=?`, item.UserID).
		Scan(&item.Username, &item.DisplayName, &item.Role, &targetDisabled); err != nil {
		return "", AccountSecurityReset{}, item, ErrSecurityResetApproval
	}
	if targetDisabled != 0 || !validRole(item.Role) || (item.Role == "owner" && (preparer.role != "admin" || approver.role != "admin")) {
		return "", AccountSecurityReset{}, item, ErrAccessDenied
	}
	reset := AccountSecurityReset{
		ID: resetID, UserID: item.UserID, Username: item.Username, DisplayName: item.DisplayName, Role: item.Role,
		CreatedAt: now, ExpiresAt: now.Add(time.Duration(item.ResetLifetimeSeconds) * time.Second), CreatedBy: item.PreparedBy,
	}
	if _, err := tx.ExecContext(ctx, `UPDATE account_security_resets SET revoked_at=?
		WHERE user_id=? AND consumed_at IS NULL AND revoked_at IS NULL`, now.Unix(), item.UserID); err != nil {
		return "", AccountSecurityReset{}, item, fmt.Errorf("revoke previous account security reset: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO account_security_resets(id, user_id, secret_hash, created_at, expires_at, created_by)
		VALUES(?, ?, ?, ?, ?, ?)`, reset.ID, reset.UserID, digest[:], reset.CreatedAt.Unix(), reset.ExpiresAt.Unix(), reset.CreatedBy); err != nil {
		return "", AccountSecurityReset{}, item, fmt.Errorf("create approved account security reset: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM oidc_subject_mappings WHERE user_id=?`, item.UserID); err != nil {
		return "", AccountSecurityReset{}, item, fmt.Errorf("revoke account OIDC subject mappings: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE users SET security_reset_required=1, updated_at=? WHERE id=? AND disabled=0`, now.Unix(), item.UserID)
	if err != nil {
		return "", AccountSecurityReset{}, item, fmt.Errorf("lock account for approved security reset: %w", err)
	}
	if rows, _ := result.RowsAffected(); rows != 1 {
		return "", AccountSecurityReset{}, item, ErrAccessDenied
	}
	result, err = tx.ExecContext(ctx, `UPDATE account_security_reset_approvals
		SET status='issued', approved_by=?, approved_authentication_method=?, approved_at=?, reset_id=? WHERE id=? AND status='pending'`,
		approvedBy, authenticationMethod, now.Unix(), reset.ID, item.ID)
	if err != nil {
		return "", AccountSecurityReset{}, item, fmt.Errorf("issue approved account security reset: %w", err)
	}
	if rows, _ := result.RowsAffected(); rows != 1 {
		return "", AccountSecurityReset{}, item, ErrSecurityResetApproval
	}
	item.Status, item.ApprovedBy, item.ApprovedAuthenticationMethod, item.ApprovedAt, item.ResetID =
		"issued", approvedBy, authenticationMethod, approvalTime(now), reset.ID
	if err := tx.Commit(); err != nil {
		return "", AccountSecurityReset{}, AccountSecurityResetApproval{}, err
	}
	return secret, reset, item, nil
}

func (s *Store) CancelAccountSecurityResetApproval(ctx context.Context, approvalID, cancelledBy string) (AccountSecurityResetApproval, error) {
	approvalID, cancelledBy = strings.TrimSpace(approvalID), strings.TrimSpace(cancelledBy)
	if !validSecurityResetApprovalID(approvalID) || !validSecurityResetApprovalUserID(cancelledBy) {
		return AccountSecurityResetApproval{}, ErrSecurityResetApproval
	}
	now := s.now().UTC().Truncate(time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AccountSecurityResetApproval{}, err
	}
	defer tx.Rollback()
	if err := expireSecurityResetApprovals(ctx, tx, now); err != nil {
		return AccountSecurityResetApproval{}, err
	}
	item, err := accountSecurityResetApprovalInTx(ctx, tx, approvalID)
	if err != nil {
		return AccountSecurityResetApproval{}, err
	}
	actor, err := securityResetApprovalActorInTx(ctx, tx, cancelledBy)
	if err != nil || actor.disabled || actor.resetRequired || (actor.role != "owner" && actor.role != "admin") {
		return AccountSecurityResetApproval{}, ErrAccessDenied
	}
	if item.Status == "expired" {
		return item, ErrSecurityResetApprovalExpired
	}
	if item.Status != "pending" {
		return item, ErrSecurityResetApproval
	}
	result, err := tx.ExecContext(ctx, `UPDATE account_security_reset_approvals
		SET status='cancelled', cancelled_by=?, cancelled_at=? WHERE id=? AND status='pending'`, cancelledBy, now.Unix(), item.ID)
	if err != nil {
		return AccountSecurityResetApproval{}, err
	}
	if rows, _ := result.RowsAffected(); rows != 1 {
		return item, ErrSecurityResetApproval
	}
	item.Status, item.CancelledBy, item.CancelledAt = "cancelled", cancelledBy, approvalTime(now)
	if err := tx.Commit(); err != nil {
		return AccountSecurityResetApproval{}, err
	}
	return item, nil
}

func (s *Store) ListOpenAccountSecurityResetApprovals(ctx context.Context) ([]AccountSecurityResetApproval, error) {
	now := s.now().UTC().Truncate(time.Second)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := expireSecurityResetApprovals(ctx, tx, now); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, accountSecurityResetApprovalSelect+`
		WHERE a.status='pending' ORDER BY a.prepared_at DESC, a.id LIMIT ?`, MaxOpenAccountSecurityResetApprovals)
	if err != nil {
		return nil, err
	}
	items := make([]AccountSecurityResetApproval, 0)
	for rows.Next() {
		item, err := scanAccountSecurityResetApproval(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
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

// GetAccountSecurityResetApproval loads one exact durable authorization
// record. Callers must enforce access and may only use issued records as
// portable receipt evidence.
func (s *Store) GetAccountSecurityResetApproval(ctx context.Context, approvalID string) (AccountSecurityResetApproval, error) {
	if !validSecurityResetApprovalID(strings.TrimSpace(approvalID)) {
		return AccountSecurityResetApproval{}, ErrSecurityResetApproval
	}
	item, err := scanAccountSecurityResetApproval(s.db.QueryRowContext(ctx, accountSecurityResetApprovalSelect+`WHERE a.id=?`, approvalID))
	if errors.Is(err, sql.ErrNoRows) {
		return AccountSecurityResetApproval{}, ErrNotFound
	}
	return item, err
}

// ListIssuedAccountSecurityResetApprovals returns the newest immutable
// authorization records eligible for portable receipt export. Reset bearer
// secrets are never stored in these rows and cannot be reconstructed here.
func (s *Store) ListIssuedAccountSecurityResetApprovals(ctx context.Context) ([]AccountSecurityResetApproval, error) {
	rows, err := s.db.QueryContext(ctx, accountSecurityResetApprovalSelect+`
		WHERE a.status='issued' ORDER BY a.approved_at DESC, a.id LIMIT ?`, MaxIssuedAccountSecurityResetApprovalReceipts)
	if err != nil {
		return nil, err
	}
	items := make([]AccountSecurityResetApproval, 0)
	for rows.Next() {
		item, err := scanAccountSecurityResetApproval(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return items, nil
}

const accountSecurityResetApprovalSelect = `SELECT a.id, a.user_id, u.username, u.display_name, u.role, a.status,
		a.reset_lifetime_seconds, a.prepared_by, a.prepared_authentication_method, a.prepared_at, a.expires_at,
		a.approved_by, a.approved_authentication_method, a.approved_at, a.cancelled_by, a.cancelled_at, a.reset_id
		FROM account_security_reset_approvals a JOIN users u ON u.id=a.user_id `

func accountSecurityResetApprovalInTx(ctx context.Context, tx *sql.Tx, approvalID string) (AccountSecurityResetApproval, error) {
	item, err := scanAccountSecurityResetApproval(tx.QueryRowContext(ctx, accountSecurityResetApprovalSelect+`WHERE a.id=?`, approvalID))
	if errors.Is(err, sql.ErrNoRows) {
		return AccountSecurityResetApproval{}, ErrNotFound
	}
	return item, err
}

func scanAccountSecurityResetApproval(scanner approvalScanner) (AccountSecurityResetApproval, error) {
	var item AccountSecurityResetApproval
	var preparedAt, expiresAt int64
	var approvedBy, approvedAuthenticationMethod, cancelledBy, resetID sql.NullString
	var approvedAt, cancelledAt sql.NullInt64
	if err := scanner.Scan(&item.ID, &item.UserID, &item.Username, &item.DisplayName, &item.Role, &item.Status,
		&item.ResetLifetimeSeconds, &item.PreparedBy, &item.PreparedAuthenticationMethod, &preparedAt, &expiresAt,
		&approvedBy, &approvedAuthenticationMethod, &approvedAt,
		&cancelledBy, &cancelledAt, &resetID); err != nil {
		return AccountSecurityResetApproval{}, err
	}
	item.PreparedAt, item.ExpiresAt = time.Unix(preparedAt, 0).UTC(), time.Unix(expiresAt, 0).UTC()
	item.ApprovedBy, item.ApprovedAuthenticationMethod = approvedBy.String, approvedAuthenticationMethod.String
	item.CancelledBy, item.ResetID = cancelledBy.String, resetID.String
	item.ApprovedAt, item.CancelledAt = nullableApprovalTime(approvedAt), nullableApprovalTime(cancelledAt)
	return item, nil
}

func expireSecurityResetApprovals(ctx context.Context, tx *sql.Tx, now time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE account_security_reset_approvals SET status='expired'
		WHERE status='pending' AND expires_at<=?`, now.Unix())
	return err
}

func securityResetApprovalActorInTx(ctx context.Context, tx *sql.Tx, userID string) (securityResetApprovalActor, error) {
	var item securityResetApprovalActor
	var disabled, resetRequired int
	if err := tx.QueryRowContext(ctx, `SELECT role, disabled, security_reset_required FROM users WHERE id=?`, userID).
		Scan(&item.role, &disabled, &resetRequired); err != nil {
		return securityResetApprovalActor{}, err
	}
	item.disabled, item.resetRequired = disabled != 0, resetRequired != 0
	return item, nil
}

func validSecurityResetApprovalUserID(value string) bool {
	return value == ownerID || validUserID(value)
}

func validSecurityResetApprovalID(value string) bool {
	return strings.HasPrefix(value, "reset-approval-") && len(value) == len("reset-approval-")+16 && validApprovalActor(value)
}

func validSecurityResetStrongAuthenticationMethod(value string) bool {
	return value == "totp" || value == "passkey"
}

func accountSecurityResetApprovalStrongTriggerNames() []string {
	return []string{
		"account_security_reset_approval_strong_prepare_insert",
		"account_security_reset_approval_prepare_method_immutable",
		"account_security_reset_approval_strong_issue",
	}
}

func accountSecurityResetApprovalStrongTriggerStatements() []string {
	return []string{
		`CREATE TRIGGER IF NOT EXISTS account_security_reset_approval_strong_prepare_insert
		BEFORE INSERT ON account_security_reset_approvals
		WHEN NEW.prepared_authentication_method NOT IN ('totp', 'passkey')
		BEGIN SELECT RAISE(ABORT, 'strong preparation authentication required'); END`,
		`CREATE TRIGGER IF NOT EXISTS account_security_reset_approval_prepare_method_immutable
		BEFORE UPDATE OF prepared_authentication_method ON account_security_reset_approvals
		WHEN NEW.prepared_authentication_method != OLD.prepared_authentication_method
		BEGIN SELECT RAISE(ABORT, 'preparation authentication method is immutable'); END`,
		`CREATE TRIGGER IF NOT EXISTS account_security_reset_approval_strong_issue
		BEFORE UPDATE OF status, approved_authentication_method ON account_security_reset_approvals
		WHEN NEW.status='issued' AND (NEW.approved_authentication_method IS NULL OR NEW.approved_authentication_method NOT IN ('totp', 'passkey'))
		BEGIN SELECT RAISE(ABORT, 'strong approval authentication required'); END`,
	}
}

func approvalTime(value time.Time) *time.Time {
	result := value.UTC()
	return &result
}
