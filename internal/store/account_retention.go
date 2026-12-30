package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountretention"
)

var ErrAccountRetentionPolicy = errors.New("account retention policy is invalid or disabled")

type AccountRecoveryRetentionResult struct {
	AttemptedAt      time.Time `json:"attemptedAt"`
	Cutoff           time.Time `json:"cutoff"`
	DeletedApprovals int64     `json:"deletedApprovals"`
	DeletedResets    int64     `json:"deletedResets"`
}

// EnforceAccountRecoveryRetention atomically removes only terminal account
// recovery workflow rows older than the configured maximum. The immutable
// audit history is retained. When rows are removed, the same transaction must
// append a privacy-minimum audit event or the entire deletion rolls back.
func (s *Store) EnforceAccountRecoveryRetention(ctx context.Context, policy accountretention.Policy) (AccountRecoveryRetentionResult, error) {
	if accountretention.ValidatePolicy(policy) != nil || !policy.RecoveryWorkflowEnabled() {
		return AccountRecoveryRetentionResult{}, ErrAccountRetentionPolicy
	}
	now := s.now().UTC().Truncate(time.Second)
	result := AccountRecoveryRetentionResult{AttemptedAt: now, Cutoff: now.Add(-policy.RecoveryWorkflowRetention())}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AccountRecoveryRetentionResult{}, fmt.Errorf("start account recovery retention: %w", err)
	}
	defer tx.Rollback()

	if err := expireSecurityResetApprovals(ctx, tx, now); err != nil {
		return AccountRecoveryRetentionResult{}, fmt.Errorf("expire account recovery approvals: %w", err)
	}
	cutoff := result.Cutoff.Unix()
	approvalResult, err := tx.ExecContext(ctx, `DELETE FROM account_security_reset_approvals AS approval
		WHERE (approval.status='expired' AND approval.expires_at<=?)
			OR (approval.status='cancelled' AND approval.cancelled_at IS NOT NULL AND approval.cancelled_at<=?)
			OR (approval.status='issued' AND approval.reset_id IS NOT NULL AND EXISTS (
				SELECT 1 FROM account_security_resets AS reset WHERE reset.id=approval.reset_id AND
				(CASE WHEN reset.consumed_at IS NOT NULL THEN reset.consumed_at
					WHEN reset.revoked_at IS NOT NULL THEN reset.revoked_at ELSE reset.expires_at END)<=?
			))`, cutoff, cutoff, cutoff)
	if err != nil {
		return AccountRecoveryRetentionResult{}, fmt.Errorf("delete retained account recovery approvals: %w", err)
	}
	result.DeletedApprovals, err = approvalResult.RowsAffected()
	if err != nil || result.DeletedApprovals < 0 {
		return AccountRecoveryRetentionResult{}, errors.New("account recovery approval deletion count is unavailable")
	}
	resetResult, err := tx.ExecContext(ctx, `DELETE FROM account_security_resets AS reset
		WHERE NOT EXISTS (SELECT 1 FROM account_security_reset_approvals AS approval WHERE approval.reset_id=reset.id)
			AND (CASE WHEN reset.consumed_at IS NOT NULL THEN reset.consumed_at
				WHEN reset.revoked_at IS NOT NULL THEN reset.revoked_at ELSE reset.expires_at END)<=?`, cutoff)
	if err != nil {
		return AccountRecoveryRetentionResult{}, fmt.Errorf("delete retained account recovery resets: %w", err)
	}
	result.DeletedResets, err = resetResult.RowsAffected()
	if err != nil || result.DeletedResets < 0 {
		return AccountRecoveryRetentionResult{}, errors.New("account recovery reset deletion count is unavailable")
	}
	if result.DeletedApprovals > 0 || result.DeletedResets > 0 {
		if err := s.insertAudit(ctx, tx, AuditEvent{
			OccurredAt: now, ActorType: "system", ActorID: "retention-worker", Action: "account.retention.recovery_workflows",
			TargetType: "account_retention_policy", TargetID: "recovery-workflows", Outcome: "success",
			Metadata: map[string]any{
				"policyId": policyIDForRetentionAudit(policy), "retentionDays": policy.RecoveryWorkflowRetentionDays,
				"cutoff": result.Cutoff.Format(time.RFC3339), "deletedApprovals": result.DeletedApprovals, "deletedResets": result.DeletedResets,
			},
		}); err != nil {
			return AccountRecoveryRetentionResult{}, fmt.Errorf("audit account recovery retention: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return AccountRecoveryRetentionResult{}, fmt.Errorf("commit account recovery retention: %w", err)
	}
	return result, nil
}

func policyIDForRetentionAudit(policy accountretention.Policy) string {
	return accountretention.PolicyID(policy)
}
