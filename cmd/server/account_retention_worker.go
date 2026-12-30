package main

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountretention"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

type accountRetentionEnforcer interface {
	EnforceAccountRecoveryRetention(context.Context, accountretention.Policy) (store.AccountRecoveryRetentionResult, error)
}

type accountRetentionWorker struct {
	database accountRetentionEnforcer
	policy   accountretention.Policy
	logger   *slog.Logger
	interval time.Duration
	clock    func() time.Time

	mu     sync.RWMutex
	status accountretention.EnforcementStatus
}

func newAccountRetentionWorker(database accountRetentionEnforcer, policy accountretention.Policy, logger *slog.Logger) *accountRetentionWorker {
	return &accountRetentionWorker{
		database: database, policy: policy, logger: logger, interval: accountretention.EnforcementInterval, clock: time.Now,
		status: accountretention.InitialEnforcementStatus(policy),
	}
}

func (worker *accountRetentionWorker) Status() accountretention.EnforcementStatus {
	worker.mu.RLock()
	defer worker.mu.RUnlock()
	return worker.status
}

func (worker *accountRetentionWorker) RunOnce(ctx context.Context) error {
	result, err := worker.database.EnforceAccountRecoveryRetention(ctx, worker.policy)
	worker.mu.Lock()
	defer worker.mu.Unlock()
	if err != nil {
		attempted := worker.clock().UTC().Truncate(time.Second)
		worker.status.RecoveryWorkflowConfigured = true
		worker.status.WorkerActive = true
		worker.status.IntervalSeconds = int64(accountretention.EnforcementInterval / time.Second)
		worker.status.State = "degraded"
		worker.status.LastAttemptAt = &attempted
		worker.status.LastErrorCode = "recovery-workflow-retention-failed"
		return err
	}
	attempted := result.AttemptedAt.UTC()
	worker.status.RecoveryWorkflowConfigured = true
	worker.status.WorkerActive = true
	worker.status.IntervalSeconds = int64(accountretention.EnforcementInterval / time.Second)
	worker.status.State = "ready"
	worker.status.LastAttemptAt = &attempted
	worker.status.LastSuccessAt = &attempted
	worker.status.LastDeletedApprovals = result.DeletedApprovals
	worker.status.LastDeletedResets = result.DeletedResets
	worker.status.LastErrorCode = ""
	return nil
}

func (worker *accountRetentionWorker) Run(ctx context.Context) {
	if !worker.policy.RecoveryWorkflowEnabled() {
		return
	}
	interval := worker.interval
	if interval <= 0 {
		interval = accountretention.EnforcementInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := worker.RunOnce(ctx); err != nil && ctx.Err() == nil && worker.logger != nil {
				worker.logger.Error("account recovery retention degraded", "error", err)
			}
		}
	}
}
