package main

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/accountretention"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

type accountRetentionEnforcerFake struct {
	mu      sync.Mutex
	results []store.AccountRecoveryRetentionResult
	errors  []error
	calls   int
}

func (fake *accountRetentionEnforcerFake) EnforceAccountRecoveryRetention(_ context.Context, _ accountretention.Policy) (store.AccountRecoveryRetentionResult, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	index := fake.calls
	fake.calls++
	var result store.AccountRecoveryRetentionResult
	var err error
	if index < len(fake.results) {
		result = fake.results[index]
	}
	if index < len(fake.errors) {
		err = fake.errors[index]
	}
	return result, err
}

func (fake *accountRetentionEnforcerFake) callCount() int {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	return fake.calls
}

func TestAccountRetentionWorkerPublishesReadyAndDegradedStatus(t *testing.T) {
	now := time.Date(2026, 7, 31, 9, 0, 0, 0, time.UTC)
	fake := &accountRetentionEnforcerFake{
		results: []store.AccountRecoveryRetentionResult{{AttemptedAt: now, DeletedApprovals: 4, DeletedResets: 2}},
		errors:  []error{nil, errors.New("retention unavailable")},
	}
	policy := accountretention.Policy{RecoveryWorkflowRetentionDays: 90}
	worker := newAccountRetentionWorker(fake, policy, nil)
	worker.clock = func() time.Time { return now.Add(time.Hour) }
	if status := worker.Status(); status.State != "waiting" || !status.WorkerActive {
		t.Fatalf("initial status=%+v", status)
	}
	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	ready := worker.Status()
	if ready.State != "ready" || ready.LastAttemptAt == nil || !ready.LastAttemptAt.Equal(now) || ready.LastSuccessAt == nil || ready.LastDeletedApprovals != 4 || ready.LastDeletedResets != 2 || ready.LastErrorCode != "" {
		t.Fatalf("ready=%+v", ready)
	}
	if err := worker.RunOnce(context.Background()); err == nil {
		t.Fatal("failed retention run passed")
	}
	degraded := worker.Status()
	if degraded.State != "degraded" || degraded.LastAttemptAt == nil || !degraded.LastAttemptAt.Equal(now.Add(time.Hour)) || degraded.LastSuccessAt == nil || !degraded.LastSuccessAt.Equal(now) || degraded.LastErrorCode != "recovery-workflow-retention-failed" {
		t.Fatalf("degraded=%+v", degraded)
	}
}

func TestAccountRetentionWorkerRunsPeriodicallyAndStops(t *testing.T) {
	now := time.Date(2026, 7, 31, 9, 0, 0, 0, time.UTC)
	fake := &accountRetentionEnforcerFake{results: []store.AccountRecoveryRetentionResult{{AttemptedAt: now}}}
	worker := newAccountRetentionWorker(fake, accountretention.Policy{RecoveryWorkflowRetentionDays: 30}, nil)
	worker.interval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { worker.Run(ctx); close(done) }()
	deadline := time.Now().Add(time.Second)
	for fake.callCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if fake.callCount() == 0 {
		t.Fatal("periodic worker did not run")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("worker did not stop")
	}
}
