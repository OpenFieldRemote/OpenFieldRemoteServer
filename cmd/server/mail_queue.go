package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/mailer"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

// Only the encrypted payload and attempt count go to SQLite. Limit both the number of pending messages
// and outbound SMTP connections even when the server stops responding.
const (
	mailQueueCapacity = 64
	mailWorkerLimit   = 4
)

var errMailQueueFull = errors.New("mail queue full")

type pendingMail struct {
	sender   mailer.Sender
	id       int64
	attempts int
	Message  mailer.Message
	CodeHash []byte
	Deadline time.Time
}

type mailQueue struct {
	mu         sync.Mutex
	seal       cipher.AEAD
	workers    int
	pending    []pendingMail
	active     sync.WaitGroup
	retryDelay time.Duration
}

// enqueueMail is for invitations and notifications. Verification messages
// additionally carry the digest to withdraw if delivery fails permanently.
func (s *emailAuthService) enqueueMail(ctx context.Context, message mailer.Message) error {
	sender, err := s.sender(ctx)
	if err != nil {
		return err
	}
	return s.queueMail(ctx, pendingMail{sender: sender, Message: message}, nil)
}

func newMailQueue(db *store.Store) (*mailQueue, error) {
	key, err := db.MailOutboxKey()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	seal, err := cipher.NewGCM(block)
	return &mailQueue{retryDelay: time.Second, seal: seal}, err
}

// Run exactly once at startup, before accepting requests. Never replay an
// expired, consumed or superseded verification code, even after a crash.
func (s *emailAuthService) resumeMail(ctx context.Context) error {
	rows, err := s.database.PendingMail(ctx)
	if err != nil || len(rows) == 0 {
		return err
	}
	sender, err := s.sender(ctx)
	if err != nil {
		return err
	}
	q := s.mailQueue
	q.mu.Lock()
	defer q.mu.Unlock()
	var recoveryErr error
	for _, row := range rows {
		n := q.seal.NonceSize()
		var job pendingMail
		var raw []byte
		if len(row.Payload) > n {
			raw, _ = q.seal.Open(nil, row.Payload[:n], row.Payload[n:], nil)
		}
		if json.Unmarshal(raw, &job) != nil {
			// An operator may still restore the original key after restoring a backup.
			recoveryErr = errors.New("mail queue record unreadable; check mail key")
			s.logger.Error("mail queue record unreadable; check mail key")
			continue
		}
		job.id, job.attempts, job.sender = row.ID, row.Attempts, sender
		s.scheduleMail(job)
	}
	return recoveryErr
}

func (s *emailAuthService) queueMail(ctx context.Context, job pendingMail, issue *store.EmailCodeIssue) error {
	q := s.mailQueue
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.pending) >= mailQueueCapacity {
		return errMailQueueFull
	}
	job.Deadline = time.Now().Add(24 * time.Hour)
	if issue != nil {
		job.Deadline = time.Now().Add(issue.Limits.TTL)
	}
	raw, err := json.Marshal(job)
	if err != nil {
		return err
	}
	nonce := make([]byte, q.seal.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return err
	}
	job.id, err = s.database.QueueMail(ctx, q.seal.Seal(nonce, nonce, raw, nil), issue)
	if err != nil {
		return err
	}
	s.scheduleMail(job)
	return nil
}

func (s *emailAuthService) scheduleMail(job pendingMail) {
	q := s.mailQueue
	q.pending = append(q.pending, job)
	q.active.Add(1)
	if q.workers < mailWorkerLimit {
		q.workers++
		go s.deliverPendingMail()
	}
}

func (s *emailAuthService) deliverPendingMail() {
	q := s.mailQueue
	for {
		q.mu.Lock()
		if len(q.pending) == 0 {
			q.workers--
			q.mu.Unlock()
			return
		}
		job := q.pending[0]
		q.pending[0] = pendingMail{}
		q.pending = q.pending[1:]
		q.mu.Unlock()
		s.deliverMail(job)
		q.active.Done()
	}
}

func (s *emailAuthService) deliverMail(job pendingMail) {
	// Independent of the HTTP request lifetime. SMTP also honors this
	// deadline while dialing, negotiating TLS and waiting for a response.
	ctx, cancel := context.WithDeadline(context.Background(), job.Deadline)
	retain := false
	defer func() {
		if retain {
			return
		}
		if err := s.database.FinishMail(context.Background(), job.id); err != nil {
			s.logger.Error("unable to acknowledge mail delivery")
		}
	}()
	defer cancel()
	delay := s.mailQueue.retryDelay
	recipient := mailer.MaskEmail(job.Message.To)
	for attempt := job.attempts + 1; attempt <= 3 && ctx.Err() == nil; attempt++ {
		valid, err := s.database.StartMailAttempt(ctx, job.id, job.Message.To, job.CodeHash)
		if err != nil {
			// No SMTP attempt was made. Let startup recovery retry the live job.
			retain = true
			s.logger.Error("unable to claim mail job, retained for recovery")
			return
		}
		if !valid {
			return
		}
		sendCtx, stop := context.WithTimeout(ctx, 20*time.Second)
		err = job.sender.SendCode(sendCtx, job.Message)
		stop()
		if err == nil {
			if attempt > 1 {
				s.logger.Info("mail delivered after retry", "attempt", attempt, "recipient", recipient)
			}
			return
		}
		// SMTP errors can echo the message or credentials. Log the phase and
		// recipient mask, never the raw response, code or invitation URL.
		s.logger.Warn("mail delivery attempt failed", "attempt", attempt, "recipient", recipient)
		if attempt < 3 {
			select {
			case <-ctx.Done():
			case <-time.After(delay):
			}
			delay *= 2
		}
	}
	s.logger.Error("mail delivery abandoned", "recipient", recipient)
	if len(job.CodeHash) > 0 {
		if err := s.database.WithdrawEmailCode(context.Background(), job.Message.To, job.CodeHash); err != nil {
			s.logger.Error("withdraw undelivered code", "recipient", recipient)
		}
	}
}
