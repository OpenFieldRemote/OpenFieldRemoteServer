package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/mailer"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

type queueSender func(context.Context, mailer.Message) error

func (f queueSender) SendCode(ctx context.Context, m mailer.Message) error { return f(ctx, m) }

func TestVerificationQueuedBeforeDeliveryAndRetried(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	var logs bytes.Buffer
	env.auth.logger = slog.New(slog.NewTextHandler(&logs, nil))
	var attempts atomic.Int32
	release := make(chan struct{})
	var first mailer.Message
	env.auth.senderOverride = queueSender(func(ctx context.Context, m mailer.Message) error {
		if attempts.Add(1) == 1 {
			first = m
			<-release
			return errors.New("test private SMTP response")
		}
		if m != first || ctx.Err() != nil {
			t.Error("retry changed message or used canceled request context")
		}
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodPost, "https://localhost/api/v1/auth/email-code", strings.NewReader(`{"email":"test@example.org"}`)).WithContext(ctx)
	req.Header.Set("Origin", "https://localhost")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		env.auth.emailCodeHandler(rec, req)
		close(done)
	}()
	select {
	case <-done:
		cancel()
		close(release)
	case <-time.After(2 * time.Second):
		cancel()
		close(release)
		t.Fatal("request blocked on mail sender")
	}
	env.auth.mailQueue.active.Wait()
	if rec.Code != http.StatusOK || attempts.Load() != 2 || first.Code == "" {
		t.Fatal("verification was not retried")
	}
	if strings.Contains(logs.String(), first.Code) || strings.Contains(logs.String(), "test@example.org") || strings.Contains(logs.String(), "private SMTP response") || !strings.Contains(logs.String(), "delivered after retry") {
		t.Error("retry log missing or contains private mail data")
	}
	status, _, _ := postJSON(t, env.client(t), env.server, "/api/v1/auth/email-login", map[string]string{"email": first.To, "code": first.Code})
	if status != http.StatusOK {
		t.Fatalf("retry code login returned %d", status)
	}
}

func TestBoundedMailQueue(t *testing.T) {
	env := newEmailAuthTestServer(t, "")
	release := make(chan struct{})
	defer close(release)
	started := make(chan struct{}, mailWorkerLimit)
	var n atomic.Int32
	env.auth.senderOverride = queueSender(func(_ context.Context, _ mailer.Message) error {
		if n.Add(1) <= mailWorkerLimit {
			started <- struct{}{}
		}
		<-release
		return nil
	})
	submit := func() error {
		return env.auth.enqueueMail(context.Background(), mailer.Message{To: "local@example.org", EmailChanged: true})
	}
	for i := 0; i < mailWorkerLimit; i++ {
		if err := submit(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("no delivery worker")
		}
	}
	for i := 0; i < mailQueueCapacity; i++ {
		if err := submit(); err != nil {
			t.Fatal(err)
		}
	}
	if !errors.Is(submit(), errMailQueueFull) {
		t.Fatal("queue must reject overflow")
	}
	status, _, _ := postJSON(t, env.client(t), env.server, "/api/v1/auth/email-code", map[string]string{"email": "local@example.org"})
	if status != http.StatusServiceUnavailable {
		t.Fatalf("queue overflow returned %d", status)
	}
}

func TestOutboxRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "mail.db")
	service := func() *emailAuthService {
		db, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		auth, err := newEmailAuthService(ctx, db, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "", mailer.Config{}, false, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return auth
	}
	old := service()
	// Simulate termination after commit, before a worker picks up the job.
	old.mailQueue.workers = mailWorkerLimit
	old.senderOverride = queueSender(func(context.Context, mailer.Message) error { return nil })
	for _, address := range []string{"active@example.test", "used@example.test"} {
		if !old.sendCode(httptest.NewRecorder(), httptest.NewRequest("POST", "https://localhost/", nil), address, "en", "auth.code", "") {
			t.Fatal("issue")
		}
	}
	if err := old.enqueueMail(ctx, mailer.Message{To: "notify@example.test", EmailChanged: true}); err != nil {
		t.Fatal(err)
	}
	if err := old.database.VerifyEmailCode(ctx, "used@example.test", old.mailQueue.pending[1].CodeHash, emailCodeLimits); err != nil {
		t.Fatal(err)
	}
	rows, err := old.database.PendingMail(ctx)
	if err != nil || len(rows) != 3 {
		t.Fatal("missing jobs")
	}
	for i, row := range rows {
		if bytes.Contains(row.Payload, []byte("@example.test")) || i < 2 && bytes.Contains(row.Payload, []byte(old.mailQueue.pending[i].Message.Code)) {
			t.Fatal("plaintext job")
		}
	}
	if err := old.database.Close(); err != nil {
		t.Fatal(err)
	}
	next := service()
	defer next.database.Close()
	var n atomic.Int32
	next.senderOverride = queueSender(func(_ context.Context, m mailer.Message) error {
		if m != old.mailQueue.pending[0].Message && m != old.mailQueue.pending[2].Message {
			t.Error("unexpected delivery")
		}
		n.Add(1)
		return nil
	})
	other, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	wrong, err := newMailQueue(other)
	if err != nil {
		t.Fatal(err)
	}
	correct := next.mailQueue.seal
	next.mailQueue.seal = wrong.seal
	if err := next.resumeMail(ctx); err == nil {
		t.Fatal("wrong mail key was not flagged")
	}
	if rows, err := next.database.PendingMail(ctx); err != nil || len(rows) != 3 || n.Load() != 0 {
		t.Fatal("unreadable jobs should be preserved for recovery")
	}
	next.mailQueue.seal = correct
	// A database failure before the attempt counter is durable must not
	// consume the job or invalidate the user's code.
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`CREATE TRIGGER reject_claim BEFORE UPDATE ON mail_outbox
 BEGIN SELECT RAISE(ABORT,'offline'); END`); err != nil {
		t.Fatal(err)
	}
	next.deliverMail(old.mailQueue.pending[0])
	if _, err = db.Exec("DROP TRIGGER reject_claim"); err != nil {
		t.Fatal(err)
	}
	if err := next.resumeMail(ctx); err != nil {
		t.Fatal(err)
	}
	next.mailQueue.active.Wait()
	if rows, err := next.database.PendingMail(ctx); err != nil || len(rows) != 0 || n.Load() != 2 {
		t.Fatal("recovery did not drain live jobs")
	}
}
