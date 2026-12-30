package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/identity"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/mailer"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/relay"
	"github.com/OpenFieldRemote/OpenFieldRemoteServer/internal/store"
)

// BenchmarkStartupAPI includes the HTTP handlers, serialization, session
// lookup, SQLite transactions and audit writes. It excludes the network.
func BenchmarkStartupAPI(b *testing.B) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(b.TempDir(), "startup.db"))
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	instance, _, err := db.EnsureInstance(ctx, "Bench")
	if err != nil {
		b.Fatal(err)
	}
	directory, err := identity.NewDirectory(nil)
	if err != nil {
		b.Fatal(err)
	}
	directory.RequireAuthentication()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	getName := func() string { current, _ := db.Instance(ctx); return current.Name }
	auth, err := newEmailAuthService(ctx, db, directory, logger, "", mailer.Config{}, true, getName, func(r *http.Request, action, actorID, outcome string, metadata map[string]any) {
		recordAudit(logger, db, r, store.AuditEvent{ActorType: "user", ActorID: actorID, Action: action, TargetType: "instance", TargetID: instance.ID, Outcome: outcome, Metadata: metadata})
	})
	if err != nil {
		b.Fatal(err)
	}
	var owner, member identity.Credential
	for _, email := range []string{"owner@example.org", "member@example.org"} {
		cred, _, err := auth.ensureAccount(ctx, email, store.EmailAccountStatus{})
		if err != nil {
			b.Fatal(err)
		}
		if cred.Role == "owner" {
			owner = cred
		} else {
			member = cred
		}
	}
	// A member sees five out of 100 registered desktops.
	for i := 0; i < 100; i++ {
		id := fmt.Sprintf("desktop-%03d", i)
		key := sha256.Sum256([]byte(id))
		_, err := db.AuthorizeDevice(ctx, store.Device{ID: id, Name: id, Platform: "darwin", Version: "1", PublicKey: key[:]}, "", true)
		if err != nil {
			b.Fatal(err)
		}
		if i < 5 {
			if err := db.SetUserDeviceAccess(ctx, member.UserID, id, store.AccessControl, owner.UserID); err != nil {
				b.Fatal(err)
			}
		}
	}
	mux := http.NewServeMux()
	auth.registerRoutes(mux)
	mux.HandleFunc("/api/v1/server-info", getOnly(serverInfoHandler(auth, strings.Repeat("a", 64), getName)))
	mux.HandleFunc("/api/v1/devices", devicesHandler(directory, db, relay.New("")))
	for _, test := range []struct {
		name, path string
		user       identity.Credential
	}{
		{"ServerInfo", "server-info", identity.Credential{}},
		{"Owner100", "devices", owner},
		{"Member5of100", "devices", member},
		{"Resume", "auth/resume", member},
	} {
		b.Run(test.name, func(b *testing.B) {
			var session, resume string
			if test.path == "devices" {
				session, _, err = directory.AuthenticateExternalForUser(test.user.UserID, "127.0.0.1", "Benchmark", func() (bool, error) { return true, nil })
				if err != nil {
					b.Fatal(err)
				}
			}
			if test.path == "auth/resume" {
				resume, err = db.IssueResumeToken(ctx, member.UserID, "Benchmark")
				if err != nil {
					b.Fatal(err)
				}
				// Advance only the IP rate limiter so runs longer than 30 requests
				// don't benchmark 429 replies or an unbounded attempts slice.
				now := time.Now()
				auth.resumeLimiter = newResumeRateLimiter(resumePerIPHour, resumeWindow)
				auth.resumeLimiter.now = func() time.Time {
					now = now.Add(2 * time.Minute)
					return now
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			var size int
			for i := 0; i < b.N; i++ {
				method, body := "GET", ""
				if resume != "" {
					method, body = "POST", `{"token":"`+resume+`"}`
				}
				r := httptest.NewRequest(method, "https://localhost/api/v1/"+test.path, strings.NewReader(body))
				r.RemoteAddr = "127.0.0.1:4242"
				r.Header.Set("Origin", "https://localhost")
				r.Header.Set("Content-Type", "application/json")
				if session != "" {
					r.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
				}
				w := httptest.NewRecorder()
				mux.ServeHTTP(w, r)
				if w.Code != 200 {
					b.Fatalf("unexpected HTTP %d", w.Code)
				}
				size = w.Body.Len()
				if resume != "" {
					var result struct {
						ResumeToken string `json:"resumeToken"`
					}
					if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.ResumeToken == "" {
						b.Fatal("missing resume token")
					}
					resume = result.ResumeToken
				}
			}
			b.ReportMetric(float64(size), "bytes/response")
		})
	}
}

type delayedCodeSender chan mailer.Message

func (s delayedCodeSender) SendCode(_ context.Context, message mailer.Message) error {
	time.Sleep(10 * time.Millisecond)
	s <- message
	return nil
}

// BenchmarkFirstLogin separates HTTP time from the simulated SMTP delivery.
// Every iteration uses a fresh address and a local fixture.
func BenchmarkFirstLogin(b *testing.B) {
	for _, phase := range []string{"IssueCode", "VerifyNewAccount"} {
		b.Run(phase, func(b *testing.B) {
			ctx := context.Background()
			db, err := store.Open(filepath.Join(b.TempDir(), "login.db"))
			if err != nil {
				b.Fatal(err)
			}
			defer db.Close()
			directory, err := identity.NewDirectory(nil)
			if err != nil {
				b.Fatal(err)
			}
			directory.RequireAuthentication()
			auth, err := newEmailAuthService(ctx, db, directory, slog.New(slog.NewTextHandler(io.Discard, nil)), "", mailer.Config{}, false, nil, nil)
			if err != nil {
				b.Fatal(err)
			}
			sent := make(delayedCodeSender, 1)
			auth.senderOverride = sent
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				b.StopTimer()
				email := fmt.Sprintf("local-%d@example.org", i)
				req := func(endpoint, payload string) *http.Request {
					r := httptest.NewRequest(http.MethodPost, "https://localhost/api/v1/auth/"+endpoint, strings.NewReader(payload))
					r.RemoteAddr = fmt.Sprintf("[2001:db8::%x:%x]:4242", i/65536, i%65536)
					r.Header.Set("Origin", "https://localhost")
					r.Header.Set("Content-Type", "application/json")
					return r
				}
				r := req("email-code", `{"email":"`+email+`"}`)
				w := httptest.NewRecorder()
				if phase == "IssueCode" {
					b.StartTimer()
				}
				auth.emailCodeHandler(w, r)
				if phase == "IssueCode" {
					b.StopTimer()
				}
				if w.Code != http.StatusOK {
					b.Fatalf("email-code returned %d", w.Code)
				}
				msg := <-sent
				if phase == "VerifyNewAccount" {
					r = req("email-login", `{"email":"`+email+`","code":"`+msg.Code+`"}`)
					w = httptest.NewRecorder()
					b.StartTimer()
					auth.emailLoginHandler(w, r)
					b.StopTimer()
					if w.Code != http.StatusOK {
						b.Fatalf("email-login returned %d", w.Code)
					}
				}
			}
		})
	}
}
