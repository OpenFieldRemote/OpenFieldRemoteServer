package nativeauthhandoff

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestHandoffRequiresExactAccountSourceTokenAndSingleConsumption(t *testing.T) {
	store := NewStore()
	store.random = bytes.NewReader(bytes.Repeat([]byte{0x42}, 128))
	created, err := store.Create("operator", "OpenField Viewer · macOS", "terminal", "192.0.2.10", true)
	if err != nil || created.ID == "" || created.PollToken == "" || created.ExpiresAt.Sub(created.CreatedAt) != Lifetime {
		t.Fatalf("created=%+v err=%v", created, err)
	}
	public, err := store.Lookup(created.ID)
	if err != nil || public.Username != "operator" || public.Operation != "terminal" || !public.RequireRecent {
		t.Fatalf("public=%+v err=%v", public, err)
	}
	if err := store.Approve(created.ID, "other", "user-other", "browser-session", "192.0.2.50", "passkey"); !errors.Is(err, ErrAccountMismatch) {
		t.Fatalf("cross-account approval err=%v", err)
	}
	if err := store.Approve(created.ID, "operator", "user-operator", "browser-session", "192.0.2.50", ""); !errors.Is(err, ErrRecentRequired) {
		t.Fatalf("approval without recent authentication err=%v", err)
	}
	if _, err := store.Consume(created.ID, created.PollToken, "192.0.2.10"); !errors.Is(err, ErrPending) {
		t.Fatalf("pending consume err=%v", err)
	}
	if err := store.Approve(created.ID, "Operator", "user-operator", "browser-session", "192.0.2.50", "passkey"); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []struct{ token, source string }{{created.PollToken, "192.0.2.11"}, {created.PollToken[:42] + "A", "192.0.2.10"}} {
		if _, err := store.Consume(created.ID, invalid.token, invalid.source); !errors.Is(err, ErrNotFound) {
			t.Fatalf("invalid consume=%+v err=%v", invalid, err)
		}
	}
	consumed, err := store.Consume(created.ID, created.PollToken, "192.0.2.10")
	if err != nil || consumed.UserID != "user-operator" || consumed.BrowserSessionToken != "browser-session" || consumed.BrowserSource != "192.0.2.50" || consumed.RecentMethod != "passkey" {
		t.Fatalf("consumed=%+v err=%v", consumed, err)
	}
	if _, err := store.Consume(created.ID, created.PollToken, "192.0.2.10"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replayed consume err=%v", err)
	}
}

func TestHandoffDenialExpiryAndCapacityFailClosed(t *testing.T) {
	store := NewStore()
	base := time.Date(2026, 7, 29, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return base }
	store.random = bytes.NewReader(bytes.Repeat([]byte{0x33}, 4096))
	denied, err := store.Create("operator", "Viewer", "devices", "192.0.2.20", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Deny(denied.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Consume(denied.ID, denied.PollToken, "192.0.2.20"); !errors.Is(err, ErrDenied) {
		t.Fatalf("denied consume err=%v", err)
	}

	store.random = bytes.NewReader(sequenceBytes(4096))
	for index := 0; index < MaxPerSource; index++ {
		if _, err := store.Create("operator", "Viewer", "devices", "192.0.2.30", false); err != nil {
			t.Fatalf("create %d: %v", index, err)
		}
	}
	if _, err := store.Create("operator", "Viewer", "devices", "192.0.2.30", false); !errors.Is(err, ErrCapacity) {
		t.Fatalf("per-source capacity err=%v", err)
	}
	base = base.Add(Lifetime)
	if _, err := store.Create("operator", "Viewer", "devices", "192.0.2.30", false); err != nil {
		t.Fatalf("expired entries did not free capacity: %v", err)
	}
}

func TestHandoffRejectsUnknownOperationsAndAmbiguousValues(t *testing.T) {
	store := NewStore()
	for _, input := range []struct{ username, client, operation, source string }{
		{"", "Viewer", "devices", "127.0.0.1"},
		{"operator", "Viewer\nInjected", "devices", "127.0.0.1"},
		{"operator", "Viewer", "server-status", "127.0.0.1"},
		{"operator", "Viewer", "devices", ""},
	} {
		if _, err := store.Create(input.username, input.client, input.operation, input.source, false); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid input=%+v err=%v", input, err)
		}
	}
}

func sequenceBytes(size int) []byte {
	value := make([]byte, size)
	for index := range value {
		value[index] = byte(index)
	}
	return value
}
