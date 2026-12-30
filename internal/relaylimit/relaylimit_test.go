package relaylimit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, time.December, 21, 12, 0, 0, 0, time.UTC)}
}

func TestDefaultsAndValidation(t *testing.T) {
	config := DefaultConfig()
	if config.FileBytesPerSecond != 1<<20 || config.ScreenBitsPerSecond != 4_000_000 || config.MonthlyQuotaGB != 0 || !config.SlowDirectSwitch {
		t.Fatalf("defaults = %+v", config)
	}
	for _, bad := range []Config{
		{FileBytesPerSecond: -1},
		{ScreenBitsPerSecond: -1},
		{MonthlyQuotaGB: -1},
		{FileBytesPerSecond: 10},
		{ScreenBitsPerSecond: 1000},
		{FileBytesPerSecond: MaxFileBytesPerSecond + 1},
	} {
		if bad.Validate() == nil {
			t.Fatalf("expected %+v to be rejected", bad)
		}
	}
	if (Config{}).Validate() != nil {
		t.Fatal("all-unlimited config must be valid")
	}
}

// The file limit must hold within 10% over a sustained transfer even when the
// sender ignores pacing (a modified client): the forwarder simply waits.
func TestFileBucketHoldsRateForGreedySender(t *testing.T) {
	clock := newClock()
	m, err := open("", clock.now)
	if err != nil {
		t.Fatal(err)
	}
	s := m.OpenSession("acct")
	const chunk = 40 << 10
	sent := 0
	start := clock.t
	for clock.t.Sub(start) < 20*time.Second {
		wait := s.ReserveFile(chunk)
		clock.advance(wait)
		sent += chunk
	}
	elapsed := clock.t.Sub(start).Seconds()
	rate := float64(sent) / elapsed
	if rate > 1.1*float64(DefaultFileBytesPerSecond) || rate < 0.9*float64(DefaultFileBytesPerSecond) {
		t.Fatalf("effective file rate %.0f B/s outside 10%% of %d", rate, DefaultFileBytesPerSecond)
	}
	if relay, _ := s.Bytes(); relay != int64(sent) || m.Traffic().RelayBytes != int64(sent) {
		t.Fatalf("relay accounting %d / %d, want %d", relay, m.Traffic().RelayBytes, sent)
	}
}

func TestScreenBucketBoundsBitrate(t *testing.T) {
	clock := newClock()
	m, _ := open("", clock.now)
	s := m.OpenSession("")
	const frame = 120 << 10
	sent := 0
	start := clock.t
	for clock.t.Sub(start) < 30*time.Second {
		clock.advance(s.ScreenDue())
		s.TakeScreen(frame)
		sent += frame
		clock.advance(10 * time.Millisecond)
	}
	bits := float64(sent*8) / clock.t.Sub(start).Seconds()
	if bits > 1.1*float64(DefaultScreenBitsPerSecond) {
		t.Fatalf("screen rate %.0f bit/s exceeds limit", bits)
	}
}

func TestUnlimitedAndNil(t *testing.T) {
	var nilManager *Manager
	if s := nilManager.OpenSession("a"); s != nil || s.ReserveFile(1<<20) != 0 || s.ScreenDue() != 0 {
		t.Fatal("nil manager must be unlimited")
	}
	clock := newClock()
	m, _ := open("", clock.now)
	if err := m.SetConfig(Config{}); err != nil {
		t.Fatal(err)
	}
	s := m.OpenSession("a")
	for i := 0; i < 1000; i++ {
		if s.ReserveFile(40<<10) != 0 {
			t.Fatal("unlimited file rate must never wait")
		}
	}
}

func TestMonthlyQuotaThrottlesAndResetsNextMonth(t *testing.T) {
	clock := newClock()
	m, _ := open("", clock.now)
	if err := m.SetConfig(Config{FileBytesPerSecond: 4 << 20, ScreenBitsPerSecond: 8_000_000, MonthlyQuotaGB: 1}); err != nil {
		t.Fatal(err)
	}
	if m.QuotaExceeded("a") {
		t.Fatal("fresh account over quota")
	}
	m.AddRelay("a", bytesPerGB)
	if !m.QuotaExceeded("a") || m.QuotaExceeded("b") || m.QuotaExceeded("") {
		t.Fatal("quota must apply per account only")
	}
	file, screen, exceeded := m.Limits("a")
	if !exceeded || file != QuotaFileBytesPerSecond || screen != QuotaScreenBitsPerSecond {
		t.Fatalf("quota limits = %d %d %v", file, screen, exceeded)
	}
	clock.t = time.Date(2027, time.January, 1, 0, 0, 1, 0, time.UTC)
	if m.QuotaExceeded("a") || m.MonthUsage("a") != 0 {
		t.Fatal("quota must reset on the next calendar month")
	}
}

func TestPersistence(t *testing.T) {
	dir := t.TempDir()
	clock := newClock()
	m, err := open(dir, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	want := Config{FileBytesPerSecond: 2 << 20, ScreenBitsPerSecond: 3_000_000, MonthlyQuotaGB: 50, SlowDirectSwitch: false}
	if err := m.SetConfig(want); err != nil {
		t.Fatal(err)
	}
	s := m.OpenSession("acct")
	s.AddRelay(1000)
	if m.Traffic().RelaySessions != 0 {
		t.Fatal("signalling alone counted as a relay session")
	}
	s.TakeScreen(234)
	s.TakeScreen(0)
	s.AddP2P(999)
	if err := m.Flush(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, ConfigFileName))
	if err != nil {
		t.Fatal(err)
	}
	var onDisk Config
	if json.Unmarshal(raw, &onDisk) != nil || onDisk != want {
		t.Fatalf("config on disk = %s", raw)
	}
	reopened, err := open(dir, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Config() != want {
		t.Fatalf("reloaded config = %+v", reopened.Config())
	}
	traffic := reopened.Traffic()
	if traffic.RelayBytes != 1234 || traffic.P2PBytes != 999 || traffic.RelaySessions != 1 || reopened.MonthUsage("acct") != 1234 {
		t.Fatalf("reloaded traffic = %+v usage=%d", traffic, reopened.MonthUsage("acct"))
	}
	if err := m.SetConfig(Config{FileBytesPerSecond: -5}); err == nil {
		t.Fatal("invalid config persisted")
	}
	if reloaded, _ := open(dir, clock.now); reloaded.Config() != want {
		t.Fatal("invalid config replaced the stored one")
	}
}
