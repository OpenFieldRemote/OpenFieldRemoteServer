package relaylimit

import (
	"sync"
	"time"
)

// bucket is a token bucket that may go into debt: a message larger than the
// remaining tokens is still admitted, and the caller waits until the debt is
// repaid. This keeps the long-run average at rate without ever splitting an
// opaque ciphertext record.
type bucket struct {
	tokens  float64
	last    time.Time
	started bool
}

func (b *bucket) refill(now time.Time, rate, burst float64) {
	if !b.started {
		b.tokens, b.last, b.started = burst, now, true
		return
	}
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens += elapsed * rate
		if b.tokens > burst {
			b.tokens = burst
		}
	}
	b.last = now
}

// due returns how long until the bucket is out of debt.
func (b *bucket) due(now time.Time, rate, burst float64) time.Duration {
	if rate <= 0 {
		return 0
	}
	b.refill(now, rate, burst)
	if b.tokens >= 0 {
		return 0
	}
	return time.Duration(-b.tokens / rate * float64(time.Second))
}

// reserve deducts n and returns how long the caller must wait before the
// reservation is covered.
func (b *bucket) reserve(now time.Time, rate, burst, n float64) time.Duration {
	if rate <= 0 {
		return 0
	}
	b.refill(now, rate, burst)
	b.tokens -= n
	if b.tokens >= 0 {
		return 0
	}
	return time.Duration(-b.tokens / rate * float64(time.Second))
}

func fileBurst(rate float64) float64   { return max(rate/8, 64<<10) }
func screenBurst(rate float64) float64 { return max(rate/4, 512<<10) }

// Session is the per-Relay-session limiter. A nil *Session is unlimited and
// records nothing.
type Session struct {
	m       *Manager
	account string
	now     func() time.Time

	mu      sync.Mutex
	counted bool
	file    bucket
	screen  bucket
	relay   int64
	p2p     int64
}

// OpenSession starts limiting one Relay session. account may be empty for
// sessions that cannot be attributed (temporary assistance guests).
func (m *Manager) OpenSession(account string) *Session {
	if m == nil {
		return nil
	}
	return &Session{m: m, account: account, now: m.now}
}

// countDataLocked counts the session as a Relay session the first time it
// carries screen or file data; signalling alone does not count.
func (s *Session) countDataLocked() {
	if !s.counted {
		s.counted = true
		s.m.addSession()
	}
}

// Limits returns the effective rates for this session right now.
func (s *Session) Limits() (fileBytesPerSecond, screenBitsPerSecond int64, quotaExceeded bool) {
	if s == nil {
		return 0, 0, false
	}
	return s.m.Limits(s.account)
}

// ReserveFile accounts one file-channel record of n bytes and returns how
// long the forwarder must wait before sending it.
func (s *Session) ReserveFile(n int) time.Duration {
	if s == nil || n <= 0 {
		return 0
	}
	fileRate, _, _ := s.m.Limits(s.account)
	s.m.AddRelay(s.account, int64(n))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.countDataLocked()
	s.relay += int64(n)
	rate := float64(fileRate)
	return max(s.file.reserve(s.now(), rate, fileBurst(rate), float64(n)), s.m.reserveTotal(n))
}

// ScreenDue reports how long until the screen bucket admits another frame.
func (s *Session) ScreenDue() time.Duration {
	if s == nil {
		return 0
	}
	_, screenRate, _ := s.m.Limits(s.account)
	rate := float64(screenRate) / 8
	s.mu.Lock()
	defer s.mu.Unlock()
	return max(s.screen.due(s.now(), rate, screenBurst(rate)), s.m.reserveTotal(0))
}

// TakeScreen accounts one screen frame of n bytes that is being sent now.
func (s *Session) TakeScreen(n int) {
	if s == nil || n <= 0 {
		return
	}
	_, screenRate, _ := s.m.Limits(s.account)
	s.m.AddRelay(s.account, int64(n))
	rate := float64(screenRate) / 8
	s.mu.Lock()
	defer s.mu.Unlock()
	s.countDataLocked()
	s.relay += int64(n)
	s.screen.reserve(s.now(), rate, screenBurst(rate), float64(n))
	s.m.reserveTotal(n)
}

// AddRelay accounts unlimited-channel traffic (input, control, metadata).
func (s *Session) AddRelay(n int) {
	if s == nil || n <= 0 {
		return
	}
	s.m.AddRelay(s.account, int64(n))
	s.mu.Lock()
	s.relay += int64(n)
	s.mu.Unlock()
}

// AddP2P accounts Viewer-reported direct-route bytes.
func (s *Session) AddP2P(n int64) {
	if s == nil || n <= 0 {
		return
	}
	s.m.AddP2P(n)
	s.mu.Lock()
	s.p2p += n
	s.mu.Unlock()
}

// Bytes returns this session's Relay and P2P byte counts.
func (s *Session) Bytes() (relay, p2p int64) {
	if s == nil {
		return 0, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.relay, s.p2p
}
