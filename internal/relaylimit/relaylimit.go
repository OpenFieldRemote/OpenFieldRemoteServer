// Package relaylimit owns the Relay cost controls of docs/RELAY_NETWORK.md:
// per-session token buckets for the file and screen channels, an optional
// per-account monthly Relay quota, and P2P/Relay traffic counters.
//
// The Relay only ever sees channel types and ciphertext sizes. Nothing in this
// package parses, logs or retains session content.
package relaylimit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	DefaultFileBytesPerSecond  int64 = 1 << 20
	DefaultScreenBitsPerSecond int64 = 4_000_000

	// When an account has used up its monthly quota the session stays on the
	// Relay at the lowest useful quality instead of being cut off.
	QuotaFileBytesPerSecond  int64 = 64 << 10
	QuotaScreenBitsPerSecond int64 = 500_000

	// Admin input bounds. A limit of zero means unlimited.
	MaxFileBytesPerSecond  int64 = 1 << 30
	MaxScreenBitsPerSecond int64 = 10_000_000_000
	MaxMonthlyQuotaGB      int64 = 1 << 20

	ConfigFileName = "relay-limits.json"
	UsageFileName  = "relay-usage.json"

	usageFlushInterval = 30 * time.Second
	keptMonths         = 3
	bytesPerGB         = int64(1_000_000_000)
)

var ErrInvalidConfig = errors.New("relaylimit: invalid config")

// Config is the admin-facing limit configuration (contract section 3).
type Config struct {
	TotalBitsPerSecond  int64 `json:"totalBitsPerSecond,omitempty"`
	DisableRelay        bool  `json:"disableRelay,omitempty"`
	FileBytesPerSecond  int64 `json:"fileBytesPerSecond"`
	ScreenBitsPerSecond int64 `json:"screenBitsPerSecond"`
	MonthlyQuotaGB      int64 `json:"monthlyQuotaGB"`
	SlowDirectSwitch    bool  `json:"slowDirectSwitch"`
}

// DefaultConfig returns the phase-1 defaults: file 1 MB/s, screen 4 Mbps,
// no quota, slow-direct switching on.
func DefaultConfig() Config {
	return Config{
		FileBytesPerSecond:  DefaultFileBytesPerSecond,
		ScreenBitsPerSecond: DefaultScreenBitsPerSecond,
		SlowDirectSwitch:    true,
	}
}

// Validate checks admin bounds. Zero rates mean unlimited.
func (c Config) Validate() error {
	if c.TotalBitsPerSecond < 0 || c.TotalBitsPerSecond > MaxScreenBitsPerSecond || (c.TotalBitsPerSecond > 0 && c.TotalBitsPerSecond < 64000) || c.FileBytesPerSecond < 0 || c.FileBytesPerSecond > MaxFileBytesPerSecond ||
		c.ScreenBitsPerSecond < 0 || c.ScreenBitsPerSecond > MaxScreenBitsPerSecond ||
		c.MonthlyQuotaGB < 0 || c.MonthlyQuotaGB > MaxMonthlyQuotaGB {
		return ErrInvalidConfig
	}
	if c.FileBytesPerSecond != 0 && c.FileBytesPerSecond < 1024 ||
		c.ScreenBitsPerSecond != 0 && c.ScreenBitsPerSecond < 64_000 {
		return ErrInvalidConfig
	}
	return nil
}

// Traffic is the admin traffic summary (GET /api/v1/admin/traffic).
type Traffic struct {
	P2PBytes   int64 `json:"p2pBytes"`
	RelayBytes int64 `json:"relayBytes"`
	// RelaySessions counts sessions that carried screen or file data
	// through the Relay at least once.
	RelaySessions int64 `json:"relaySessions"`
}

type usageFile struct {
	Bandwidth [24]BandwidthHour           `json:"bandwidth"`
	Version   int                         `json:"version"`
	Totals    Traffic                     `json:"totals"`
	Months    map[string]map[string]int64 `json:"months"`
}

// Manager is safe for concurrent use. A nil *Manager means "no limits": every
// method is a no-op and every session is unlimited.
type Manager struct {
	total               bucket
	bandwidth           [24]BandwidthHour
	second, secondBytes int64
	mu                  sync.Mutex
	dir                 string
	now                 func() time.Time
	config              Config
	totals              Traffic
	months              map[string]map[string]int64
	dirty               bool
	lastFlush           time.Time
	persistErr          error
}

// Open loads <dir>/relay-limits.json and <dir>/relay-usage.json. Missing files
// mean defaults. An empty dir keeps everything in memory (tests).
func Open(dir string) (*Manager, error) {
	return open(dir, func() time.Time { return time.Now().UTC() })
}

func open(dir string, now func() time.Time) (*Manager, error) {
	m := &Manager{dir: dir, now: now, config: DefaultConfig(), months: make(map[string]map[string]int64)}
	if dir == "" {
		return m, nil
	}
	raw, err := os.ReadFile(filepath.Join(dir, ConfigFileName))
	switch {
	case err == nil:
		config := DefaultConfig()
		if err := json.Unmarshal(raw, &config); err != nil {
			return nil, fmt.Errorf("relaylimit: read %s: %w", ConfigFileName, err)
		}
		if err := config.Validate(); err != nil {
			return nil, fmt.Errorf("relaylimit: %s: %w", ConfigFileName, err)
		}
		m.config = config
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("relaylimit: read %s: %w", ConfigFileName, err)
	}
	raw, err = os.ReadFile(filepath.Join(dir, UsageFileName))
	switch {
	case err == nil:
		var usage usageFile
		if err := json.Unmarshal(raw, &usage); err != nil {
			return nil, fmt.Errorf("relaylimit: read %s: %w", UsageFileName, err)
		}
		m.totals = usage.Totals
		m.bandwidth = usage.Bandwidth
		if usage.Months != nil {
			m.months = usage.Months
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("relaylimit: read %s: %w", UsageFileName, err)
	}
	m.lastFlush = now()
	return m, nil
}

// Config returns the current configuration.
func (m *Manager) Config() Config {
	if m == nil {
		return Config{SlowDirectSwitch: true}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.config
}

// SetConfig validates and persists a new configuration. Running sessions pick
// up the new rates on their next reservation.
func (m *Manager) SetConfig(config Config) error {
	if err := config.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dir != "" {
		raw, err := json.MarshalIndent(config, "", "  ")
		if err != nil {
			return err
		}
		if err := writeAtomic(filepath.Join(m.dir, ConfigFileName), raw); err != nil {
			return err
		}
	}
	m.config = config
	return nil
}

// Traffic returns the cumulative counters.
func (m *Manager) Traffic() Traffic {
	if m == nil {
		return Traffic{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.totals
}

// MonthUsage returns the Relay bytes an account used in the current calendar
// month (UTC).
func (m *Manager) MonthUsage(account string) int64 {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.months[monthKey(m.now())][account]
}

// QuotaExceeded reports whether account has used its monthly Relay quota.
// Unattributed traffic (empty account) is never quota limited.
func (m *Manager) QuotaExceeded(account string) bool {
	if m == nil || account == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.quotaExceededLocked(account)
}

func (m *Manager) quotaExceededLocked(account string) bool {
	quota := m.config.MonthlyQuotaGB
	return account != "" && quota > 0 && m.months[monthKey(m.now())][account] >= quota*bytesPerGB
}

// Limits returns the effective per-session rates for account right now.
func (m *Manager) Limits(account string) (fileBytesPerSecond, screenBitsPerSecond int64, quotaExceeded bool) {
	if m == nil {
		return 0, 0, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	file, screen := m.config.FileBytesPerSecond, m.config.ScreenBitsPerSecond
	if m.quotaExceededLocked(account) {
		file = minPositive(file, QuotaFileBytesPerSecond)
		screen = minPositive(screen, QuotaScreenBitsPerSecond)
		return file, screen, true
	}
	return file, screen, false
}

func minPositive(current, ceiling int64) int64 {
	if current == 0 || current > ceiling {
		return ceiling
	}
	return current
}

// AddRelay records n bytes forwarded by the Relay for account.
func (m *Manager) AddRelay(account string, n int64) {
	if m == nil || n <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.totals.RelayBytes += n
	m.recordBandwidthLocked(n)
	if account != "" {
		key := monthKey(m.now())
		month := m.months[key]
		if month == nil {
			month = make(map[string]int64)
			m.months[key] = month
			m.pruneMonthsLocked()
		}
		month[account] += n
	}
	m.markDirtyLocked()
}

// AddP2P records n bytes a Viewer reported over the direct route.
func (m *Manager) AddP2P(n int64) {
	if m == nil || n <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.totals.P2PBytes += n
	m.markDirtyLocked()
}

func (m *Manager) addSession() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.totals.RelaySessions++
	m.markDirtyLocked()
}

func (m *Manager) markDirtyLocked() {
	m.dirty = true
	if m.dir != "" && m.now().Sub(m.lastFlush) >= usageFlushInterval {
		m.flushLocked()
	}
}

// Flush persists usage counters now. It is also called periodically by
// writes; callers should Flush on shutdown.
func (m *Manager) Flush() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dirty {
		m.flushLocked()
	}
	return m.persistErr
}

func (m *Manager) flushLocked() {
	m.lastFlush = m.now()
	if m.dir == "" {
		m.dirty = false
		return
	}
	raw, err := json.Marshal(usageFile{Bandwidth: m.bandwidth, Version: 1, Totals: m.totals, Months: m.months})
	if err == nil {
		err = writeAtomic(filepath.Join(m.dir, UsageFileName), raw)
	}
	m.persistErr = err
	if err == nil {
		m.dirty = false
	}
}

func (m *Manager) pruneMonthsLocked() {
	if len(m.months) <= keptMonths {
		return
	}
	now := m.now()
	keep := make(map[string]struct{}, keptMonths)
	for i := 0; i < keptMonths; i++ {
		keep[monthKey(time.Date(now.Year(), now.Month()-time.Month(i), 1, 0, 0, 0, 0, time.UTC))] = struct{}{}
	}
	for key := range m.months {
		if _, ok := keep[key]; !ok {
			delete(m.months, key)
		}
	}
}

func monthKey(t time.Time) string { return t.UTC().Format("2006-01") }

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	if err := temp.Chmod(0o600); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// BandwidthHour holds an hourly peak sampled in one-second bins. Only the
// rolling day survives, without session or account identifiers.
type BandwidthHour struct {
	Hour int64 `json:"hour"`
	Peak int64 `json:"peak"`
}

func (m *Manager) recordBandwidthLocked(n int64) {
	sec := m.now().Unix()
	if m.second != sec {
		m.second, m.secondBytes = sec, 0
	}
	m.secondBytes += n
	hour := sec / 3600
	item := &m.bandwidth[hour%24]
	if item.Hour != hour {
		*item = BandwidthHour{Hour: hour}
	}
	item.Peak = max(item.Peak, m.secondBytes*8)
}
func (m *Manager) Bandwidth() [24]BandwidthHour {
	if m == nil {
		return [24]BandwidthHour{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.bandwidth
}

// Charge file and screen traffic to the node-wide bucket. Signalling and
// input are exempt, as they are for the individual session limits.
func (m *Manager) reserveTotal(n int) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	rate := float64(m.config.TotalBitsPerSecond) / 8
	return m.total.reserve(m.now(), rate, screenBurst(rate), float64(n))
}
