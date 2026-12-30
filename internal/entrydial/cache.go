package entrydial

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

type record struct {
	IPs     []string
	Alias   bool
	Updated time.Time
}

type cache struct {
	mu      sync.Mutex
	records map[string]record
	files   map[string]string
}

// Only routing hints are persisted, never certificates, credentials, URLs
// or request data. Every dial revalidates the selected TLS identity.
func (c *cache) attach(key, dir string) {
	if !filepath.IsAbs(dir) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.files[key] != "" {
		return
	}
	if c.files == nil {
		c.files = make(map[string]string)
	}
	path := filepath.Join(dir, fmt.Sprintf("entry-%x.json", sha256.Sum256([]byte(key))))
	if len(c.files) >= 128 {
		return
	}
	c.files[key] = path
	if _, exists := c.records[key]; exists {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	var r record
	if json.NewDecoder(io.LimitReader(f, 4096)).Decode(&r) != nil || r.Updated.After(time.Now()) {
		return
	}
	r.IPs = Addresses(r.IPs)
	if c.records == nil {
		c.records = make(map[string]record)
	}
	c.records[key] = r
}

func (c *cache) get(key string) record {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.records[key]
	if time.Since(r.Updated) > 7*24*time.Hour {
		return record{}
	}
	if time.Since(r.Updated) > 5*time.Minute {
		r.Alias = false // periodically prefer the direct entry again
	}
	return r
}

func (c *cache) remember(key, winner string, alias bool, hints []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.records == nil {
		c.records = make(map[string]record)
	}
	r := c.records[key]
	if time.Since(r.Updated) > 7*24*time.Hour {
		r = record{}
	}
	if hints != nil {
		// Preserve the last direct winner ahead of any advertised addresses.
		if len(r.IPs) != 0 {
			hints = append([]string{r.IPs[0]}, hints...)
		}
		r.IPs = Addresses(hints)
	} else {
		r.IPs = Addresses(append([]string{winner}, r.IPs...))
		r.Alias = alias
	}
	if !r.Alias && len(r.IPs) == 0 {
		return
	}
	// A fresh winner can be reused by login, enrollment and both WSS
	// connections in quick succession. Do not hit disk on every dial.
	prev, exists := c.records[key]
	if time.Since(prev.Updated) < time.Minute && r.Alias == prev.Alias && slices.Equal(prev.IPs, r.IPs) {
		return
	}
	r.Updated = time.Now()
	if !exists && len(c.records) >= 128 {
		for k := range c.records {
			delete(c.records, k)
			delete(c.files, k)
			break
		}
	}
	c.records[key] = r
	path := c.files[key]
	if path == "" || os.MkdirAll(filepath.Dir(path), 0700) != nil {
		return
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".entry-*")
	if err != nil {
		return
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(r)
	if f.Close() == nil && err == nil {
		_ = os.Rename(f.Name(), path)
	}
}
