package discover

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultCTCacheMaxEntries is the default bound on cached CT query results.
	DefaultCTCacheMaxEntries = 512
	// MaxCTCacheEntries bounds any cache file accepted from disk or flags.
	MaxCTCacheEntries = 10000
	// DefaultCTCacheTTL is the default lifetime of a cached CT query result.
	DefaultCTCacheTTL = 24 * time.Hour
	// CT cache file schema identifier.
	CTCacheSchema = "mcpmap.ct_cache/v1"
	// MaxCTCacheBytes bounds the size of a cache file read from disk.
	MaxCTCacheBytes = 8 << 20
)

// CTCacheEntry is one cached CT query result for a seed domain and source.
type CTCacheEntry struct {
	Domain    string   `json:"domain"`
	Source    string   `json:"source"`
	Names     []string `json:"names"`
	FetchedAt string   `json:"fetched_at"`
	ExpiresAt string   `json:"expires_at"`
}

// CTCache is a bounded, TTL-limited JSON cache of passive CT query results.
// It stores only hostnames already returned by the configured CT source (or
// supplied through --ct-json), so a cache hit avoids a third-party API call
// without adding any discovery capability. A corrupt or oversized cache file is
// ignored with a warning rather than failing the scan.
type CTCache struct {
	Schema  string         `json:"schema"`
	Entries []CTCacheEntry `json:"entries"`

	MaxEntries int           `json:"-"`
	TTL        time.Duration `json:"-"`
	path       string
	warnings   []string
	dirty      bool
}

// NewCTCache creates an empty in-memory cache with bounds.
func NewCTCache(maxEntries int, ttl time.Duration) *CTCache {
	if maxEntries <= 0 {
		maxEntries = DefaultCTCacheMaxEntries
	}
	if maxEntries > MaxCTCacheEntries {
		maxEntries = MaxCTCacheEntries
	}
	if ttl <= 0 {
		ttl = DefaultCTCacheTTL
	}
	return &CTCache{Schema: CTCacheSchema, MaxEntries: maxEntries, TTL: ttl}
}

// Warnings returns non-fatal problems encountered while loading the cache.
func (c *CTCache) Warnings() []string {
	if c == nil {
		return nil
	}
	return append([]string(nil), c.warnings...)
}

// LoadCTCache reads a cache file. A missing file returns an empty cache bound
// to that path. A corrupt, oversized or unsupported-schema file is ignored
// (empty cache) and reported via Warnings so the caller can continue safely.
func LoadCTCache(path string, maxEntries int, ttl time.Duration) (*CTCache, error) {
	c := NewCTCache(maxEntries, ttl)
	c.path = path
	if strings.TrimSpace(path) == "" {
		return c, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return c, nil
		}
		return c, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return c, err
	}
	if info.Size() > MaxCTCacheBytes {
		c.warnings = append(c.warnings, fmt.Sprintf("ct cache %s ignored: file is %d bytes (limit %d)", path, info.Size(), MaxCTCacheBytes))
		return c, nil
	}
	data := make([]byte, info.Size())
	if _, err := f.Read(data); err != nil {
		c.warnings = append(c.warnings, fmt.Sprintf("ct cache %s ignored: read error: %v", path, err))
		return c, nil
	}
	var loaded CTCache
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&loaded); err != nil {
		c.warnings = append(c.warnings, fmt.Sprintf("ct cache %s ignored: corrupt cache file (%v)", path, err))
		return c, nil
	}
	if loaded.Schema != CTCacheSchema {
		c.warnings = append(c.warnings, fmt.Sprintf("ct cache %s ignored: unsupported schema %q", path, loaded.Schema))
		return c, nil
	}
	if len(loaded.Entries) > 0 {
		c.Entries = loaded.Entries
	}
	c.dirty = true // normalize bounds/expired entries on next Save
	return c, nil
}

func cacheDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

// Lookup returns cached names for (source, domain) when present and not expired
// at now. Expired entries are treated as misses.
func (c *CTCache) Lookup(source, domain string, now time.Time) ([]string, bool) {
	if c == nil {
		return nil, false
	}
	domain = cacheDomain(domain)
	for _, e := range c.Entries {
		if !strings.EqualFold(cacheDomain(e.Domain), domain) || e.Source != source {
			continue
		}
		exp, err := time.Parse(time.RFC3339, e.ExpiresAt)
		if err != nil || !now.Before(exp) {
			return nil, false
		}
		return append([]string(nil), e.Names...), true
	}
	return nil, false
}

// Store records names for (source, domain), replacing any existing entry and
// evicting expired entries first, then the oldest entries to stay within
// MaxEntries. Names are normalized and deduplicated.
func (c *CTCache) Store(source, domain string, names []string, now time.Time) {
	if c == nil {
		return
	}
	domain = cacheDomain(domain)
	if domain == "" || source == "" {
		return
	}
	clean := make([]string, 0, len(names))
	seen := map[string]bool{}
	for _, n := range names {
		if nn := normalizeCTName(n); nn != "" && !seen[nn] {
			seen[nn] = true
			clean = append(clean, nn)
		}
	}
	sortStrings(clean)
	kept := c.Entries[:0]
	for _, e := range c.Entries {
		if strings.EqualFold(cacheDomain(e.Domain), domain) && e.Source == source {
			continue
		}
		if exp, err := time.Parse(time.RFC3339, e.ExpiresAt); err == nil && !now.Before(exp) {
			continue
		}
		kept = append(kept, e)
	}
	kept = append(kept, CTCacheEntry{
		Domain: domain, Source: source, Names: clean,
		FetchedAt: now.UTC().Format(time.RFC3339),
		ExpiresAt: now.UTC().Add(c.TTL).Format(time.RFC3339),
	})
	max := c.MaxEntries
	if max <= 0 {
		max = DefaultCTCacheMaxEntries
	}
	if len(kept) > max {
		// Oldest first by FetchedAt (stable lexical order of RFC3339 timestamps);
		// the oldest entries are evicted and the newest max are kept.
		sortEntriesByFetched(kept)
		kept = kept[len(kept)-max:]
	}
	c.Entries = kept
	c.dirty = true
}

// Save writes the cache atomically (temp file + rename) when it changed or the
// file does not exist yet.
func (c *CTCache) Save() error {
	if c == nil || c.path == "" {
		return nil
	}
	if !c.dirty {
		if _, err := os.Stat(c.path); err == nil {
			return nil
		}
	}
	if len(c.Entries) > c.MaxEntries && c.MaxEntries > 0 {
		sortEntriesByFetched(c.Entries)
		c.Entries = c.Entries[len(c.Entries)-c.MaxEntries:]
	}
	if c.Entries == nil {
		c.Entries = []CTCacheEntry{}
	}
	out := struct {
		Schema  string         `json:"schema"`
		Entries []CTCacheEntry `json:"entries"`
	}{Schema: CTCacheSchema, Entries: c.Entries}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if dir := filepath.Dir(c.path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := c.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, c.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	c.dirty = false
	return nil
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// sortEntriesByFetched sorts entries oldest-first by FetchedAt, then domain and
// source, so eviction is deterministic.
func sortEntriesByFetched(entries []CTCacheEntry) {
	less := func(a, b CTCacheEntry) bool {
		if a.FetchedAt != b.FetchedAt {
			return a.FetchedAt < b.FetchedAt
		}
		if a.Domain != b.Domain {
			return a.Domain < b.Domain
		}
		return a.Source < b.Source
	}
	for i := 1; i < len(entries); i++ {
		for j := i; j > 0 && less(entries[j], entries[j-1]); j-- {
			entries[j], entries[j-1] = entries[j-1], entries[j]
		}
	}
}
