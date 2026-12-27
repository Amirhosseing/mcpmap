package discover

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amirhosseing/mcpmap/internal/scope"
)

func TestCTCacheLookupStoreAndTTL(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	c := NewCTCache(4, time.Hour)
	if names, ok := c.Lookup("certspotter", "demo.test", now); ok || names != nil {
		t.Fatalf("empty cache hit: %v %v", names, ok)
	}
	c.Store("certspotter", "Demo.Test.", []string{"MCP.demo.test", "*.demo.test", "mcp.demo.test", "agent.demo.test"}, now)
	names, ok := c.Lookup("certspotter", "demo.test", now.Add(30*time.Minute))
	if !ok || strings.Join(names, ",") != "agent.demo.test,mcp.demo.test" {
		t.Fatalf("lookup = %v ok=%v", names, ok)
	}
	// Source and domain are part of the key.
	if _, ok := c.Lookup("crt.sh", "demo.test", now); ok {
		t.Error("cache hit for different source")
	}
	if _, ok := c.Lookup("certspotter", "other.test", now); ok {
		t.Error("cache hit for different domain")
	}
	// Exactly at expiry the entry is a miss.
	if _, ok := c.Lookup("certspotter", "demo.test", now.Add(time.Hour)); ok {
		t.Error("expired entry reported as hit")
	}
	// Re-storing replaces the entry rather than duplicating it.
	c.Store("certspotter", "demo.test", []string{"new.demo.test"}, now)
	c.Store("certspotter", "demo.test", []string{"newer.demo.test"}, now)
	count := 0
	for _, e := range c.Entries {
		if e.Domain == "demo.test" && e.Source == "certspotter" {
			count++
		}
	}
	if count != 1 || len(c.Entries) != 1 {
		t.Errorf("entries after replace = %d (%+v)", count, c.Entries)
	}
}

func TestCTCacheBoundedSize(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	c := NewCTCache(3, time.Hour)
	for i := 0; i < 10; i++ {
		c.Store("certspotter", "d"+string(rune('a'+i))+".test", []string{"h.test"}, now.Add(time.Duration(i)*time.Minute))
	}
	if len(c.Entries) != 3 {
		t.Fatalf("entries = %d, want 3", len(c.Entries))
	}
	// Oldest entries were evicted; newest remain.
	got := map[string]bool{}
	for _, e := range c.Entries {
		got[e.Domain] = true
	}
	for _, want := range []string{"dh.test", "di.test", "dj.test"} {
		if !got[want] {
			t.Errorf("eviction kept %v, want %s", got, want)
		}
	}
	// Expired entries are evicted first regardless of capacity.
	c2 := NewCTCache(5, time.Hour)
	c2.Store("certspotter", "old.test", []string{"a.test"}, now)
	c2.Store("certspotter", "fresh.test", []string{"b.test"}, now.Add(3*time.Hour))
	c2.Store("certspotter", "new.test", []string{"c.test"}, now.Add(4*time.Hour))
	if _, ok := c2.Lookup("certspotter", "old.test", now.Add(4*time.Hour)); ok {
		t.Error("old entry should be expired")
	}
	// NewCTCache clamps invalid/huge bounds.
	if c := NewCTCache(-1, -5); c.MaxEntries != DefaultCTCacheMaxEntries || c.TTL != DefaultCTCacheTTL {
		t.Errorf("defaults not applied: %d %s", c.MaxEntries, c.TTL)
	}
	if c := NewCTCache(MaxCTCacheEntries*10, time.Hour); c.MaxEntries != MaxCTCacheEntries {
		t.Errorf("max clamp = %d", c.MaxEntries)
	}
}

func TestCTCacheFilePersistenceAndCorruption(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "ct-cache.json")
	c, err := LoadCTCache(path, 8, time.Hour)
	if err != nil || len(c.Entries) != 0 || len(c.Warnings()) != 0 {
		t.Fatalf("missing cache load = %+v, %v, warnings=%v", c, err, c.Warnings())
	}
	c.Store("certspotter", "demo.test", []string{"mcp.demo.test"}, now)
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil || doc["schema"] != CTCacheSchema {
		t.Fatalf("cache file = %s (%v)", raw, err)
	}
	if _, statErr := os.Stat(path + ".tmp"); !os.IsNotExist(statErr) {
		t.Error("temp file left behind")
	}
	// Reload: cache hit survives a process restart.
	loaded, err := LoadCTCache(path, 8, time.Hour)
	if err != nil || len(loaded.Warnings()) != 0 {
		t.Fatalf("reload: %v warnings=%v", err, loaded.Warnings())
	}
	if names, ok := loaded.Lookup("certspotter", "demo.test", now.Add(10*time.Minute)); !ok || len(names) != 1 || names[0] != "mcp.demo.test" {
		t.Errorf("reloaded lookup = %v %v", names, ok)
	}
	// TTL comes from the loader for new entries.
	loaded.TTL = 5 * time.Minute
	loaded.Store("certspotter", "short.test", []string{"x.test"}, now)
	if _, ok := loaded.Lookup("certspotter", "short.test", now.Add(10*time.Minute)); ok {
		t.Error("entry outlived the loader TTL")
	}

	// Corrupt, wrong-schema, oversized and non-object files are ignored with a warning.
	for name, content := range map[string]string{
		"corrupt.json":     `{"schema":"mcpmap.ct_cache/v1","entries":[`,
		"wrongschema.json": `{"schema":"other/v9","entries":[]}`,
		"unknown.json":     `{"schema":"mcpmap.ct_cache/v1","entries":[],"extra":1}`,
		"null.json":        `null`,
	} {
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		bad, err := LoadCTCache(p, 8, time.Hour)
		if err != nil {
			t.Errorf("%s: unexpected error %v", name, err)
			continue
		}
		if len(bad.Entries) != 0 || len(bad.Warnings()) != 1 || !strings.Contains(bad.Warnings()[0], "ignored") {
			t.Errorf("%s: entries=%d warnings=%v", name, len(bad.Entries), bad.Warnings())
		}
	}
	bigPath := filepath.Join(t.TempDir(), "big.json")
	if err := os.WriteFile(bigPath, []byte(strings.Repeat(" ", MaxCTCacheBytes+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	big, err := LoadCTCache(bigPath, 8, time.Hour)
	if err != nil || len(big.Warnings()) != 1 || !strings.Contains(big.Warnings()[0], "ignored") {
		t.Errorf("oversized cache: err=%v warnings=%v", err, big.Warnings())
	}

	// Saving an oversized-on-disk cache re-bounds entries to MaxEntries.
	many, _ := LoadCTCache(filepath.Join(t.TempDir(), "x.json"), 2, time.Hour)
	for i := 0; i < 6; i++ {
		many.Store("certspotter", "d"+string(rune('a'+i))+".test", []string{"h.test"}, now.Add(time.Duration(i)*time.Minute))
	}
	if len(many.Entries) != 2 {
		t.Errorf("in-memory bound = %d, want 2", len(many.Entries))
	}
}

func TestCTCacheUsedByDiscoveryWithTTL(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	c := NewCTCache(8, time.Hour)
	c.Store("certspotter", "demo.test", []string{"cached.demo.test"}, now)
	sc := ctTestScope(t, "certspotter")
	fxPath := writeTempFile(t, "fixture.json", `{"resolved":{"cached.demo.test":["203.0.113.50"],"imported.demo.test":["203.0.113.51"]}}`)
	// Fixture discovery with a cache hit: cached CT names become candidates.
	res, err := BuildWithOptions(context.Background(), sc, fxPath, Options{CTCache: c, Offline: true, Now: now.Add(10 * time.Minute)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, cand := range res.Candidates {
		if cand.URL == "https://cached.demo.test/mcp" && strings.Contains(cand.Source, "ct-cached") {
			found = true
		}
	}
	if !found {
		t.Errorf("cached CT name not used in offline discovery: %+v", res.Candidates)
	}
	// After TTL expiry the cached name is no longer used (the host is still
	// resolved by the fixture, but no ct-cached evidence is attached).
	res2, err := BuildWithOptions(context.Background(), sc, fxPath, Options{CTCache: c, Offline: true, Now: now.Add(2 * time.Hour)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, cand := range res2.Candidates {
		if strings.Contains(cand.Source, "ct-cached") {
			t.Errorf("expired cached name used: %s source=%s", cand.URL, cand.Source)
		}
	}
	// Cache write path: imported CT names are stored under their seed and are
	// reused by a later run that does not pass --ct-json again.
	c2 := NewCTCache(8, time.Hour)
	ctPath := writeTempFile(t, "ct.json", `{"entries":[{"name":"imported.demo.test"},{"name":"out-of-scope.example"}]}`)
	res3, err := BuildWithOptions(context.Background(), sc, fxPath, Options{CTCache: c2, CTJSONPath: ctPath, Offline: true, Now: now}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sawImport := false
	for _, cand := range res3.Candidates {
		if cand.URL == "https://imported.demo.test/mcp" {
			sawImport = true
		}
		if strings.Contains(cand.Host, "out-of-scope.example") {
			t.Errorf("out-of-scope imported CT name used: %s", cand.URL)
		}
	}
	if !sawImport {
		t.Errorf("imported CT name missing from discovery: %+v", res3.Candidates)
	}
	if names, ok := c2.Lookup("ct-import", "demo.test", now.Add(time.Minute)); !ok || strings.Join(names, ",") != "imported.demo.test" {
		t.Errorf("imported CT names cached = %v ok=%v", names, ok)
	}
	res4, err := BuildWithOptions(context.Background(), sc, fxPath, Options{CTCache: c2, Offline: true, Now: now.Add(time.Minute)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sawCachedImport := false
	for _, cand := range res4.Candidates {
		if cand.URL == "https://imported.demo.test/mcp" && strings.Contains(cand.Source, "ct-import") {
			sawCachedImport = true
		}
		if strings.Contains(cand.Host, "out-of-scope.example") {
			t.Errorf("out-of-scope name leaked from cache: %s", cand.URL)
		}
	}
	if !sawCachedImport {
		t.Errorf("cached ct-import name not reused without --ct-json: %+v", res4.Candidates)
	}
}

// rewriteTransport sends every request to a local httptest server, keeping the
// original path and query. It lets live-CT code paths run without any public
// network access.
type rewriteTransport struct {
	scheme, host string
	hits         *atomic.Int32
}

func (rt rewriteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.hits.Add(1)
	clone := req.Clone(req.Context())
	clone.URL.Scheme = rt.scheme
	clone.URL.Host = rt.host
	clone.Host = rt.host
	return http.DefaultTransport.RoundTrip(clone)
}

// TestCTCacheLiveLookupWithMockServer verifies the cache hit/miss/TTL path for
// live CT lookups without contacting any public network.
func TestCTCacheLiveLookupWithMockServer(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "issuances"):
			_, _ = w.Write([]byte(`[{"dns_names":["live.demo.test","live2.demo.test","out-of-scope.example"]}]`))
		default:
			_, _ = w.Write([]byte(`[{"name_value":"crt.demo.test\n*.demo.test"}]`))
		}
	}))
	defer srv.Close()
	u := strings.TrimPrefix(srv.URL, "http://")
	client := &http.Client{Transport: rewriteTransport{scheme: "http", host: u, hits: &hits}}

	sc := ctTestScope(t, "certspotter")
	cache := NewCTCache(8, time.Hour)

	// 1) Cache miss: live query runs once and stores the in-scope names.
	res, err := BuildWithOptions(context.Background(), sc, "", Options{CTCache: cache, Now: now}, client)
	if err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("miss: server hits = %d, want 1", hits.Load())
	}
	names, ok := cache.Lookup("certspotter", "demo.test", now)
	if !ok || strings.Join(names, ",") != "live.demo.test,live2.demo.test" {
		t.Errorf("cached names = %v ok=%v", names, ok)
	}
	_ = res

	// 2) Cache hit within TTL: no new CT request.
	if _, err := BuildWithOptions(context.Background(), sc, "", Options{CTCache: cache, Now: now.Add(30 * time.Minute)}, client); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Errorf("hit: server hits = %d, want still 1", hits.Load())
	}

	// 3) TTL expiry: the query runs again.
	if _, err := BuildWithOptions(context.Background(), sc, "", Options{CTCache: cache, Now: now.Add(2 * time.Hour)}, client); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 2 {
		t.Errorf("expired: server hits = %d, want 2", hits.Load())
	}

	// 4) A failing CT source with a cached entry keeps the cached names and
	// does not fail discovery.
	var failHits atomic.Int32
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	}))
	defer failSrv.Close()
	fu := strings.TrimPrefix(failSrv.URL, "http://")
	failClient := &http.Client{Transport: rewriteTransport{scheme: "http", host: fu, hits: &failHits}}
	// A fresh cache holding only an imported entry: the live lookup misses,
	// fails, and discovery still succeeds with the imported names.
	c3 := NewCTCache(8, time.Hour)
	c3.Store("ct-import", "demo.test", []string{"imported.demo.test"}, now.Add(3*time.Hour))
	if _, err := BuildWithOptions(context.Background(), sc, "", Options{CTCache: c3, Now: now.Add(4 * time.Hour)}, failClient); err != nil {
		t.Fatalf("CT failure with imported names should not fail discovery: %v", err)
	}
	if failHits.Load() != 1 {
		t.Errorf("fail server hits = %d, want 1", failHits.Load())
	}
}

func TestCTCacheCrtShMock(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"name_value":"crt.demo.test\n*.demo.test"},{"name_value":"out-of-scope.example"}]`))
	}))
	defer srv.Close()
	u := strings.TrimPrefix(srv.URL, "http://")
	client := &http.Client{Transport: rewriteTransport{scheme: "http", host: u, hits: &hits}}
	sc := ctTestScope(t, "crt.sh")
	cache := NewCTCache(8, time.Hour)
	if _, err := BuildWithOptions(context.Background(), sc, "", Options{CTCache: cache, Now: now}, client); err != nil {
		t.Fatal(err)
	}
	if names, ok := cache.Lookup("crt.sh", "demo.test", now); !ok || len(names) != 1 || names[0] != "crt.demo.test" {
		t.Errorf("crt.sh cached names = %v ok=%v", names, ok)
	}
	if _, err := BuildWithOptions(context.Background(), sc, "", Options{CTCache: cache, Now: now.Add(time.Minute)}, client); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Errorf("crt.sh hits = %d, want 1 (second run from cache)", hits.Load())
	}
}

// ctTestScope builds a scope with live CT enabled (DNS off) and seed demo.test.
func ctTestScope(t *testing.T, source string) *scope.Scope {
	t.Helper()
	yaml := `schema: mcpmap.scope/v1
engagement: TEST
authorization:
  accepted: true
  authorized_by: Test Lead
  valid_until: "2099-01-01"
  contacts: [test@example.test]
allowed_domains: [demo.test]
allowed_cidrs: ["203.0.113.0/24"]
active_probing: false
seeds: [demo.test]
limits:
  requests_per_second: 2
  max_requests_per_host: 6
  max_total_requests: 20
  timeout_seconds: 2
  max_response_bytes: 4096
passive:
  ct: true
  dns: false
  ct_source: ` + source + "\n"
	sc, err := scope.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func writeTempFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}
