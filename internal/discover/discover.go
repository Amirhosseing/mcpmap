// Package discover performs passive-first candidate discovery for authorized
// MCP, A2A and OAuth metadata endpoints. It never sends traffic to targets;
// it only reads CT logs/DNS (or an offline fixture/import file) and explicit
// scope entries.
package discover

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Amirhosseing/mcpmap/internal/importer"
	"github.com/Amirhosseing/mcpmap/internal/inventory"
	"github.com/Amirhosseing/mcpmap/internal/scope"
	"github.com/Amirhosseing/mcpmap/internal/version"
)

// Fixture is an offline passive-discovery snapshot for deterministic planning/tests.
type Fixture struct {
	Certificates []FixtureCert       `json:"certificates"`
	Resolved     map[string][]string `json:"resolved"`
	Hostnames    []string            `json:"hostnames"`
}

type FixtureCert struct {
	Domain    string `json:"domain"`
	Issuer    string `json:"issuer,omitempty"`
	NotBefore string `json:"not_before,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
}

// Host is a discovered in-scope hostname/IP and its resolution evidence.
type Host struct {
	Name   string   `json:"name"`
	IPs    []string `json:"ips,omitempty"`
	Source string   `json:"source"`
}

// Candidate is a URL to consider for safe probing.
type Candidate struct {
	URL    string   `json:"url"`
	Host   string   `json:"host"`
	IPs    []string `json:"ips,omitempty"`
	Scheme string   `json:"scheme"`
	Port   int      `json:"port"`
	Path   string   `json:"path"`
	Kind   string   `json:"kind"`
	Source string   `json:"source"`
	// Sources lists every evidence label for the candidate (source split on
	// "+", plus import evidence merged when candidates dedupe by URL).
	Sources []string `json:"sources,omitempty"`
}

// Result is passive discovery output.
type Result struct {
	Hosts      []Host      `json:"hosts"`
	Candidates []Candidate `json:"candidates"`
	Sources    []string    `json:"sources,omitempty"`
	Warnings   []string    `json:"warnings,omitempty"`
}

// Options controls optional passive inputs for BuildWithOptions. Every input
// is offline: no network request is made for imported files.
type Options struct {
	// CTCache, when set, caches CT query results per (source, seed) with a TTL
	// and also supplies previously imported CT names.
	CTCache *CTCache
	// ShodanPath / CensysPath are offline Shodan / Censys export files.
	ShodanPath string
	CensysPath string
	// CTJSONPath is an offline certificate-transparency JSON export.
	CTJSONPath string
	// Offline disables live CT and DNS network calls even without a fixture.
	// Only seeds, explicit endpoints, imports and cached CT names are used.
	Offline bool
	// Now is the reference time for cache TTL decisions (defaults to time.Now).
	Now time.Time
}

// Build performs passive discovery (fixture or CT/DNS) and candidate generation.
func Build(ctx context.Context, sc *scope.Scope, fixturePath string, now time.Time, client *http.Client) (Result, error) {
	return BuildWithOptions(ctx, sc, fixturePath, Options{Now: now}, client)
}

// BuildWithOptions performs passive discovery with optional offline imports
// (Shodan, Censys, CT JSON) and a bounded TTL CT cache.
func BuildWithOptions(ctx context.Context, sc *scope.Scope, fixturePath string, opts Options, client *http.Client) (Result, error) {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	imports, err := loadImports(opts)
	if err != nil {
		return Result{}, err
	}
	var res Result
	if fixturePath != "" {
		res, err = buildFromFixture(sc, fixturePath, opts, imports, now)
	} else {
		res, err = buildLive(ctx, sc, client, opts, imports, now)
	}
	if err != nil {
		return Result{}, err
	}
	res.Warnings = append(res.Warnings, imports.warnings...)
	res.Candidates, res.Warnings = addImportedCandidates(sc, res.Candidates, res.Warnings, imports)
	res.Hosts, res.Candidates = mergeImportedHosts(sc, res.Hosts, res.Candidates, imports)
	res.Candidates = dedupeCandidates(res.Candidates)
	res.Sources = uniqueStrings(append(res.Sources, imports.sourceLabels()...))
	return res, nil
}

// ---------- offline imports ----------

type importBundle struct {
	shodan   importer.Result
	censys   importer.Result
	ct       importer.Result
	ctNames  []string // in-scope CT names (validated later against the scope)
	warnings []string
	// ctBySeed maps a seed domain to the imported CT names under it.
	ctBySeed map[string][]string
}

func (b importBundle) hasShodan() bool { return b.shodan.Source != "" }
func (b importBundle) hasCensys() bool { return b.censys.Source != "" }
func (b importBundle) hasCT() bool     { return b.ct.Source != "" }

func (b importBundle) sourceLabels() []string {
	var out []string
	if b.hasShodan() {
		out = append(out, "import:"+importer.SourceShodan)
	}
	if b.hasCensys() {
		out = append(out, "import:"+importer.SourceCensys)
	}
	if b.hasCT() {
		out = append(out, "import:ct-json")
	}
	return out
}

func (b importBundle) services() []importer.Service {
	var out []importer.Service
	out = append(out, b.shodan.Services...)
	out = append(out, b.censys.Services...)
	return out
}

func loadImports(opts Options) (importBundle, error) {
	b := importBundle{ctBySeed: map[string][]string{}}
	if strings.TrimSpace(opts.ShodanPath) != "" {
		r, err := importer.ReadExport(opts.ShodanPath, importer.SourceShodan)
		if err != nil {
			return b, fmt.Errorf("shodan import: %w", err)
		}
		b.shodan = r
		b.warnings = append(b.warnings, r.Warnings...)
	}
	if strings.TrimSpace(opts.CensysPath) != "" {
		r, err := importer.ReadExport(opts.CensysPath, importer.SourceCensys)
		if err != nil {
			return b, fmt.Errorf("censys import: %w", err)
		}
		b.censys = r
		b.warnings = append(b.warnings, r.Warnings...)
	}
	if strings.TrimSpace(opts.CTJSONPath) != "" {
		r, err := importer.ReadExport(opts.CTJSONPath, "ct")
		if err != nil {
			return b, fmt.Errorf("ct-json import: %w", err)
		}
		b.ct = r
		b.warnings = append(b.warnings, r.Warnings...)
		for _, s := range r.Services {
			b.ctNames = append(b.ctNames, s.Host)
		}
		b.ctNames = uniqueStrings(b.ctNames)
	}
	return b, nil
}

// scopeSeeds returns the seed domains used for CT lookups (seeds, or allowed
// domains when no seeds are configured), normalized and de-duplicated.
func scopeSeeds(sc *scope.Scope) []string {
	seeds := sc.Seeds
	if len(seeds) == 0 {
		seeds = sc.AllowedDomains
	}
	var out []string
	seen := map[string]bool{}
	for _, seed := range seeds {
		seed = strings.ToLower(strings.Trim(strings.TrimSuffix(strings.TrimSpace(seed), "."), "*."))
		if seed == "" || seen[seed] || !sc.DomainInScope(seed) {
			continue
		}
		seen[seed] = true
		out = append(out, seed)
	}
	return out
}

// namesUnderSeed returns the imported CT names equal to or below seed.
func namesUnderSeed(names []string, seed string) []string {
	var out []string
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == seed || strings.HasSuffix(n, "."+seed) {
			out = append(out, n)
		}
	}
	return uniqueStrings(out)
}

// ctNamesForSeed resolves CT names for one seed. Order of precedence:
//  1. explicit --ct-json import for this seed (and stored in the cache);
//  2. cached live CT result (cache hit) when the cache is present;
//  3. live CT query (cache miss), stored in the cache on success;
//  4. previously cached --ct-json names for this seed (even if the file is not
//     supplied again), unless fresh live names were obtained.
//
// In fixture mode (offline) only steps 1 and 4 run: no network calls are made.
func ctNamesForSeed(ctx context.Context, client *http.Client, sc *scope.Scope, seed string, cache *CTCache, imported importBundle, now time.Time, offline bool) (names []string, fromCache bool, fromImport bool, err error) {
	if len(imported.ctBySeed[seed]) > 0 {
		names = append(names, imported.ctBySeed[seed]...)
		fromImport = true
	}
	if cache != nil {
		if cached, ok := cache.Lookup("ct-import", seed, now); ok && len(imported.ctBySeed[seed]) == 0 {
			names = append(names, cached...)
			fromImport = true
		}
	}
	if offline {
		return uniqueStrings(names), false, fromImport, nil
	}
	source := sc.Passive.CTSource
	if cache != nil {
		if cached, ok := cache.Lookup(source, seed, now); ok {
			return uniqueStrings(append(names, cached...)), true, fromImport, nil
		}
	}
	live, lerr := fetchCT(ctx, client, source, seed)
	if lerr != nil {
		if len(names) > 0 {
			// Keep imported/cached names when the CT API is unavailable.
			return uniqueStrings(names), false, fromImport, nil
		}
		return nil, false, fromImport, lerr
	}
	// Keep only names at or below the queried seed: anything else is outside
	// the scope boundary the seed represents and is not cached or used.
	live = namesUnderSeed(live, seed)
	if cache != nil {
		cache.Store(source, seed, live, now)
	}
	return uniqueStrings(append(names, live...)), false, fromImport, nil
}

// ---------- live discovery ----------

func buildLive(ctx context.Context, sc *scope.Scope, client *http.Client, opts Options, imports importBundle, now time.Time) (Result, error) {
	hosts := map[string]*Host{}
	addHost := func(name, source string, ips []string) {
		name = strings.ToLower(strings.Trim(strings.TrimSuffix(strings.TrimSpace(name), "."), "[]"))
		if name == "" || strings.Contains(name, "*") {
			return
		}
		if err := sc.HostAllowed(name); err != nil {
			return
		}
		if existing, ok := hosts[name]; ok {
			existing.Source = mergeSource(existing.Source, source)
			existing.IPs = uniqueStrings(append(existing.IPs, ips...))
			return
		}
		hosts[name] = &Host{Name: name, Source: source, IPs: uniqueStrings(ips)}
	}
	var res Result
	// Imported CT names are matched to seeds below; names outside every seed
	// are still in scope when allowed_domains permits them.
	seeds := scopeSeeds(sc)
	ctMatched := map[string]bool{}
	for _, seed := range seeds {
		imports.ctBySeed[seed] = namesUnderSeed(imports.ctNames, seed)
		for _, n := range imports.ctBySeed[seed] {
			ctMatched[n] = true
		}
	}
	if opts.CTCache != nil {
		for _, seed := range seeds {
			// Imported CT names are cached under every seed they belong to, so
			// later runs (fixture or live) reuse them without --ct-json.
			if fresh := imports.ctBySeed[seed]; len(fresh) > 0 {
				opts.CTCache.Store("ct-import", seed, fresh, now)
			}
			if cached, ok := opts.CTCache.Lookup("ct-import", seed, now); ok {
				for _, n := range cached {
					if !ctMatched[n] {
						imports.ctBySeed[seed] = append(imports.ctBySeed[seed], n)
						ctMatched[n] = true
					}
				}
				imports.ctBySeed[seed] = uniqueStrings(imports.ctBySeed[seed])
			}
		}
	}
	for _, seed := range seeds {
		addHost(seed, "seed", nil)
		if sc.Passive.CT && !opts.Offline {
			names, fromCache, fromImport, err := ctNamesForSeed(ctx, client, sc, seed, opts.CTCache, imports, now, false)
			if err != nil {
				// CT sources can be rate-limited/unavailable; keep going with seeds.
				if len(names) == 0 {
					res.Warnings = append(res.Warnings, fmt.Sprintf("ct lookup for %s failed: %v", seed, err))
					continue
				}
			}
			for _, n := range names {
				switch {
				case fromImport && fromCache:
					addHost(n, "ct-import+cached", nil)
				case fromImport:
					addHost(n, "ct-import", nil)
				case fromCache:
					addHost(n, "ct-cached", nil)
				default:
					addHost(n, "ct", nil)
				}
			}
		} else if len(imports.ctBySeed[seed]) > 0 {
			for _, n := range imports.ctBySeed[seed] {
				addHost(n, "ct-import", nil)
			}
		}
	}
	// Cached live CT results are reused offline when no live query is allowed,
	// so a previously populated cache keeps working in offline mode.
	if (opts.Offline || !sc.Passive.CT) && opts.CTCache != nil {
		for _, seed := range seeds {
			if cached, ok := opts.CTCache.Lookup(sc.Passive.CTSource, seed, now); ok {
				for _, n := range cached {
					addHost(n, "ct-cached", nil)
				}
			}
		}
	}
	// CT names that did not match any seed (for example when seeds are a
	// subset of allowed_domains) are still added when CT is enabled.
	if sc.Passive.CT && len(imports.ctNames) > 0 {
		for _, n := range imports.ctNames {
			if !ctMatched[n] {
				addHost(n, "ct-import", nil)
			}
		}
	}
	// DNS resolution for discovered hostnames.
	var names []string
	for n := range hosts {
		names = append(names, n)
	}
	sort.Strings(names)
	if sc.Passive.DNS && !opts.Offline {
		for _, name := range names {
			h := hosts[name]
			if len(h.IPs) > 0 {
				continue
			}
			resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			ips, err := net.DefaultResolver.LookupHost(resolveCtx, name)
			cancel()
			if err == nil {
				h.IPs = uniqueStrings(ips)
			}
		}
	}
	// Only hosts that resolve are candidates; seed host plus CT names otherwise
	// would mostly generate dead-end probes.
	var hostList []Host
	for _, name := range names {
		h := hosts[name]
		if len(h.IPs) == 0 {
			continue
		}
		hostList = append(hostList, *h)
	}
	// Explicit endpoints are always candidates (even if name resolution is unavailable).
	res.Hosts = hostList
	for _, h := range hostList {
		res.Candidates = append(res.Candidates, candidatesForHost(h.Name, h.IPs, "https", h.Source)...)
	}
	for _, ep := range sc.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil {
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		host := strings.ToLower(u.Hostname())
		path := u.EscapedPath()
		if path == "" {
			path = "/"
		}
		ips := resolveForCandidate(ctx, sc, host, nil, opts.Offline)
		res.Candidates = append(res.Candidates, Candidate{
			URL: canonicalURL(scheme, host, portOf(u), path), Host: host, IPs: ips,
			Scheme: scheme, Port: portOf(u), Path: path, Kind: inferKind(path, ep.Kind), Source: "explicit",
		})
	}
	res.Candidates = dedupeCandidates(res.Candidates)
	if opts.Offline {
		res.Sources = uniqueStrings(append(res.Sources, "passive:offline"))
	} else {
		res.Sources = uniqueStrings(append(res.Sources, "passive:"+sc.Passive.CTSource))
	}
	return res, nil
}

// ---------- fixture discovery ----------

func buildFromFixture(sc *scope.Scope, fixturePath string, opts Options, imports importBundle, now time.Time) (Result, error) {
	data, err := os.ReadFile(fixturePath)
	if err != nil {
		return Result{}, err
	}
	var fx Fixture
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fx); err != nil {
		return Result{}, fmt.Errorf("parse passive fixture: %w", err)
	}
	hosts := map[string]*Host{}
	add := func(name, source string, ips []string) {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if name == "" || strings.Contains(name, "*") {
			return
		}
		if err := sc.HostAllowed(name); err != nil {
			return
		}
		if h, ok := hosts[name]; ok {
			h.Source = mergeSource(h.Source, source)
			h.IPs = uniqueStrings(append(h.IPs, ips...))
			return
		}
		hosts[name] = &Host{Name: name, Source: source, IPs: uniqueStrings(ips)}
	}
	for _, cert := range fx.Certificates {
		add(cert.Domain, "ct", nil)
	}
	for h, ips := range fx.Resolved {
		add(h, "fixture", ips)
	}
	for _, h := range fx.Hostnames {
		add(h, "fixture", nil)
	}
	// Offline CT import (--ct-json) and cached CT names for seeds, merged into
	// the same candidate pipeline. No network calls are made here.
	seeds := scopeSeeds(sc)
	for _, seed := range seeds {
		imports.ctBySeed[seed] = namesUnderSeed(imports.ctNames, seed)
	}
	matched := map[string]bool{}
	for _, seed := range seeds {
		if len(imports.ctBySeed[seed]) > 0 {
			for _, n := range imports.ctBySeed[seed] {
				add(n, "ct-import", nil)
				matched[n] = true
			}
		}
		if opts.CTCache != nil {
			if cached, ok := opts.CTCache.Lookup("ct-import", seed, now); ok {
				for _, n := range cached {
					add(n, "ct-import", nil)
				}
			}
			// Live CT results cached by an earlier online run are reused offline.
			if cached, ok := opts.CTCache.Lookup(sc.Passive.CTSource, seed, now); ok {
				for _, n := range cached {
					add(n, "ct-cached", nil)
				}
			}
		}
	}
	for _, n := range imports.ctNames {
		if !matched[n] {
			add(n, "ct-import", nil)
		}
	}
	// Cache the imported CT names under every seed they belong to.
	if opts.CTCache != nil {
		for _, seed := range seeds {
			if names := imports.ctBySeed[seed]; len(names) > 0 {
				opts.CTCache.Store("ct-import", seed, names, now)
			}
		}
	}
	var names []string
	for n := range hosts {
		names = append(names, n)
	}
	sort.Strings(names)
	var res Result
	for _, name := range names {
		h := hosts[name]
		if len(h.IPs) == 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("fixture host %s has no resolved IPs; skipped", name))
			continue
		}
		res.Hosts = append(res.Hosts, *h)
		res.Candidates = append(res.Candidates, candidatesForHost(h.Name, h.IPs, "https", h.Source)...)
	}
	for _, ep := range sc.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil {
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		host := strings.ToLower(u.Hostname())
		path := u.EscapedPath()
		if path == "" {
			path = "/"
		}
		ips := fx.Resolved[host]
		if len(ips) == 0 && net.ParseIP(host) != nil {
			ips = []string{host}
		}
		res.Candidates = append(res.Candidates, Candidate{
			URL: canonicalURL(scheme, host, portOf(u), path), Host: host, IPs: uniqueStrings(ips),
			Scheme: scheme, Port: portOf(u), Path: path, Kind: inferKind(path, ep.Kind), Source: "explicit",
		})
	}
	res.Candidates = dedupeCandidates(res.Candidates)
	res.Sources = []string{"passive:fixture"}
	return res, nil
}

// ---------- imported service candidates ----------

// addImportedCandidates turns imported Shodan/Censys services into candidate
// assets. Every hostname/IP is filtered through the scope; out-of-scope
// services are skipped (with an aggregate warning) and never probed. Imported
// services are only candidates: they are never resolved via DNS here, and they
// are only contacted in active mode when the scope allows them.
func addImportedCandidates(sc *scope.Scope, candidates []Candidate, warnings []string, imports importBundle) ([]Candidate, []string) {
	skipped := map[string]int{}
	for _, svc := range imports.services() {
		source := svc.Source
		if source == "" {
			source = importer.SourceShodan
		}
		if err := sc.HostAllowed(svc.Host); err != nil {
			skipped[source]++
			continue
		}
		scheme := svc.Scheme
		if scheme != "http" && scheme != "https" {
			scheme = "https"
		}
		port := svc.Port
		if port == 0 {
			port = 443
		}
		path := svc.Path
		if path == "" {
			path = "/"
		}
		kind := inferKind(path, "")
		candidates = append(candidates, Candidate{
			URL: canonicalURL(scheme, svc.Host, port, path), Host: svc.Host, IPs: uniqueStrings(svc.IPs),
			Scheme: scheme, Port: port, Path: path, Kind: kind, Source: source,
		})
	}
	// Record every import source that reported each imported origin
	// (scheme://host:port) as extra evidence, so candidates on that origin keep
	// all of them in sources[] even when the imports disagree on the path.
	evidence := map[string][]string{}
	for _, svc := range imports.services() {
		source := svc.Source
		if source == "" {
			source = importer.SourceShodan
		}
		scheme := svc.Scheme
		if scheme != "http" && scheme != "https" {
			scheme = "https"
		}
		port := svc.Port
		if port == 0 {
			port = 443
		}
		origin := canonicalURL(scheme, svc.Host, port, "/")
		evidence[origin] = uniqueStrings(append(evidence[origin], source))
	}
	for i := range candidates {
		origin := canonicalURL(candidates[i].Scheme, candidates[i].Host, candidates[i].Port, "/")
		if extra := evidence[origin]; len(extra) > 0 {
			candidates[i].Sources = append(append([]string(nil), candidates[i].Sources...), extra...)
			candidates[i].Sources = uniqueStrings(candidates[i].Sources)
		}
	}
	for _, src := range []string{importer.SourceShodan, importer.SourceCensys} {
		if n := skipped[src]; n > 0 {
			warnings = append(warnings, fmt.Sprintf("%s import: %d service(s) outside the authorized scope skipped", src, n))
		}
	}
	return candidates, warnings
}

// mergeImportedHosts records imported hostnames in the host list when they are
// in scope and already present as candidates (or adds a host entry with the
// imported IP evidence). Hosts already discovered keep their IPs and merge
// their source labels.
func mergeImportedHosts(sc *scope.Scope, hosts []Host, candidates []Candidate, imports importBundle) ([]Host, []Candidate) {
	byName := map[string]int{}
	for i, h := range hosts {
		byName[h.Name] = i
	}
	for _, svc := range imports.services() {
		source := svc.Source
		if source == "" {
			source = importer.SourceShodan
		}
		if err := sc.HostAllowed(svc.Host); err != nil {
			continue
		}
		if idx, ok := byName[svc.Host]; ok {
			hosts[idx].Source = mergeSource(hosts[idx].Source, source)
			hosts[idx].IPs = uniqueStrings(append(hosts[idx].IPs, svc.IPs...))
			continue
		}
		byName[svc.Host] = len(hosts)
		hosts = append(hosts, Host{Name: svc.Host, Source: source, IPs: uniqueStrings(append([]string(nil), svc.IPs...))})
	}
	sort.SliceStable(hosts, func(i, j int) bool { return hosts[i].Name < hosts[j].Name })
	return hosts, candidates
}

func candidatesForHost(host string, ips []string, scheme, source string) []Candidate {
	paths := []struct{ path, kind string }{
		{"/mcp", inventory.KindMCP},
		{"/.well-known/oauth-protected-resource", inventory.KindOAuth},
		{"/.well-known/oauth-authorization-server", inventory.KindOAuth},
		{"/.well-known/agent-card.json", inventory.KindA2A},
		{"/.well-known/agent.json", inventory.KindA2A},
	}
	port := 443
	if scheme == "http" {
		port = 80
	}
	out := make([]Candidate, 0, len(paths))
	for _, p := range paths {
		out = append(out, Candidate{URL: canonicalURL(scheme, host, port, p.path), Host: host, IPs: ips, Scheme: scheme, Port: port, Path: p.path, Kind: p.kind, Source: source})
	}
	return out
}

func resolveForCandidate(ctx context.Context, sc *scope.Scope, host string, resolved map[string][]string, offline bool) []string {
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}
	}
	if resolved != nil {
		if ips := resolved[host]; len(ips) > 0 {
			return uniqueStrings(ips)
		}
	}
	if !sc.Passive.DNS || offline {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupHost(cctx, host)
	if err != nil {
		return nil
	}
	return uniqueStrings(ips)
}

// inferKind maps path/kind hints to an inventory kind.
func inferKind(path, hint string) string {
	h := strings.ToLower(strings.TrimSpace(hint))
	switch h {
	case "mcp", "model-context-protocol":
		return inventory.KindMCP
	case "a2a", "agent", "agent-card":
		return inventory.KindA2A
	case "oauth", "oauth_metadata", "oauth-metadata":
		return inventory.KindOAuth
	case "unknown":
		return inventory.KindUnknown
	}
	p := strings.ToLower(path)
	switch {
	case strings.Contains(p, "mcp") || strings.HasSuffix(p, "/sse") || strings.HasSuffix(p, "/messages"):
		return inventory.KindMCP
	case strings.Contains(p, "agent-card") || strings.HasSuffix(p, "/agent.json"):
		return inventory.KindA2A
	case strings.Contains(p, "oauth"):
		return inventory.KindOAuth
	default:
		return "auto"
	}
}

func portOf(u *url.URL) int {
	if p := u.Port(); p != "" {
		var n int
		_, _ = fmt.Sscanf(p, "%d", &n)
		return n
	}
	if strings.EqualFold(u.Scheme, "https") {
		return 443
	}
	return 80
}

func hostForURL(host string, port int) string {
	// Keep IPv6 literals bracketed.
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if (port == 443) || (port == 80) {
		return host
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func canonicalURL(scheme, host string, port int, path string) string {
	if path == "" {
		path = "/"
	}
	return scheme + "://" + hostForURL(host, port) + path
}

func mergeSource(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" || strings.Contains(a, b) {
		return a
	}
	parts := uniqueStrings(append(strings.Split(a, "+"), strings.Split(b, "+")...))
	// Keep "explicit" first for readability, otherwise lexical order.
	sort.SliceStable(parts, func(i, j int) bool {
		if parts[i] == "explicit" {
			return true
		}
		if parts[j] == "explicit" {
			return false
		}
		return parts[i] < parts[j]
	})
	return strings.Join(parts, "+")
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// dedupeCandidates merges candidates with the same URL: an explicit endpoint
// keeps its "explicit" source; otherwise sources and IPs are merged.
func dedupeCandidates(in []Candidate) []Candidate {
	sort.SliceStable(in, func(i, j int) bool {
		if in[i].URL != in[j].URL {
			return in[i].URL < in[j].URL
		}
		if (in[i].Source == "explicit") != (in[j].Source == "explicit") {
			return in[i].Source == "explicit"
		}
		return in[i].Source < in[j].Source
	})
	var out []Candidate
	index := map[string]int{}
	for _, c := range in {
		if idx, ok := index[c.URL]; ok {
			cur := &out[idx]
			if cur.Source != "explicit" && c.Source != "explicit" {
				cur.Source = mergeSource(cur.Source, c.Source)
			}
			cur.IPs = uniqueStrings(append(cur.IPs, c.IPs...))
			cur.Sources = uniqueStrings(append(append(append([]string(nil), cur.Sources...), c.Sources...), c.Source))
			if cur.Kind == "auto" && c.Kind != "auto" && c.Kind != "" {
				cur.Kind = c.Kind
			}
			continue
		}
		index[c.URL] = len(out)
		if c.Source != "" {
			c.Sources = uniqueStrings(append(append([]string(nil), c.Sources...), strings.Split(c.Source, "+")...))
		}
		out = append(out, c)
	}
	return out
}

// fetchCT queries the configured certificate transparency source.
func fetchCT(ctx context.Context, client *http.Client, source, domain string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	switch source {
	case "crt.sh":
		u := "https://crt.sh/?q=%25." + url.QueryEscape(domain) + "&output=json"
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		req.Header.Set("User-Agent", "MCPMap/"+version.Version+" (authorized security research)")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("crt.sh status %d", resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		if err != nil {
			return nil, err
		}
		var rows []struct {
			NameValue string `json:"name_value"`
		}
		if err := json.Unmarshal(body, &rows); err != nil {
			return nil, err
		}
		var out []string
		for _, row := range rows {
			for _, line := range strings.Split(row.NameValue, "\n") {
				if n := normalizeCTName(line); n != "" {
					out = append(out, n)
				}
			}
		}
		return uniqueStrings(out), nil
	default: // certspotter
		u := "https://api.certspotter.com/v1/issuances?domain=" + url.QueryEscape(domain) + "&include_subdomains=true&expand=dns_names"
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		req.Header.Set("User-Agent", "MCPMap/"+version.Version+" (authorized security research)")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("certspotter status %d", resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		if err != nil {
			return nil, err
		}
		var rows []struct {
			DNSNames []string `json:"dns_names"`
		}
		if err := json.Unmarshal(body, &rows); err != nil {
			return nil, err
		}
		var out []string
		for _, row := range rows {
			for _, n := range row.DNSNames {
				if name := normalizeCTName(n); name != "" {
					out = append(out, name)
				}
			}
		}
		return uniqueStrings(out), nil
	}
}

func normalizeCTName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || strings.Contains(name, "*") || strings.Contains(name, " ") {
		return ""
	}
	name = strings.TrimSuffix(name, ".")
	if name == "" || net.ParseIP(name) != nil {
		return ""
	}
	return name
}
