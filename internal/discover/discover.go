// Package discover performs passive-first candidate discovery for authorized
// MCP, A2A and OAuth metadata endpoints. It never sends traffic to targets;
// it only reads CT logs/DNS (or an offline fixture) and explicit scope entries.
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
}

// Result is passive discovery output.
type Result struct {
	Hosts      []Host      `json:"hosts"`
	Candidates []Candidate `json:"candidates"`
	Sources    []string    `json:"sources,omitempty"`
	Warnings   []string    `json:"warnings,omitempty"`
}

// Build performs passive discovery (fixture or CT/DNS) and candidate generation.
func Build(ctx context.Context, sc *scope.Scope, fixturePath string, now time.Time, client *http.Client) (Result, error) {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	if fixturePath != "" {
		return buildFromFixture(sc, fixturePath)
	}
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
	seeds := sc.Seeds
	if len(seeds) == 0 {
		seeds = sc.AllowedDomains
	}
	seenSeeds := map[string]bool{}
	for _, seed := range seeds {
		seed = strings.ToLower(strings.Trim(strings.TrimSuffix(strings.TrimSpace(seed), "."), "*."))
		if seed == "" || seenSeeds[seed] || !sc.DomainInScope(seed) {
			continue
		}
		seenSeeds[seed] = true
		addHost(seed, "seed", nil)
		if sc.Passive.CT {
			names, err := fetchCT(ctx, client, sc.Passive.CTSource, seed)
			if err != nil {
				// CT sources can be rate-limited/unavailable; keep going with seeds.
				if len(names) == 0 {
					continue
				}
			}
			for _, n := range names {
				addHost(n, "ct", nil)
			}
		}
	}
	// DNS resolution for discovered hostnames.
	var names []string
	for n := range hosts {
		names = append(names, n)
	}
	sort.Strings(names)
	if sc.Passive.DNS {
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
	res := Result{Hosts: hostList}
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
		ips := resolveForCandidate(ctx, sc, host, nil)
		res.Candidates = append(res.Candidates, Candidate{
			URL: canonicalURL(scheme, host, portOf(u), path), Host: host, IPs: ips,
			Scheme: scheme, Port: portOf(u), Path: path, Kind: inferKind(path, ep.Kind), Source: "explicit",
		})
	}
	res.Candidates = dedupeCandidates(res.Candidates)
	res.Sources = uniqueStrings(append(res.Sources, "passive:"+sc.Passive.CTSource))
	return res, nil
}

func buildFromFixture(sc *scope.Scope, fixturePath string) (Result, error) {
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
		res.Candidates = append(res.Candidates, candidatesForHost(h.Name, h.IPs, "https", "fixture")...)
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

func resolveForCandidate(ctx context.Context, sc *scope.Scope, host string, resolved map[string][]string) []string {
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}
	}
	if resolved != nil {
		if ips := resolved[host]; len(ips) > 0 {
			return uniqueStrings(ips)
		}
	}
	if !sc.Passive.DNS {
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
	return a + "+" + b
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

func dedupeCandidates(in []Candidate) []Candidate {
	sort.SliceStable(in, func(i, j int) bool {
		if in[i].URL != in[j].URL {
			return in[i].URL < in[j].URL
		}
		return in[i].Source < in[j].Source
	})
	seen := map[string]bool{}
	var out []Candidate
	for _, c := range in {
		if seen[c.URL] {
			continue
		}
		seen[c.URL] = true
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
