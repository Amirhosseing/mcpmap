package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Amirhosseing/mcpmap/internal/discover"
	"github.com/Amirhosseing/mcpmap/internal/importer"
	"github.com/Amirhosseing/mcpmap/internal/inventory"
	"github.com/Amirhosseing/mcpmap/internal/scope"
)

// importCandidate is one candidate produced from an offline export.
type importCandidate struct {
	URL    string   `json:"url"`
	Host   string   `json:"host"`
	IPs    []string `json:"ips,omitempty"`
	Scheme string   `json:"scheme"`
	Port   int      `json:"port"`
	Path   string   `json:"path"`
	Kind   string   `json:"kind"`
	Source string   `json:"source"`
}

// importReport is the JSON document emitted by `mcpmap import --out json`.
type importReport struct {
	Schema       string            `json:"schema"`
	GeneratedAt  string            `json:"generated_at"`
	Engagement   string            `json:"engagement,omitempty"`
	ScopeChecked bool              `json:"scope_checked"`
	Sources      []string          `json:"sources"`
	Records      int               `json:"records"`
	Skipped      int               `json:"skipped_out_of_scope"`
	Candidates   []importCandidate `json:"candidates"`
	Warnings     []string          `json:"warnings,omitempty"`
}

func cmdImport(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("import", stderr)
	scopePath := fs.String("scope", "", "authorization scope YAML/JSON; when set, imported hosts are filtered through it")
	shodanPath := fs.String("shodan", "", "offline Shodan export JSON file")
	censysPath := fs.String("censys", "", "offline Censys export JSON file")
	ctJSONPath := fs.String("ct-json", "", "offline certificate-transparency JSON file")
	ctCachePath := fs.String("ct-cache", "", "bounded TTL JSON cache updated with --ct-json names (requires --scope)")
	ctCacheTTL := fs.Duration("ct-cache-ttl", discover.DefaultCTCacheTTL, "lifetime of --ct-cache entries")
	ctCacheMax := fs.Int("ct-cache-max", discover.DefaultCTCacheMaxEntries, "maximum entries kept in --ct-cache")
	outFmt := fs.String("out", "text", "output format: text, json")
	output := fs.String("output", "", "write output to file")
	fs.StringVar(output, "o", "", "write output to file (alias)")
	nowFlag := fs.String("now", "", "fixed RFC3339 timestamp for generated_at")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap import [--shodan FILE] [--censys FILE] [--ct-json FILE] [--scope scope.yaml] [flags]")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) > 0 {
		return fail(stderr, fmt.Errorf("import takes no positional arguments (got %q); use --shodan/--censys/--ct-json", positional[0]))
	}
	shodan, censys, ctJSON := strings.TrimSpace(*shodanPath), strings.TrimSpace(*censysPath), strings.TrimSpace(*ctJSONPath)
	if shodan == "" && censys == "" && ctJSON == "" {
		fs.Usage()
		return fail(stderr, fmt.Errorf("at least one of --shodan, --censys or --ct-json is required"))
	}
	switch strings.ToLower(strings.TrimSpace(*outFmt)) {
	case "text", "json":
	default:
		return fail(stderr, fmt.Errorf("invalid --out %q (want text or json)", *outFmt))
	}
	now := time.Now().UTC()
	if strings.TrimSpace(*nowFlag) != "" {
		t, err := time.Parse(time.RFC3339, *nowFlag)
		if err != nil {
			return fail(stderr, fmt.Errorf("invalid --now %q: %w", *nowFlag, err))
		}
		now = t.UTC()
	}
	var sc *scope.Scope
	if p := strings.TrimSpace(*scopePath); p != "" {
		loaded, err := scope.Load(p)
		if err != nil {
			return fail(stderr, err)
		}
		sc = loaded
	}
	rep := importReport{Schema: "mcpmap.import/v1", GeneratedAt: now.Format(time.RFC3339), ScopeChecked: sc != nil, Sources: []string{}, Candidates: []importCandidate{}}
	if sc != nil {
		rep.Engagement = sc.Engagement
	}

	// Collect raw imported services per source. Imports are strictly offline:
	// importer.ReadExport only reads bounded local files.
	var services []importer.Service
	for _, in := range []struct{ path, format string }{{shodan, importer.SourceShodan}, {censys, importer.SourceCensys}} {
		if in.path == "" {
			continue
		}
		res, err := importer.ReadExport(in.path, in.format)
		if err != nil {
			return fail(stderr, fmt.Errorf("%s import: %w", in.format, err))
		}
		rep.Sources = append(rep.Sources, in.format)
		rep.Records += res.Records
		rep.Warnings = append(rep.Warnings, res.Warnings...)
		services = append(services, res.Services...)
	}
	if ctJSON != "" {
		res, err := importer.ReadExport(ctJSON, "ct")
		if err != nil {
			return fail(stderr, fmt.Errorf("ct-json import: %w", err))
		}
		rep.Sources = append(rep.Sources, "ct-json")
		rep.Records += res.Records
		rep.Warnings = append(rep.Warnings, res.Warnings...)
		// CT names are discovered via a synthetic fixture-free discovery pass
		// using the offline options so caching/merging logic stays in one place.
		ctNames := make([]string, 0, len(res.Services))
		for _, s := range res.Services {
			ctNames = append(ctNames, s.Host)
		}
		if len(ctNames) > 0 {
			if sc == nil {
				for _, n := range ctNames {
					rep.Candidates = append(rep.Candidates, importCandidate{URL: "https://" + n + "/", Host: n, Scheme: "https", Port: 443, Path: "/", Kind: "auto", Source: "ct-import"})
				}
			} else {
				var cache *discover.CTCache
				if p := strings.TrimSpace(*ctCachePath); p != "" {
					if *ctCacheMax <= 0 || *ctCacheMax > discover.MaxCTCacheEntries {
						return fail(stderr, fmt.Errorf("invalid --ct-cache-max %d (want 1..%d)", *ctCacheMax, discover.MaxCTCacheEntries))
					}
					if *ctCacheTTL <= 0 {
						return fail(stderr, fmt.Errorf("invalid --ct-cache-ttl %s (want > 0)", *ctCacheTTL))
					}
					cache, err = discover.LoadCTCache(p, *ctCacheMax, *ctCacheTTL)
					if err != nil {
						return fail(stderr, fmt.Errorf("ct cache: %w", err))
					}
					rep.Warnings = append(rep.Warnings, cache.Warnings()...)
				}
				// Offline discovery pass: no fixture, offline mode on, so only
				// seeds + explicit endpoints + --ct-json names are produced.
				disc, derr := discover.BuildWithOptions(context.Background(), sc, "", discover.Options{
					CTCache: cache, CTJSONPath: ctJSON, Offline: true, Now: now,
				}, nil)
				if derr != nil {
					return fail(stderr, fmt.Errorf("ct-json import: %w", derr))
				}
				rep.Warnings = append(rep.Warnings, disc.Warnings...)
				if cache != nil {
					if serr := cache.Save(); serr != nil {
						rep.Warnings = append(rep.Warnings, fmt.Sprintf("ct cache %s not saved: %v", *ctCachePath, serr))
					}
				}
				// Report every in-scope imported CT name as a candidate, whether
				// or not it resolved (discovery only lists resolved hosts).
				for _, n := range ctNames {
					if sc.HostAllowed(n) != nil {
						rep.Skipped++
						continue
					}
					rep.Candidates = append(rep.Candidates, importCandidate{URL: "https://" + n + "/", Host: n, Scheme: "https", Port: 443, Path: "/", Kind: "auto", Source: "ct-import"})
				}
			}
		}
	}

	// Service imports (Shodan/Censys): merge duplicates by URL, recording every
	// evidence source on the candidate.
	seen := map[string]int{}
	for _, svc := range services {
		source := svc.Source
		if source == "" {
			source = importer.SourceShodan
		}
		if sc != nil {
			if err := sc.HostAllowed(svc.Host); err != nil {
				rep.Skipped++
				continue
			}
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
		hostForURL := svc.Host
		if strings.Contains(hostForURL, ":") && !strings.HasPrefix(hostForURL, "[") {
			hostForURL = "[" + hostForURL + "]"
		}
		hostPort := hostForURL
		if (scheme == "https" && port != 443) || (scheme == "http" && port != 80) {
			hostPort = fmt.Sprintf("%s:%d", hostForURL, port)
		}
		u := scheme + "://" + hostPort + path
		kind := inferImportKind(path)
		if idx, ok := seen[u]; ok {
			cur := &rep.Candidates[idx]
			cur.Source = strings.Join(uniqueStringsSorted(append(strings.Split(cur.Source, "+"), source)), "+")
			cur.IPs = uniqueAppend(cur.IPs, svc.IPs...)
			continue
		}
		seen[u] = len(rep.Candidates)
		rep.Candidates = append(rep.Candidates, importCandidate{URL: u, Host: svc.Host, IPs: uniqueAppend(nil, svc.IPs...), Scheme: scheme, Port: port, Path: path, Kind: kind, Source: source})
	}
	sortImportCandidates(rep.Candidates)
	rep.Sources = uniqueStringsSorted(rep.Sources)
	if sc != nil && rep.Skipped > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d imported service(s) outside the authorized scope skipped", rep.Skipped))
	}

	var content string
	if strings.ToLower(strings.TrimSpace(*outFmt)) == "json" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		content = string(b) + "\n"
	} else {
		content = renderImportText(rep)
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

func inferImportKind(path string) string {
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

func uniqueAppend(in []string, extra ...string) []string {
	out := append([]string(nil), in...)
	for _, e := range extra {
		if e == "" {
			continue
		}
		found := false
		for _, x := range out {
			if x == e {
				found = true
				break
			}
		}
		if !found {
			out = append(out, e)
		}
	}
	return uniqueStringsSorted(out)
}

func uniqueStringsSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func sortImportCandidates(c []importCandidate) {
	for i := 1; i < len(c); i++ {
		for j := i; j > 0 && c[j].URL < c[j-1].URL; j-- {
			c[j], c[j-1] = c[j-1], c[j]
		}
	}
}

func renderImportText(rep importReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "MCPMap import (passive, offline)\n")
	fmt.Fprintf(&b, "Sources: %s   Records: %d   Candidates: %d   Skipped out of scope: %d\n", strings.Join(rep.Sources, ", "), rep.Records, len(rep.Candidates), rep.Skipped)
	if rep.ScopeChecked {
		fmt.Fprintf(&b, "Scope checked: yes (%s)\n", rep.Engagement)
	} else {
		fmt.Fprintf(&b, "Scope checked: no (pass --scope to filter through allowed_domains/allowed_cidrs)\n")
	}
	for _, w := range rep.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", w)
	}
	for _, c := range rep.Candidates {
		fmt.Fprintf(&b, "  %s  kind=%s source=%s\n", c.URL, c.Kind, c.Source)
	}
	return b.String()
}
