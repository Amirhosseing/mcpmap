// Command mcpmap performs authorized, passive-first discovery and safe,
// read-only, rate-limited fingerprinting of MCP, A2A and agent endpoints.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Amirhosseing/mcpmap/internal/discover"
	"github.com/Amirhosseing/mcpmap/internal/inventory"
	"github.com/Amirhosseing/mcpmap/internal/probe"
	"github.com/Amirhosseing/mcpmap/internal/report"
	"github.com/Amirhosseing/mcpmap/internal/risk"
	"github.com/Amirhosseing/mcpmap/internal/scope"
	"github.com/Amirhosseing/mcpmap/internal/selftest"
	"github.com/Amirhosseing/mcpmap/internal/version"
)

const (
	exitOK       = 0
	exitError    = 1
	exitFindings = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stdout)
		return exitOK
	}
	cmd := strings.ToLower(args[0])
	rest := args[1:]
	switch cmd {
	case "help", "--help", "-h":
		usage(stdout)
		return exitOK
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "mcpmap "+version.String())
		return exitOK
	case "scan":
		return cmdScan(rest, stdout, stderr)
	case "plan":
		return cmdScan(append([]string{"--plan-only"}, rest...), stdout, stderr)
	case "diff":
		return cmdDiff(rest, stdout, stderr)
	case "audit":
		return cmdAudit(rest, stdout, stderr)
	case "verify-audit":
		return cmdVerifyAudit(rest, stdout, stderr)
	case "keygen":
		return cmdKeygen(rest, stdout, stderr)
	case "sign":
		return cmdSign(rest, stdout, stderr)
	case "verify":
		return cmdVerify(rest, stdout, stderr)
	case "init-scope":
		return cmdInitScope(rest, stdout, stderr)
	case "import":
		return cmdImport(rest, stdout, stderr)
	case "workspace":
		return cmdWorkspace(rest, stdout, stderr)
	case "detections":
		return cmdDetections(rest, stdout, stderr)
	case "doctor":
		return cmdDoctor(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "mcpmap: unknown command %q\n\n", args[0])
		usage(stderr)
		return exitError
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `mcpmap — passive-first external attack surface discovery for MCP, A2A and agent endpoints

Safety model:
  * Requires a written scope file with authorization.accepted=true, contacts and expiry.
  * Passive-first: CT logs, DNS and candidate planning make NO requests to targets.
  * Active probes require BOTH active_probing: true in the scope AND --active on the CLI.
  * Every request is rate-limited, per-host/total budgeted, audited, and read-only.
  * Only MCP initialize/tools/list, agent-card/OAuth metadata GETs and TLS/HTML
    fingerprint GETs are implemented. There is NO tools/call, exploitation or auth bypass.

Usage:
  mcpmap <command> [flags] [arguments]

Commands:
  init-scope   Write a template scope.yaml to fill in and get authorized
  plan         Discover hosts and candidates without sending any probe traffic
  scan         Discover, optionally probe with --active, analyze and report
  import       Convert offline Shodan/Censys/CT JSON exports into passive candidates (no network)
  diff         Compare two saved inventory files
  workspace    Manage a multi-engagement workspace (init, add, list, diff)
  audit verify Verify the hash chain of an audit JSONL log (detects tampering/reordering/truncation)
  keygen       Generate an Ed25519 key pair for signing inventories/audit logs
  sign         Sign a file (inventory JSON or audit JSONL) into a detached <file>.sig
  verify       Verify a detached signature against a file and a pinned public key
  detections   List built-in ASM risk rules
  doctor       Run an offline end-to-end self-test using local dummy servers
  version      Print version information

Examples:
  mcpmap init-scope --output scope.yaml
  mcpmap plan --scope scope.yaml --passive-fixture passive.json --out html --output plan.html
  mcpmap plan --scope scope.yaml --shodan shodan.json --censys censys.json --out json
  mcpmap import --shodan shodan.json --censys censys.json --scope scope.yaml --out json
  mcpmap scan --scope scope.yaml --passive-fixture passive.json --active \
              --audit audit.jsonl --out json --output report.json --fail-on high
  mcpmap scan --scope scope.yaml --active --save-inventory inventory.json \
              --baseline previous-inventory.json --out html --output report.html
  mcpmap diff previous-inventory.json inventory.json
  mcpmap audit verify audit.jsonl --expect-head <hash>
  mcpmap diff --require-signature --public-key mcpmap-public.pem old.json new.json
  mcpmap workspace init ws && mcpmap workspace add ws --name ACME --scope scope.yaml
  mcpmap workspace list ws
  mcpmap workspace diff ws --from ACME --to BETA

Exit codes:
  0  success
  1  usage/runtime error, invalid/expired scope, or integrity/setup failure
  2  scan findings met the --fail-on threshold (default high)
`)
}

// ---------- helpers ----------

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func parseCommand(fs *flag.FlagSet, args []string) ([]string, int, error) {
	var flagArgs, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flagArgs = append(flagArgs, a)
			if strings.Contains(a, "=") {
				continue
			}
			name := strings.TrimLeft(a, "-")
			f := fs.Lookup(name)
			if f == nil {
				continue
			}
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, exitOK, err
		}
		return nil, exitError, err
	}
	return positional, -1, nil
}

func fail(stderr io.Writer, err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return exitOK
	}
	fmt.Fprintf(stderr, "mcpmap: %v\n", err)
	return exitError
}

func writeOutput(path, content string, stdout io.Writer) error {
	if path == "" || path == "-" {
		_, err := io.WriteString(stdout, content)
		return err
	}
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

func validFailOn(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "none", "critical", "high", "medium", "low":
		return true
	default:
		return false
	}
}

func renderReport(rep report.ScanReport, format string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "text":
		return report.RenderText(rep), nil
	case "json":
		return report.RenderJSON(rep)
	case "markdown", "md":
		return report.RenderMarkdown(rep), nil
	case "html":
		return report.RenderHTML(rep)
	default:
		return "", fmt.Errorf("invalid --out %q (want text, json, markdown or html)", format)
	}
}

// ---------- scan ----------

func cmdScan(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("scan", stderr)
	scopePath := fs.String("scope", "", "authorization scope YAML/JSON file (required)")
	active := fs.Bool("active", false, "perform safe active probes (also requires active_probing: true in scope)")
	planOnly := fs.Bool("plan-only", false, "discover and build candidate inventory only; never probe")
	fixture := fs.String("passive-fixture", "", "offline passive-discovery fixture JSON (skips CT/DNS network calls)")
	auditPath := fs.String("audit", "", "JSONL audit log path (default <output>.audit.jsonl or mcpmap-audit.jsonl)")
	output := fs.String("output", "", "write report to file instead of stdout")
	fs.StringVar(output, "o", "", "write report to file (alias for --output)")
	outFmt := fs.String("out", "text", "output format: text, json, markdown, html")
	failOn := fs.String("fail-on", "high", "exit 2 if findings meet this severity: critical, high, medium, low, none")
	baselinePath := fs.String("baseline", "", "baseline inventory JSON for diff findings")
	baselineSig := fs.String("baseline-sig", "", "detached signature path for baseline (default <baseline>.sig)")
	saveInv := fs.String("save-inventory", "", "write current inventory JSON (if it exists and --baseline is unset, it is used as baseline)")
	publicKey := fs.String("public-key", "", "Ed25519 public key PEM used to verify baseline/output inventory signatures")
	requireSig := fs.Bool("require-signature", false, "require valid detached Ed25519 signatures for baseline inputs and --save-inventory outputs (requires --public-key and, when saving, --signing-key)")
	verifySigs := fs.Bool("verify-signatures", false, "alias for --require-signature")
	signingKey := fs.String("signing-key", "", "Ed25519 private key PEM used to sign --save-inventory output")
	nowFlag := fs.String("now", "", "fixed RFC3339 timestamp for generated_at/observed_at (testing/reproducibility)")
	ctCachePath := fs.String("ct-cache", "", "bounded TTL JSON cache for passive CT lookups (read on start, written after discovery)")
	ctCacheTTL := fs.Duration("ct-cache-ttl", discover.DefaultCTCacheTTL, "lifetime of --ct-cache entries")
	ctCacheMax := fs.Int("ct-cache-max", discover.DefaultCTCacheMaxEntries, "maximum entries kept in --ct-cache")
	ctJSONPath := fs.String("ct-json", "", "offline CT import JSON ({\"entries\":[{\"name\":...}]}) merged into candidate discovery")
	shodanPath := fs.String("shodan", "", "offline Shodan export JSON (passive import, no API calls)")
	censysPath := fs.String("censys", "", "offline Censys export JSON (passive import, no API calls)")
	offline := fs.Bool("offline", false, "disable live CT and DNS network calls (seeds, explicit endpoints, imports and cache only)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap scan --scope scope.yaml [flags]")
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
		return fail(stderr, fmt.Errorf("scan takes no positional arguments (got %q); use --scope", positional[0]))
	}
	if strings.TrimSpace(*scopePath) == "" {
		fs.Usage()
		return fail(stderr, fmt.Errorf("--scope is required"))
	}
	if !validFailOn(*failOn) {
		return fail(stderr, fmt.Errorf("invalid --fail-on %q", *failOn))
	}
	if *ctCacheMax <= 0 || *ctCacheMax > discover.MaxCTCacheEntries {
		return fail(stderr, fmt.Errorf("invalid --ct-cache-max %d (want 1..%d)", *ctCacheMax, discover.MaxCTCacheEntries))
	}
	if *ctCacheTTL <= 0 {
		return fail(stderr, fmt.Errorf("invalid --ct-cache-ttl %s (want > 0)", *ctCacheTTL))
	}
	sc, err := scope.Load(*scopePath)
	if err != nil {
		return fail(stderr, err)
	}
	now := time.Now().UTC()
	if strings.TrimSpace(*nowFlag) != "" {
		t, err := time.Parse(time.RFC3339, *nowFlag)
		if err != nil {
			return fail(stderr, fmt.Errorf("invalid --now %q: %w", *nowFlag, err))
		}
		now = t.UTC()
	}
	var warnings []string
	strictSig := *requireSig || *verifySigs
	pubKeyPath := strings.TrimSpace(*publicKey)
	privKeyPath := strings.TrimSpace(*signingKey)
	if strictSig && pubKeyPath == "" {
		return fail(stderr, fmt.Errorf("--require-signature requires --public-key"))
	}
	if strictSig && strings.TrimSpace(*saveInv) != "" && privKeyPath == "" {
		return fail(stderr, fmt.Errorf("--require-signature with --save-inventory requires --signing-key to sign the output"))
	}
	if pubKeyPath != "" {
		if _, err := inventory.LoadPublicKey(pubKeyPath); err != nil {
			return fail(stderr, fmt.Errorf("public key: %w", err))
		}
	}
	if privKeyPath != "" {
		if _, err := inventory.LoadPrivateKey(privKeyPath); err != nil {
			return fail(stderr, fmt.Errorf("signing key: %w", err))
		}
		if pubKeyPath != "" {
			if err := inventory.CheckKeyPair(privKeyPath, pubKeyPath); err != nil {
				return fail(stderr, err)
			}
		}
		if strings.TrimSpace(*saveInv) == "" {
			warnings = append(warnings, "--signing-key ignored: --save-inventory not set")
		}
	}
	activeRequested := sc.ActiveProbing && *active && !*planOnly
	if *active && !sc.ActiveProbing {
		warnings = append(warnings, "--active ignored: scope active_probing is false (passive/plan only)")
	}
	if *planOnly && *active {
		warnings = append(warnings, "--plan-only set: --active ignored, no probes will be sent")
	}
	mode := "passive"
	if *planOnly {
		mode = "plan"
	} else if activeRequested {
		mode = "active"
	}

	var baseline *inventory.Inventory
	basePath := strings.TrimSpace(*baselinePath)
	if basePath == "" && strings.TrimSpace(*saveInv) != "" {
		if _, err := os.Stat(*saveInv); err == nil {
			basePath = *saveInv
		}
	}
	if basePath != "" {
		var b inventory.Inventory
		if strictSig || pubKeyPath != "" {
			verified, _, verr := inventory.VerifyAndLoad(basePath, pubKeyPath, strings.TrimSpace(*baselineSig))
			if verr != nil {
				return fail(stderr, fmt.Errorf("load baseline inventory (signature required): %w", verr))
			}
			b = verified
		} else {
			loaded, lerr := inventory.Load(basePath)
			if lerr != nil {
				return fail(stderr, fmt.Errorf("load baseline inventory: %w", lerr))
			}
			b = loaded
		}
		baseline = &b
	}

	ctx := context.Background()
	var ctCache *discover.CTCache
	if p := strings.TrimSpace(*ctCachePath); p != "" {
		ctCache, err = discover.LoadCTCache(p, *ctCacheMax, *ctCacheTTL)
		if err != nil {
			return fail(stderr, fmt.Errorf("ct cache: %w", err))
		}
		warnings = append(warnings, ctCache.Warnings()...)
	}
	passive, err := discover.BuildWithOptions(ctx, sc, *fixture, discover.Options{
		CTCache: ctCache, ShodanPath: strings.TrimSpace(*shodanPath), CensysPath: strings.TrimSpace(*censysPath),
		CTJSONPath: strings.TrimSpace(*ctJSONPath), Offline: *offline, Now: now,
	}, nil)
	if err != nil {
		return fail(stderr, fmt.Errorf("passive discovery: %w", err))
	}
	if ctCache != nil {
		if err := ctCache.Save(); err != nil {
			warnings = append(warnings, fmt.Sprintf("ct cache %s not saved: %v", *ctCachePath, err))
		}
	}
	warnings = append(warnings, passive.Warnings...)

	inv := inventory.Inventory{Schema: inventory.Schema, GeneratedAt: now.Format(time.RFC3339), Engagement: sc.Engagement, Sources: append([]string(nil), passive.Sources...)}
	// Extra passive evidence sources per candidate (for example shodan/censys
	// imports that deduped with a discovered or explicit candidate).
	candidateSources := map[string][]string{}
	for _, c := range passive.Candidates {
		list := append([]string(nil), c.Sources...)
		for _, part := range strings.Split(c.Source, "+") {
			if part != "" {
				list = append(list, part)
			}
		}
		seen := map[string]bool{}
		var uniq []string
		for _, s := range list {
			if s != "" && !seen[s] {
				seen[s] = true
				uniq = append(uniq, s)
			}
		}
		sort.Strings(uniq)
		candidateSources[c.URL] = uniq
	}

	var audit *probe.Audit
	var auditOut string
	var prober *probe.Prober
	if activeRequested {
		auditOut = strings.TrimSpace(*auditPath)
		if auditOut == "" {
			if *output != "" && *output != "-" {
				auditOut = strings.TrimSuffix(*output, filepath.Ext(*output)) + ".audit.jsonl"
			} else {
				auditOut = "mcpmap-audit.jsonl"
			}
		}
		audit, err = probe.OpenAudit(auditOut, func() time.Time { return now })
		if err != nil {
			return fail(stderr, fmt.Errorf("open audit log: %w", err))
		}
		defer audit.Close()
		audit.Log(probe.AuditEntry{Action: "scan_start", Note: fmt.Sprintf("engagement=%s targets=%d source=%s", sc.Engagement, len(passive.Candidates), filepath.Base(*scopePath))})
		prober = probe.NewProber(sc, audit, func() time.Time { return now })
		for _, c := range passive.Candidates {
			a := prober.Probe(ctx, c)
			a.Sources = append([]string(nil), candidateSources[c.URL]...)
			inv.Assets = append(inv.Assets, a)
		}
		audit.Log(probe.AuditEntry{Action: "scan_complete", Note: fmt.Sprintf("assets=%d requests=%d skipped=%d", len(inv.Assets), audit.Requests(), audit.Skipped())})
	} else {
		for _, c := range passive.Candidates {
			kind := c.Kind
			if kind == "" || kind == "auto" {
				kind = inventory.KindUnknown
			}
			inv.Assets = append(inv.Assets, inventory.Asset{
				ID: inventory.AssetID(c.URL), URL: c.URL, Host: c.Host, IPs: append([]string(nil), c.IPs...),
				Scheme: c.Scheme, Port: c.Port, Path: c.Path, Kind: kind, State: inventory.StateCandidate,
				Source: c.Source, Sources: append([]string(nil), candidateSources[c.URL]...), ObservedAt: now.Format(time.RFC3339),
			})
		}
	}
	inv.Normalize()

	var diff *inventory.Diff
	if baseline != nil {
		d := inventory.DiffInventories(*baseline, inv)
		diff = &d
	}
	if strings.TrimSpace(*saveInv) != "" {
		if privKeyPath != "" {
			sig, err := inventory.SaveAndSign(inv, *saveInv, privKeyPath, "", now)
			if err != nil {
				return fail(stderr, fmt.Errorf("save signed inventory: %w", err))
			}
			if pubKeyPath != "" {
				if _, err := inventory.VerifyFile(*saveInv, pubKeyPath, ""); err != nil {
					return fail(stderr, fmt.Errorf("verify saved inventory signature: %w", err))
				}
			}
			fmt.Fprintf(stderr, "mcpmap: signed inventory %s (key %s, signature %s)\n", *saveInv, sig.KeyID, inventory.SignaturePath(*saveInv))
		} else if err := inventory.Save(inv, *saveInv); err != nil {
			return fail(stderr, fmt.Errorf("save inventory: %w", err))
		}
	}
	findings := risk.Analyze(inv, baseline)
	requests, skipped := 0, 0
	if audit != nil {
		requests, skipped = audit.Requests(), audit.Skipped()
	}
	rep := report.Build(report.BuildOptions{
		Version: version.Version, GeneratedAt: now.Format(time.RFC3339), Engagement: sc.Engagement, Mode: mode,
		Scope: sc, ActiveProbPerformed: activeRequested, Hosts: passive.Hosts, Inventory: inv, Findings: findings,
		Diff: diff, AuditLog: auditOut, Requests: requests, Skipped: skipped, Warnings: warnings,
	})
	content, err := renderReport(rep, *outFmt)
	if err != nil {
		return fail(stderr, err)
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}
	if *output != "" && *output != "-" {
		fmt.Fprintf(stderr, "mcpmap: mode=%s assets=%d findings=%d requests=%d; report written to %s\n", mode, len(inv.Assets), len(findings), requests, *output)
	}
	for _, f := range findings {
		if risk.MeetsThreshold(f.Severity, *failOn) {
			return exitFindings
		}
	}
	return exitOK
}

// ---------- diff ----------

func cmdDiff(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("diff", stderr)
	outFmt := fs.String("out", "text", "output format: text, json, markdown, jsonl")
	output := fs.String("output", "", "write diff to file")
	fs.StringVar(output, "o", "", "write diff to file (alias)")
	publicKey := fs.String("public-key", "", "Ed25519 public key PEM; verify detached .sig files for both inputs")
	requireSig := fs.Bool("require-signature", false, "require valid detached Ed25519 signatures for both inputs (requires --public-key)")
	verifySigs := fs.Bool("verify-signatures", false, "alias for --require-signature")
	baselineSig := fs.String("baseline-sig", "", "detached signature path for baseline (default <baseline>.sig)")
	currentSig := fs.String("current-sig", "", "detached signature path for current (default <current>.sig)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap diff [flags] <baseline-inventory.json> <current-inventory.json>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 2 {
		fs.Usage()
		return exitError
	}
	strictSig := *requireSig || *verifySigs
	pubKeyPath := strings.TrimSpace(*publicKey)
	if strictSig && pubKeyPath == "" {
		return fail(stderr, fmt.Errorf("--require-signature requires --public-key"))
	}
	verify := strictSig || pubKeyPath != ""
	if verify {
		if _, err := inventory.LoadPublicKey(pubKeyPath); err != nil {
			return fail(stderr, fmt.Errorf("public key: %w", err))
		}
	}
	loadInput := func(label, path, sigPath string) (inventory.Inventory, error) {
		if verify {
			inv, _, err := inventory.VerifyAndLoad(path, pubKeyPath, strings.TrimSpace(sigPath))
			if err != nil {
				return inventory.Inventory{}, fmt.Errorf("%s: %w", label, err)
			}
			return inv, nil
		}
		inv, err := inventory.Load(path)
		if err != nil {
			return inventory.Inventory{}, fmt.Errorf("%s: %w", label, err)
		}
		return inv, nil
	}
	oldInv, err := loadInput("baseline", positional[0], *baselineSig)
	if err != nil {
		return fail(stderr, err)
	}
	newInv, err := loadInput("current", positional[1], *currentSig)
	if err != nil {
		return fail(stderr, err)
	}
	d := inventory.DiffInventories(oldInv, newInv)
	var content string
	switch strings.ToLower(*outFmt) {
	case "text":
		content = renderDiffText(d)
	case "json":
		b, _ := json.MarshalIndent(d, "", "  ")
		content = string(b) + "\n"
	case "jsonl":
		content = renderDiffJSONL(d)
	case "markdown", "md":
		content = renderDiffMarkdown(d)
	default:
		return fail(stderr, fmt.Errorf("invalid --out %q", *outFmt))
	}
	if err := writeOutput(*output, content, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

func renderDiffText(d inventory.Diff) string {
	var b strings.Builder
	a, r, c := d.Summary()
	fmt.Fprintf(&b, "Inventory diff: added=%d removed=%d changed=%d\n", a, r, c)
	for _, x := range d.Added {
		fmt.Fprintf(&b, "+ %s  kind=%s state=%s\n", x.URL, x.Kind, x.State)
	}
	for _, x := range d.Removed {
		fmt.Fprintf(&b, "- %s  kind=%s state=%s\n", x.URL, x.Kind, x.State)
	}
	for _, ch := range d.Changed {
		fmt.Fprintf(&b, "~ %s  kind=%s  %s\n", ch.URL, ch.Kind, strings.Join(ch.Changes, "; "))
	}
	return b.String()
}

type diffSummaryEvent struct {
	Schema              string `json:"schema"`
	Type                string `json:"type"`
	BaselineGeneratedAt string `json:"baseline_generated_at,omitempty"`
	CurrentGeneratedAt  string `json:"current_generated_at,omitempty"`
	Added               int    `json:"added"`
	Removed             int    `json:"removed"`
	Changed             int    `json:"changed"`
}

type diffAssetEvent struct {
	Schema string          `json:"schema"`
	Type   string          `json:"type"`
	Asset  inventory.Asset `json:"asset"`
}

type diffChangeEvent struct {
	Schema string           `json:"schema"`
	Type   string           `json:"type"`
	Change inventory.Change `json:"change"`
}

// renderDiffJSONL renders a deterministic structured JSONL diff: one summary
// line followed by added, removed and changed events sorted by URL.
func renderDiffJSONL(d inventory.Diff) string {
	const schema = "mcpmap.diff_event/v1"
	var b strings.Builder
	write := func(v any) {
		line, _ := json.Marshal(v)
		b.Write(line)
		b.WriteByte('\n')
	}
	a, r, c := d.Summary()
	write(diffSummaryEvent{Schema: schema, Type: "summary", BaselineGeneratedAt: d.BaselineGeneratedAt, CurrentGeneratedAt: d.CurrentGeneratedAt, Added: a, Removed: r, Changed: c})
	added := append([]inventory.Asset(nil), d.Added...)
	sort.SliceStable(added, func(i, j int) bool { return added[i].URL < added[j].URL })
	for _, x := range added {
		write(diffAssetEvent{Schema: schema, Type: "added", Asset: x})
	}
	removed := append([]inventory.Asset(nil), d.Removed...)
	sort.SliceStable(removed, func(i, j int) bool { return removed[i].URL < removed[j].URL })
	for _, x := range removed {
		write(diffAssetEvent{Schema: schema, Type: "removed", Asset: x})
	}
	changed := append([]inventory.Change(nil), d.Changed...)
	sort.SliceStable(changed, func(i, j int) bool { return changed[i].URL < changed[j].URL })
	for _, ch := range changed {
		write(diffChangeEvent{Schema: schema, Type: "changed", Change: ch})
	}
	return b.String()
}

func renderDiffMarkdown(d inventory.Diff) string {
	var b strings.Builder
	a, r, c := d.Summary()
	fmt.Fprintf(&b, "# Inventory diff\n\n**Added:** %d · **Removed:** %d · **Changed:** %d\n\n", a, r, c)
	if len(d.Added) > 0 {
		b.WriteString("## Added\n\n")
		for _, x := range d.Added {
			fmt.Fprintf(&b, "- `%s` (%s, %s)\n", x.URL, x.Kind, x.State)
		}
		b.WriteString("\n")
	}
	if len(d.Removed) > 0 {
		b.WriteString("## Removed\n\n")
		for _, x := range d.Removed {
			fmt.Fprintf(&b, "- `%s` (%s, %s)\n", x.URL, x.Kind, x.State)
		}
		b.WriteString("\n")
	}
	if len(d.Changed) > 0 {
		b.WriteString("## Changed\n\n")
		for _, ch := range d.Changed {
			fmt.Fprintf(&b, "- `%s`: %s\n", ch.URL, strings.Join(ch.Changes, "; "))
		}
	}
	return b.String()
}

// ---------- audit verify ----------

func cmdAudit(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: mcpmap audit verify [flags] <audit.jsonl>")
		return exitError
	}
	switch strings.ToLower(args[0]) {
	case "help", "--help", "-h":
		fmt.Fprintln(stdout, "Usage: mcpmap audit verify [flags] <audit.jsonl>")
		return exitOK
	case "verify":
		return cmdVerifyAudit(args[1:], stdout, stderr)
	default:
		return fail(stderr, fmt.Errorf("unknown audit subcommand %q (want verify)", args[0]))
	}
}

func cmdVerifyAudit(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("audit verify", stderr)
	asJSON := fs.Bool("json", false, "emit verification result as JSON")
	expectHead := fs.String("expect-head", "", "expected hash of the last audit entry (detects tail truncation)")
	expectCount := fs.Int("expect-count", -1, "expected number of audit entries (detects tail truncation)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap audit verify [flags] <audit.jsonl>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 1 {
		fs.Usage()
		return exitError
	}
	if *expectCount < -1 {
		return fail(stderr, fmt.Errorf("invalid --expect-count %d (want >= 0)", *expectCount))
	}
	if eh := strings.TrimSpace(*expectHead); eh != "" && (len(eh) != 64 || strings.Trim(eh, "0123456789abcdefABCDEF") != "") {
		return fail(stderr, fmt.Errorf("invalid --expect-head %q (want 64 hex characters)", *expectHead))
	}
	res, err := probe.VerifyAuditFile(positional[0], *expectHead, *expectCount)
	if err != nil {
		return fail(stderr, err)
	}
	if *asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(stdout, string(b))
	} else if res.OK {
		fmt.Fprintf(stdout, "OK: audit log %s verified (%d entries, head %s)\n", positional[0], res.Entries, res.Head)
	} else {
		fmt.Fprintf(stdout, "FAIL: audit log %s: %s\n", positional[0], res.BreakString())
	}
	if !res.OK {
		return exitError
	}
	return exitOK
}

// ---------- init-scope ----------

func cmdKeygen(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("keygen", stderr)
	priv := fs.String("private", "mcpmap-private.pem", "private key output path (PKCS#8 PEM)")
	pub := fs.String("public", "mcpmap-public.pem", "public key output path (PKIX PEM)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap keygen [flags]")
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
		return fail(stderr, fmt.Errorf("keygen takes no positional arguments (got %q)", positional[0]))
	}
	keyID, err := inventory.GenerateKeypair(*priv, *pub)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "Key ID: %s\nPrivate key: %s\nPublic key: %s\n", keyID, *priv, *pub)
	return exitOK
}

func cmdSign(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("sign", stderr)
	key := fs.String("key", "", "Ed25519 private key PEM path (required)")
	output := fs.String("output", "", "detached signature output path (default <file>.sig)")
	fs.StringVar(output, "o", "", "detached signature output path (alias for --output)")
	nowFlag := fs.String("now", "", "fixed RFC3339 signing time (default now)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap sign [flags] <inventory.json|audit.jsonl>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 1 {
		fs.Usage()
		return exitError
	}
	if strings.TrimSpace(*key) == "" {
		return fail(stderr, fmt.Errorf("--key is required"))
	}
	now := time.Now().UTC()
	if strings.TrimSpace(*nowFlag) != "" {
		t, err := time.Parse(time.RFC3339, *nowFlag)
		if err != nil {
			return fail(stderr, fmt.Errorf("invalid --now %q (want RFC3339): %w", *nowFlag, err))
		}
		now = t.UTC()
	}
	out := *output
	if out == "" {
		out = inventory.SignaturePath(positional[0])
	}
	sig, err := inventory.SignFile(positional[0], *key, out, now)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "Signed %s with key %s; signature written to %s (sha256 %s)\n", positional[0], sig.KeyID, out, sig.SHA256)
	return exitOK
}

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("verify", stderr)
	pubKey := fs.String("public-key", "", "Ed25519 public key PEM path (required)")
	sigPath := fs.String("sig", "", "detached signature path (default <file>.sig)")
	asJSON := fs.Bool("json", false, "emit signature metadata as JSON")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap verify [flags] <inventory.json|audit.jsonl>")
		fs.PrintDefaults()
	}
	positional, code, err := parseCommand(fs, args)
	if err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	if len(positional) != 1 {
		fs.Usage()
		return exitError
	}
	if strings.TrimSpace(*pubKey) == "" {
		return fail(stderr, fmt.Errorf("--public-key is required"))
	}
	sig, err := inventory.VerifyFile(positional[0], *pubKey, *sigPath)
	if err != nil {
		return fail(stderr, err)
	}
	if *asJSON {
		b, _ := json.MarshalIndent(sig, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return exitOK
	}
	fmt.Fprintf(stdout, "OK: signature verified for %s (key_id %s, algorithm %s, signed_at %s, sha256 %s)\n", positional[0], sig.KeyID, sig.Algorithm, sig.SignedAt, sig.SHA256)
	return exitOK
}

func cmdInitScope(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("init-scope", stderr)
	output := fs.String("output", "", "write scope template to file")
	fs.StringVar(output, "o", "", "write scope template to file (alias)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap init-scope [flags]")
		fs.PrintDefaults()
	}
	if _, code, err := parseCommand(fs, args); err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	sc := scope.DefaultScope()
	sc.Engagement = "CHANGE-ME-ENGAGEMENT"
	sc.Authorization.AuthorizedBy = "CHANGE-ME (name/role of authorizing person)"
	sc.Authorization.Contacts = []string{"security@example.com"}
	sc.AllowedDomains = []string{"example.com"}
	sc.Seeds = []string{"example.com"}
	sc.Limits = scope.Limits{RequestsPerSecond: 2, MaxRequestsPerHost: 6, MaxTotalRequests: 100, TimeoutSeconds: 5, MaxResponseBytes: 65536}
	sc.Passive = scope.Passive{CT: true, DNS: true, CTSource: "certspotter"}
	b, err := yaml.Marshal(sc)
	if err != nil {
		return fail(stderr, err)
	}
	header := "# MCPMap authorization scope template.\n# 1. Get written authorization from the asset owner.\n# 2. Set authorization.accepted: true, authorized_by, contacts and valid_until.\n# 3. List only domains/CIDRs you are authorized to assess. active_probing stays false until you approve probes.\n# 4. Run `mcpmap plan` first, review candidates, then run `mcpmap scan --active`.\n"
	if err := writeOutput(*output, header+string(b), stdout); err != nil {
		return fail(stderr, err)
	}
	if *output != "" {
		fmt.Fprintf(stderr, "mcpmap: wrote scope template to %s; fill in authorization before running plan/scan\n", *output)
	}
	return exitOK
}

// ---------- detections ----------

func cmdDetections(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("detections", stderr)
	asJSON := fs.Bool("json", false, "emit JSON")
	output := fs.String("output", "", "write output to file")
	fs.StringVar(output, "o", "", "write output to file (alias)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap detections [flags]")
		fs.PrintDefaults()
	}
	if _, code, err := parseCommand(fs, args); err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	rules := risk.Rules()
	if *asJSON {
		b, _ := json.MarshalIndent(rules, "", "  ")
		if err := writeOutput(*output, string(b)+"\n", stdout); err != nil {
			return fail(stderr, err)
		}
		return exitOK
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%-8s %-9s %s\n", "ID", "SEVERITY", "TITLE")
	for _, r := range rules {
		fmt.Fprintf(&b, "%-8s %-9s %s\n", r.ID, r.Severity, r.Title)
	}
	fmt.Fprintf(&b, "\n%d built-in ASM risk rules\n", len(rules))
	if err := writeOutput(*output, b.String(), stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

// ---------- doctor ----------

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("doctor", stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: mcpmap doctor")
	}
	if _, code, err := parseCommand(fs, args); err != nil {
		if code == exitOK {
			return exitOK
		}
		return fail(stderr, err)
	}
	res, err := selftest.Run()
	if err != nil {
		fmt.Fprintf(stdout, "FAIL: %v\n", err)
		return exitError
	}
	fmt.Fprintln(stdout, "MCPMap self-test (local dummy servers + synthetic baseline; no public network)")
	fmt.Fprintf(stdout, "scope authorization gate: enforced\n")
	fmt.Fprintf(stdout, "requests to local dummy servers: %d\n", res.Requests)
	fmt.Fprintf(stdout, "assets probed/observed: %d\n", res.Assets)
	fmt.Fprintf(stdout, "findings: %d\n", len(res.Findings))
	counts := map[string]int{}
	for _, f := range res.Findings {
		counts[f.RuleID]++
	}
	rules := risk.Rules()
	covered := 0
	for _, r := range rules {
		if counts[r.ID] > 0 {
			covered++
		}
		fmt.Fprintf(stdout, "  %-8s %-8s findings=%-2d %s\n", r.ID, r.Severity, counts[r.ID], r.Title)
	}
	sort.Strings(res.Warnings)
	for _, w := range res.Warnings {
		fmt.Fprintf(stdout, "warning: %s\n", w)
	}
	fmt.Fprintf(stdout, "rule coverage on self-test: %d/%d\n", covered, len(rules))
	if covered != len(rules) {
		fmt.Fprintln(stdout, "status: FAIL")
		return exitError
	}
	fmt.Fprintln(stdout, "status: OK")
	return exitOK
}
